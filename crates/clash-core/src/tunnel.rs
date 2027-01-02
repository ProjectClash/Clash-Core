//! Takes connections in, asks the rules where they go, and sends them there.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
use std::task::{Context, Poll, ready};
use std::time::{Duration, SystemTime};

use tokio::io::ReadBuf;
use tokio::sync::Notify;
use tokio::time::{Instant, sleep, timeout_at};

use crate::config::raw::{FindProcessMode, Mode};
use crate::config::{Config, HostValue, IpVersion, Outbound, ProxyKind};
use crate::dns::{self, Names, Resolver, Whose};
use crate::log::Log;
use crate::outbound::{self, Failure};
use crate::packets::{BoxPackets, Connected, Packets};
use crate::ports::Port;
use crate::process;
use crate::rules::{Connection, Inbound, Looked, Need, Network, Rule, RuleList, RuleType};
use crate::socket::Setup;
use crate::stream::{BoxStream, Counted, Holding, Traffic};

/// How long it may take to get to a target.
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(5);

/// A connection on its way through the core.
#[derive(Clone, Debug, Default)]
pub struct Session {
    /// What the rules look at.
    pub connection: Connection,
    /// The address it came in on.
    pub in_ip: Option<IpAddr>,
    /// The rules to ask in place of the usual ones, if there are any of that name.
    pub special_rules: String,
    /// The outbound to take without asking the rules.
    pub special_proxy: String,
}

impl Session {
    /// The target as logs show it: the name, or the address.
    #[must_use]
    pub fn target(&self) -> String {
        let connection = &self.connection;
        let host = match (&*connection.host, connection.dst_ip) {
            ("", None) => "<nil>".to_owned(),
            ("", Some(ip)) => ip.to_string(),
            (host, _) => host.to_owned(),
        };
        join(&host, connection.dst_port)
    }

    /// Whether the name was found for an address that the client has. Only right before the rules look at it.
    pub(crate) fn is_told(&self) -> bool {
        self.connection.dst_ip.is_some() && !self.connection.host.is_empty()
    }

    /// The address that the client has for its target, if it has one.
    pub(crate) fn address(&self) -> Option<IpAddr> {
        let connection = &self.connection;
        let ip = match crate::net::address(&connection.host) {
            Ok(address) => Some(address.ip),
            Err(_) => connection.dst_ip,
        };
        ip.map(|ip| ip.to_canonical())
    }

    fn network(&self) -> &'static str {
        match self.connection.network {
            Network::Tcp => "TCP",
            Network::Udp => "UDP",
        }
    }

    fn source(&self) -> String {
        let connection = &self.connection;
        let ip = connection
            .src_ip
            .map_or_else(|| "invalid IP".to_owned(), |ip| ip.to_string());
        let address = join(&ip, connection.src_port);
        match (&*connection.process, connection.uid) {
            ("", 0) => address,
            ("", uid) => format!("{address}(uid={uid})"),
            (process, 0) => format!("{address}({process})"),
            (process, uid) => format!("{address}({process}, uid={uid})"),
        }
    }
}

fn join(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// A connection that is open, as the API shows it.
#[derive(Debug)]
pub struct Open {
    /// Counts up. No two have the same.
    pub id: u64,
    /// Where it comes from and goes to.
    pub session: Session,
    /// What it goes out through, with the last station first.
    pub chain: Vec<String>,
    /// The rule that matched, and what it compared.
    pub rule: Option<(RuleType, String)>,
    /// When it was opened.
    pub start: SystemTime,
    /// How much went through it.
    pub traffic: Arc<Traffic>,
    closed: Notify,
}

impl Open {
    /// Ends the connection.
    pub fn close(&self) {
        self.closed.notify_one();
    }

    /// Waits until someone else ends the connection.
    pub async fn closed(&self) {
        self.closed.notified().await;
    }
}

/// All connections that are open.
#[derive(Debug, Default)]
pub struct Connections {
    open: Mutex<HashMap<u64, Arc<Open>>>,
    next: AtomicU64,
    /// How much went through all there ever were.
    pub total: Arc<Traffic>,
}

impl Connections {
    /// Those that are open now.
    #[must_use]
    pub fn all(&self) -> Vec<Arc<Open>> {
        let open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        open.values().cloned().collect()
    }

    fn add(self: &Arc<Self>, session: Session, route: &Route, chain: Vec<String>) -> Guard {
        let open = Arc::new(Open {
            id: self.next.fetch_add(1, Ordering::Relaxed),
            session,
            chain,
            rule: route.rule.clone(),
            start: SystemTime::now(),
            traffic: Arc::default(),
            closed: Notify::new(),
        });
        let mut all = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        all.insert(open.id, Arc::clone(&open));
        Guard {
            all: Arc::clone(self),
            open,
        }
    }
}

/// Takes a connection off the list once it is over.
pub struct Guard {
    all: Arc<Connections>,
    /// The connection.
    pub open: Arc<Open>,
}

impl Guard {
    /// Counts what goes through a stream to the target.
    fn count(&self, stream: BoxStream) -> BoxStream {
        Box::new(Counted {
            inner: stream,
            counters: vec![Arc::clone(&self.open.traffic), Arc::clone(&self.all.total)],
        })
    }

    /// Counts what went to the target.
    pub fn count_up(&self, count: usize) {
        for traffic in [&self.open.traffic, &self.all.total] {
            traffic.up.fetch_add(count as u64, Ordering::Relaxed);
        }
    }

    /// Counts what came back.
    pub fn count_down(&self, count: usize) {
        for traffic in [&self.open.traffic, &self.all.total] {
            traffic.down.fetch_add(count as u64, Ordering::Relaxed);
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        let mut open = self.all.open.lock().unwrap_or_else(PoisonError::into_inner);
        open.remove(&self.open.id);
    }
}

/// Where the rules send a connection.
pub struct Route {
    /// The name of the outbound.
    pub outbound: String,
    /// The rule that said so, if one did.
    pub rule: Option<(RuleType, String)>,
}

/// A profile at work.
#[derive(Debug)]
pub struct Tunnel {
    config: Config,
    /// Finds addresses.
    pub(crate) names: Names,
    mode: Arc<AtomicU8>,
    /// Finds the one that took over from this one.
    pub(crate) latest: Latest,
    /// What goes through the core.
    pub connections: Arc<Connections>,
    /// What the core tells.
    pub log: Arc<Log>,
}

/// Finds the profile at work. Whoever may stay for longer than a profile lasts holds this, as a profile takes much room.
#[derive(Clone, Debug, Default)]
pub(crate) struct Latest(Arc<Mutex<Weak<Tunnel>>>);

impl Latest {
    /// Gives none once the core has ended.
    pub(crate) fn get(&self) -> Option<Arc<Tunnel>> {
        let latest = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        latest.upgrade()
    }

    fn set(&self, tunnel: &Arc<Tunnel>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Arc::downgrade(tunnel);
    }
}

impl Tunnel {
    /// The profile.
    #[must_use]
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Which connections the rules decide on.
    #[must_use]
    pub fn mode(&self) -> Mode {
        [Mode::Rule, Mode::Global, Mode::Direct]
            [usize::from(self.mode.load(Ordering::Relaxed)).min(2)]
    }

    /// Finds the program that a connection comes from.
    async fn find_process(&self, session: &mut Session) {
        let connection = &mut session.connection;
        let Some(ip) = connection.src_ip else { return };
        let from = SocketAddr::new(ip, connection.src_port);
        match process::find(connection.network, from).await {
            Ok(owner) => {
                connection.uid = owner.uid;
                connection.process = owner.name().to_owned();
                connection.process_path = owner.path;
            }
            Err(why) => self
                .log
                .debug(|| format!("[Process] find process error for {from}: {why}")),
        }
    }

    /// Finds an address for the rules.
    async fn look_up(self: &Arc<Self>, session: &mut Session) {
        let connection = &session.connection;
        if connection.dst_ip.is_some() || connection.host.is_empty() {
            return;
        }
        let host = &connection.host;
        match self
            .names
            .find_one(self, Whose::Any, host, IpVersion::Dual)
            .await
        {
            Ok(ip) => {
                self.log.debug(|| format!("[DNS] {host} --> {ip}"));
                session.connection.dst_ip = Some(ip);
            }
            Err(why) => self
                .log
                .debug(|| format!("[DNS] resolve {host} error: {}", why.why)),
        }
    }

    /// Finds an outbound for a connection. Looks its address up if a rule asks for it.
    pub(crate) async fn route(self: &Arc<Self>, session: &mut Session) -> Result<Route, String> {
        let config = &self.config;
        let profile = &config.profile;
        let is_inner = session.connection.inbound == Inbound::Inner;
        if profile.find_process_mode == FindProcessMode::Always && !is_inner {
            self.find_process(session).await;
        }
        let to = |outbound: &str| Route {
            outbound: outbound.to_owned(),
            rule: None,
        };
        if !session.special_proxy.is_empty() {
            return if config
                .outbounds
                .by_name
                .contains_key(&session.special_proxy)
            {
                Ok(to(&session.special_proxy))
            } else {
                Err(format!("proxy {} not found", session.special_proxy))
            };
        }
        match self.mode() {
            Mode::Direct => return Ok(to("DIRECT")),
            Mode::Global => return Ok(to("GLOBAL")),
            Mode::Rule => {}
        }
        let mut looked = Looked {
            process: profile.find_process_mode == FindProcessMode::Off || is_inner,
            ..Looked::default()
        };
        if let Some(ip) = self.address_in_hosts(&session.connection.host) {
            session.connection.dst_ip = Some(ip);
            looked.address = true;
        }
        let rules = config
            .lists
            .sub_rules
            .get(&session.special_rules)
            .unwrap_or(&config.rules);
        let mut from = 0;
        loop {
            match find(rules, from, &session.connection, looked, config) {
                Err(Need::Process) => {
                    looked.process = true;
                    self.find_process(session).await;
                }
                Err(Need::Address) => {
                    looked.address = true;
                    self.look_up(session).await;
                }
                Ok(None) => return Ok(to("DIRECT")),
                Ok(Some((at, rule, target))) => {
                    from = at + 1;
                    let Some(outbound) = config.outbounds.by_name.get(target) else {
                        continue;
                    };
                    let last = resolve_group(config, outbound);
                    if matches!(&*last, Outbound::Proxy(proxy) if proxy.kind == ProxyKind::Pass) {
                        self.log
                            .debug(|| format!("{} match Pass rule", last.name()));
                        continue;
                    }
                    let is_udp = session.connection.network == Network::Udp;
                    if is_udp && !outbound::takes_udp(config, outbound) {
                        self.log
                            .debug(|| format!("{} UDP is not supported", outbound.name()));
                        continue;
                    }
                    return Ok(Route {
                        outbound: target.to_owned(),
                        rule: Some((rule.kind(), rule.payload().to_owned())),
                    });
                }
            }
        }
    }

    /// Opens a way to the target of a connection.
    ///
    /// The guard keeps the connection on the list; the stream counts what goes through it.
    pub(crate) async fn open(self: &Arc<Self>, mut session: Session) -> Option<(Guard, BoxStream)> {
        if let Err(why) = self.prepare(&mut session) {
            self.log
                .debug(|| format!("[Metadata PreHandle] error: {why}"));
            return None;
        }
        if session.connection.host.is_empty() && session.connection.dst_ip.is_none() {
            self.log.warn(|| "[Metadata] not valid".to_owned());
            return None;
        }
        let route = match self.route(&mut session).await {
            Ok(route) => route,
            Err(why) => {
                self.log.warn(|| format!("[Metadata] parse failed: {why}"));
                return None;
            }
        };
        let mut to = session.clone();
        let known = self.address_in_hosts(&session.connection.host);
        if let Some(ip) = known.filter(|ip| !self.names.is_fake(*ip)) {
            to.connection.dst_ip = Some(ip);
            to.connection.host.clear();
        }
        let chain = chain(&self.config, &route.outbound);
        let stream = self.dial(&route, &chain, &to).await?;
        self.tell(&session, &route, &chain);
        let guard = self.connections.add(session, &route, chain);
        let stream = guard.count(stream);
        Some((guard, stream))
    }

    /// Finds a server of DNS, and which way out a connection to it takes: none for a socket of our own.
    async fn way_for_dns(
        self: &Arc<Self>,
        session: &mut Session,
        via: &str,
        finder: Option<&Arc<Resolver>>,
    ) -> Result<Option<Route>, Failure> {
        const BY_RULES: &str = "RULES";
        let connection = &mut session.connection;
        let is_known = self.config.outbounds.by_name.contains_key(via);
        // The rules, a way out or a packet would ask us for the address, and that would go round.
        if !connection.host.is_empty()
            && (via == BY_RULES || is_known || connection.network == Network::Udp)
        {
            let all = self
                .names
                .find_server(self, finder, &connection.host)
                .await?;
            connection.dst_ip = dns::pick(&all, false);
        }
        if via == BY_RULES {
            return Ok(Some(self.route(session).await?));
        }
        if is_known {
            via.clone_into(&mut session.special_proxy);
            return Ok(Some(self.route(session).await?));
        }
        Ok(None)
    }

    fn session_for_dns(host: &str, port: u16, network: Network) -> Session {
        let mut session = Session::default();
        session.connection.network = network;
        session.connection.dst_port = port;
        session.connection.inbound = Inbound::Inner;
        match crate::net::address(host) {
            Ok(address) => session.connection.dst_ip = Some(address.ip.to_canonical()),
            Err(_) => host.clone_into(&mut session.connection.host),
        }
        session
    }

    fn last_of(&self, chain: &[String]) -> Result<&Outbound, Failure> {
        let last = chain
            .first()
            .and_then(|name| self.config.outbounds.by_name.get(name));
        let last = last.map(|last| &**last);
        last.ok_or_else(|| Failure::from("no such way out"))
    }

    /// How our own sockets are set up, with the interface that a DNS server names.
    fn setup_for_dns(&self, host: &str, via: &str) -> Setup {
        let mut setup = Setup::new(&self.config.profile, None);
        if !via.is_empty() {
            via.clone_into(&mut setup.interface);
        }
        setup.scope = crate::socket::scope(host);
        setup
    }

    /// Connects to a server of DNS.
    pub(crate) async fn open_for_dns(
        self: &Arc<Self>,
        host: &str,
        port: u16,
        via: &str,
        finder: Option<&Arc<Resolver>>,
    ) -> Result<BoxStream, Failure> {
        let mut session = Self::session_for_dns(host, port, Network::Tcp);
        let Some(route) = self.way_for_dns(&mut session, via, finder).await? else {
            let all = match session.connection.dst_ip {
                Some(ip) => vec![ip],
                None => self.names.find_server(self, finder, host).await?,
            };
            let setup = self.setup_for_dns(host, via);
            return Ok(Box::new(setup.dial(&all, port).await?));
        };
        let chain = chain(&self.config, &route.outbound);
        let mut to = session.clone();
        if session.connection.dst_ip.is_some() {
            to.connection.host.clear();
        }
        let stream = outbound::connect(self, self.last_of(&chain)?, &to).await;
        let stream = stream.inspect_err(|why| self.tell_failure(&session, &route, why))?;
        self.tell(&session, &route, &chain);
        let guard = self.connections.add(session, &route, chain);
        Ok(Box::new(Holding(guard.count(stream), guard)))
    }

    /// Opens a way for packets to a server of DNS. Gives its address, too.
    pub(crate) async fn packets_for_dns(
        self: &Arc<Self>,
        host: &str,
        port: u16,
        via: &str,
        finder: Option<&Arc<Resolver>>,
    ) -> Result<(BoxPackets, SocketAddr), Failure> {
        let mut session = Self::session_for_dns(host, port, Network::Udp);
        let route = self.way_for_dns(&mut session, via, finder).await?;
        let Some(ip) = session.connection.dst_ip else {
            return Err(format!("couldn't find ip: {host}").into());
        };
        let to = SocketAddr::new(ip, port);
        let Some(route) = route else {
            let shown = |why: std::io::Error| why.to_string();
            let setup = self.setup_for_dns(host, via);
            let (socket, to) = (setup.packets(ip).map_err(shown)?, setup.place(ip, port));
            let packets = Connected::new(socket, to).await.map_err(shown)?;
            return Ok((Box::new(packets), to));
        };
        let chain = chain(&self.config, &route.outbound);
        let last = self.last_of(&chain)?;
        let is_open = (self.config.outbounds.by_name.get(&route.outbound))
            .is_some_and(|outbound| outbound::takes_udp(&self.config, outbound));
        if !is_open {
            let name = &route.outbound;
            return Err(format!("proxy adapter [{name}] UDP is not supported").into());
        }
        let packets = outbound::packets(self, last, &session, ip).await;
        let packets = packets.inspect_err(|why| self.tell_failure(&session, &route, why))?;
        self.tell(&session, &route, &chain);
        let guard = self.connections.add(session, &route, chain);
        Ok((Box::new(Tracked { packets, guard }), to))
    }

    async fn dial(
        self: &Arc<Self>,
        route: &Route,
        chain: &[String],
        session: &Session,
    ) -> Option<BoxStream> {
        let last = self.config.outbounds.by_name.get(chain.first()?)?;
        let connect = || outbound::connect(self, last, session);
        self.try_for_a_while(route, session, connect).await
    }

    /// Tries again for a while: a network that just changed fails at first. Tells of each failure.
    pub(crate) async fn try_for_a_while<T, F>(
        &self,
        route: &Route,
        session: &Session,
        mut once: impl FnMut() -> F,
    ) -> Option<T>
    where
        F: Future<Output = Result<T, Failure>>,
    {
        let end = Instant::now() + DIAL_TIMEOUT;
        let mut pause = Duration::from_millis(10);
        for _ in 0..10 {
            let failed = match timeout_at(end, once()).await {
                Ok(Ok(done)) => return Some(done),
                Ok(Err(failed)) => failed,
                Err(_) => Failure::from("context deadline exceeded"),
            };
            self.tell_failure(session, route, &failed);
            if failed.is_final || timeout_at(end, sleep(some_of(pause))).await.is_err() {
                return None;
            }
            pause = (pause * 2).min(Duration::from_secs(1));
        }
        None
    }

    /// Takes a name that is an address for one, finds the name that a client was told an address for, and gives a name the
    /// one that `hosts` has for it.
    pub(crate) fn prepare(&self, session: &mut Session) -> Result<(), String> {
        let connection = &mut session.connection;
        if let Ok(address) = crate::net::address(&connection.host) {
            connection.dst_ip = Some(address.ip);
            connection.host.clear();
        }
        connection.dst_ip = connection.dst_ip.map(|ip| ip.to_canonical());
        if let (true, Some(ip)) = (connection.host.is_empty(), connection.dst_ip) {
            let is_fake = self.names.is_fake(ip);
            match self.names.name_of(ip) {
                Some(name) => connection.host = name,
                None if is_fake => return Err(format!("fake DNS record {ip} missing")),
                None => return Ok(()),
            }
            if is_fake {
                // The client asked for just this name. What `hosts` has for it is looked at later.
                connection.dst_ip = None;
                return Ok(());
            }
            if let Some(ip) = self.address_in_hosts(&connection.host) {
                connection.dst_ip = Some(ip);
                return Ok(());
            }
            // The client did not ask for a name now, so that the rules see the last one.
            let last = self.config.hosts.follow(&connection.host).last();
            if let Some(HostValue::Name(last)) = last {
                connection.host.clone_from(last);
            }
            return Ok(());
        }
        // Only one step is taken, so that the rules see the name that it leads to and not one further on.
        if let Some(HostValue::Name(next)) = self.config.hosts.find(&connection.host) {
            connection.host.clone_from(next);
        }
        Ok(())
    }

    /// One of the addresses that `hosts` has for a name.
    pub(crate) fn address_in_hosts(&self, name: &str) -> Option<IpAddr> {
        let all = self.names.in_hosts(&self.config, name)?;
        all.get(fastrand(all.len())).copied()
    }

    /// Puts a connection on the list.
    pub(crate) fn add(&self, session: Session, route: &Route, chain: Vec<String>) -> Guard {
        self.connections.add(session, route, chain)
    }

    /// Tells why a connection did not come about.
    pub(crate) fn tell_failure(&self, session: &Session, route: &Route, why: &Failure) {
        self.log.warn(|| {
            let rule =
                (route.rule.as_ref()).map(|(kind, payload)| format!("(match {kind}/{payload}) "));
            let (from, to) = (session.source(), session.target());
            let (network, name, rule) =
                (session.network(), &route.outbound, rule.unwrap_or_default());
            format!(
                "[{network}] dial {name} {rule}{from} --> {to} error: {}",
                why.why
            )
        });
    }

    pub(crate) fn tell(&self, session: &Session, route: &Route, chain: &[String]) {
        self.log.info(|| {
            let network = session.network();
            let way = match (&route.rule, self.mode()) {
                _ if !session.special_proxy.is_empty() => format!("using {}", show(chain)),
                (Some((kind, payload)), _) if payload.is_empty() => {
                    format!("match {kind} using {}", show(chain))
                }
                (Some((kind, payload)), _) => {
                    format!("match {kind}({payload}) using {}", show(chain))
                }
                (None, Mode::Global) => "using GLOBAL".to_owned(),
                (None, Mode::Direct) => "using DIRECT".to_owned(),
                (None, Mode::Rule) => format!("doesn't match any rule using {}", show(chain)),
            };
            format!(
                "[{network}] {} --> {} {way}",
                session.source(),
                session.target()
            )
        });
    }
}

/// The core as those see it who keep it while its profile changes.
#[derive(Debug)]
pub struct Hub {
    now: RwLock<Arc<Tunnel>>,
    pub(crate) ports: Mutex<Vec<Port>>,
}

impl Hub {
    pub(crate) fn new(config: Config) -> Result<Self, String> {
        let names = Names::new(&config)?;
        let mode = Arc::new(AtomicU8::new(place_of(config.profile.mode)));
        let log = Arc::new(Log::new(config.profile.log_level));
        let tunnel = Tunnel {
            config,
            names,
            mode,
            latest: Latest::default(),
            connections: Arc::default(),
            log,
        };
        let tunnel = Arc::new(tunnel);
        tunnel.latest.set(&tunnel);
        Ok(Self {
            now: RwLock::new(tunnel),
            ports: Mutex::default(),
        })
    }

    /// The profile at work.
    #[must_use]
    pub fn now(&self) -> Arc<Tunnel> {
        Arc::clone(&self.now.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Puts another profile to work. What clients know of names stays true.
    pub(crate) fn change(&self, config: Config) -> Result<(), String> {
        let old = self.now();
        let names = Names::new(&config)?;
        names.go_on_from(&old.names);
        old.mode
            .store(place_of(config.profile.mode), Ordering::Relaxed);
        old.log.set_level(config.profile.log_level);
        let tunnel = Tunnel {
            config,
            names,
            mode: Arc::clone(&old.mode),
            latest: old.latest.clone(),
            connections: Arc::clone(&old.connections),
            log: Arc::clone(&old.log),
        };
        let tunnel = Arc::new(tunnel);
        tunnel.latest.set(&tunnel);
        *self.now.write().unwrap_or_else(PoisonError::into_inner) = tunnel;
        Ok(())
    }

    /// Has to be called when the network changed. Servers of DNS are then asked over new connections.
    pub fn network_changed(&self) {
        self.now().names.reset();
    }

    /// Forgets what servers of DNS said.
    pub fn forget_names(&self) {
        self.now().names.clear();
    }

    /// Forgets which addresses were made up for which names.
    pub fn forget_made_up(&self) {
        self.now().names.clear_fake();
    }
}

fn place_of(mode: Mode) -> u8 {
    match mode {
        Mode::Rule => 0,
        Mode::Global => 1,
        Mode::Direct => 2,
    }
}

/// Packets that are counted.
struct Tracked {
    packets: BoxPackets,
    guard: Guard,
}

impl Packets for Tracked {
    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        packet: &[u8],
        to: SocketAddr,
    ) -> Poll<io::Result<()>> {
        ready!(self.packets.poll_send(cx, packet, to))?;
        self.guard.count_up(packet.len());
        Poll::Ready(Ok(()))
    }

    fn poll_receive(
        &self,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        let from = ready!(self.packets.poll_receive(cx, room))?;
        self.guard.count_down(room.filled().len());
        Poll::Ready(Ok(from))
    }
}

/// Finds the next rule that matches, with its number.
fn find<'a>(
    rules: &'a RuleList,
    from: usize,
    connection: &Connection,
    looked: Looked,
    config: &'a Config,
) -> Result<Option<(usize, &'a Rule, &'a str)>, Need> {
    let found = rules.find(from, connection, looked, &config.lists)?;
    Ok(found.map(|(at, target)| (at, &rules.rules()[at], target)))
}

/// The stations of a way out, with the last first.
pub(crate) fn chain(config: &Config, name: &str) -> Vec<String> {
    let mut chain = vec![name.to_owned()];
    let mut at = config.outbounds.by_name.get(name).cloned();
    while let Some(Outbound::Group(group)) = at.as_deref() {
        let Some(next) = outbound::selected(config, group) else {
            break;
        };
        chain.push(next.name().to_owned());
        at = Some(next);
    }
    chain.reverse();
    chain
}

/// What a group stands for now.
fn resolve_group(config: &Config, outbound: &Arc<Outbound>) -> Arc<Outbound> {
    let mut outbound = Arc::clone(outbound);
    while let Outbound::Group(group) = &*outbound {
        let Some(next) = outbound::selected(config, group) else {
            break;
        };
        outbound = next;
    }
    outbound
}

fn show(chain: &[String]) -> String {
    match chain {
        [] => String::new(),
        [one] => one.clone(),
        [last, .., first] => format!("{first}[{last}]"),
    }
}

/// Some of a pause, so that not all try again at once.
fn some_of(pause: Duration) -> Duration {
    let least = Duration::from_millis(10);
    let more = pause.saturating_sub(least).as_micros() as usize;
    least + Duration::from_micros(fastrand(more + 1) as u64)
}

/// A number below `end`, different each time. It keeps no secret.
pub(crate) fn fastrand(end: usize) -> usize {
    use std::hash::{BuildHasher, RandomState};
    let random = RandomState::new().hash_one(0) as usize;
    random.checked_rem(end).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::{DIAL_TIMEOUT, Hub, Route, Session};
    use crate::config::raw::Profile;
    use crate::config::{Config, Surroundings};
    use crate::outbound::Failure;

    /// The system may wait for minutes for a target that says nothing.
    #[tokio::test(start_paused = true)]
    async fn nobody_waits_for_a_target_for_long() {
        let config = Config::new(Profile::read(b"{}").unwrap(), &Surroundings::default());
        let tunnel = Hub::new(config.unwrap()).unwrap().now();
        let route = Route {
            outbound: "DIRECT".to_owned(),
            rule: None,
        };
        let start = tokio::time::Instant::now();
        let (session, silent) = (
            Session::default(),
            std::future::pending::<Result<(), Failure>>,
        );
        let tried = tunnel.try_for_a_while(&route, &session, silent);
        // Ten times as long is without end.
        let tried = tokio::time::timeout(DIAL_TIMEOUT * 10, tried).await;
        assert_eq!(tried, Ok(None));
        assert_eq!(start.elapsed(), DIAL_TIMEOUT);
    }
}
