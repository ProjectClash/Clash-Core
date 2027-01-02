//! Takes connections in, asks the rules where they go, and sends them there.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock, Weak};
use std::task::{Context, Poll, Waker, ready};
use std::time::{Duration, SystemTime};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout_at};

use crate::config::raw::{FindProcessMode, Mode};
use crate::config::{Config, HostValue, IpVersion, Outbound, ProxyKind};
use crate::dns::{self, Names, Resolver, Whose};
use crate::failure::{Doubt, Failure};
use crate::log::Log;
use crate::outbound::{self, Until};
use crate::packets::{BoxPackets, Connected, Packets};
use crate::ports::Port;
use crate::process;
use crate::rules::{Connection, Inbound, Looked, Need, Network, Rule, RuleList, RuleType};
use crate::socket::Setup;
use crate::stations::{Chain, Station, Stations};
use crate::stream::{BoxStream, Counted, Traffic};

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
    is_closed: AtomicBool,
    /// What the core holds itself. Nobody waits for the end of that.
    held: OnceLock<Weak<dyn Held>>,
}

impl Open {
    /// Ends the connection.
    pub fn close(&self) {
        self.is_closed.store(true, Ordering::SeqCst);
        if let Some(held) = self.held.get().and_then(Weak::upgrade) {
            held.end();
        }
        self.closed.notify_one();
    }

    /// Has `held` end with the connection, also if that is over already.
    fn hold(&self, held: &Arc<impl Held + 'static>) {
        let own: Weak<dyn Held> = Arc::downgrade(held) as Weak<dyn Held>;
        let _ = self.held.set(own);
        if self.is_closed.load(Ordering::SeqCst) {
            held.end();
        }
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

    fn add(
        self: &Arc<Self>,
        mut session: Session,
        rule: Option<(RuleType, String)>,
        way: &Way,
    ) -> Guard {
        session.connection.dst_ip = session.connection.dst_ip.or(way.to);
        let open = Arc::new(Open {
            id: self.next.fetch_add(1, Ordering::Relaxed),
            session,
            chain: (way.chain.iter())
                .map(|one| one.name().to_owned())
                .collect(),
            rule,
            start: SystemTime::now(),
            traffic: Arc::default(),
            closed: Notify::new(),
            is_closed: AtomicBool::new(false),
            held: OnceLock::new(),
        });
        let mut all = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        all.insert(open.id, Arc::clone(&open));
        Guard {
            all: Arc::clone(self),
            open,
            is_in_total: true,
        }
    }
}

/// Takes a connection off the list once it is over.
pub struct Guard {
    all: Arc<Connections>,
    /// The connection.
    pub open: Arc<Open>,
    /// Whether its bytes are in the total. Those on the way to the server of a proxy are there already, with the connection that
    /// they are for, and those of the core itself are nobody's.
    is_in_total: bool,
}

impl Guard {
    /// What the bytes of the connection are counted in.
    fn counters(&self) -> impl Iterator<Item = &Arc<Traffic>> {
        let total = (self.is_in_total).then_some(&self.all.total);
        std::iter::once(&self.open.traffic).chain(total)
    }

    /// Counts what goes through a stream to the target.
    fn count(&self, stream: BoxStream) -> BoxStream {
        Box::new(Counted {
            inner: stream,
            counters: self.counters().cloned().collect(),
        })
    }

    /// Counts what went to the target.
    pub fn count_up(&self, count: usize) {
        for traffic in self.counters() {
            traffic.up.fetch_add(count as u64, Ordering::Relaxed);
        }
    }

    /// Counts what came back.
    pub fn count_down(&self, count: usize) {
        for traffic in self.counters() {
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
    /// The outbound.
    pub(crate) station: Arc<Station>,
    /// The rule that said so, if one did.
    pub rule: Option<(RuleType, String)>,
}

/// What a connection goes through.
#[derive(Debug)]
pub struct Way {
    /// The stations, with the last first.
    pub(crate) chain: Vec<Arc<Station>>,
    /// The address that stands for the target, if one had to be found.
    to: Option<IpAddr>,
}

/// A profile at work.
#[derive(Debug)]
pub struct Tunnel {
    config: Config,
    /// Finds addresses.
    pub(crate) names: Names,
    /// The proxies and groups.
    pub(crate) stations: Stations,
    mode: Arc<AtomicU8>,
    /// Finds the one that took over from this one.
    pub(crate) latest: Latest,
    /// What goes on beside connections. It ends with the profile.
    tasks: Mutex<Option<JoinSet<()>>>,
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
    fn new(
        config: Config,
        mode: Arc<AtomicU8>,
        latest: Latest,
        connections: Arc<Connections>,
        log: Arc<Log>,
    ) -> Result<Self, String> {
        Ok(Self {
            names: Names::new(&config)?,
            stations: Stations::new(&config),
            config,
            mode,
            latest,
            tasks: Mutex::new(Some(JoinSet::new())),
            connections,
            log,
        })
    }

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
            .find_one(self, Whose::Any, host, IpVersion::Dual, &Doubt::default())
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
        let to = |name: &str| {
            let station = self.stations.get(name).cloned();
            let station = station.ok_or_else(|| format!("proxy {name} not found"))?;
            Ok(Route {
                station,
                rule: None,
            })
        };
        if !session.special_proxy.is_empty() {
            return to(&session.special_proxy);
        }
        match self.mode() {
            Mode::Direct => return to("DIRECT"),
            Mode::Global => return to("GLOBAL"),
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
                Ok(None) => return to("DIRECT"),
                Ok(Some((at, rule, target))) => {
                    from = at + 1;
                    let Some(station) = self.stations.get(target) else {
                        continue;
                    };
                    let chain = self
                        .stations
                        .chain(station, Some(&session.connection), false);
                    let last = &chain.stations[0];
                    if last.kind() == Some(ProxyKind::Pass) {
                        self.log
                            .debug(|| format!("{} match Pass rule", last.name()));
                        continue;
                    }
                    let is_udp = session.connection.network == Network::Udp;
                    if is_udp && !self.stations.takes_udp(station) {
                        self.log
                            .debug(|| format!("{} UDP is not supported", station.name()));
                        continue;
                    }
                    return Ok(Route {
                        station: Arc::clone(station),
                        rule: Some((rule.kind(), rule.payload().to_owned())),
                    });
                }
            }
        }
    }

    /// Starts something that goes on beside connections.
    pub(crate) fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
        let mut tasks = self.tasks.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(tasks) = &mut *tasks {
            while tasks.try_join_next().is_some() {}
            tasks.spawn(task);
        }
    }

    /// Ends what goes on beside connections.
    pub(crate) fn stop(&self) {
        drop(
            self.tasks
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
    }

    /// Opens a connection through a station. Gives the stations it goes through, too.
    pub(crate) async fn connect_until(
        self: &Arc<Self>,
        station: &Arc<Station>,
        session: &Session,
        until: impl Into<Until>,
    ) -> Result<(BoxStream, Way), Failure> {
        let mut until = until.into();
        let chain = self
            .stations
            .chain(station, Some(&session.connection), true);
        let proxy = self.last_of(&chain)?;
        let (end, above) = (until.end, until.doubt);
        let doubt = Doubt::of(proxy, above.as_ref());
        until.doubt = Some(doubt.clone());
        let opened = {
            let opened = pin!(outbound::connect(self, proxy, session, until));
            doubt.until(end, opened).await
        };
        let opened = self.opened(chain.stations, None, opened);
        // Whoever asked may hear of it later than the time is over.
        if let (Err(why), Some(above)) = (&opened, &above) {
            above.note(why);
        }
        opened
    }

    /// Opens a way for packets through the last of some stations. The first packet goes to `to`.
    pub(crate) async fn open_packets(
        self: &Arc<Self>,
        chain: Chain,
        session: &Session,
        to: IpAddr,
        until: impl Into<Until>,
    ) -> Result<(BoxPackets, Way), Failure> {
        let mut until = until.into();
        let proxy = self.last_of(&chain)?;
        let (end, above) = (until.end, until.doubt);
        let doubt = Doubt::of(proxy, above.as_ref());
        until.doubt = Some(doubt.clone());
        let opened = {
            let opened = pin!(outbound::packets(self, proxy, session, to, until));
            doubt.until(end, opened).await
        };
        let opened = self.opened(chain.stations, Some(to), opened);
        if let (Err(why), Some(above)) = (&opened, &above) {
            above.note(why);
        }
        opened
    }

    /// The proxy at the end of a way, unless nothing may go there.
    pub(crate) fn last_of<'a>(
        self: &Arc<Self>,
        chain: &'a Chain,
    ) -> Result<&'a Arc<Station>, Failure> {
        let last = &chain.stations[0];
        match (&chain.refusal, &*last.outbound) {
            (None, Outbound::Proxy(_)) => Ok(last),
            (refusal, _) => {
                Stations::note_refusal(self, last);
                Err(refusal.clone().unwrap_or_else(|| "no way out".into()))
            }
        }
    }

    /// Notes whether a way came about. `to` is where the first packet goes, if it is one for packets.
    fn opened<T>(
        self: &Arc<Self>,
        chain: Vec<Arc<Station>>,
        to: Option<IpAddr>,
        opened: Result<T, Failure>,
    ) -> Result<(T, Way), Failure> {
        match opened {
            Ok(way) => Ok((way, Way { chain, to })),
            Err(why) => {
                // Only this one knows that what was lacking was on its way.
                let why = why.of_station(&chain[0]);
                let network = to.map_or(Network::Tcp, |_| Network::Udp);
                Stations::note_failure(self, &chain, network, &why);
                Err(why)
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
        let (stream, way) = self.dial(&route, &to).await?;
        self.tell(&session, &route, &way.chain);
        let guard = self.add(session, &route, &way);
        let stream = guard.count(stream);
        Some((guard, stream))
    }

    /// Finds a server of DNS, and which way out a connection to it takes: none for a socket of our own.
    async fn way_for_dns(
        self: &Arc<Self>,
        session: &mut Session,
        via: &str,
        finder: Option<&Arc<Resolver>>,
        doubt: &Doubt,
    ) -> Result<Option<Route>, Failure> {
        const BY_RULES: &str = "RULES";
        let connection = &mut session.connection;
        let is_known = self.stations.get(via).is_some();
        // The rules, a way out or a packet would ask us for the address, and that would go round.
        if !connection.host.is_empty()
            && (via == BY_RULES || is_known || connection.network == Network::Udp)
        {
            let all = self
                .names
                .find_server(self, finder, &connection.host, doubt)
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
        let mut session = Session::inner(host, port);
        session.connection.network = network;
        session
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

    /// Connects to a server of DNS. What is lacking on the way there is lacking for whoever asks for the name.
    pub(crate) async fn open_for_dns(
        self: &Arc<Self>,
        host: &str,
        port: u16,
        via: &str,
        finder: Option<&Arc<Resolver>>,
        doubt: &Doubt,
    ) -> Result<BoxStream, Failure> {
        let mut session = Self::session_for_dns(host, port, Network::Tcp);
        let Some(route) = self.way_for_dns(&mut session, via, finder, doubt).await? else {
            let all = match session.connection.dst_ip {
                Some(ip) => vec![ip],
                None => self.names.find_server(self, finder, host, doubt).await?,
            };
            let setup = self.setup_for_dns(host, via);
            let dialed = setup.dial(&all, port).await;
            return Ok(Box::new(dialed.map_err(Failure::of_dialing)?));
        };
        let mut to = session.clone();
        if session.connection.dst_ip.is_some() {
            to.connection.host.clear();
        }
        let until = Until::new(Instant::now() + DIAL_TIMEOUT, doubt.clone());
        let opened = self.connect_until(&route.station, &to, until).await;
        let opened = opened.inspect_err(|why| self.tell_failure(&session, &route, why));
        let (stream, way) = opened.map_err(Failure::of_nobody)?;
        self.tell(&session, &route, &way.chain);
        let guard = self.add_own(session, route.rule, &way);
        Ok(KeptStream::keep(stream, guard))
    }

    /// Opens a way for packets to a server of DNS. Gives its address, too.
    pub(crate) async fn packets_for_dns(
        self: &Arc<Self>,
        host: &str,
        port: u16,
        via: &str,
        finder: Option<&Arc<Resolver>>,
        doubt: &Doubt,
    ) -> Result<(BoxPackets, SocketAddr), Failure> {
        let mut session = Self::session_for_dns(host, port, Network::Udp);
        let route = self.way_for_dns(&mut session, via, finder, doubt).await?;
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
        if !self.stations.takes_udp(&route.station) {
            let name = route.station.name();
            return Err(format!("proxy adapter [{name}] UDP is not supported").into());
        }
        let chain = (self.stations).chain(&route.station, Some(&session.connection), true);
        let until = Until::new(Instant::now() + DIAL_TIMEOUT, doubt.clone());
        let opened = self.open_packets(chain, &session, ip, until).await;
        let opened = opened.inspect_err(|why| self.tell_failure(&session, &route, why));
        let (packets, way) = opened.map_err(Failure::of_nobody)?;
        self.tell(&session, &route, &way.chain);
        let guard = self.add_own(session, route.rule, &way);
        Ok((KeptPackets::keep(packets, guard), to))
    }

    /// Finds what `dialer-proxy` names.
    fn dialer(&self, name: &str) -> Result<&Arc<Station>, Failure> {
        let station = self.stations.get(name);
        station.ok_or_else(|| format!("proxyName[{name}] not found").into())
    }

    /// Puts a connection on the list that nobody but the core asked for.
    fn add_own(&self, session: Session, rule: Option<(RuleType, String)>, way: &Way) -> Guard {
        let mut guard = self.connections.add(session, rule, way);
        guard.is_in_total = false;
        guard
    }

    /// Connects to the server of a proxy by what its `dialer-proxy` names.
    pub(crate) async fn connect_by(
        self: &Arc<Self>,
        name: &str,
        host: &str,
        number: isize,
        until: Until,
    ) -> Result<BoxStream, Failure> {
        let station = Arc::clone(self.dialer(name)?);
        // As in the reference, a port that is none is 0. Nobody is there.
        let port = u16::try_from(number).unwrap_or(0);
        let session = Session::inner(outbound::host_of(host, number)?, port);
        let (tunnel, is_deep) = (Arc::clone(self), until.is_deep());
        let opening = async move {
            let (stream, way) = tunnel.connect_until(&station, &session, until).await?;
            let guard = tunnel.add_own(session, None, &way);
            Ok(KeptStream::keep(stream, guard))
        };
        if is_deep {
            outbound::apart::stream(opening).await
        } else {
            opening.await
        }
    }

    /// Opens a way for packets to the server of a proxy by what its `dialer-proxy` names.
    pub(crate) async fn packets_by(
        self: &Arc<Self>,
        name: &str,
        to: SocketAddr,
        until: Until,
    ) -> Result<BoxPackets, Failure> {
        let station = Arc::clone(self.dialer(name)?);
        let mut session = Session::inner("", to.port());
        session.connection.network = Network::Udp;
        session.connection.dst_ip = Some(to.ip());
        let (tunnel, is_deep) = (Arc::clone(self), until.is_deep());
        let opening = async move {
            let chain = (tunnel.stations).chain(&station, Some(&session.connection), true);
            let opened = tunnel.open_packets(chain, &session, to.ip(), until).await;
            let (packets, way) = opened?;
            let guard = tunnel.add_own(session, None, &way);
            Ok(KeptPackets::keep(packets, guard))
        };
        if is_deep {
            outbound::apart::packets(opening).await
        } else {
            opening.await
        }
    }

    async fn dial(self: &Arc<Self>, route: &Route, session: &Session) -> Option<(BoxStream, Way)> {
        // A failure by time counts for the groups on the way too, so that the time is theirs.
        let end = Instant::now() + DIAL_TIMEOUT;
        let connect = || self.connect_until(&route.station, session, end);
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
    pub(crate) fn add(&self, session: Session, route: &Route, way: &Way) -> Guard {
        self.connections.add(session, route.rule.clone(), way)
    }

    /// Tells why a connection did not come about.
    pub(crate) fn tell_failure(&self, session: &Session, route: &Route, why: &Failure) {
        self.log.warn(|| {
            let rule =
                (route.rule.as_ref()).map(|(kind, payload)| format!("(match {kind}/{payload}) "));
            let (from, to) = (session.source(), session.target());
            let (network, name, rule) = (
                session.network(),
                route.station.name(),
                rule.unwrap_or_default(),
            );
            format!(
                "[{network}] dial {name} {rule}{from} --> {to} error: {}",
                why.why
            )
        });
    }

    pub(crate) fn tell(&self, session: &Session, route: &Route, chain: &[Arc<Station>]) {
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
        let mode = Arc::new(AtomicU8::new(place_of(config.profile.mode)));
        let log = Arc::new(Log::new(config.profile.log_level));
        let tunnel = Tunnel::new(config, mode, Latest::default(), Arc::default(), log)?;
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
        let (mode, level) = (place_of(config.profile.mode), config.profile.log_level);
        let new = Arc::new(Tunnel::new(
            config,
            Arc::clone(&old.mode),
            old.latest.clone(),
            Arc::clone(&old.connections),
            Arc::clone(&old.log),
        )?);
        new.names.go_on_from(&old.names);
        old.mode.store(mode, Ordering::Relaxed);
        old.log.set_level(level);
        new.latest.set(&new);
        *self.now.write().unwrap_or_else(PoisonError::into_inner) = Arc::clone(&new);
        old.stop();
        new.stations.keep_testing(&new);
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

/// What the core opened for itself, and can be told to end.
trait Held: Send + Sync {
    /// Lets go of it at once, whether anybody uses it or not. Whoever waits for it hears of that.
    fn end(&self);
}

/// What one hears who uses a connection that someone ended.
fn was_closed() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "use of closed network connection",
    )
}

/// Notes who has to hear of the end.
fn wait(place: &mut Option<Waker>, cx: &Context<'_>) {
    match place {
        Some(known) if known.will_wake(cx.waker()) => {}
        _ => *place = Some(cx.waker().clone()),
    }
}

/// A stream that the core opened for itself. Its bytes are counted, and it is on the list for as long as it is there.
struct KeptStream(Arc<Mutex<StreamHeld>>);

struct StreamHeld {
    /// Nothing once it was ended.
    stream: Option<(BoxStream, Guard)>,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

impl KeptStream {
    fn keep(stream: BoxStream, guard: Guard) -> BoxStream {
        let (stream, open) = (guard.count(stream), Arc::clone(&guard.open));
        let held = Arc::new(Mutex::new(StreamHeld {
            stream: Some((stream, guard)),
            reader: None,
            writer: None,
        }));
        open.hold(&held);
        Box::new(Self(held))
    }

    fn held(&self) -> MutexGuard<'_, StreamHeld> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Does something that writes.
    fn poll_out<T>(
        &self,
        cx: &mut Context<'_>,
        out: impl FnOnce(Pin<&mut BoxStream>, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let mut held = self.held();
        let Some((stream, _)) = &mut held.stream else {
            return Poll::Ready(Err(was_closed()));
        };
        let done = out(Pin::new(stream), cx);
        if done.is_pending() {
            wait(&mut held.writer, cx);
        }
        done
    }
}

impl Held for Mutex<StreamHeld> {
    fn end(&self) {
        let mut held = self.lock().unwrap_or_else(PoisonError::into_inner);
        let (stream, wakers) = (held.stream.take(), [held.reader.take(), held.writer.take()]);
        drop(held);
        drop(stream);
        wakers.into_iter().flatten().for_each(Waker::wake);
    }
}

impl AsyncRead for KeptStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut held = self.held();
        let Some((stream, _)) = &mut held.stream else {
            return Poll::Ready(Err(was_closed()));
        };
        let read = Pin::new(stream).poll_read(cx, room);
        if read.is_pending() {
            wait(&mut held.reader, cx);
        }
        read
    }
}

impl AsyncWrite for KeptStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_out(cx, |stream, cx| stream.poll_write(cx, bytes))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_out(cx, AsyncWrite::poll_flush)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_out(cx, AsyncWrite::poll_shutdown)
    }
}

/// The same for packets.
struct KeptPackets(Arc<PacketsHeld>);

struct PacketsHeld {
    /// Nothing once it was ended. Several may use it at a time.
    packets: RwLock<Option<(BoxPackets, Guard)>>,
    receiver: Mutex<Option<Waker>>,
    sender: Mutex<Option<Waker>>,
}

impl KeptPackets {
    fn keep(packets: BoxPackets, guard: Guard) -> BoxPackets {
        let open = Arc::clone(&guard.open);
        let held = Arc::new(PacketsHeld {
            packets: RwLock::new(Some((packets, guard))),
            receiver: Mutex::default(),
            sender: Mutex::default(),
        });
        open.hold(&held);
        Box::new(Self(held))
    }

    /// Does something with it. Who has to wait is noted before it can be ended.
    fn poll<T>(
        &self,
        cx: &mut Context<'_>,
        place: &Mutex<Option<Waker>>,
        act: impl FnOnce(&BoxPackets, &Guard, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let held = (self.0.packets.read()).unwrap_or_else(PoisonError::into_inner);
        let Some((packets, guard)) = &*held else {
            return Poll::Ready(Err(was_closed()));
        };
        let done = act(packets, guard, cx);
        if done.is_pending() {
            wait(
                &mut place.lock().unwrap_or_else(PoisonError::into_inner),
                cx,
            );
        }
        done
    }
}

impl Held for PacketsHeld {
    fn end(&self) {
        let packets = (self.packets.write())
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        drop(packets);
        for place in [&self.receiver, &self.sender] {
            let waker = (place.lock())
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            if let Some(waker) = waker {
                waker.wake();
            }
        }
    }
}

impl Packets for KeptPackets {
    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        packet: &[u8],
        to: SocketAddr,
    ) -> Poll<io::Result<()>> {
        self.poll(cx, &self.0.sender, |packets, guard, cx| {
            ready!(packets.poll_send(cx, packet, to))?;
            guard.count_up(packet.len());
            Poll::Ready(Ok(()))
        })
    }

    fn poll_receive(
        &self,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        self.poll(cx, &self.0.receiver, |packets, guard, cx| {
            let from = ready!(packets.poll_receive(cx, room))?;
            guard.count_down(room.filled().len());
            Poll::Ready(Ok(from))
        })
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

fn show(chain: &[Arc<Station>]) -> String {
    match chain {
        [] => String::new(),
        [one] => one.name().to_owned(),
        [last, .., first] => format!("{}[{}]", first.name(), last.name()),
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
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};
    use tokio::time::{Instant, timeout};

    use super::{DIAL_TIMEOUT, Doubt, Hub, Route, Session};
    use crate::config::raw::Profile;
    use crate::config::{Config, Surroundings};
    use crate::outbound::Failure;

    /// The system may wait for minutes for a target that says nothing.
    #[tokio::test(start_paused = true)]
    async fn nobody_waits_for_a_target_for_long() {
        let config = Config::new(Profile::read(b"{}").unwrap(), &Surroundings::default());
        let tunnel = Hub::new(config.unwrap()).unwrap().now();
        let route = Route {
            station: Arc::clone(tunnel.stations.get("DIRECT").unwrap()),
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

    fn at_work(text: &str) -> Arc<super::Tunnel> {
        let profile = Profile::read(text.as_bytes()).unwrap();
        let config = Config::new(profile, &Surroundings::default());
        Hub::new(config.unwrap()).unwrap().now()
    }

    /// What is on the list and is for the core alone ends like all else, at once, and whether anybody uses it or not.
    #[tokio::test]
    async fn whoever_closes_what_the_core_opened_ends_it() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (to, by) = (server.local_addr().unwrap(), Instant::now() + DIAL_TIMEOUT);
        let tunnel = at_work("{}");
        let (host, number) = (to.ip().to_string(), isize::try_from(to.port()).unwrap());
        for is_for_dns in [false, true] {
            let stream = if is_for_dns {
                tunnel
                    .open_for_dns(&host, to.port(), "DIRECT", None, &Doubt::default())
                    .await
            } else {
                (tunnel.connect_by("DIRECT", &host, number, by.into())).await
            };
            let mut stream = stream.ok().unwrap();
            let (mut far, _) = server.accept().await.unwrap();
            stream.write_all(b"ping").await.unwrap();
            let mut room = [0; 8];
            assert_eq!(far.read(&mut room).await.unwrap(), 4);
            let all = tunnel.connections.all();
            assert_eq!(all.len(), 1);
            // Nobody reads from it now.
            all[0].close();
            assert!(tunnel.connections.all().is_empty());
            let end = timeout(DIAL_TIMEOUT, far.read(&mut room)).await;
            assert_eq!(end.expect("it stays").unwrap(), 0);
            assert!(stream.read(&mut room).await.is_err());
            assert!(stream.write_all(b"ping").await.is_err());
            assert!(stream.shutdown().await.is_err());
            all[0].close();
        }
    }

    /// Waits for something in a task of its own, which nobody looks at again unless it is woken. Ends the connection meanwhile.
    async fn hears_of_the_end<T: Send + 'static>(
        what: &str,
        open: &super::Open,
        waits: impl Future<Output = std::io::Result<T>> + Send + 'static,
    ) {
        let waiting = tokio::spawn(waits);
        // All that can go on goes on.
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(!waiting.is_finished(), "{what}: it does not wait");
        open.close();
        let end = timeout(DIAL_TIMEOUT, waiting).await;
        let end = end.unwrap_or_else(|_| panic!("{what}: nobody is told"));
        let why = end.unwrap().err().expect(what);
        assert_eq!(why.kind(), std::io::ErrorKind::ConnectionAborted, "{what}");
    }

    #[tokio::test]
    async fn whoever_waits_for_a_stream_hears_that_it_was_closed() {
        for what in ["read", "write", "flush", "shutdown"] {
            let tunnel = at_work("{}");
            let way = super::Way {
                chain: Vec::new(),
                to: None,
            };
            let guard = tunnel.add_own(Session::default(), None, &way);
            let open = Arc::clone(&guard.open);
            // There is no more room, and nobody takes what is in it.
            let (near, _far) = tokio::io::duplex(8);
            let mut stream = tokio::io::BufWriter::with_capacity(1 << 10, near);
            if what != "read" {
                stream.write_all(&[0; 100]).await.unwrap();
            }
            let mut stream = super::KeptStream::keep(Box::new(stream), guard);
            let waits = async move {
                match what {
                    "read" => stream.read_u8().await.map(drop),
                    "write" => stream.write_all(&[0; 1 << 12]).await,
                    "flush" => stream.flush().await,
                    _ => stream.shutdown().await,
                }
            };
            hears_of_the_end(what, &open, waits).await;
        }
    }

    /// A way for packets that has none, and no room for any.
    struct Stuck;

    impl super::Packets for Stuck {
        fn poll_send(
            &self,
            _: &mut std::task::Context<'_>,
            _: &[u8],
            _: std::net::SocketAddr,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }

        fn poll_receive(
            &self,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<std::net::SocketAddr>> {
            std::task::Poll::Pending
        }
    }

    #[tokio::test]
    async fn whoever_waits_for_packets_hears_that_it_was_closed() {
        let (tunnel, at) = (at_work("{}"), ([192, 0, 2, 1], 1).into());
        for what in ["send", "receive"] {
            let way = super::Way {
                chain: Vec::new(),
                to: None,
            };
            let guard = tunnel.add_own(Session::default(), None, &way);
            let open = Arc::clone(&guard.open);
            let packets = super::KeptPackets::keep(Box::new(Stuck), guard);
            let waits = async move {
                match what {
                    "send" => packets.send(b"ping", at).await,
                    _ => packets.receive(&mut [0; 8]).await.map(drop),
                }
            };
            hears_of_the_end(what, &open, waits).await;
        }
    }

    #[tokio::test]
    async fn whoever_closes_a_way_for_packets_ends_it() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (to, by) = (server.local_addr().unwrap(), Instant::now() + DIAL_TIMEOUT);
        let tunnel = at_work("{}");
        for is_for_dns in [false, true] {
            let packets = if is_for_dns {
                let host = to.ip().to_string();
                let doubt = Doubt::default();
                let opened = tunnel.packets_for_dns(&host, to.port(), "DIRECT", None, &doubt);
                opened.await.map(|(packets, _)| packets)
            } else {
                tunnel.packets_by("DIRECT", to, by.into()).await
            };
            let packets = packets.ok().unwrap();
            packets.send(b"ping", to).await.unwrap();
            let open = tunnel.connections.all().remove(0);
            let mut room = [0; 8];
            let (received, ()) =
                tokio::join!(timeout(DIAL_TIMEOUT, packets.receive(&mut room)), async {
                    tokio::task::yield_now().await;
                    open.close();
                });
            assert!(received.expect("it waits").is_err());
            assert!(packets.send(b"ping", to).await.is_err());
            assert!(tunnel.connections.all().is_empty());
        }
    }
}
