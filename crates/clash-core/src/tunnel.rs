//! Takes connections in, asks the rules where they go, and sends them there.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
use std::task::{Context, Poll, ready};
use std::time::{Duration, SystemTime};

use tokio::io::ReadBuf;
use tokio::sync::Notify;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout_at};

use crate::api;
use crate::config::raw::{FindProcessMode, Mode, Profile};
use crate::config::{Config, HostValue, IpVersion, Outbound, ProxyKind};
use crate::core::Profiles;
use crate::dns::{self, Names, Resolver, Whose};
use crate::log::Log;
use crate::outbound::{self, Failure};
use crate::packets::{BoxPackets, Connected, Packets};
use crate::ports::Port;
use crate::process;
use crate::providers::{self, RuleSource};
use crate::rules::text::quote;
use crate::rules::{Connection, Inbound, Looked, Need, Network, Rule, RuleList, RuleType};
use crate::socket::Setup;
use crate::stations::{self, Station, Stations};
use crate::store::Store;
use crate::stream::{BoxStream, Counted, Holding, Traffic};
use crate::url::{self, Url};
use crate::uuid::Uuid;
use crate::web;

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
    /// Where its name or address comes from.
    pub names_by: NamesBy,
}

/// Where the name or the address of a session comes from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NamesBy {
    /// From the client.
    #[default]
    Client,
    /// The client had a made-up address.
    FakeIp,
    /// The client had an address that we told it.
    Mapping,
    /// From `hosts`.
    Hosts,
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
    /// No two have the same.
    pub id: Uuid,
    /// Where it comes from and goes to.
    pub session: Session,
    /// The address that we are connected to, as far as it is known.
    pub remote: Option<IpAddr>,
    /// What it goes out through, with the last station first.
    pub chain: Vec<String>,
    /// The provider that each station comes from, or nothing.
    pub providers: Vec<String>,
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
    open: Mutex<HashMap<Uuid, Arc<Open>>>,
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

    /// Finds one that is open.
    #[must_use]
    pub fn get(&self, id: Uuid) -> Option<Arc<Open>> {
        let open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        open.get(&id).cloned()
    }

    fn add(self: &Arc<Self>, session: Session, route: &Route, way: Way) -> Guard {
        let Way { chain, remote } = way;
        let open = Arc::new(Open {
            id: Uuid::random(),
            session,
            remote,
            chain: chain.iter().map(|one| one.name().to_owned()).collect(),
            providers: chain.iter().map(|one| one.provider.clone()).collect(),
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
    /// The address that we are connected to, as far as it is known.
    pub(crate) remote: Option<IpAddr>,
}

/// A profile at work.
#[derive(Debug)]
pub struct Tunnel {
    config: Config,
    /// The fields of the profile, with what was changed since it was read.
    settings: RwLock<Arc<Profile>>,
    /// Finds addresses.
    pub(crate) names: Names,
    /// The proxies and groups.
    pub stations: Stations,
    /// The files of `rule-providers`.
    pub(crate) rule_sources: BTreeMap<String, Arc<RuleSource>>,
    /// What is kept between two starts.
    pub(crate) store: Arc<Store>,
    mode: Arc<AtomicU8>,
    /// Finds the one that took over from this one.
    pub(crate) latest: Latest,
    /// Whether the files of providers are still being loaded. Until then nobody may go through, as a group without its
    /// members would let everything out directly.
    is_loading: AtomicBool,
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
        store: Arc<Store>,
        mode: Arc<AtomicU8>,
        latest: Latest,
        connections: Arc<Connections>,
        log: Arc<Log>,
    ) -> Result<Self, String> {
        let sources = config.rule_providers.values();
        Ok(Self {
            names: Names::new(&config)?,
            stations: Stations::new(&config),
            rule_sources: sources
                .map(|one| (one.name.clone(), Arc::new(RuleSource::new(one))))
                .collect(),
            settings: RwLock::new(Arc::clone(&config.profile)),
            config,
            store,
            mode,
            latest,
            connections,
            log,
            is_loading: AtomicBool::new(true),
            tasks: Mutex::new(Some(JoinSet::new())),
        })
    }

    /// The profile.
    #[must_use]
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The fields of the profile, with what was changed since it was read. `mode` and `log-level` are not among those that
    /// change here.
    #[must_use]
    pub fn settings(&self) -> Arc<Profile> {
        Arc::clone(&self.settings.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Changes fields of the profile. Whoever looks at them from now on sees the new ones.
    pub(crate) fn set(&self, change: impl FnOnce(&mut Profile)) {
        let mut settings = self
            .settings
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        change(Arc::make_mut(&mut settings));
    }

    /// Changes which connections the rules decide on.
    pub fn set_mode(&self, mode: Mode) {
        self.mode.store(place_of(mode), Ordering::Relaxed);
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
        let profile = self.settings();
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
        let mut rules = self.rules_for(session);
        let mut from = 0;
        let mut rematched: Vec<String> = Vec::new();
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
                Ok(None) => {
                    self.count(rules, from, None);
                    return to("DIRECT");
                }
                Ok(Some((at, rule, target))) => {
                    self.count(rules, from, Some(at));
                    from = at + 1;
                    let Some(station) = self.stations.get(target) else {
                        continue;
                    };
                    let rule = Some((rule.kind(), rule.payload().to_owned()));
                    let chain = self
                        .stations
                        .chain(station, Some(&session.connection), false);
                    match &*chain[0].outbound {
                        Outbound::Proxy(proxy) if proxy.kind == ProxyKind::Pass => {
                            self.log.debug(|| format!("{} match Pass rule", proxy.name));
                            continue;
                        }
                        Outbound::Proxy(proxy) if proxy.kind == ProxyKind::Rematch => {
                            // It goes through the rules once more, under another name or by other rules.
                            if rematched.contains(&proxy.name) {
                                let name = &proxy.name;
                                self.log
                                    .warn(|| format!("[Rule] rematch cycle detected on {name}"));
                                return Ok(Route {
                                    station: Arc::clone(station),
                                    rule,
                                });
                            }
                            rematched.push(proxy.name.clone());
                            outbound::rematch(proxy, session);
                            (rules, from) = (self.rules_for(session), 0);
                            continue;
                        }
                        _ => {}
                    }
                    let is_udp = session.connection.network == Network::Udp;
                    if is_udp && !self.stations.takes_udp(station) {
                        self.log
                            .debug(|| format!("{} UDP is not supported", station.name()));
                        continue;
                    }
                    return Ok(Route {
                        station: Arc::clone(station),
                        rule,
                    });
                }
            }
        }
    }

    /// Counts a search among the rules that the API shows.
    fn count(&self, rules: &RuleList, from: usize, matched: Option<usize>) {
        if std::ptr::eq(rules, &raw const self.config.rules) {
            rules.count(from, matched);
        }
    }

    /// The rules for a session.
    fn rules_for(&self, session: &Session) -> &RuleList {
        let own = self.config.lists.sub_rules.get(&session.special_rules);
        own.unwrap_or(&self.config.rules)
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

    /// Whether the files of all providers are there, or were given up for now.
    pub(crate) fn is_loaded(&self) -> bool {
        !self.is_loading.load(Ordering::Acquire)
    }

    /// Whether a session may go through yet.
    pub(crate) fn is_ready_for(&self, session: &Session) -> bool {
        session.connection.inbound == Inbound::Inner || self.is_loaded()
    }

    /// Loads the files of all providers, and begins to test proxies.
    pub(crate) async fn load(self: &Arc<Self>) {
        let proxies = self.stations.providers.values().map(|provider| async move {
            provider.keep_testing(self);
            if let Err(why) = providers::start(provider, self).await {
                let name = &provider.name;
                self.log
                    .error(|| format!("initial proxy provider {name} error: {why}"));
            }
        });
        stations::join_all(proxies).await;
        if self.config.profile.profile.store_selected {
            for (group, name) in &self.store.get().selected {
                if let Some(station) = self.stations.get(group) {
                    station.set_selected(name);
                }
            }
        }
        let rules = self.rule_sources.values().map(|source| async move {
            if let Err(why) = providers::start(source, self).await {
                let name = &source.name;
                self.log
                    .error(|| format!("initial rule provider {name} error: {why}"));
            }
        });
        stations::join_all(rules).await;
        self.is_loading.store(false, Ordering::Release);
    }

    /// Asks for a page, through a proxy or the way that the rules give.
    pub(crate) async fn get(
        self: &Arc<Self>,
        url: &str,
        proxy: &str,
        mut fields: Vec<(String, Vec<u8>)>,
        room: usize,
    ) -> Result<web::Answer, String> {
        if !fields
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("User-Agent"))
        {
            let name = self.config.profile.global_ua.clone().into_bytes();
            fields.push(("User-Agent".to_owned(), name));
        }
        let parsed = Url::parse(url).map_err(|_| url::NO_URL)?;
        if parsed.user.is_some() {
            fields.push(web::login(
                parsed.user_name(),
                parsed.password().unwrap_or(""),
            ));
        }
        let way = Through {
            tunnel: self,
            proxy,
        };
        let got = web::get(&way, url, fields, room).await;
        got.map_err(|why| format!("Get {}: {why}", quote(&parsed.without_secrets())))
    }

    /// Opens a connection through a station. Gives the stations it goes through, too.
    pub(crate) async fn connect(
        self: &Arc<Self>,
        station: &Arc<Station>,
        session: &Session,
    ) -> Result<(BoxStream, Way), Failure> {
        self.connect_until(station, session, Instant::now() + DIAL_TIMEOUT)
            .await
    }

    async fn connect_until(
        self: &Arc<Self>,
        station: &Arc<Station>,
        session: &Session,
        end: Instant,
    ) -> Result<(BoxStream, Way), Failure> {
        let chain = self
            .stations
            .chain(station, Some(&session.connection), true);
        let Outbound::Proxy(proxy) = &*chain[0].outbound else {
            return Err(outbound::no_member(&chain[0].outbound));
        };
        // To get to the server of a proxy may take another one, so that this comes back here.
        let opened = Box::pin(outbound::connect(self, proxy, session));
        let opened = timeout_at(end, opened).await;
        match opened.unwrap_or_else(|_| Err("context deadline exceeded".into())) {
            Ok((stream, remote)) => {
                Stations::note_success(&chain);
                Ok((stream, Way { chain, remote }))
            }
            Err(why) => {
                Stations::note_failure(self, &chain, &why);
                Err(why)
            }
        }
    }

    /// Opens a way for packets through the last of some stations. The first packet goes to `to`.
    pub(crate) async fn open_packets(
        self: &Arc<Self>,
        chain: Vec<Arc<Station>>,
        session: &Session,
        to: IpAddr,
        end: Instant,
    ) -> Result<(BoxPackets, Way), Failure> {
        let Outbound::Proxy(proxy) = &*chain[0].outbound else {
            return Err(outbound::no_member(&chain[0].outbound));
        };
        let opened = Box::pin(outbound::packets(self, proxy, session, to));
        let opened = timeout_at(end, opened).await;
        match opened.unwrap_or_else(|_| Err("context deadline exceeded".into())) {
            Ok(packets) => Ok((
                packets,
                Way {
                    chain,
                    remote: None,
                },
            )),
            Err(why) => {
                Stations::note_failure(self, &chain, &why);
                Err(why)
            }
        }
    }

    /// Opens a way to the target of a connection.
    ///
    /// The guard keeps the connection on the list; the stream counts what goes through it.
    pub(crate) async fn open(self: &Arc<Self>, mut session: Session) -> Option<(Guard, BoxStream)> {
        if !self.is_ready_for(&session) {
            return None;
        }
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
        let known = self.address_in_hosts(&session.connection.host);
        let known = known.filter(|ip| !self.names.is_fake(*ip));
        if let Some(ip) = known {
            session.connection.dst_ip = Some(ip);
            session.names_by = NamesBy::Hosts;
        }
        let mut to = session.clone();
        if known.is_some() {
            to.connection.host.clear();
        }
        let (stream, way) = self.dial(&route, &to).await?;
        self.tell(&session, &route, &way.chain);
        let guard = self.connections.add(session, &route, way);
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
        let is_known = self.stations.get(via).is_some();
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
        let mut session = Session::inner(host, port);
        session.connection.network = network;
        session
    }

    /// How our own sockets are set up, with the interface that a DNS server names.
    fn setup_for_dns(&self, host: &str, via: &str) -> Setup {
        let mut setup = Setup::new(&self.settings(), None);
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
        let mut to = session.clone();
        if session.connection.dst_ip.is_some() {
            to.connection.host.clear();
        }
        let opened = self.connect(&route.station, &to).await;
        let (stream, way) = opened.inspect_err(|why| self.tell_failure(&session, &route, why))?;
        self.tell(&session, &route, &way.chain);
        let guard = self.connections.add(session, &route, way);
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
        if !self.stations.takes_udp(&route.station) {
            let name = route.station.name();
            return Err(format!("proxy adapter [{name}] UDP is not supported").into());
        }
        let chain = (self.stations).chain(&route.station, Some(&session.connection), true);
        let end = Instant::now() + DIAL_TIMEOUT;
        let opened = self.open_packets(chain, &session, ip, end).await;
        let (packets, way) = opened.inspect_err(|why| self.tell_failure(&session, &route, why))?;
        self.tell(&session, &route, &way.chain);
        let guard = self.connections.add(session, &route, way);
        Ok((Box::new(Tracked { packets, guard }), to))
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
            session.names_by = if is_fake {
                NamesBy::FakeIp
            } else {
                NamesBy::Mapping
            };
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
    pub(crate) fn add(&self, session: Session, route: &Route, way: Way) -> Guard {
        self.connections.add(session, route, way)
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

/// What stays when the profile changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keeps {
    /// Nothing: all is as the new one says.
    Nothing,
    /// The ports, and who may come in.
    Doors,
    /// All settings that were changed since. It is the same profile, read once more.
    Everything,
}

/// The core as those see it who keep it while its profile changes.
#[derive(Debug)]
pub struct Hub {
    now: RwLock<Arc<Tunnel>>,
    pub(crate) ports: Mutex<Vec<Port>>,
    /// Where profiles come from, if the API may ask for another one.
    pub(crate) profiles: Option<Arc<dyn Profiles>>,
    /// Held while the profile changes.
    pub(crate) changing: tokio::sync::Mutex<()>,
    /// The doors of the API.
    pub(crate) api: Mutex<Option<api::Doors>>,
    /// Rings when someone asks for a new start.
    pub(crate) restart: Notify,
    /// Held while newer files of geodata are fetched.
    pub(crate) updating_geo: tokio::sync::Mutex<()>,
}

impl Hub {
    pub(crate) fn new(config: Config, profiles: Option<Arc<dyn Profiles>>) -> Result<Self, String> {
        let store = Arc::new(Store::in_folder(config.home.clone()));
        let mode = Arc::new(AtomicU8::new(place_of(config.profile.mode)));
        let log = Arc::new(Log::new(config.profile.log_level));
        let tunnel = Tunnel::new(config, store, mode, Latest::default(), Arc::default(), log)?;
        let tunnel = Arc::new(tunnel);
        tunnel.latest.set(&tunnel);
        Ok(Self {
            now: RwLock::new(tunnel),
            ports: Mutex::default(),
            profiles,
            changing: tokio::sync::Mutex::default(),
            api: Mutex::default(),
            restart: Notify::new(),
            updating_geo: tokio::sync::Mutex::default(),
        })
    }

    /// The profile at work.
    #[must_use]
    pub fn now(&self) -> Arc<Tunnel> {
        Arc::clone(&self.now.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Puts another profile to work, once its files are loaded. What clients know of names stays true.
    pub(crate) async fn change(
        self: &Arc<Self>,
        config: Config,
        keeps: Keeps,
    ) -> Result<(), String> {
        let _changing = self.changing.lock().await;
        let old = self.now();
        let (mode, level) = (place_of(config.profile.mode), config.profile.log_level);
        let new = Arc::new(Tunnel::new(
            config,
            Arc::clone(&old.store),
            Arc::clone(&old.mode),
            old.latest.clone(),
            Arc::clone(&old.connections),
            Arc::clone(&old.log),
        )?);
        let before = old.settings();
        if keeps == Keeps::Everything {
            new.set(|now| now.clone_from(&before));
        } else if keeps == Keeps::Doors {
            new.set(|now| {
                now.port = before.port;
                now.socks_port = before.socks_port;
                now.redir_port = before.redir_port;
                now.tproxy_port = before.tproxy_port;
                now.mixed_port = before.mixed_port;
                now.ss_config.clone_from(&before.ss_config);
                now.vmess_config.clone_from(&before.vmess_config);
                now.tuic_server.clone_from(&before.tuic_server);
                now.allow_lan = before.allow_lan;
                now.bind_address.clone_from(&before.bind_address);
                now.skip_auth_prefixes
                    .clone_from(&before.skip_auth_prefixes);
                now.lan_allowed_ips.clone_from(&before.lan_allowed_ips);
                now.lan_disallowed_ips
                    .clone_from(&before.lan_disallowed_ips);
            });
        }
        new.load().await;
        new.names.go_on_from(&old.names);
        if keeps != Keeps::Everything {
            old.mode.store(mode, Ordering::Relaxed);
            old.log.set_level(level);
        }
        new.latest.set(&new);
        *self.now.write().unwrap_or_else(PoisonError::into_inner) = new;
        old.stop();
        self.keep_geo_new(&self.now());
        self.tell_missing(Vec::new());
        self.open_ports().await;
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

/// Goes out through the core itself, by a proxy or the way that the rules give.
struct Through<'t> {
    tunnel: &'t Arc<Tunnel>,
    proxy: &'t str,
}

impl web::Way for Through<'_> {
    fn open<'a>(&'a self, host: &'a str, port: u16) -> web::Opening<'a> {
        Box::pin(async move {
            let mut session = Session::inner(host, port);
            self.proxy.clone_into(&mut session.special_proxy);
            let opened = self.tunnel.open(session).await;
            let (guard, stream) = opened.ok_or_else(|| io::Error::other("EOF"))?;
            let stream: BoxStream = Box::new(Holding(stream, guard));
            Ok(stream)
        })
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

    use super::{DIAL_TIMEOUT, Hub, Route, Session};
    use crate::config::raw::Profile;
    use crate::config::{Config, Surroundings};
    use crate::outbound::Failure;

    /// The system may wait for minutes for a target that says nothing.
    #[tokio::test(start_paused = true)]
    async fn nobody_waits_for_a_target_for_long() {
        let config = Config::new(Profile::read(b"{}").unwrap(), &Surroundings::default());
        let tunnel = Hub::new(config.unwrap(), None).unwrap().now();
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
}
