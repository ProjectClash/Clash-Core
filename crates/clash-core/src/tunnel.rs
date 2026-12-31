//! Takes connections in, asks the rules where they go, and sends them there.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, SystemTime};

use tokio::sync::Notify;
use tokio::time::{Instant, sleep, timeout_at};

use crate::config::raw::{LogLevel, Mode};
use crate::config::{Config, HostValue, Outbound, ProxyKind};
use crate::log::Log;
use crate::outbound::{self, Failure};
use crate::rules::{Connection, Looked, Need, Network, Rule, RuleList, RuleType};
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

    fn add(&self, session: Session, route: &Route, chain: Vec<String>) -> Guard<'_> {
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
        Guard { all: self, open }
    }
}

/// Takes a connection off the list once it is over.
pub struct Guard<'a> {
    all: &'a Connections,
    /// The connection.
    pub open: Arc<Open>,
}

impl Guard<'_> {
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

impl Drop for Guard<'_> {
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

/// The core at work: what the profile says, and what is going on.
#[derive(Debug)]
pub struct Tunnel {
    config: RwLock<Arc<Config>>,
    mode: RwLock<Mode>,
    /// What goes through it.
    pub connections: Connections,
    /// What it tells.
    pub log: Log,
}

impl Tunnel {
    pub(crate) fn new(config: Config) -> Self {
        let mode = config.profile.mode;
        let log = Log::new(config.profile.log_level);
        Self {
            config: RwLock::new(Arc::new(config)),
            mode: RwLock::new(mode),
            connections: Connections::default(),
            log,
        }
    }

    /// The profile in use.
    #[must_use]
    pub fn config(&self) -> Arc<Config> {
        Arc::clone(&self.config.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Which connections the rules decide on.
    #[must_use]
    pub fn mode(&self) -> Mode {
        *self.mode.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Finds an outbound for a connection. Looks its address up if a rule asks for it.
    pub(crate) async fn route(
        &self,
        config: &Config,
        session: &mut Session,
    ) -> Result<Route, String> {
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
        let mut looked = Looked::default();
        if let Some(ip) = address_in_hosts(config, &session.connection.host) {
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
                Err(Need::Process) => looked.process = true,
                Err(Need::Address) => {
                    looked.address = true;
                    if session.connection.dst_ip.is_none() && !session.connection.host.is_empty() {
                        let host = &session.connection.host;
                        match outbound::resolve(config, host).await {
                            Ok(all) => {
                                session.connection.dst_ip = all.first().copied();
                                self.log.debug(|| format!("[DNS] {host} --> {}", all[0]));
                            }
                            Err(why) => {
                                self.log
                                    .debug(|| format!("[DNS] resolve {host} error: {}", why.why));
                            }
                        }
                    }
                }
                Ok(None) => return Ok(to("DIRECT")),
                Ok(Some((at, rule, target))) => {
                    from = at + 1;
                    let Some(last) = config
                        .outbounds
                        .by_name
                        .get(target)
                        .map(|one| resolve_group(config, one))
                    else {
                        continue;
                    };
                    let kind = match last {
                        Outbound::Proxy(proxy) => proxy.kind,
                        Outbound::Group(_) => ProxyKind::Compatible,
                    };
                    if kind == ProxyKind::Pass {
                        self.log
                            .debug(|| format!("{} match Pass rule", last.name()));
                        continue;
                    }
                    if session.connection.network == Network::Udp && !outbound::takes_udp(last) {
                        self.log
                            .debug(|| format!("{} UDP is not supported", last.name()));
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
    pub(crate) async fn open(&self, mut session: Session) -> Option<(Guard<'_>, BoxStream)> {
        let config = self.config();
        self.prepare(&config, &mut session);
        if session.connection.host.is_empty() && session.connection.dst_ip.is_none() {
            self.log.warn(|| "[Metadata] not valid".to_owned());
            return None;
        }
        let route = match self.route(&config, &mut session).await {
            Ok(route) => route,
            Err(why) => {
                self.log.warn(|| format!("[Metadata] parse failed: {why}"));
                return None;
            }
        };
        let mut to = session.clone();
        if let Some(ip) = address_in_hosts(&config, &session.connection.host) {
            to.connection.dst_ip = Some(ip);
            to.connection.host.clear();
        }
        let chain = chain(&config, &route.outbound);
        let stream = self.dial(&config, &route, &chain, &to).await?;
        self.tell(&session, &route, &chain);
        let guard = self.connections.add(session, &route, chain);
        let counters = vec![
            Arc::clone(&guard.open.traffic),
            Arc::clone(&self.connections.total),
        ];
        Some((
            guard,
            Box::new(Counted {
                inner: stream,
                counters,
            }),
        ))
    }

    /// Tries again for a while: a network that just changed fails at first.
    async fn dial(
        &self,
        config: &Config,
        route: &Route,
        chain: &[String],
        session: &Session,
    ) -> Option<BoxStream> {
        let end = Instant::now() + DIAL_TIMEOUT;
        let last = config.outbounds.by_name.get(chain.first()?)?;
        let mut pause = Duration::from_millis(10);
        for _ in 0..10 {
            let failed = match timeout_at(end, outbound::connect(config, last, session)).await {
                Ok(Ok(stream)) => return Some(stream),
                Ok(Err(failed)) => failed,
                Err(_) => Failure::from("context deadline exceeded"),
            };
            self.log.warn(|| {
                let rule = route
                    .rule
                    .as_ref()
                    .map(|(kind, payload)| format!("(match {kind}/{payload}) "));
                let (from, to) = (session.source(), session.target());
                let (name, rule) = (&route.outbound, rule.unwrap_or_default());
                format!(
                    "[TCP] dial {name} {rule}{from} --> {to} error: {}",
                    failed.why
                )
            });
            if failed.is_final || timeout_at(end, sleep(some_of(pause))).await.is_err() {
                return None;
            }
            pause = (pause * 2).min(Duration::from_secs(1));
        }
        None
    }

    /// Takes a name that is an address for one, and gives a name the one that `hosts` has for it.
    #[allow(
        clippy::unused_self,
        reason = "made-up addresses will have to be looked up here"
    )]
    pub(crate) fn prepare(&self, config: &Config, session: &mut Session) {
        let connection = &mut session.connection;
        if let Ok(address) = crate::net::address(&connection.host) {
            connection.dst_ip = Some(address.ip);
            connection.host.clear();
        }
        connection.dst_ip = connection.dst_ip.map(|ip| ip.to_canonical());
        while let Some(HostValue::Name(next)) = config.hosts.find(&connection.host) {
            connection.host.clone_from(next);
        }
    }

    /// Puts a connection on the list.
    pub(crate) fn add(&self, session: Session, route: &Route, chain: Vec<String>) -> Guard<'_> {
        self.connections.add(session, route, chain)
    }

    pub(crate) fn tell(&self, session: &Session, route: &Route, chain: &[String]) {
        self.log.info(|| {
            let network = match session.connection.network {
                Network::Tcp => "TCP",
                Network::Udp => "UDP",
            };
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

    /// Whether lines of a level are to be written out.
    #[must_use]
    pub fn shows(&self, level: LogLevel) -> bool {
        self.log.shows(level)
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
    let mut at = config.outbounds.by_name.get(name);
    while let Some(Outbound::Group(group)) = at {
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
fn resolve_group<'a>(config: &'a Config, mut outbound: &'a Outbound) -> &'a Outbound {
    while let Outbound::Group(group) = outbound {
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

/// The address that `hosts` has for a name.
pub(crate) fn address_in_hosts(config: &Config, name: &str) -> Option<IpAddr> {
    let mut name = name;
    loop {
        match config.hosts.find(name)? {
            HostValue::Addresses(all) => return all.get(fastrand(all.len())).copied(),
            HostValue::Name(next) => name = next,
        }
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

/// Any local address of the same kind, and any port.
pub(crate) fn any_of_kind(ip: IpAddr) -> SocketAddr {
    match ip {
        IpAddr::V4(_) => (std::net::Ipv4Addr::UNSPECIFIED, 0).into(),
        IpAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
    }
}
