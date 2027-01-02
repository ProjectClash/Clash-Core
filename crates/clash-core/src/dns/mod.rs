//! Finds the addresses of names, and answers those who ask for them.

mod ask;
mod fake;
pub mod message;
pub mod serve;
pub mod shown;
mod system;

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::timeout;

use ask::{Connector, Server};
use fake::Pool;
use message::{A, AAAA, Message, OPT, Question, REFUSED, SERVER_FAILURE, TXT};

use crate::config::raw::DnsMode;
use crate::config::{
    AddressFilter, Config, HostValue, IpVersion, NameFilter, NameServer, Policy, PolicyNames,
};
use crate::domains::Tree;
use crate::lru::Lru;
use crate::outbound::Failure;
use crate::tunnel::Tunnel;

/// How long a name may take.
pub const PATIENCE: Duration = Duration::from_secs(5);
/// How many answers and names are remembered.
const ROOM: usize = 4096;
/// How many names have a made-up address.
const FAKE_ROOM: usize = 1000;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn is_final(why: &str) -> Failure {
    Failure {
        why: why.to_owned(),
        is_final: true,
        is_unsupported: false,
    }
}

fn no_address() -> Failure {
    is_final("couldn't find ip")
}

fn is_failure(answer: &Message) -> bool {
    matches!(answer.code, SERVER_FAILURE | REFUSED)
}

/// Waits for the first answer that is not about a failure of the server. The others are not waited for.
async fn first_of<F>(asked: impl IntoIterator<Item = F>) -> Result<Message, String>
where
    F: Future<Output = Result<Message, String>> + Send + 'static,
{
    let mut all: JoinSet<_> = asked.into_iter().collect();
    let mut first = None;
    while let Some(answer) = all.join_next().await {
        match answer {
            Ok(Ok(answer)) if is_failure(&answer) => {
                let why = format!("server failure: {}", shown::code(answer.code));
                first.get_or_insert(why);
            }
            Ok(Ok(answer)) => return Ok(answer),
            Ok(Err(why)) => drop(first.get_or_insert(why)),
            Err(_) => {}
        }
    }
    let why = first.map_or(String::new(), |why| format!(", first error: {why}"));
    Err(format!("all DNS requests failed{why}"))
}

/// Servers for some names.
#[derive(Debug)]
enum Part {
    /// The pattern that says the most of a name counts.
    Patterns(Tree<Arc<[Arc<Server>]>>),
    /// The names of a list.
    List(Arc<NameFilter>, Arc<[Arc<Server>]>),
}

/// Servers whose answers count where the others cannot be believed.
#[derive(Debug)]
struct Fallback {
    servers: Vec<Arc<Server>>,
    /// Whether they are asked only once the others turned out not to be believed.
    is_lazy: bool,
}

/// What became of a question: the answer, or why there is none.
type Outcome = Result<Arc<Message>, String>;

/// A question that is on its way. All who ask the same meanwhile wait for one answer.
#[derive(Clone, Debug)]
struct Asked {
    outcome: watch::Receiver<Option<Outcome>>,
    is_shared: Arc<AtomicBool>,
}

/// Asks servers, and remembers the answers.
#[derive(Debug)]
pub struct Resolver {
    servers: Vec<Arc<Server>>,
    fallback: Option<Fallback>,
    policy: Arc<[Part]>,
    known: Mutex<Lru<Question, (Arc<Message>, Instant)>>,
    asked: Mutex<HashMap<Question, Asked>>,
    /// How long an IPv6 address is waited for once there is one of IPv4.
    v6_wait: Duration,
}

/// Makes servers of the lines of a profile. Those that are reached in the same way share their connections.
struct Maker {
    finder: Option<Arc<Resolver>>,
    known: Vec<(NameServer, Arc<Connector>)>,
}

impl Maker {
    fn servers(&mut self, servers: &[NameServer]) -> Result<Vec<Arc<Server>>, String> {
        servers.iter().map(|server| self.server(server)).collect()
    }

    fn server(&mut self, server: &NameServer) -> Result<Arc<Server>, String> {
        let mut way = server.clone();
        way.params.retain(|name, _| {
            let is_about_questions = matches!(
                &**name,
                "disable-ipv4" | "disable-ipv6" | "ecs" | "ecs-override"
            );
            !is_about_questions && !name.starts_with("disable-qtype-")
        });
        let known = self.known.iter().find(|(known, _)| *known == way);
        let connector = if let Some((_, connector)) = known {
            Arc::clone(connector)
        } else {
            let connector = Arc::new(Connector::new(way.clone(), self.finder.clone())?);
            self.known.push((way, Arc::clone(&connector)));
            connector
        };
        Ok(Arc::new(Server::new(connector, server)))
    }

    fn policy(&mut self, policy: &[Policy]) -> Result<Arc<[Part]>, String> {
        let mut parts = Vec::new();
        for Policy { names, servers } in policy {
            let servers: Arc<[_]> = self.servers(servers)?.into();
            match names {
                PolicyNames::List(names) => parts.push(Part::List(Arc::clone(names), servers)),
                PolicyNames::Pattern(pattern) => {
                    if !matches!(parts.last(), Some(Part::Patterns(_))) {
                        parts.push(Part::Patterns(Tree::default()));
                    }
                    if let Some(Part::Patterns(tree)) = parts.last_mut() {
                        tree.insert(pattern, servers)?;
                    }
                }
            }
        }
        Ok(parts.into())
    }
}

impl Resolver {
    fn new(servers: Vec<Arc<Server>>, room: usize, v6_wait: Duration) -> Self {
        Self {
            servers,
            fallback: None,
            policy: Arc::new([]),
            known: Mutex::new(Lru::new(room)),
            asked: Mutex::default(),
            v6_wait,
        }
    }

    /// Answers a question from memory, or asks the servers.
    pub async fn ask(
        self: &Arc<Self>,
        tunnel: &Arc<Tunnel>,
        question: &Message,
    ) -> Result<Message, String> {
        let Some(asked) = question.questions.first() else {
            return Err("should have one question at least".to_owned());
        };
        let known = lock(&self.known).get(asked).cloned();
        if let Some((answer, end)) = known {
            let mut answer = Message::clone(&answer);
            if let Some(left) = end.checked_duration_since(Instant::now()) {
                let left = u32::try_from(left.as_secs()).unwrap_or(u32::MAX);
                answer
                    .sections()
                    .into_iter()
                    .for_each(|records| count_down(records, left));
            } else {
                // An old answer is better than waiting. The next one gets a new answer.
                for record in answer.sections().into_iter().flatten() {
                    if record.kind != OPT {
                        record.ttl = 1;
                    }
                }
                self.fetch(tunnel, question.clone(), true);
            }
            return Ok(answer);
        }
        let Asked { mut outcome, .. } = self.fetch(tunnel, question.clone(), true);
        let outcome = outcome.wait_for(Option::is_some).await;
        let outcome = outcome.ok().and_then(|outcome| outcome.clone());
        outcome
            .unwrap_or_else(|| Err("the core has stopped".to_owned()))
            .map(|answer| Message::clone(&answer))
    }

    /// Asks the servers. If the same was asked before, waits for that answer. Goes on even if nobody waits any more.
    fn fetch(self: &Arc<Self>, tunnel: &Arc<Tunnel>, question: Message, may_retry: bool) -> Asked {
        let key = question.questions[0].clone();
        let mut asked = lock(&self.asked);
        if let Some(asked) = asked.get(&key) {
            asked.is_shared.store(true, Ordering::Relaxed);
            return asked.clone();
        }
        let (sender, outcome) = watch::channel(None);
        let own = Asked {
            outcome,
            is_shared: Arc::default(),
        };
        asked.insert(key.clone(), own.clone());
        drop(asked);
        let (resolver, tunnel, is_shared) = (
            Arc::clone(self),
            Arc::clone(tunnel),
            Arc::clone(&own.is_shared),
        );
        tokio::spawn(async move {
            // Each server has its own time. If all ran out together, nobody would look at what the fallback said.
            let answer = resolver.ask_servers(&tunnel, &question).await;
            let outcome = answer.map(|(answer, stays)| {
                let answer = Arc::new(answer);
                if stays {
                    resolver.remember(&key, &answer);
                }
                answer
            });
            let failed = outcome.is_err();
            lock(&resolver.asked).remove(&key);
            // It fails only if nobody waits.
            let _ = sender.send(Some(outcome));
            // One more try, for which nobody waits, may have an answer for the next who asks.
            if failed && may_retry && !is_shared.load(Ordering::Relaxed) {
                resolver.fetch(&tunnel, question, false);
            }
        });
        own
    }

    fn remember(&self, question: &Question, answer: &Message) {
        // Whoever gets a certificate changes this record and asks for it at once.
        if question.kind == TXT && question.name.starts_with("_acme-challenge.") {
            return;
        }
        let mut answer = answer.clone();
        answer.extras.retain(|record| record.kind != OPT);
        let ttl = match answer.code {
            SERVER_FAILURE => 5,
            _ => answer.records().map(|record| record.ttl).min().unwrap_or(0),
        };
        if ttl > 0 {
            let end = Instant::now() + Duration::from_secs(u64::from(ttl));
            lock(&self.known).put(question.clone(), (Arc::new(answer), end));
        }
    }

    /// Asks the servers that a question is for. Tells whether the answer may be remembered.
    async fn ask_servers(
        &self,
        tunnel: &Arc<Tunnel>,
        question: &Message,
    ) -> Result<(Message, bool), String> {
        let name = question.host();
        let config = tunnel.config();
        for part in self.policy.iter() {
            let servers = match part {
                Part::Patterns(tree) => tree.find(name),
                Part::List(names, servers) => names.has(name, &config.lists).then_some(servers),
            };
            if let Some(servers) = servers.filter(|servers| !servers.is_empty()) {
                return ask_all(tunnel, servers, question).await;
            }
        }
        let Some(fallback) = &self.fallback else {
            return ask_all(tunnel, &self.servers, question).await;
        };
        if !question.questions[0].is_for_address() {
            return ask_all(tunnel, &self.servers, question).await;
        }
        let dns = &config.dns;
        if (dns.fallback_names.iter()).any(|names| names.has(name, &config.lists)) {
            return ask_all(tunnel, &fallback.servers, question).await;
        }
        let ask_fallback = || {
            let (tunnel, servers, question) = (
                Arc::clone(tunnel),
                fallback.servers.clone(),
                question.clone(),
            );
            async move { ask_all(&tunnel, &servers, &question).await }
        };
        let mut ahead = JoinSet::new();
        if !fallback.is_lazy {
            ahead.spawn(ask_fallback());
        }
        let is_wrong = |filter: &AddressFilter, ip: IpAddr| filter.has(ip, &config.lists);
        if let Ok((answer, stays)) = ask_all(tunnel, &self.servers, question).await {
            let mut addresses = answer.addresses().peekable();
            let has_any = addresses.peek().is_some();
            let mut wrong = addresses
                .filter(|ip| (dns.fallback_addresses.iter()).any(|filter| is_wrong(filter, *ip)));
            if has_any && wrong.next().is_none() {
                drop(wrong);
                // They were asked already, and whether that is so must not hang on who is quicker.
                ahead.detach_all();
                return Ok((answer, stays));
            }
        }
        match ahead.join_next().await {
            Some(answer) => answer.unwrap_or_else(|_| Err("the core has stopped".to_owned())),
            None => ask_fallback().await,
        }
    }

    /// Finds addresses of one kind.
    async fn addresses(
        self: &Arc<Self>,
        tunnel: &Arc<Tunnel>,
        host: &str,
        kind: u16,
    ) -> Result<Vec<IpAddr>, Failure> {
        if let Ok(address) = crate::net::address(host) {
            let ip = address.ip.to_canonical();
            return if ip.is_ipv4() == (kind == A) {
                Ok(vec![ip])
            } else {
                Err(is_final("ip version error"))
            };
        }
        let question = Message::question(host, kind);
        let answer = timeout(PATIENCE, self.ask(tunnel, &question)).await;
        let answer = answer.unwrap_or_else(|_| Err("context deadline exceeded".to_owned()));
        let all: Vec<_> = answer.map_err(Failure::from)?.addresses().collect();
        if all.is_empty() {
            Err(no_address())
        } else {
            Ok(all)
        }
    }

    /// Finds addresses of both kinds, those of IPv4 first.
    async fn all_addresses(
        self: &Arc<Self>,
        tunnel: &Arc<Tunnel>,
        host: &str,
    ) -> Result<Vec<IpAddr>, Failure> {
        let v6 = {
            let (resolver, tunnel, host) = (Arc::clone(self), Arc::clone(tunnel), host.to_owned());
            tokio::spawn(async move { resolver.addresses(&tunnel, &host, AAAA).await })
        };
        let v4 = self.addresses(tunnel, host, A).await;
        let v6 = timeout(self.v6_wait, v6).await;
        match (v4, v6) {
            (Err(_), Ok(Ok(Err(_)) | Err(_))) => Err(no_address()),
            (v4, v6) => {
                let v6 = v6.ok().and_then(Result::ok).and_then(Result::ok);
                Ok([v4.unwrap_or_default(), v6.unwrap_or_default()].concat())
            }
        }
    }

    /// Forgets all answers.
    pub fn clear(&self) {
        lock(&self.known).clear();
    }

    /// Drops connections and questions that went out through a network that is gone.
    pub fn reset(&self) {
        lock(&self.asked).clear();
        let policy = self.policy.iter().flat_map(|part| match part {
            Part::Patterns(tree) => tree.values(),
            Part::List(_, servers) => vec![servers],
        });
        let policy = policy.flat_map(|servers| servers.iter());
        let fallback = self.fallback.iter().flat_map(|fallback| &fallback.servers);
        for server in self.servers.iter().chain(fallback).chain(policy) {
            server.connector.reset();
        }
    }
}

/// How long to wait for addresses of IPv6 once those of IPv4 are there. A profile cannot do without.
fn v6_wait(milliseconds: u64) -> Duration {
    Duration::from_millis(if milliseconds == 0 { 100 } else { milliseconds })
}

/// Lowers the time that records are good for, so that the lowest is `left`.
fn count_down(records: &mut [message::Record], left: u32) {
    let least = records.iter().map(|record| record.ttl).min().unwrap_or(0);
    for record in records {
        let ttl = record.ttl.wrapping_sub(least.wrapping_sub(left));
        record.ttl = ttl.min(record.ttl).max(1);
    }
}

/// An answer that is on its way.
type Asking<'a, T> = Pin<Box<dyn Future<Output = Result<T, String>> + Send + 'a>>;

/// Asks several servers at once. Tells whether the answer may be remembered.
fn ask_all<'a>(
    tunnel: &'a Arc<Tunnel>,
    servers: &'a [Arc<Server>],
    question: &'a Message,
) -> Asking<'a, (Message, bool)> {
    Box::pin(async move {
        for server in servers {
            if let Some(answer) = server.connector.fixed(question) {
                return Ok((answer, false));
            }
        }
        let asked = servers.iter().map(|server| {
            let (tunnel, server, question) =
                (Arc::clone(tunnel), Arc::clone(server), question.clone());
            async move {
                let what = &question.questions[0];
                let (name, kind) = (question.host(), shown::kind(what.kind));
                tunnel.log.debug(|| {
                    format!(
                        "[DNS] resolve {name} {kind} from {}",
                        server.connector.shown()
                    )
                });
                let answer = server.ask(&tunnel, &question).await?;
                if is_failure(&answer) {
                    return Ok(answer);
                }
                tunnel.log.debug(|| {
                    let all: Vec<_> = answer.addresses().map(|ip| ip.to_string()).collect();
                    let from = server.connector.shown();
                    format!("[DNS] {name} --> [{}] {kind} from {from}", all.join(" "))
                });
                Ok(answer)
            }
        });
        first_of(asked).await.map(|answer| (answer, true))
    })
}

/// Whose name is looked up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Whose {
    /// One that rules ask for, or a client.
    Any,
    /// The server of a proxy.
    #[allow(dead_code, reason = "no proxy is spoken to yet")]
    Proxy,
    /// A target that is connected to directly.
    Direct,
}

/// Which names belong to addresses that clients were told.
#[derive(Debug)]
struct Told {
    v4: Option<Mutex<Pool>>,
    v6: Option<Mutex<Pool>>,
    /// Real addresses. A client may use one for longer than it is good for, so that only newer ones push a name out.
    real: Mutex<Lru<IpAddr, String>>,
}

impl Told {
    fn pools(&self) -> impl Iterator<Item = &Mutex<Pool>> {
        self.v4.iter().chain(&self.v6)
    }

    fn remember(&self, ip: IpAddr, name: &str) {
        lock(&self.real).put(ip, name.to_owned());
    }
}

/// All that a profile says about names, at work.
#[derive(Debug)]
pub struct Names {
    /// The servers of the profile, or `None` if it uses none.
    usual: Option<Arc<Resolver>>,
    proxies: Option<Arc<Resolver>>,
    direct: Option<Arc<Resolver>>,
    finder: Option<Arc<Resolver>>,
    /// Those of the system.
    system: Arc<Resolver>,
    told: Option<Told>,
    /// Whether the file of hosts of the system counts.
    uses_system_hosts: bool,
    /// Whether clients get addresses of IPv6.
    v6: bool,
}

/// Asks for the records of a name, and shows what comes back as JSON.
///
/// # Errors
/// Returns why nothing came.
pub async fn look_up(
    tunnel: &Arc<Tunnel>,
    name: &str,
    kind: u16,
) -> Result<serde_json::Value, String> {
    use serde_json::json;
    let question = Message::question(name, kind);
    let answer = tunnel.names.resolver(Whose::Any).ask(tunnel, &question);
    let answer = timeout(PATIENCE, answer).await;
    let answer = answer.unwrap_or_else(|_| Err("context deadline exceeded".to_owned()))?;
    let asked = answer.questions.iter();
    let asked: Vec<_> = asked
        .map(|one| json!({"Name": one.name, "Qtype": one.kind, "Qclass": one.class}))
        .collect();
    let mut shown = json!({
        "Status": answer.code,
        "Question": asked,
        "TC": answer.is_cut_short,
        "RD": answer.recursion_desired,
        "RA": answer.recursion_available,
        "AD": answer.is_authentic,
        "CD": answer.checking_disabled,
    });
    let sections = [
        ("Answer", &answer.answers),
        ("Authority", &answer.authorities),
        ("Additional", &answer.extras),
    ];
    for (name, records) in sections
        .into_iter()
        .filter(|(_, records)| !records.is_empty())
    {
        let record = |one: &message::Record| json!({"name": one.name, "type": one.kind, "TTL": one.ttl, "data": shown::text(one)});
        shown[name] = records.iter().map(record).collect();
    }
    Ok(shown)
}

/// Answers a question in the form that goes over the network.
///
/// # Errors
/// Returns why there is no answer.
pub async fn relay(tunnel: &Arc<Tunnel>, question: &[u8]) -> Result<Vec<u8>, String> {
    let question = Message::read(question).map_err(|why| why.0.to_owned())?;
    let answer = serve::answer(tunnel, &question).await?;
    answer.write().map_err(|why| why.0.to_owned())
}

impl Names {
    /// Makes what a profile says.
    ///
    /// # Errors
    /// Returns why a server cannot be asked.
    pub fn new(config: &Config) -> Result<Self, String> {
        let raw = &config.profile.dns;
        let dns = &config.dns;
        let room = usize::try_from(raw.cache_max_size)
            .ok()
            .filter(|room| *room > 0)
            .unwrap_or(ROOM);
        let v6_wait = v6_wait(raw.ipv6_timeout as u64);
        let system = Server::new(Arc::new(Connector::system()), &NameServer::system());
        let system = Resolver::new(vec![Arc::new(system)], ROOM, Duration::from_millis(100));
        let mut names = Self {
            usual: None,
            proxies: None,
            direct: None,
            finder: None,
            system: Arc::new(system),
            told: None,
            uses_system_hosts: raw.enable && raw.use_system_hosts,
            v6: raw.ipv6 && config.profile.ipv6,
        };
        if !raw.enable {
            return Ok(names);
        }
        let mut maker = Maker {
            finder: None,
            known: Vec::new(),
        };
        let finder = Arc::new(Resolver::new(
            maker.servers(&dns.default_nameservers)?,
            room,
            v6_wait,
        ));
        let mut maker = Maker {
            finder: Some(Arc::clone(&finder)),
            known: Vec::new(),
        };
        names.finder = Some(finder);
        let mut usual = Resolver::new(maker.servers(&dns.nameservers)?, room, v6_wait);
        usual.policy = maker.policy(&dns.policy)?;
        if !dns.fallback.is_empty() {
            usual.fallback = Some(Fallback {
                servers: maker.servers(&dns.fallback)?,
                is_lazy: raw.fallback_lazy_query,
            });
        }
        if !dns.proxy_nameservers.is_empty() {
            let mut proxies = Resolver::new(maker.servers(&dns.proxy_nameservers)?, room, v6_wait);
            proxies.policy = maker.policy(&dns.proxy_policy)?;
            names.proxies = Some(Arc::new(proxies));
        }
        if !dns.direct_nameservers.is_empty() {
            let mut direct = Resolver::new(maker.servers(&dns.direct_nameservers)?, room, v6_wait);
            if raw.direct_nameserver_follow_policy {
                direct.policy = Arc::clone(&usual.policy);
            }
            names.direct = Some(Arc::new(direct));
        }
        names.usual = Some(Arc::new(usual));
        if raw.enhanced_mode != DnsMode::Normal {
            let is_fake = raw.enhanced_mode == DnsMode::FakeIp;
            let pool = |range: Option<_>| {
                range
                    .filter(|_| is_fake)
                    .map(|range| Mutex::new(Pool::new(range, FAKE_ROOM)))
            };
            names.told = Some(Told {
                v4: pool(dns.fake_ip_range),
                v6: pool(dns.fake_ip_range6.filter(|_| names.v6)),
                real: Mutex::new(Lru::new(ROOM)),
            });
        }
        Ok(names)
    }

    /// Takes over what clients were told before.
    pub fn go_on_from(&self, old: &Self) {
        let (Some(told), Some(old)) = (&self.told, &old.told) else {
            return;
        };
        for (new, old) in [(&told.v4, &old.v4), (&told.v6, &old.v6)] {
            if let (Some(new), Some(old)) = (new, old) {
                lock(new).go_on_from(&lock(old));
            }
        }
        let all: Vec<_> = lock(&old.real)
            .iter()
            .map(|(ip, name)| (*ip, name.clone()))
            .collect();
        let mut real = lock(&told.real);
        all.into_iter().for_each(|(ip, name)| real.put(ip, name));
    }

    fn resolver(&self, whose: Whose) -> &Arc<Resolver> {
        let own = match whose {
            Whose::Any => None,
            Whose::Proxy => self.proxies.as_ref(),
            Whose::Direct => self.direct.as_ref(),
        };
        own.or(self.usual.as_ref()).unwrap_or(&self.system)
    }

    /// Whether direct connections have servers of their own.
    pub fn has_own_for_direct(&self) -> bool {
        self.direct.is_some()
    }

    /// The addresses that `hosts` has for a name.
    pub fn in_hosts(&self, config: &Config, name: &str) -> Option<Vec<IpAddr>> {
        let mut was_found = false;
        for value in config.hosts.follow(name) {
            match value {
                HostValue::Addresses(all) => return Some(all.clone()),
                HostValue::Name(_) => was_found = true,
            }
        }
        if was_found || !self.uses_system_hosts {
            return None;
        }
        Some(system::hosts(name)).filter(|all| !all.is_empty())
    }

    /// Finds the addresses of a name.
    ///
    /// # Errors
    /// Returns why there is none.
    pub async fn find(
        &self,
        tunnel: &Arc<Tunnel>,
        whose: Whose,
        host: &str,
        version: IpVersion,
    ) -> Result<Vec<IpAddr>, Failure> {
        self.find_with(tunnel, self.resolver(whose), host, version)
            .await
    }

    async fn find_with(
        &self,
        tunnel: &Arc<Tunnel>,
        resolver: &Arc<Resolver>,
        host: &str,
        version: IpVersion,
    ) -> Result<Vec<IpAddr>, Failure> {
        let config = tunnel.config();
        let has_v6 = tunnel.settings().ipv6;
        let only = match version {
            IpVersion::V4Only => Some(A),
            IpVersion::V6Only if !has_v6 => return Err(is_final("ipv6 disabled")),
            IpVersion::V6Only => Some(AAAA),
            _ => None,
        };
        if let Some(all) = self.in_hosts(config, host) {
            let fits = |ip: &IpAddr| only.is_none_or(|kind| ip.is_ipv4() == (kind == A));
            let all: Vec<_> = all.into_iter().filter(fits).collect();
            if !all.is_empty() {
                return Ok(all);
            }
        }
        if let (None, Ok(address)) = (only, crate::net::address(host)) {
            let ip = address.ip.to_canonical();
            return if ip.is_ipv4() || has_v6 {
                Ok(vec![ip])
            } else {
                Err(is_final("ip version error"))
            };
        }
        match only.or((!has_v6).then_some(A)) {
            Some(kind) => resolver.addresses(tunnel, host, kind).await,
            None => resolver.all_addresses(tunnel, host).await,
        }
    }

    /// Finds one address of a name. One of IPv4 goes first, unless the other kind is preferred.
    ///
    /// # Errors
    /// Returns why there is none.
    pub async fn find_one(
        &self,
        tunnel: &Arc<Tunnel>,
        whose: Whose,
        host: &str,
        version: IpVersion,
    ) -> Result<IpAddr, Failure> {
        let all = self.find(tunnel, whose, host, version).await?;
        pick(&all, version == IpVersion::V6First)
            .ok_or_else(|| is_final(&format!("couldn't find ip: {host}")))
    }

    /// Finds one address of a DNS server, without asking any of those that need this to be found.
    pub async fn find_server(
        &self,
        tunnel: &Arc<Tunnel>,
        finder: Option<&Arc<Resolver>>,
        host: &str,
    ) -> Result<Vec<IpAddr>, Failure> {
        let resolver = finder.unwrap_or(&self.system);
        self.find_with(tunnel, resolver, host, IpVersion::Dual)
            .await
    }

    /// The name that a client was told an address for.
    pub fn name_of(&self, ip: IpAddr) -> Option<String> {
        let told = self.told.as_ref()?;
        if let Some(name) = told.pools().find_map(|pool| lock(pool).name_of(ip)) {
            return Some(name);
        }
        lock(&told.real).get(&ip).cloned()
    }

    /// Whether an address is made up.
    pub fn is_fake(&self, ip: IpAddr) -> bool {
        (self.told.as_ref()).is_some_and(|told| told.pools().any(|pool| lock(pool).holds(ip)))
    }

    /// Forgets the made-up addresses.
    pub fn clear_fake(&self) {
        let pools = self.told.iter().flat_map(Told::pools);
        pools.for_each(|pool| lock(pool).clear());
    }

    fn resolvers(&self) -> impl Iterator<Item = &Arc<Resolver>> {
        [&self.usual, &self.proxies, &self.direct]
            .into_iter()
            .flatten()
            .chain([&self.system])
    }

    /// Forgets all answers.
    pub fn clear(&self) {
        self.resolvers().for_each(|resolver| resolver.clear());
    }

    /// Drops what went out through a network that is gone.
    pub fn reset(&self) {
        self.resolvers()
            .chain(&self.finder)
            .for_each(|resolver| resolver.reset());
    }
}

/// Picks one of several addresses.
pub fn pick(all: &[IpAddr], prefers_v6: bool) -> Option<IpAddr> {
    let of_kind = |v6: bool| -> Vec<_> { all.iter().filter(|ip| ip.is_ipv6() == v6).collect() };
    let first = match of_kind(prefers_v6) {
        first if first.is_empty() => of_kind(!prefers_v6),
        first => first,
    };
    first
        .get(crate::tunnel::fastrand(first.len()))
        .map(|ip| **ip)
}

#[cfg(test)]
mod tests {
    use super::message::{Message, Record, SERVER_FAILURE};
    use super::{count_down, first_of, v6_wait};

    /// Of two servers of the system, the broken one may well be the quicker one.
    #[tokio::test]
    async fn a_server_that_fails_does_not_win() {
        let asked = [(SERVER_FAILURE, 0), (0, 50)].map(async |(code, pause)| {
            tokio::time::sleep(std::time::Duration::from_millis(pause)).await;
            Ok(Message {
                code,
                ..Message::default()
            })
        });
        assert_eq!(first_of(asked).await.map(|answer| answer.code), Ok(0));
    }

    #[test]
    fn addresses_of_ipv6_get_a_while() {
        assert_eq!([0, 7].map(|set| v6_wait(set).as_millis()), [100, 7]);
    }

    #[test]
    fn times_go_down_together() {
        let mut records = [60, 300].map(|ttl| Record::address("a.", [192, 0, 2, 1].into(), ttl));
        count_down(&mut records, 10);
        assert_eq!(records.map(|record| record.ttl), [10, 250]);
        let mut records = [60, 300].map(|ttl| Record::address("a.", [192, 0, 2, 1].into(), ttl));
        count_down(&mut records, 0);
        assert_eq!(records.map(|record| record.ttl), [1, 240]);
        count_down(&mut [], 5);
    }
}
