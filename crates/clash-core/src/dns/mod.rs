//! Finds the addresses of names, and answers those who ask for them.

mod ask;
mod fake;
pub mod message;
pub mod serve;
mod shown;
mod system;

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::{Pin, pin};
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
use crate::failure::{Doubt, Failure};
use crate::lru::Lru;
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

fn no_address() -> Failure {
    Failure::lasting("couldn't find ip")
}

fn is_failure(answer: &Message) -> bool {
    matches!(answer.code, SERVER_FAILURE | REFUSED)
}

/// Waits for the first answer that is not about a failure of the server. The others are not waited for. If there is none, nobody
/// knows whether one that cannot be asked yet has an answer.
async fn first_of<F>(asked: impl IntoIterator<Item = F>) -> Result<Message, Failure>
where
    F: Future<Output = Result<Message, Failure>> + Send + 'static,
{
    let mut all: JoinSet<_> = asked.into_iter().collect();
    let mut failed: Option<Failure> = None;
    while let Some(answer) = all.join_next().await {
        let why = match answer {
            Ok(Ok(answer)) if is_failure(&answer) => {
                format!("server failure: {}", shown::code(answer.code)).into()
            }
            Ok(Ok(answer)) => return Ok(answer),
            Ok(Err(why)) => why,
            Err(_) => continue,
        };
        failed = Some(match failed {
            Some(first) => first.or(why),
            None => why,
        });
    }
    const WHY: &str = "all DNS requests failed";
    Err(match failed {
        Some(why) => why.of(&format!("{WHY}, first error")),
        None => WHY.into(),
    })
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
type Outcome = Result<Arc<Message>, Failure>;

/// A question that is on its way. All who ask the same meanwhile wait for one answer.
#[derive(Clone, Debug)]
struct Asked {
    outcome: watch::Receiver<Option<Outcome>>,
    /// What is known of it before.
    doubt: Doubt,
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
        let answer = self.look_up(tunnel, question, &Doubt::default()).await;
        answer.map_err(|why| why.why)
    }

    /// The same, for someone who may not wait for all of it.
    async fn look_up(
        self: &Arc<Self>,
        tunnel: &Arc<Tunnel>,
        question: &Message,
        doubt: &Doubt,
    ) -> Result<Message, Failure> {
        let Some(asked) = question.questions.first() else {
            return Err("should have one question at least".into());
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
        let mut asked = self.fetch(tunnel, question.clone(), true);
        doubt.follow(&asked.doubt);
        let outcome = asked.outcome.wait_for(Option::is_some).await;
        let outcome = outcome.ok().and_then(|outcome| outcome.clone());
        outcome
            .unwrap_or_else(|| Err("the core has stopped".into()))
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
            doubt: Doubt::default(),
            is_shared: Arc::default(),
        };
        asked.insert(key.clone(), own.clone());
        drop(asked);
        let (resolver, tunnel) = (Arc::clone(self), Arc::clone(tunnel));
        let (doubt, is_shared) = (own.doubt.clone(), Arc::clone(&own.is_shared));
        tokio::spawn(async move {
            // Each server has its own time. If all ran out together, nobody would look at what the fallback said.
            let answer = resolver.ask_servers(&tunnel, &question, &doubt).await;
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
            drop(doubt);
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
        doubt: &Doubt,
    ) -> Result<(Message, bool), Failure> {
        let name = question.host();
        let config = tunnel.config();
        for part in self.policy.iter() {
            let servers = match part {
                Part::Patterns(tree) => tree.find(name),
                Part::List(names, servers) => names.has(name, &config.lists).then_some(servers),
            };
            if let Some(servers) = servers.filter(|servers| !servers.is_empty()) {
                return ask_all(tunnel, servers, question, doubt).await;
            }
        }
        let Some(fallback) = &self.fallback else {
            return ask_all(tunnel, &self.servers, question, doubt).await;
        };
        if !question.questions[0].is_for_address() {
            return ask_all(tunnel, &self.servers, question, doubt).await;
        }
        let dns = &config.dns;
        if (dns.fallback_names.iter()).any(|names| names.has(name, &config.lists)) {
            return ask_all(tunnel, &fallback.servers, question, doubt).await;
        }
        let ask_fallback = || {
            let (tunnel, doubt) = (Arc::clone(tunnel), doubt.clone());
            let (servers, question) = (fallback.servers.clone(), question.clone());
            async move { ask_all(&tunnel, &servers, &question, &doubt).await }
        };
        let mut ahead = JoinSet::new();
        if !fallback.is_lazy {
            ahead.spawn(ask_fallback());
        }
        let is_wrong = |filter: &AddressFilter, ip: IpAddr| filter.has(ip, &config.lists);
        let usual = ask_all(tunnel, &self.servers, question, doubt).await;
        if let Ok((answer, stays)) = &usual {
            let mut addresses = answer.addresses().peekable();
            let has_any = addresses.peek().is_some();
            let mut wrong = addresses
                .filter(|ip| (dns.fallback_addresses.iter()).any(|filter| is_wrong(filter, *ip)));
            if has_any && wrong.next().is_none() {
                drop(wrong);
                return Ok((answer.clone(), *stays));
            }
        }
        let answer = match ahead.join_next().await {
            Some(answer) => answer.unwrap_or_else(|_| Err("the core has stopped".into())),
            None => ask_fallback().await,
        };
        // Had the others been asked, they could have known it.
        answer.map_err(|why| match usual {
            Err(first) => why.or(first),
            Ok(_) => why,
        })
    }

    /// Finds addresses of one kind.
    async fn addresses(
        self: &Arc<Self>,
        tunnel: &Arc<Tunnel>,
        host: &str,
        kind: u16,
        doubt: &Doubt,
    ) -> Result<Vec<IpAddr>, Failure> {
        if let Ok(address) = crate::net::address(host) {
            let ip = address.ip.to_canonical();
            return if ip.is_ipv4() == (kind == A) {
                Ok(vec![ip])
            } else {
                Err(Failure::lasting("ip version error"))
            };
        }
        let question = Message::question(host, kind);
        let own = doubt.part();
        let asked = pin!(self.look_up(tunnel, &question, &own));
        let answer = own.within(PATIENCE, asked).await;
        let all: Vec<_> = answer?.addresses().collect();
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
        doubt: &Doubt,
    ) -> Result<Vec<IpAddr>, Failure> {
        // Once one kind is there, nobody has to know what was lacking for the other one.
        let (own, of_v6) = (doubt.part(), Doubt::default());
        let v6 = {
            let (resolver, tunnel, host) = (Arc::clone(self), Arc::clone(tunnel), host.to_owned());
            let doubt = of_v6.clone();
            tokio::spawn(async move {
                let found = resolver.addresses(&tunnel, &host, AAAA, &doubt).await;
                found.inspect_err(|why| doubt.note(why))
            })
        };
        let v4 = self.addresses(tunnel, host, A, &own).await;
        if let Err(why) = &v4 {
            // All depends on the others now.
            own.note(why);
            own.follow(&of_v6);
        }
        let v6 = match timeout(self.v6_wait, v6).await {
            Ok(found) => Some(found.unwrap_or_else(|_| Err(no_address()))),
            Err(_) => None,
        };
        match (v4, v6) {
            (Ok(v4), v6) => Ok([v4, v6.and_then(Result::ok).unwrap_or_default()].concat()),
            (Err(_), Some(Ok(v6))) => Ok(v6),
            (Err(v4), v6) => {
                let is_late = v6.is_none();
                let why = v4.or(v6.and_then(Result::err).unwrap_or_else(|| of_v6.late()));
                match why.is_undone() {
                    true => Err(why),
                    // As in the reference, there is none then, and the next try may find one.
                    false if is_late => Ok(Vec::new()),
                    false => Err(no_address()),
                }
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
type Asking<'a, T> = Pin<Box<dyn Future<Output = Result<T, Failure>> + Send + 'a>>;

/// Asks several servers at once. Tells whether the answer may be remembered.
fn ask_all<'a>(
    tunnel: &'a Arc<Tunnel>,
    servers: &'a [Arc<Server>],
    question: &'a Message,
    doubt: &'a Doubt,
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
            let doubt = doubt.clone();
            async move {
                let what = &question.questions[0];
                let (name, kind) = (question.host(), shown::kind(what.kind));
                tunnel.log.debug(|| {
                    format!(
                        "[DNS] resolve {name} {kind} from {}",
                        server.connector.shown()
                    )
                });
                let answer = server.ask(&tunnel, &question, &doubt).await;
                let answer = answer.inspect_err(|why| doubt.note(why))?;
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
        doubt: &Doubt,
    ) -> Result<Vec<IpAddr>, Failure> {
        self.find_with(tunnel, self.resolver(whose), host, version, doubt)
            .await
    }

    async fn find_with(
        &self,
        tunnel: &Arc<Tunnel>,
        resolver: &Arc<Resolver>,
        host: &str,
        version: IpVersion,
        doubt: &Doubt,
    ) -> Result<Vec<IpAddr>, Failure> {
        let config = tunnel.config();
        let has_v6 = config.profile.ipv6;
        let only = match version {
            IpVersion::V4Only => Some(A),
            IpVersion::V6Only if !has_v6 => return Err(Failure::lasting("ipv6 disabled")),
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
                Err(Failure::lasting("ip version error"))
            };
        }
        match only.or((!has_v6).then_some(A)) {
            Some(kind) => resolver.addresses(tunnel, host, kind, doubt).await,
            None => resolver.all_addresses(tunnel, host, doubt).await,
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
        doubt: &Doubt,
    ) -> Result<IpAddr, Failure> {
        let all = self.find(tunnel, whose, host, version, doubt).await?;
        pick(&all, version == IpVersion::V6First)
            .ok_or_else(|| Failure::lasting(format!("couldn't find ip: {host}")))
    }

    /// Finds one address of a DNS server, without asking any of those that need this to be found.
    pub async fn find_server(
        &self,
        tunnel: &Arc<Tunnel>,
        finder: Option<&Arc<Resolver>>,
        host: &str,
        doubt: &Doubt,
    ) -> Result<Vec<IpAddr>, Failure> {
        let resolver = finder.unwrap_or(&self.system);
        self.find_with(tunnel, resolver, host, IpVersion::Dual, doubt)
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
    use super::{A, Names, Whose, count_down, first_of, v6_wait};
    use crate::config::raw::Profile;
    use crate::config::{Config, IpVersion, Surroundings};
    use crate::failure::Doubt;
    use crate::tunnel::Hub;
    use std::net::IpAddr;
    use std::pin::pin;
    use std::time::Duration;
    use tokio::net::UdpSocket;

    #[test]
    fn localhost_is_this_machine_whatever_the_profile_has() {
        for hosts in ["{}", "hosts: {other.example: 192.0.2.1}"] {
            let profile = Profile::read(hosts.as_bytes()).unwrap();
            let config = Config::new(profile, &Surroundings::default()).unwrap();
            let names = Names::new(&config).unwrap();
            let found = |name: &str| names.in_hosts(&config, name);
            assert_eq!(found("localhost"), Some(vec![[127, 0, 0, 1].into()]));
            assert_eq!(found("LocalHost"), found("localhost"));
            let other = (hosts != "{}").then(|| vec![[192, 0, 2, 1].into()]);
            assert_eq!(found("other.example"), other);
        }
    }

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
        assert_eq!(
            first_of(asked).await.ok().map(|answer| answer.code),
            Some(0)
        );
    }

    /// What one server of DNS says of a name: to the question for IPv4, and to that for IPv6.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Says {
        Address,
        Failure,
        Nothing,
    }

    /// The addresses of both kinds are asked for at once, and one is enough. Where one only takes too long the other one counts,
    /// as in the reference. Nothing of what was not known on the way is left once it is over.
    #[tokio::test]
    async fn one_kind_of_address_is_enough() {
        use Says::{Address, Failure, Nothing};
        const QUIC: &str = ", 'quic://192.0.2.1'";
        const OF_V6: &str = ", 'quic://192.0.2.1#disable-ipv4=true'";
        // How long those of IPv6 are waited for. Nobody here waits for more than a second.
        for (v4, v6, quic, wait, count, is_undone) in [
            (Address, Nothing, "", 100, Some(1), false),
            (Failure, Address, "", 100, Some(1), false),
            (Failure, Failure, "", 100, None, false),
            // It may still come. Whoever asks tries again.
            (Failure, Nothing, "", 100, Some(0), false),
            (Failure, Address, QUIC, 100, Some(1), false),
            (Failure, Failure, QUIC, 100, None, true),
            (Failure, Nothing, QUIC, 100, None, true),
            (Nothing, Address, QUIC, 100, None, true),
            // There is none of IPv4 then, as the one that is not asked for it says so.
            (Nothing, Failure, OF_V6, 100, None, true),
            (Nothing, Nothing, OF_V6, 100, None, true),
            (Nothing, Nothing, OF_V6, 9000, None, true),
            (Nothing, Address, OF_V6, 100, Some(1), false),
        ] {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let at = socket.local_addr().unwrap();
            tokio::spawn(async move {
                let mut room = [0; 512];
                while let Ok((count, from)) = socket.recv_from(&mut room).await {
                    let mut answer = Message::read(&room[..count]).unwrap();
                    answer.is_response = true;
                    let is_v4 = answer.questions[0].kind == A;
                    match if is_v4 { v4 } else { v6 } {
                        Nothing => continue,
                        Failure => answer.code = SERVER_FAILURE,
                        Address => {
                            let ip: IpAddr = if is_v4 {
                                [192, 0, 2, 1].into()
                            } else {
                                "2001:db8::1".parse().unwrap()
                            };
                            (answer.answers).push(Record::address("a.example.", ip, 60));
                        }
                    }
                    let _ = socket.send_to(&answer.write().unwrap(), from).await;
                }
            });
            let text = format!(
                "ipv6: true\ndns: {{enable: true, ipv6: true, nameserver: ['{at}'{quic}], ipv6-timeout: {wait}, default-nameserver: [192.0.2.1]}}"
            );
            let profile = Profile::read(text.as_bytes()).unwrap();
            let config = Config::new(profile, &Surroundings::default()).unwrap();
            let tunnel = Hub::new(config).unwrap().now();
            let doubt = Doubt::default();
            let found =
                (tunnel.names).find(&tunnel, Whose::Proxy, "a.example", IpVersion::Dual, &doubt);
            // One who waits for less than a server may take knows the same.
            let found = doubt.within(Duration::from_secs(1), pin!(found)).await;
            let case = format!("{v4:?} {v6:?} {quic} {wait}: {found:?}");
            assert_eq!(found.as_ref().ok().map(Vec::len), count, "{case}");
            assert_eq!(found.is_err_and(|why| why.is_undone()), is_undone, "{case}");
            assert!(!doubt.late().is_undone(), "{case}: it is over");
        }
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
