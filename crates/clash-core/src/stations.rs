//! Proxies and groups at work: which member a group uses, and which of them work.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::time::timeout;

use crate::base64;
use crate::config::{Config, Group, GroupKind, IpVersion, Member, Outbound, ProxyKind, Strategy};
use crate::lru::Lru;
use crate::outbound::{self, Failure};
use crate::providers::Provider;
use crate::rules::{Connection, Inbound, Network, Ranges};
use crate::tls::{Client, Trust};
use crate::tunnel::{Session, Tunnel, fastrand};
use crate::url::{self, Url};
use crate::web::{Link, Request};

/// How long a `url-test` group stays with a member before it looks again.
const FAST_LASTS: Duration = Duration::from_secs(10);
/// How long a client stays with a member of a `sticky-sessions` group, and how many clients are known.
const STICKY_LASTS: Duration = Duration::from_secs(600);
const STICKY_ROOM: usize = 1000;
/// How many members a hashing group tries before it looks through all.
const HASH_TRIES: u64 = 5;
/// The delay of a proxy that was not tested, or does not work.
const NEVER: u16 = u16::MAX;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the last test says.
struct State {
    /// Whether it went well.
    is_alive: bool,
    /// How long the answer took, in milliseconds. 0 if there was none.
    delay: u16,
}

impl Default for State {
    fn default() -> Self {
        Self {
            is_alive: true,
            delay: 0,
        }
    }
}

/// What is known about whether a proxy works.
#[derive(Default)]
struct Health {
    /// By all tests.
    all: State,
    /// By those with each page.
    pages: BTreeMap<String, State>,
}

/// The members of a group, in order.
type Members = Arc<[Arc<Station>]>;

/// What a group remembers.
#[derive(Default)]
struct Memory {
    /// The member that is picked, of a `select` group.
    selected: String,
    /// The member of a `url-test` group, and when it was found.
    fast: Option<Arc<Station>>,
    fast_since: Option<Instant>,
    /// Where a `round-robin` group goes on.
    turn: usize,
    /// Which member each client has.
    sticky: Option<Lru<u64, (usize, Instant)>>,
    /// The connections that failed one after the other, and when that began.
    failed: usize,
    failed_since: Option<Instant>,
    is_testing: bool,
    members: Option<Members>,
}

/// A proxy or a group at work.
pub struct Station {
    /// What it is.
    pub outbound: Arc<Outbound>,
    health: Mutex<Health>,
    memory: Mutex<Memory>,
}

impl fmt::Debug for Station {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl Member for Arc<Station> {
    fn outbound(&self) -> &Outbound {
        &self.outbound
    }
}

impl Station {
    /// Puts an outbound to work.
    pub fn new(outbound: Arc<Outbound>) -> Arc<Self> {
        let selected = match &*outbound {
            Outbound::Group(group) => group.default_selected.clone(),
            Outbound::Proxy(_) => String::new(),
        };
        Arc::new(Self {
            outbound,
            health: Mutex::default(),
            memory: Mutex::new(Memory {
                selected,
                ..Memory::default()
            }),
        })
    }

    /// Its name.
    pub fn name(&self) -> &str {
        self.outbound.name()
    }

    /// The kind of proxy it is, if it is no group.
    pub fn kind(&self) -> Option<ProxyKind> {
        match &*self.outbound {
            Outbound::Proxy(proxy) => Some(proxy.kind),
            Outbound::Group(_) => None,
        }
    }

    /// Which kinds of address it may use for its targets.
    pub(crate) fn ip_version(&self) -> IpVersion {
        match &*self.outbound {
            Outbound::Proxy(proxy) => {
                let common = proxy.options.common();
                common.map_or(IpVersion::Dual, |(_, common)| common.ip_version)
            }
            Outbound::Group(_) => IpVersion::Dual,
        }
    }

    fn group(&self) -> Option<&Group> {
        match &*self.outbound {
            Outbound::Group(group) => Some(group),
            Outbound::Proxy(_) => None,
        }
    }

    /// Whether it works, as far as tests with a page say, or any if there were none with this one.
    fn is_alive_for(&self, url: &str) -> bool {
        let health = lock(&self.health);
        health.pages.get(url).unwrap_or(&health.all).is_alive
    }

    /// How long the last test with a page took.
    fn delay_for(&self, url: &str) -> u16 {
        let health = lock(&self.health);
        match health.pages.get(url) {
            Some(State {
                is_alive: true,
                delay: delay @ 1..,
            }) => *delay,
            _ => NEVER,
        }
    }

    /// Tests whether a page can be reached through it, and how long that takes in milliseconds.
    ///
    /// # Errors
    /// Returns why there is no answer.
    pub async fn test(
        self: &Arc<Self>,
        tunnel: &Arc<Tunnel>,
        url: &str,
        expected: &Ranges<u16>,
        patience: Duration,
    ) -> Result<u16, String> {
        let measured = async {
            // Without this, one that may take no time at all would still go out.
            tokio::time::sleep(Duration::ZERO).await;
            self.measure(tunnel, url, patience).await
        };
        let measured = timeout(patience, measured).await;
        let measured = measured.unwrap_or_else(|_| Err("context deadline exceeded".to_owned()));
        let delay = measured.as_ref().map_or(0, |(delay, _)| *delay);
        let is_expected = measured
            .as_ref()
            .is_ok_and(|(_, status)| expected.holds(status));
        let mut health = lock(&self.health);
        health.all = State {
            is_alive: measured.is_ok(),
            delay,
        };
        let page = State {
            is_alive: is_expected,
            delay: if is_expected { delay } else { 0 },
        };
        health.pages.insert(url.to_owned(), page);
        drop(health);
        measured.map(|(delay, _)| delay)
    }

    /// Asks for a page. Gives how long it took and the status.
    async fn measure(
        self: &Arc<Self>,
        tunnel: &Arc<Tunnel>,
        url: &str,
        patience: Duration,
    ) -> Result<(u16, u16), String> {
        let shown = |why: std::io::Error| why.to_string();
        let page = Url::parse(url).map_err(|_| url::NO_URL)?;
        let is_plain = match &*page.scheme {
            "http" => true,
            "https" => false,
            _ => return Err(format!("{} scheme not Support", url::shown(url))),
        };
        let port = match page.port() {
            "" if is_plain => 80,
            "" => 443,
            port => port.parse().map_err(|_| "invalid port".to_owned())?,
        };
        let session = Session::inner(page.name(), port);
        let mut start = Instant::now();
        // A test may take longer than a connection.
        let end = (start + patience).into();
        let opened = tunnel.connect_until(self, &session, end).await;
        let (stream, _) = opened.map_err(|why| why.why)?;
        let mut link = if is_plain {
            Link::new(stream, false).await.map_err(shown)?
        } else {
            let client = Client::new(Trust::default(), &[])?;
            let stream = client.connect(page.name(), stream).await.map_err(shown)?;
            Link::new(Box::new(stream), false).await.map_err(shown)?
        };
        let mut fields = vec![("User-Agent".to_owned(), b"Go-http-client/1.1".to_vec())];
        if let Some((name, password)) = &page.user {
            let login = format!("{name}:{}", password.as_deref().unwrap_or_default());
            let login = format!("Basic {}", base64::encode(login.as_bytes()));
            fields.push(("Authorization".to_owned(), login.into_bytes()));
        }
        let request = Request {
            method: "HEAD",
            url: &page,
            fields,
        };
        let (mut answer, stays) = link.ask(&request, 0).await.map_err(shown)?;
        if tunnel.config().profile.unified_delay && stays {
            // The way there is open now. What counts is how long the server itself takes.
            let second = Instant::now();
            if let Ok((again, _)) = link.ask(&request, 0).await {
                (answer, start) = (again, second);
            }
        }
        // None at all would mean that it does not work.
        let delay = u16::try_from(start.elapsed().as_millis())
            .unwrap_or(NEVER)
            .max(1);
        Ok((delay, answer.status))
    }
}

/// All proxies and groups of a profile, at work.
#[derive(Debug)]
pub struct Stations {
    by_name: HashMap<String, Arc<Station>>,
    /// One for each group that names proxies. They are apart, as a provider may have the name of `GLOBAL`.
    groups: HashMap<String, Arc<Provider>>,
    /// The providers of the profile.
    providers: HashMap<String, Arc<Provider>>,
}

impl Stations {
    pub(crate) fn new(config: &Config) -> Self {
        let outbounds = &config.outbounds;
        let by_name: HashMap<_, _> = (outbounds.by_name.iter())
            .map(|(name, outbound)| (name.clone(), Station::new(Arc::clone(outbound))))
            .collect();
        let providers = (outbounds.providers.iter())
            .map(|(name, provider)| (name.clone(), Arc::new(Provider::of_profile(provider))))
            .collect();
        let mut groups = HashMap::new();
        for station in by_name.values() {
            if let Some(group) = station.group().filter(|group| !group.proxies.is_empty()) {
                let named = group
                    .proxies
                    .iter()
                    .filter_map(|name| by_name.get(name).cloned());
                let provider = Provider::of_group(group, named.collect());
                groups.insert(group.name.clone(), Arc::new(provider));
            }
        }
        Self {
            by_name,
            groups,
            providers,
        }
    }

    /// Finds one by its name.
    pub fn get(&self, name: &str) -> Option<&Arc<Station>> {
        self.by_name.get(name)
    }

    /// Begins to test the members of groups.
    pub(crate) fn keep_testing(&self, tunnel: &Arc<Tunnel>) {
        for provider in self.groups.values().chain(self.providers.values()) {
            provider.keep_testing(tunnel);
        }
    }

    /// The providers of a group: that of the proxies it names first.
    fn providers_of(&self, group: &Group) -> impl Iterator<Item = &Arc<Provider>> {
        let others = group.providers.iter();
        let others = others.filter_map(|name| self.providers.get(name));
        self.groups.get(&group.name).into_iter().chain(others)
    }

    /// Whether a group lacks the member it is about, as the file of a provider was not read: it has nothing but what
    /// stands in for no member at all, or not the one that the profile picks. Another one would go out by a way that
    /// nobody asked for then.
    fn waits(&self, station: &Station) -> bool {
        let Some(group) = station.group() else {
            return false;
        };
        let pick = &group.default_selected;
        let has_it = self.picked(station).is_some_and(|members| {
            pick.is_empty() || members.iter().any(|member| member.name() == pick)
        });
        !has_it && (self.providers_of(group)).any(|provider| !provider.was_read())
    }

    /// Whether a group would choose between members that are not all there, as nothing of the file of a provider is known.
    fn lacks_some(&self, station: &Station) -> bool {
        let group = station.group().filter(|group| is_tested(group));
        group.is_some_and(|group| {
            self.providers_of(group)
                .any(|provider| provider.lacks_all())
        })
    }

    /// The members of a group. There is always one, unless even the one that stands in is missing.
    fn members(&self, station: &Station) -> Members {
        self.picked(station).unwrap_or_else(|| {
            let name = station.group().map(|group| &group.empty_fallback);
            let stands_in = name.and_then(|name| self.by_name.get(name));
            stands_in.cloned().into_iter().collect()
        })
    }

    /// The same, or none if another has to stand in.
    fn picked(&self, station: &Station) -> Option<Members> {
        let group = station.group()?;
        if let Some(members) = &lock(&station.memory).members {
            return Some(Arc::clone(members));
        }
        let mut provided: VecDeque<_> = self
            .providers_of(group)
            .map(|provider| provider.stations())
            .collect();
        let named = if group.proxies.is_empty() {
            None
        } else {
            provided.pop_front()
        };
        let named = named.map_or_else(Vec::new, |all| all.to_vec());
        let members = group.pick(named, provided.into_iter().map(|all| all.to_vec()));
        if members.is_empty() {
            return None;
        }
        let members: Arc<[_]> = members.into();
        lock(&station.memory).members = Some(Arc::clone(&members));
        Some(members)
    }

    /// The member that a group uses now. `is_used` says that a connection is about to go through it. There is none while
    /// the group waits for its members.
    fn now(
        &self,
        station: &Arc<Station>,
        connection: Option<&Connection>,
        is_used: bool,
    ) -> Option<Arc<Station>> {
        let group = station.group()?;
        if is_used {
            self.providers_of(group)
                .for_each(|provider| provider.touch());
        }
        let members = self.members(station);
        if self.waits(station) {
            return None;
        }
        let first = members.first()?;
        let url = &*group.url;
        let mut memory = lock(&station.memory);
        let memory = &mut *memory;
        let chosen = match group.kind {
            GroupKind::Select => members.iter().find(|one| one.name() == memory.selected),
            GroupKind::UrlTest => return Some(fast(memory, group, &members, first)),
            GroupKind::Fallback => members.iter().find(|one| one.is_alive_for(url)),
            GroupKind::LoadBalance => spread(memory, group, &members, connection, is_used),
        };
        Some(Arc::clone(chosen.unwrap_or(first)))
    }

    /// The stations of a way out, with the last first. It ends at a proxy that is missing here if a group would go around
    /// one.
    pub(crate) fn chain(
        &self,
        station: &Arc<Station>,
        connection: Option<&Connection>,
        is_used: bool,
    ) -> Vec<Arc<Station>> {
        let chain = self.chosen(station, connection, is_used);
        let held = (1..chain.len()).find_map(|at| {
            let mut way = self.held(&chain[at], &chain[at - 1], &chain[0])?;
            way.extend_from_slice(&chain[at..]);
            Some(way)
        });
        held.unwrap_or(chain)
    }

    /// The same, as the groups choose by themselves.
    fn chosen(
        &self,
        station: &Arc<Station>,
        connection: Option<&Connection>,
        is_used: bool,
    ) -> Vec<Arc<Station>> {
        let mut chain = vec![Arc::clone(station)];
        while let Some(next) = self.now(&chain[chain.len() - 1], connection, is_used) {
            chain.push(next);
        }
        chain.reverse();
        chain
    }

    /// Finds what keeps a group from using a member, by which a connection comes to `last`: if that leads around the proxies,
    /// and another member may come to one that is missing here, it is the way to where that ends. Tests of it fail for what
    /// this core lacks, so that they do not tell whether the group would leave it. Who picks a member is not kept from it.
    fn held(
        &self,
        station: &Station,
        member: &Station,
        last: &Station,
    ) -> Option<Vec<Arc<Station>>> {
        let goes_around = last
            .kind()
            .is_some_and(|kind| outbound::is_direct(kind) || kind == ProxyKind::Pass);
        if !goes_around || !station.group().is_some_and(is_tested) {
            return None;
        }
        if self.lacks_some(station) {
            return Some(Vec::new());
        }
        let (members, mut seen) = (self.members(station), HashSet::new());
        let mut others = members.iter().filter(|one| !std::ptr::eq(&***one, member));
        others.find_map(|one| self.way_to_missing(one, &mut seen))
    }

    /// The way to a proxy that is missing here, with the last first, if a station may come to one: this core cannot speak to
    /// it, or it is in a file that was not read. In that case the way ends at the group. Groups that were `seen` have none.
    fn way_to_missing(
        &self,
        station: &Arc<Station>,
        seen: &mut HashSet<*const Station>,
    ) -> Option<Vec<Arc<Station>>> {
        let mut way = match &*station.outbound {
            Outbound::Proxy(proxy) if outbound::is_spoken(proxy) => return None,
            Outbound::Proxy(_) => Vec::new(),
            Outbound::Group(_) if !seen.insert(Arc::as_ptr(station)) => return None,
            Outbound::Group(_) if self.waits(station) || self.lacks_some(station) => Vec::new(),
            Outbound::Group(group) if is_tested(group) => (self.members(station).iter())
                .find_map(|member| self.way_to_missing(member, seen))?,
            Outbound::Group(_) => self.way_to_missing(&self.now(station, None, false)?, seen)?,
        };
        way.push(Arc::clone(station));
        Some(way)
    }

    /// Whether packets can go out this way. A group may forbid it, and else its member in use decides.
    pub(crate) fn takes_udp(&self, station: &Arc<Station>) -> bool {
        match &*station.outbound {
            Outbound::Proxy(proxy) => outbound::takes_udp(proxy),
            Outbound::Group(group) if group.disable_udp => false,
            Outbound::Group(group) if group.kind == GroupKind::LoadBalance => true,
            Outbound::Group(_) => self
                .now(station, None, false)
                // Without a member they end there, as any other rule could lead around it. So they do where they are held.
                .is_none_or(|member| {
                    let last = &self.chosen(&member, None, false)[0];
                    self.takes_udp(&member) || self.held(station, &member, last).is_some()
                }),
        }
    }

    /// Notes that a connection through a group came about. One that goes out directly, or ends here, tells nothing of a proxy.
    pub(crate) fn note_success(chain: &[Arc<Station>]) {
        let kind = chain.first().and_then(|last| last.kind());
        if !kind.is_some_and(|kind| outbound::is_way(kind) && !outbound::is_direct(kind)) {
            return;
        }
        for station in chain
            .iter()
            .filter(|one| one.group().is_some_and(is_tested))
        {
            let mut memory = lock(&station.memory);
            if !memory.is_testing {
                memory.failed = 0;
            }
        }
    }

    /// Notes that a connection failed. If that happens again and again, the members of the groups on its way are tested.
    pub(crate) fn note_failure(
        tunnel: &Arc<Tunnel>,
        chain: &[Arc<Station>],
        network: Network,
        why: &Failure,
    ) {
        use ProxyKind as K;
        for pair in chain.windows(2) {
            let [member, station] = pair else { continue };
            // As with the reference, only `url-test` minds if there is no way for packets.
            let counts = |group: &&Group| {
                group.kind == GroupKind::UrlTest || is_tested(group) && network != Network::Udp
            };
            let Some(group) = station.group().filter(counts) else {
                continue;
            };
            // These have nothing to test.
            let is_plain = |kind| {
                matches!(
                    kind,
                    K::Direct | K::Compatible | K::Reject | K::Pass | K::RejectDrop
                )
            };
            if member.kind().is_some_and(is_plain) || why.is_unsupported {
                continue;
            }
            let mut memory = lock(&station.memory);
            let is_enough = if why.why.contains("connection refused") {
                true
            } else {
                memory.failed += 1;
                if memory.failed == 1 {
                    memory.failed_since = Some(Instant::now());
                    false
                } else if memory
                    .failed_since
                    .is_some_and(|since| since.elapsed() > patience(group.timeout))
                {
                    memory.failed = 0;
                    false
                } else {
                    // A number below zero is reached at once.
                    memory.failed >= usize::try_from(group.max_failed_times).unwrap_or(0)
                }
            };
            if !is_enough || memory.is_testing {
                continue;
            }
            memory.is_testing = true;
            memory.fast_since = None;
            drop(memory);
            let name = station.name();
            tunnel
                .log
                .warn(|| format!("because {name} failed multiple times, activate health check"));
            let (tunnel_then, station) = (Arc::clone(tunnel), Arc::clone(station));
            tunnel.spawn(async move {
                tunnel_then
                    .stations
                    .test_group(&tunnel_then, &station)
                    .await
            });
        }
    }

    /// Tests all members of a group.
    async fn test_group(&self, tunnel: &Arc<Tunnel>, station: &Station) {
        if let Some(group) = station.group() {
            let checks = self
                .providers_of(group)
                .map(|provider| provider.check(tunnel));
            join_all(checks).await;
        }
        let mut memory = lock(&station.memory);
        memory.is_testing = false;
        memory.failed = 0;
        memory.fast_since = None;
    }
}

/// Whether failures of a group count. A user that picks a member stays with it.
fn is_tested(group: &Group) -> bool {
    group.kind != GroupKind::Select
}

/// Reads a number of milliseconds.
pub fn patience(milliseconds: isize) -> Duration {
    Duration::from_millis(
        u64::try_from(milliseconds)
            .ok()
            .filter(|time| *time > 0)
            .unwrap_or(5000),
    )
}

/// Waits for all of them, at the same time.
pub async fn join_all<F: Future>(all: impl IntoIterator<Item = F>) -> Vec<F::Output> {
    let mut waiting: Vec<_> = all.into_iter().map(|one| (Box::pin(one), None)).collect();
    std::future::poll_fn(|cx| {
        let mut is_done = true;
        for (future, result) in &mut waiting {
            if result.is_none() {
                match future.as_mut().poll(cx) {
                    std::task::Poll::Ready(value) => *result = Some(value),
                    std::task::Poll::Pending => is_done = false,
                }
            }
        }
        if is_done {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
    waiting
        .into_iter()
        .filter_map(|(_, result)| result)
        .collect()
}

/// Finds the fastest member, and stays with the last one unless another is faster by the tolerance.
fn fast(
    memory: &mut Memory,
    group: &Group,
    members: &[Arc<Station>],
    first: &Arc<Station>,
) -> Arc<Station> {
    let url = &*group.url;
    if let (Some(fast), Some(since)) = (&memory.fast, memory.fast_since)
        && since.elapsed() < FAST_LASTS
    {
        return Arc::clone(fast);
    }
    let mut best = first;
    for one in &members[1..] {
        if one.is_alive_for(url) && one.delay_for(url) < best.delay_for(url) {
            best = one;
        }
    }
    let stays = memory.fast.as_ref().filter(|last| {
        members[1..].iter().any(|one| one.name() == last.name())
            && last.is_alive_for(url)
            && last.delay_for(url) <= best.delay_for(url).wrapping_add(group.tolerance)
    });
    let chosen = Arc::clone(stays.unwrap_or(best));
    memory.fast = Some(Arc::clone(&chosen));
    memory.fast_since = Some(Instant::now());
    chosen
}

/// Hashes with a key of this process.
fn hash(text: &str) -> u64 {
    static KEY: LazyLock<RandomState> = LazyLock::new(RandomState::new);
    KEY.hash_one(text)
}

/// Finds a member for a hash, so that most hashes keep theirs when a member comes or goes.
///
/// This is the jump consistent hash of Lamping and Veach.
fn jump(mut key: u64, members: usize) -> usize {
    let (mut last, mut next) = (0_i64, 0_i64);
    while next < members as i64 {
        last = next;
        key = key.wrapping_mul(2_862_933_555_777_941_757).wrapping_add(1);
        next = ((last + 1) as f64 * ((1_i64 << 31) as f64 / ((key >> 33) + 1) as f64)) as i64;
    }
    last as usize
}

/// The part of a host that belongs to one owner: `example.com` of `www.example.com`, and `example.co.uk` of
/// `www.example.co.uk`. This goes by the length of the labels and not by a list.
fn site(host: &str) -> Option<&str> {
    let host = host.trim_end_matches('.');
    let mut dots = host.rmatch_indices('.').map(|(at, _)| at);
    let first = dots.next()?;
    let (top, second) = (&host[first + 1..], dots.next());
    let label = &host[second.map_or(0, |at| at + 1)..first];
    if top.len() == 2 && label.len() <= 3 {
        // The label before the top one is part of what a country gives out.
        second?;
        return Some(dots.next().map_or(host, |at| &host[at + 1..]));
    }
    Some(second.map_or(host, |at| &host[at + 1..]))
}

/// What a connection is about: the site, or the address.
fn subject(connection: &Connection) -> String {
    let host = &*connection.host;
    if !host.is_empty() {
        if host.parse::<IpAddr>().is_ok() {
            return host.to_owned();
        }
        if let Some(site) = site(host) {
            return site.to_owned();
        }
    }
    connection
        .dst_ip
        .map_or_else(String::new, |ip| ip.to_string())
}

/// Finds a member of a `load-balance` group.
fn spread<'a>(
    memory: &mut Memory,
    group: &Group,
    members: &'a [Arc<Station>],
    connection: Option<&Connection>,
    is_used: bool,
) -> Option<&'a Arc<Station>> {
    let is_alive = |one: &Arc<Station>| one.is_alive_for(&group.url);
    let user = connection
        .map(|one| &*one.in_user)
        .filter(|user| group.by_user && !user.is_empty());
    match group.strategy {
        Strategy::RoundRobin => {
            let places =
                (0..members.len()).map(|step| (step, (memory.turn + step) % members.len()));
            let found = places.clone().find(|(_, at)| is_alive(&members[*at]));
            if is_used {
                let steps = found.map_or(members.len(), |(step, _)| step + 1);
                memory.turn = (memory.turn + steps) % members.len();
            }
            found.map(|(_, at)| &members[at])
        }
        Strategy::ConsistentHashing => {
            let key = match user {
                Some(user) => user.to_owned(),
                None => connection.map_or_else(String::new, subject),
            };
            let key = hash(&key);
            let tried =
                (0..HASH_TRIES).map(|more| &members[jump(key.wrapping_add(more), members.len())]);
            let mut all = tried.chain(members);
            all.find(|one| is_alive(one))
        }
        Strategy::StickySessions => {
            let key = match (user, connection) {
                (Some(user), _) => user.to_owned(),
                (None, None) => String::new(),
                (None, Some(connection)) => {
                    let from = connection
                        .src_ip
                        .map_or_else(String::new, |ip| ip.to_string());
                    from + &subject(connection)
                }
            };
            let key = hash(&key);
            let known = memory.sticky.get_or_insert_with(|| Lru::new(STICKY_ROOM));
            let held = known
                .get(&key)
                .copied()
                .filter(|(at, since)| *at < members.len() && since.elapsed() < STICKY_LASTS);
            let mut at = held.map_or_else(|| fastrand(members.len()), |(at, _)| at);
            for _ in 1..HASH_TRIES {
                if is_alive(&members[at]) {
                    if held.is_none_or(|(held, _)| held != at) {
                        known.put(key, (at, Instant::now()));
                    }
                    return Some(&members[at]);
                }
                at = fastrand(members.len());
            }
            known.put(key, (0, Instant::now()));
            None
        }
    }
}

impl Session {
    /// A connection that the core opens for itself.
    pub(crate) fn inner(host: &str, port: u16) -> Self {
        let mut session = Self::default();
        session.connection.dst_port = port;
        session.connection.inbound = Inbound::Inner;
        match crate::net::address(host) {
            Ok(address) => session.connection.dst_ip = Some(address.ip.to_canonical()),
            Err(_) => host.clone_into(&mut session.connection.host),
        }
        session
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use std::time::Instant;

    use super::{Memory, NEVER, State, Station, Stations, fast, jump, site, spread};
    use crate::config::raw::Profile;
    use crate::config::{Config, Group, Outbound, Strategy, Surroundings};
    use crate::outbound::Failure;
    use crate::rules::{Connection, Network};
    use crate::tunnel::Hub;

    const PAGE: &str = "http://page.example/";

    fn members() -> Vec<Arc<Station>> {
        let list = ["a", "b", "c"]
            .map(|name| format!("{{name: {name}, type: direct}}"))
            .join(", ");
        let profile = Profile::read(format!("proxies: [{list}]").as_bytes()).unwrap();
        let config = Config::new(profile, &Surroundings::default()).unwrap();
        let by_name = &config.outbounds.by_name;
        ["a", "b", "c"]
            .map(|name| Station::new(Arc::clone(&by_name[name])))
            .into()
    }

    /// Notes a test of a member. 0 for one that failed.
    fn note(station: &Station, delay: u16) {
        let mut health = super::lock(&station.health);
        let page = State {
            is_alive: delay > 0,
            delay,
        };
        health.pages.insert(PAGE.to_owned(), page);
    }

    fn group(change: impl FnOnce(&mut Group)) -> Group {
        let mut group = Group::default();
        PAGE.clone_into(&mut group.url);
        change(&mut group);
        group
    }

    #[test]
    fn the_fastest_stays_unless_another_is_much_faster() {
        let (members, group) = (members(), group(|group| group.tolerance = 50));
        let mut memory = Memory::default();
        let mut now = || {
            // It does not look again at once.
            memory.fast_since = None;
            fast(&mut memory, &group, &members, &members[0])
                .name()
                .to_owned()
        };
        assert_eq!(now(), "a");
        assert_eq!(members[1].delay_for(PAGE), NEVER);
        for (delays, wanted) in [
            ([300, 200, 100], "c"),
            ([300, 60, 100], "c"),
            ([300, 40, 100], "b"),
            ([10, 60, 0], "b"),
            ([5, 0, 0], "a"),
            ([0, 0, 0], "a"),
        ] {
            members
                .iter()
                .zip(delays)
                .for_each(|(one, delay)| note(one, delay));
            assert_eq!(now(), wanted, "{delays:?}");
        }
    }

    #[test]
    fn a_site_keeps_its_member() {
        let members = members();
        for strategy in [Strategy::ConsistentHashing, Strategy::StickySessions] {
            let group = group(|group| group.strategy = strategy);
            let mut memory = Memory::default();
            let mut member = |host: &str| {
                let connection = Connection {
                    host: host.to_owned(),
                    ..Connection::default()
                };
                let found = spread(&mut memory, &group, &members, Some(&connection), true);
                found.unwrap().name().to_owned()
            };
            let mut seen = BTreeSet::new();
            for number in 0..40 {
                let one = member(&format!("www.site{number}.example"));
                // All names of one owner count as one site.
                assert_eq!(
                    member(&format!("a.b.site{number}.example")),
                    one,
                    "{strategy:?}"
                );
                seen.insert(one);
            }
            assert_eq!(seen.len(), 3, "{strategy:?}");
        }
    }

    #[test]
    fn a_member_that_does_not_work_is_left_out() {
        let members = members();
        note(&members[1], 0);
        for strategy in [
            Strategy::ConsistentHashing,
            Strategy::StickySessions,
            Strategy::RoundRobin,
        ] {
            let group = group(|group| group.strategy = strategy);
            let mut memory = Memory::default();
            for number in 0..60 {
                let connection = Connection {
                    host: format!("site{number}.example"),
                    ..Connection::default()
                };
                let found = spread(&mut memory, &group, &members, Some(&connection), true);
                // A client of `sticky-sessions` may find none in a few tries. It gets the first then.
                assert_ne!(found.map_or("a", |one| one.name()), "b", "{strategy:?}");
            }
        }
        assert!(matches!(&*members[0].outbound, Outbound::Proxy(_)));
    }

    #[test]
    fn who_asks_may_decide_too() {
        let members = members();
        let member = |memory: &mut Memory, group: &Group, from: u8, user: &str, host: &str| {
            let connection = Connection {
                src_ip: Some([192, 0, 2, from].into()),
                in_user: user.to_owned(),
                host: host.to_owned(),
                ..Connection::default()
            };
            let found = spread(memory, group, &members, Some(&connection), true);
            found.unwrap().name().to_owned()
        };
        // Each client has its own member for a site.
        let own = group(|group| group.strategy = Strategy::StickySessions);
        let mut memory = Memory::default();
        let mut all = || -> Vec<_> {
            (0..40)
                .map(|from| member(&mut memory, &own, from, "", "a.example"))
                .collect()
        };
        let first = all();
        assert_eq!(all(), first);
        assert_eq!(first.iter().collect::<BTreeSet<_>>().len(), 3);
        // Or each user has one for all sites.
        for strategy in [Strategy::ConsistentHashing, Strategy::StickySessions] {
            let by_user = group(|group| {
                group.strategy = strategy;
                group.by_user = true;
            });
            let mut memory = Memory::default();
            let mut of = |user: &str| -> BTreeSet<_> {
                (0..40)
                    .map(|at| {
                        member(
                            &mut memory,
                            &by_user,
                            at,
                            user,
                            &format!("site{at}.example"),
                        )
                    })
                    .collect()
            };
            assert_eq!(of("me").len(), 1, "{strategy:?}");
            assert_eq!(of("").len(), 3, "{strategy:?}");
        }
    }

    #[tokio::test]
    async fn only_failures_that_tell_something_count() {
        let text = "proxies: [{name: a, type: direct}, {name: h, type: http, server: a, port: 1}]
proxy-groups:
- {name: of, type: select, proxies: [a]}
- {name: picked, type: select, proxies: [of, a]}
- {name: fast, type: url-test, url: ' ', proxies: [of, a, h], max-failed-times: 3}
- {name: brief, type: fallback, url: ' ', proxies: [of], max-failed-times: 2, timeout: 50}
- {name: hasty, type: fallback, url: ' ', proxies: [of], max-failed-times: -1}";
        let config = Config::new(
            Profile::read(text.as_bytes()).unwrap(),
            &Surroundings::default(),
        );
        let tunnel = Hub::new(config.unwrap()).unwrap().now();
        let find = |name: &str| Arc::clone(tunnel.stations.get(name).unwrap());
        // Whether the group looks for a member anew after so many failures.
        let looks_again = async |member: &str, group: &str, why: &Failure, times: usize| {
            let (member, group) = (find(member), find(group));
            {
                let mut memory = super::lock(&group.memory);
                (memory.failed, memory.fast_since) = (0, Some(Instant::now()));
            }
            for _ in 0..times {
                let chain = [Arc::clone(&member), Arc::clone(&group)];
                Stations::note_failure(&tunnel, &chain, Network::Tcp, why);
            }
            // The test ends at once, as there is no page.
            while super::lock(&group.memory).is_testing {
                tokio::task::yield_now().await;
            }
            super::lock(&group.memory).fast_since.is_none()
        };
        let (any, refused) = (
            Failure::from("timeout"),
            Failure::from("connection refused"),
        );
        assert!(!looks_again("of", "fast", &any, 2).await);
        assert!(looks_again("of", "fast", &any, 3).await);
        assert!(looks_again("of", "fast", &refused, 1).await);
        // The target is to blame, or this core. And who picks a member stays with it.
        assert!(!looks_again("a", "fast", &refused, 3).await);
        let unsupported = Failure {
            is_unsupported: true,
            ..Failure::from("timeout")
        };
        assert!(!looks_again("h", "fast", &unsupported, 3).await);
        assert!(!looks_again("of", "picked", &refused, 3).await);

        // What comes about through a proxy shows that it works. Directly it tells nothing.
        let fast = find("fast");
        let count_after = |member: &str| {
            super::lock(&fast.memory).failed = 2;
            Stations::note_success(&[find(member), Arc::clone(&fast)]);
            super::lock(&fast.memory).failed
        };
        assert_eq!(count_after("h"), 0);
        for member in ["a", "REJECT"] {
            assert_eq!(count_after(member), 2, "{member}");
        }
        // Failures that are too far apart do not add up.
        let brief = find("brief");
        let fail = |name: &str, network| {
            Stations::note_failure(&tunnel, &[find("of"), find(name)], network, &any);
        };
        let fails = || fail("brief", Network::Tcp);
        fails();
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        fails();
        fails();
        {
            let memory = super::lock(&brief.memory);
            assert_eq!((memory.failed, memory.is_testing), (1, false));
        }
        // That there is no way for packets counts for `url-test` only.
        fail("brief", Network::Udp);
        assert_eq!(super::lock(&brief.memory).failed, 1);
        super::lock(&fast.memory).failed = 0;
        fail("fast", Network::Udp);
        assert_eq!(super::lock(&fast.memory).failed, 1);
        // A limit below zero is reached with the second failure.
        assert!(!looks_again("of", "hasty", &any, 1).await);
        assert!(looks_again("of", "hasty", &any, 2).await);
    }

    #[test]
    fn a_site_is_what_one_owner_has() {
        for (host, wanted) in [
            ("www.example.com", Some("example.com")),
            ("example.com", Some("example.com")),
            ("a.b.example.co.uk", Some("example.co.uk")),
            ("example.co.uk", Some("example.co.uk")),
            ("co.uk", None),
            ("www.example.de", Some("example.de")),
            ("localhost", None),
        ] {
            assert_eq!(site(host), wanted, "{host}");
        }
    }

    #[test]
    fn most_keys_stay_when_a_member_comes() {
        let keys = (0..1000_u64).map(|key| key.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let moved = keys
            .clone()
            .filter(|key| jump(*key, 10) != jump(*key, 11))
            .count();
        assert!((50..150).contains(&moved), "{moved}");
        assert!(keys.clone().all(|key| jump(key, 1) == 0));
        for member in 0..10 {
            let count = keys.clone().filter(|key| jump(*key, 10) == member).count();
            assert!((50..150).contains(&count), "{member}: {count}");
        }
    }
}
