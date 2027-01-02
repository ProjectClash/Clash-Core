//! Proxies and groups at work: which member a group uses, and which of them work.
//!
//! This core cannot speak to every proxy yet, and does not read the files of providers. One rule keeps that from leading
//! a connection another way: **a group only uses a member that it would use whatever is in such a file, and whether or not
//! such a proxy works**. If that cannot be told, the group refuses. `Stations::choose` is the one place for it:
//!
//! - `select` needs to know the member that is picked, or the first one if none is;
//! - `fallback` needs to know all members up to the first that works;
//! - `url-test` and `load-balance` need to know all members, as each of them counts.
//!
//! What a profile has to stand in for a file, which is `payload` and `empty-fallback`, is no member while the file was not
//! read. A group within a group is known if the member that it uses now is, and a proxy if what its `dialer-proxy` leads to is.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};

use crate::config::{
    Config, Group, GroupKind, IpVersion, Member, Outbound, Outbounds, ProxyKind, Strategy,
};
use crate::failure::{Cause, Doubt, Failure};
use crate::lru::Lru;
use crate::outbound::{self, Until};
use crate::providers::Provider;
use crate::rules::{Connection, Inbound, Network, Ranges};
use crate::sites::site;
use crate::tls::{Client, Trust};
use crate::tunnel::{Session, Tunnel, fastrand};
use crate::url::{self, Url};
use crate::web::{Link, Request, login_field};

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
    /// What this core cannot use yet, if the test came to that. Then it says nothing. Not held, as it may be the station itself.
    lacks: Option<Weak<Station>>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            is_alive: true,
            delay: 0,
            lacks: None,
        }
    }
}

/// What is known about whether a proxy works.
#[derive(Default)]
struct Health {
    /// What this core could not do for it, if that came out only with a connection.
    undone: String,
    /// By all tests.
    all: State,
    /// By those with each page.
    pages: BTreeMap<String, State>,
}

/// The members of a group.
struct Members {
    /// Those that are known, in order. There is one at least, unless there is a gap.
    known: Vec<Arc<Station>>,
    /// The place from which on others may stand that are in a file that was not read.
    gap: Option<usize>,
}

/// What a group does with a connection.
enum Choice {
    Member(Arc<Station>),
    /// It cannot tell, as this core cannot use this one yet: a proxy, or a group with the file of a provider.
    Lacks(Arc<Station>),
}

/// What the stations below another one lack now, if they do.
type Lacked = HashMap<*const Station, Option<Arc<Station>>>;

/// The way that a connection takes.
pub(crate) struct Chain {
    /// The stations, with the last first.
    pub stations: Vec<Arc<Station>>,
    /// Why nothing may go this way.
    pub refusal: Option<Failure>,
}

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
}

/// A proxy or a group at work.
pub struct Station {
    /// What it is.
    pub outbound: Arc<Outbound>,
    health: Mutex<Health>,
    memory: Mutex<Memory>,
    /// What does not change while the profile is at work: its members, and whether it may lead to what this core cannot use.
    members: OnceLock<Members>,
    may_lack: OnceLock<()>,
    /// Why this core cannot speak to it, if it cannot.
    unspoken: OnceLock<String>,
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
            members: OnceLock::new(),
            may_lack: OnceLock::new(),
            unspoken: OnceLock::new(),
        })
    }

    /// Its name.
    pub fn name(&self) -> &str {
        self.outbound.name()
    }

    /// Why this core cannot speak to it, if it cannot.
    pub(crate) fn unspoken(&self) -> Option<&str> {
        self.unspoken.get().map(String::as_str)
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
                ..
            }) => *delay,
            _ => NEVER,
        }
    }

    /// What this core cannot use yet, if the last test with a page came to that.
    fn lacks_for(&self, url: &str) -> Option<Arc<Self>> {
        let health = lock(&self.health);
        let last = health.pages.get(url).unwrap_or(&health.all);
        last.lacks.as_ref()?.upgrade()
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
        let doubt = Doubt::default();
        let measured = async {
            // Without this, one that may take no time at all would still go out.
            tokio::time::sleep(Duration::ZERO).await;
            self.measure(tunnel, url, patience, doubt.clone()).await
        };
        let measured = doubt.within(patience, measured).await;
        if let Err(why) = &measured {
            tunnel.stations.note_undone(why, false);
        }
        let delay = measured.as_ref().map_or(0, |(delay, _)| *delay);
        let is_expected = measured
            .as_ref()
            .is_ok_and(|(_, status)| expected.holds(status));
        let lacks = measured.as_ref().err().and_then(Failure::lacks);
        let state = |is_alive| State {
            is_alive,
            delay: if is_alive { delay } else { 0 },
            lacks: lacks.map(Arc::downgrade),
        };
        let mut health = lock(&self.health);
        health.all = state(measured.is_ok());
        health.pages.insert(url.to_owned(), state(is_expected));
        drop(health);
        measured.map(|(delay, _)| delay).map_err(|why| why.why)
    }

    /// Asks for a page. Gives how long it took and the status.
    async fn measure(
        self: &Arc<Self>,
        tunnel: &Arc<Tunnel>,
        url: &str,
        patience: Duration,
        doubt: Doubt,
    ) -> Result<(u16, u16), Failure> {
        let shown = |why: std::io::Error| why.to_string();
        let page = Url::parse(url).map_err(|_| url::NO_URL)?;
        let is_plain = match &*page.scheme {
            "http" => true,
            "https" => false,
            _ => return Err(format!("{} scheme not Support", url::shown(url)).into()),
        };
        let port = match page.port() {
            "" if is_plain => 80,
            "" => 443,
            port => port.parse().map_err(|_| "invalid port")?,
        };
        let session = Session::inner(page.name(), port);
        let mut start = Instant::now();
        // Only the group says how long it may take to get there.
        let end = tokio::time::Instant::now() + patience;
        let until = Until::new(end, doubt);
        let (stream, _) = tunnel.connect_until(self, &session, until).await?;
        let mut link = if is_plain {
            Link::new(stream, false).await.map_err(shown)?
        } else {
            let client = Client::new(Trust::default(), &[])?;
            let stream = client.connect(page.name(), stream).await.map_err(shown)?;
            Link::new(Box::new(stream), false).await.map_err(shown)?
        };
        let mut fields = vec![("User-Agent".to_owned(), b"Go-http-client/1.1".to_vec())];
        if page.user.is_some() {
            fields.push(login_field(
                page.user_name(),
                page.password().unwrap_or_default(),
            ));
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

    /// Takes from it what it holds of others.
    fn give_up(&mut self) -> Vec<Arc<Self>> {
        let mut held = self.members.take().map_or_else(Vec::new, |all| all.known);
        let memory = self.memory.get_mut();
        held.extend(memory.unwrap_or_else(PoisonError::into_inner).fast.take());
        held
    }
}

/// Groups hold groups, however deep. If each let go of the next from within, that would take more stack the deeper they are.
impl Drop for Station {
    fn drop(&mut self) {
        let mut held = self.give_up();
        while let Some(one) = held.pop() {
            // Whoever holds it last takes it apart, also if others let go at the same time.
            if let Some(mut last) = Arc::into_inner(one) {
                held.append(&mut last.give_up());
            }
        }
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
        let all = Self {
            by_name,
            groups,
            providers,
        };
        all.mark(outbounds);
        all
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

    /// The members of a group.
    fn members<'a>(&self, station: &'a Station, group: &Group) -> &'a Members {
        station.members.get_or_init(|| {
            let (mut provided, mut gap) = (Vec::new(), None);
            let (mut named, mut providers) = (Vec::new(), self.providers_of(group).peekable());
            if !group.proxies.is_empty()
                && let Some(own) = providers.next()
            {
                named = own.stations().unwrap_or_default().to_vec();
            }
            for provider in providers {
                if let Some(own) = provider.stations() {
                    provided.push(own.to_vec());
                } else if gap.is_none() {
                    let before = group.pick(named.clone(), provided.iter().cloned());
                    gap = Some(group.sure(&before));
                }
            }
            let mut known = group.pick(named, provided);
            if known.is_empty() && gap.is_none() {
                known.extend(self.by_name.get(&group.empty_fallback).cloned());
            }
            Members { known, gap }
        })
    }

    /// What a station leads to: the members of a group, or what a proxy gets to its server through.
    fn next<'a>(&'a self, station: &'a Station) -> &'a [Arc<Station>] {
        match &*station.outbound {
            Outbound::Group(group) => &self.members(station, group).known,
            Outbound::Proxy(proxy) => {
                let dialer = proxy.dialer().and_then(|name| self.get(name));
                dialer.map_or(&[], std::slice::from_ref)
            }
        }
    }

    /// Finds all that may lead to what this core cannot use, once and for all.
    fn mark(&self, outbounds: &Outbounds) {
        let lacks = |one: &&Arc<Station>| match &*one.outbound {
            Outbound::Proxy(proxy) => match outbound::unspoken(proxy, outbounds) {
                Some(why) => {
                    let _ = one.unspoken.set(why);
                    true
                }
                None => false,
            },
            Outbound::Group(group) => self.members(one, group).gap.is_some(),
        };
        self.mark_above(self.all().filter(lacks).collect());
    }

    /// All proxies and groups, with those of providers.
    fn all(&self) -> impl Iterator<Item = &Arc<Station>> {
        let provided = self.providers.values();
        let provided = provided.flat_map(|one| one.stations().unwrap_or_default());
        self.by_name.values().chain(provided)
    }

    /// Marks some that lack something, and all that may lead to them.
    fn mark_above<'a>(&'a self, mut lacking: Vec<&'a Arc<Station>>) {
        if lacking.is_empty() {
            return;
        }
        let mut above: HashMap<_, Vec<_>> = HashMap::new();
        for one in self.all() {
            for next in self.next(one) {
                above.entry(Arc::as_ptr(next)).or_default().push(one);
            }
        }
        while let Some(one) = lacking.pop() {
            let _ = one.may_lack.set(());
            lacking.extend(above.remove(&Arc::as_ptr(one)).into_iter().flatten());
        }
    }

    /// Notes that this core cannot do what a proxy needs, if that is what failed and came out only with a connection. What its
    /// groups see of that are the tests that come to it. What `is_own` is said in its own words, without those of whom it was for.
    pub(crate) fn note_undone(&self, failed: &Failure, is_own: bool) {
        let Some(station) = failed.lacks() else {
            return;
        };
        if station.unspoken().is_some() || station.group().is_some() {
            return;
        }
        let mut health = lock(&station.health);
        if is_own || health.undone.is_empty() {
            failed.why.clone_into(&mut health.undone);
        }
        drop(health);
        if Self::is_whole(station) {
            self.mark_above(vec![station]);
        }
    }

    /// Whether this core can use all that a station may ever lead to. Then nothing has to be looked at for each connection.
    fn is_whole(station: &Station) -> bool {
        station.may_lack.get().is_none()
    }

    /// Looks at all that a station may lead to, what is below others first, however deep it is. Only a part that may lack
    /// something is of interest. What leads back to itself lacks nothing for that.
    fn look(&self, station: &Arc<Station>) -> Lacked {
        let mut lacked = Lacked::new();
        if Self::is_whole(station) {
            return lacked;
        }
        lacked.insert(Arc::as_ptr(station), None);
        let mut all = vec![(Arc::clone(station), self.next(station).len())];
        while let Some((last, left)) = all.last_mut() {
            if *left > 0 {
                *left -= 1;
                let next = &self.next(last)[*left];
                if !Self::is_whole(next) && !lacked.contains_key(&Arc::as_ptr(next)) {
                    lacked.insert(Arc::as_ptr(next), None);
                    let next = (Arc::clone(next), self.next(next).len());
                    all.push(next);
                }
            } else if let Some((last, _)) = all.pop() {
                let end = self.end_of(&last, &lacked);
                lacked.insert(Arc::as_ptr(&last), end);
            }
        }
        lacked
    }

    /// The member that a group uses now. `is_used` says that a connection is about to go through it.
    fn now(
        &self,
        station: &Arc<Station>,
        connection: Option<&Connection>,
        is_used: bool,
        lacked: &Lacked,
    ) -> Option<Choice> {
        let group = station.group()?;
        if is_used {
            self.providers_of(group)
                .for_each(|provider| provider.touch());
        }
        Some(self.choose(station, group, connection, is_used, lacked))
    }

    /// Picks the member, or says what has to be known for that. See the head of this file for the rule. `lacked` holds what
    /// the groups below it lack.
    fn choose(
        &self,
        station: &Arc<Station>,
        group: &Group,
        connection: Option<&Connection>,
        is_used: bool,
        lacked: &Lacked,
    ) -> Choice {
        let Members { known, gap } = self.members(station, group);
        let own_file = || Choice::Lacks(Arc::clone(station));
        let member = |one: &Arc<Station>| Choice::Member(Arc::clone(one));
        let Some(first) = known.first() else {
            return own_file();
        };
        let url = &*group.url;
        match group.kind {
            GroupKind::Select => {
                let memory = lock(&station.memory);
                let selected = &memory.selected;
                match known.iter().find(|one| one.name() == selected) {
                    Some(picked) => member(picked),
                    None if gap.is_some_and(|gap| gap == 0 || !selected.is_empty()) => own_file(),
                    None => member(first),
                }
            }
            GroupKind::Fallback => {
                for (at, one) in known.iter().enumerate() {
                    if *gap == Some(at) {
                        return own_file();
                    }
                    if let Some(what) = Self::lacks(one, url, lacked) {
                        return Choice::Lacks(what);
                    }
                    if one.is_alive_for(url) {
                        return member(one);
                    }
                }
                if gap.is_some() {
                    own_file()
                } else {
                    member(first)
                }
            }
            GroupKind::UrlTest | GroupKind::LoadBalance => {
                if gap.is_some() {
                    return own_file();
                }
                if let Some(what) = known.iter().find_map(|one| Self::lacks(one, url, lacked)) {
                    return Choice::Lacks(what);
                }
                let mut memory = lock(&station.memory);
                if group.kind == GroupKind::UrlTest {
                    return Choice::Member(fast(&mut memory, group, known, first));
                }
                let chosen = spread(&mut memory, group, known, connection, is_used);
                member(chosen.unwrap_or(first))
            }
        }
    }

    /// What keeps this core from telling whether a member works: where it leads now, or where the last test came to.
    fn lacks(member: &Arc<Station>, url: &str, lacked: &Lacked) -> Option<Arc<Station>> {
        if Self::is_whole(member) {
            return None;
        }
        Self::end_lacks(member, lacked).or_else(|| member.lacks_for(url))
    }

    /// What this core cannot use at the end of the way that a station leads now.
    fn end_lacks(station: &Arc<Station>, lacked: &Lacked) -> Option<Arc<Station>> {
        lacked.get(&Arc::as_ptr(station)).cloned().flatten()
    }

    /// The same, for one that is looked at after all below it.
    fn end_of(&self, station: &Arc<Station>, lacked: &Lacked) -> Option<Arc<Station>> {
        match &*station.outbound {
            Outbound::Proxy(_) if station.unspoken().is_some() => Some(Arc::clone(station)),
            Outbound::Proxy(_) => {
                (self.next(station).first()).and_then(|dialer| Self::end_lacks(dialer, lacked))
            }
            Outbound::Group(group) => match self.choose(station, group, None, false, lacked) {
                Choice::Member(next) => Self::end_lacks(&next, lacked),
                Choice::Lacks(what) => Some(what),
            },
        }
    }

    /// The way out through a station.
    pub(crate) fn chain(
        &self,
        station: &Arc<Station>,
        connection: Option<&Connection>,
        is_used: bool,
    ) -> Chain {
        let (mut stations, lacked) = (vec![Arc::clone(station)], self.look(station));
        let refusal = loop {
            let last = &stations[stations.len() - 1];
            match self.now(last, connection, is_used, &lacked) {
                Some(Choice::Member(next)) => stations.push(next),
                Some(Choice::Lacks(what)) => break Some(self.refusal(last, what)),
                None => break Self::end_lacks(last, &lacked).map(|what| self.refusal(last, what)),
            }
        };
        stations.reverse();
        Chain { stations, refusal }
    }

    /// Says why a station refuses what goes through it.
    fn refusal(&self, station: &Arc<Station>, lacked: Arc<Station>) -> Failure {
        let why = match &*lacked.outbound {
            Outbound::Proxy(_) => match lacked.unspoken() {
                Some(why) => why.to_owned(),
                None => lock(&lacked.health).undone.clone(),
            },
            Outbound::Group(group) => {
                let unread = self
                    .providers_of(group)
                    .find(|one| one.stations().is_none());
                let name = unread.map_or("", |provider| provider.name());
                format!("the file of its provider {name} is not read yet")
            }
        };
        let why = match station.group() {
            None if Arc::ptr_eq(station, &lacked) => why,
            None => format!(
                "{} cannot get to its server without {}: {why}",
                station.name(),
                lacked.name()
            ),
            Some(group) if Arc::ptr_eq(station, &lacked) => {
                format!("{} cannot pick a member: {why}", group.name)
            }
            Some(group) => format!(
                "{} cannot pick a member without {}: {why}",
                group.name,
                lacked.name()
            ),
        };
        Failure {
            cause: Cause::Lacks(lacked),
            ..Failure::lasting(why)
        }
    }

    /// Whether packets can go out this way. A group may forbid it, and else its member in use decides.
    pub(crate) fn takes_udp(&self, station: &Arc<Station>) -> bool {
        let (mut station, lacked) = (Arc::clone(station), self.look(station));
        loop {
            match &*station.outbound {
                Outbound::Proxy(proxy) => return outbound::takes_udp(proxy),
                Outbound::Group(group) if group.disable_udp => return false,
                Outbound::Group(group) if group.kind == GroupKind::LoadBalance => return true,
                Outbound::Group(_) => {}
            }
            match self.now(&station, None, false, &lacked) {
                Some(Choice::Member(member)) => station = member,
                // Where it is refused it ends, as any other rule could lead around it.
                _ => return true,
            }
        }
    }

    /// Notes that a connection failed, or a way for packets. If that happens again and again, the members of the groups on its
    /// way are tested.
    ///
    /// One that comes about does not end the count. In the reference it does for some protocols, those that greet their server
    /// with the first bytes of the client. Here nobody but the protocol knows when it does.
    pub(crate) fn note_failure(
        tunnel: &Arc<Tunnel>,
        chain: &[Arc<Station>],
        network: Network,
        why: &Failure,
    ) {
        use ProxyKind as K;
        for pair in chain.windows(2) {
            let [member, station] = pair else { continue };
            let counts = |group: &&Group| match network {
                Network::Tcp => is_tested(group),
                Network::Udp => group.kind == GroupKind::UrlTest,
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
            if member.kind().is_some_and(is_plain) {
                continue;
            }
            let is_enough = if matches!(why.cause, Cause::Refused) {
                true
            } else {
                let mut memory = lock(&station.memory);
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
                    isize::try_from(memory.failed).unwrap_or(isize::MAX) >= group.max_failed_times
                }
            };
            if is_enough {
                Self::test_soon(tunnel, station);
            }
        }
    }

    /// Notes that a group refused a connection. If that is only because its last test came to what this core cannot use, and
    /// the way leads elsewhere now, another test can tell more.
    pub(crate) fn note_refusal(tunnel: &Arc<Tunnel>, station: &Arc<Station>) {
        let stations = &tunnel.stations;
        let Some(group) = station.group().filter(|group| is_tested(group)) else {
            return;
        };
        let (members, lacked) = (
            &stations.members(station, group).known,
            stations.look(station),
        );
        let is_old = |one: &Arc<Station>| {
            one.lacks_for(&group.url).is_some() && Self::end_lacks(one, &lacked).is_none()
        };
        if members.iter().any(is_old) {
            Self::test_soon(tunnel, station);
        }
    }

    /// Begins to test the members of a group, unless they are tested already.
    fn test_soon(tunnel: &Arc<Tunnel>, station: &Arc<Station>) {
        let mut memory = lock(&station.memory);
        memory.fast_since = None;
        if memory.is_testing {
            return;
        }
        memory.is_testing = true;
        drop(memory);
        let name = station.name();
        tunnel
            .log
            .warn(|| format!("a connection through {name} failed, so its members are tested"));
        let (tunnel_then, station) = (Arc::clone(tunnel), Arc::clone(station));
        tunnel.spawn(async move {
            tunnel_then
                .stations
                .test_group(&tunnel_then, &station)
                .await
        });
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

/// Reads how long something may take, in milliseconds. Less than nothing is no time at all, and 0 stands for the usual.
pub fn patience(milliseconds: isize) -> Duration {
    Duration::from_millis(match milliseconds {
        0 => 5000,
        own => u64::try_from(own).unwrap_or(0),
    })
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
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    use super::{Memory, NEVER, State, Station, Stations, fast, jump, lock, spread, subject};
    use crate::config::raw::Profile;
    use crate::config::{Config, Group, Outbound, Strategy, Surroundings};
    use crate::failure::Failure;
    use crate::rules::{Connection, Network, Ranges};
    use crate::tunnel::{Hub, Session, Tunnel};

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
            lacks: None,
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

    /// Who gets the same member as whom is as in the reference, if not which one that is.
    #[test]
    fn targets_are_told_apart_as_in_the_reference() {
        let read = |folder: &str| {
            let root = env!("CARGO_MANIFEST_DIR");
            let path = format!("{root}/../../parity/sites/{folder}/targets.json");
            let text = std::fs::read_to_string(path).unwrap();
            let mut all: serde_json::Value = serde_json::from_str(&text).unwrap();
            serde_json::from_value::<Vec<serde_json::Value>>(all["targets"].take()).unwrap()
        };
        let (cases, answers) = (read("cases"), read("answers"));
        assert_eq!(cases.len(), answers.len());
        assert!(cases.len() > 90, "only {}", cases.len());
        for (target, wanted) in cases.iter().zip(&answers) {
            let address = target["address"].as_str();
            let connection = Connection {
                host: target["host"].as_str().unwrap_or_default().to_owned(),
                dst_ip: address.map(|address| address.parse().unwrap()),
                ..Connection::default()
            };
            assert_eq!(subject(&connection), wanted.as_str().unwrap(), "{target}");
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
            // However short the name of the site is, and wherever it is.
            for top in ["example", "io", "co.uk"] {
                for number in 0..100 {
                    let one = member(&format!("www.s{number}.{top}"));
                    // All names of one owner count as one site.
                    let other = member(&format!("a.b.s{number}.{top}"));
                    assert_eq!(other, one, "{strategy:?} {top}");
                    seen.insert(one);
                }
                // By chance all have the same member once in 10^17 times.
                assert_eq!(std::mem::take(&mut seen).len(), 3, "{strategy:?} {top}");
            }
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

    /// Puts a profile to work. Nothing is tested by itself.
    fn work(text: &str) -> Arc<Tunnel> {
        let profile = Profile::read(text.as_bytes()).expect(text);
        let config = Config::new(profile, &Surroundings::default()).expect(text);
        Hub::new(config).unwrap().now()
    }

    fn find(tunnel: &Tunnel, name: &str) -> Arc<Station> {
        Arc::clone(tunnel.stations.get(name).expect(name))
    }

    /// The way through a group, with the last first, or what it lacks.
    fn way(tunnel: &Tunnel, name: &str) -> String {
        let chain = (tunnel.stations).chain(&find(tunnel, name), None, true);
        match chain.refusal {
            Some(why) => format!("lacks {:?}", why.lacks().unwrap()),
            None => {
                let names: Vec<_> = chain.stations.iter().map(|one| one.name()).collect();
                names.join(" ")
            }
        }
    }

    const TESTED: [&str; 4] = [
        "url-test",
        "load-balance, strategy: round-robin",
        "load-balance, strategy: consistent-hashing",
        "load-balance, strategy: sticky-sessions",
    ];

    /// What this core cannot use yet, each as a member of the group `g`: how the profile names it, and what is lacked then.
    const LACKED: [(&str, &str); 9] = [
        ("proxies: [far]", "far"),
        ("use: [list]", "g"),
        ("use: [list], empty-fallback: DIRECT", "g"),
        ("proxies: [picks]", "far"),
        ("proxies: [waits]", "waits"),
        ("proxies: [falls]", "waits"),
        ("proxies: [fast]", "far"),
        ("proxies: [turns]", "turns"),
        ("proxies: [deep]", "turns"),
    ];

    /// A profile with a group `g`, with and without what stands in for the file of `list`.
    fn profiles(group: &str) -> [String; 2] {
        ["", ", payload: [{name: one, type: direct}, {name: two, type: direct}]"].map(|payload| {
            format!(
                "proxies: [{{name: a, type: direct}}, {{name: b, type: direct}}, {{name: far, type: ssh, server: a, port: 1, username: a}}]
proxy-providers:
  list: {{type: http, url: 'http://192.0.2.1/list', path: list.yaml{payload}}}
  own: {{type: inline, payload: [{{name: c, type: direct}}, {{name: d, type: direct}}]}}
proxy-groups:
- {{name: picks, type: select, proxies: [a, far], default-selected: far}}
- {{name: waits, type: select, use: [list]}}
- {{name: falls, type: fallback, proxies: [waits, a]}}
- {{name: fast, type: url-test, proxies: [a, far]}}
- {{name: turns, type: load-balance, proxies: [a], use: [list]}}
- {{name: deep, type: select, proxies: [deeper]}}
- {{name: deeper, type: fallback, proxies: [turns, a]}}
- {{name: near, type: select, proxies: [a, far]}}
- {{name: g, url: '{PAGE}', {group}}}"
            )
        })
    }

    /// Joins what a group has with what it lacks. Groups that name members have them before those of providers.
    fn with(before: &str, lacked: &str, after: &str) -> String {
        match lacked.strip_prefix("proxies: [") {
            Some(rest) => {
                let (name, rest) = rest.split_once(']').unwrap();
                let all = [before, name, after];
                let all: Vec<_> = all.into_iter().filter(|one| !one.is_empty()).collect();
                format!("proxies: [{}]{rest}", all.join(", "))
            }
            None => format!("proxies: [{before}], {lacked}"),
        }
    }

    #[test]
    fn a_group_that_counts_all_members_has_to_know_them() {
        for kind in TESTED {
            for (lacked, what) in LACKED {
                for group in [
                    lacked.to_owned(),
                    with("a", lacked, ""),
                    with("a", lacked, "b"),
                    with("", lacked, "a"),
                    with("REJECT", lacked, "PASS"),
                ] {
                    if group.contains("proxies: [],") {
                        continue;
                    }
                    for profile in profiles(&format!("type: {kind}, {group}")) {
                        let tunnel = work(&profile);
                        // Whatever tests say, and for each one that may have a turn.
                        for delays in [[1, 2], [0, 2], [0, 0]] {
                            for (name, delay) in ["a", "b"].iter().zip(delays) {
                                note(&find(&tunnel, name), delay);
                            }
                            for _ in 0..3 {
                                assert_eq!(way(&tunnel, "g"), format!("lacks {what}"), "{profile}");
                            }
                        }
                    }
                }
            }
            for profile in profiles(&format!(
                "type: {kind}, proxies: [near], use: [own], filter: c"
            )) {
                let tunnel = work(&profile);
                let mut ways: Vec<_> = (0..100).map(|_| way(&tunnel, "g")).collect();
                ways.sort_unstable();
                ways.dedup();
                assert!(
                    ways.iter().all(|way| way == "a near g" || way == "c g"),
                    "{ways:?} {profile}"
                );
            }
        }
    }

    #[test]
    fn a_fallback_has_to_know_what_comes_before_the_one_that_works() {
        for (lacked, what) in LACKED {
            let (known, unknown) = ("a g".to_owned(), format!("lacks {what}"));
            for profile in profiles(&format!("type: fallback, {}", with("a", lacked, "b"))) {
                let tunnel = work(&profile);
                let (a, b) = (find(&tunnel, "a"), find(&tunnel, "b"));
                assert_eq!(way(&tunnel, "g"), known, "{profile}");
                // Nobody knows whether what comes now works.
                note(&a, 0);
                assert_eq!(way(&tunnel, "g"), unknown, "{profile}");
                note(&b, 0);
                assert_eq!(way(&tunnel, "g"), unknown, "{profile}");
                note(&a, 1);
                assert_eq!(way(&tunnel, "g"), known, "{profile}");
            }
            if lacked.starts_with("proxies") {
                for profile in profiles(&format!("type: fallback, {}", with("", lacked, "a"))) {
                    assert_eq!(way(&work(&profile), "g"), unknown, "{profile}");
                }
            }
        }
        // The file is in the middle, and what comes behind it works.
        for profile in profiles("type: fallback, proxies: [a], use: [list, own]") {
            let tunnel = work(&profile);
            assert_eq!(way(&tunnel, "g"), "a g");
            note(&find(&tunnel, "a"), 0);
            assert_eq!(way(&tunnel, "g"), "lacks g", "{profile}");
        }
        // All are known, and none works.
        for profile in profiles("type: fallback, proxies: [a, near], use: [own]") {
            let tunnel = work(&profile);
            let provided = tunnel.stations.providers["own"].stations().unwrap();
            for one in [&find(&tunnel, "a"), &find(&tunnel, "near")]
                .into_iter()
                .chain(provided)
            {
                note(one, 0);
            }
            assert_eq!(way(&tunnel, "g"), "a g");
            note(&provided[1], 1);
            assert_eq!(way(&tunnel, "g"), "d g");
        }
    }

    #[test]
    fn a_select_group_has_to_know_the_one_that_is_picked() {
        for (group, wanted) in [
            ("proxies: [a, far]", "a g"),
            ("proxies: [a, waits]", "a g"),
            ("proxies: [a], use: [list]", "a g"),
            ("proxies: [far, a]", "lacks far"),
            ("proxies: [far, a], default-selected: a", "a g"),
            ("proxies: [a, far], default-selected: far", "lacks far"),
            (
                "proxies: [a, waits], default-selected: waits",
                "lacks waits",
            ),
            ("proxies: [a, fast], default-selected: fast", "lacks far"),
            ("proxies: [a, near], default-selected: near", "a near g"),
            // It may be in the file, and then it is not the first one.
            (
                "proxies: [a], use: [list], default-selected: one",
                "lacks g",
            ),
            (
                "proxies: [a], use: [list], default-selected: three",
                "lacks g",
            ),
            ("proxies: [a, b], use: [list], default-selected: b", "b g"),
            // There is no file that it could be in.
            ("proxies: [a], use: [own], default-selected: one", "a g"),
            ("proxies: [a], use: [own], default-selected: d", "d g"),
            // What comes first is in the file, or is not.
            ("use: [list]", "lacks g"),
            ("use: [list, own]", "lacks g"),
            ("use: [own, list]", "c g"),
            ("use: [list, own], default-selected: d", "d g"),
            // What stands in for no member, which here are not known.
            ("use: [list], empty-fallback: DIRECT", "lacks g"),
            (
                "use: [list], empty-fallback: b, default-selected: b",
                "lacks g",
            ),
            (
                "proxies: [DIRECT], use: [list], exclude-type: Direct, empty-fallback: DIRECT",
                "lacks g",
            ),
            (
                "proxies: [a], use: [list], exclude-filter: a, empty-fallback: a",
                "lacks g",
            ),
            (
                "proxies: [DIRECT], exclude-type: Direct, empty-fallback: DIRECT",
                "DIRECT g",
            ),
            ("use: [own], filter: nobody, empty-fallback: b", "b g"),
            // The order of the filters is that of the members.
            ("proxies: [a, b], use: [list], filter: 'o`b'", "lacks g"),
            ("proxies: [a, b], use: [list], filter: 'b`o'", "b g"),
            ("proxies: [a, b], use: [list], filter: b", "a g"),
            ("use: [own, list], filter: 'o`d'", "lacks g"),
            ("use: [own, list], filter: 'd`o'", "d g"),
            ("use: [own], filter: 'd`c'", "d g"),
        ] {
            for profile in profiles(&format!("type: select, {group}")) {
                assert_eq!(way(&work(&profile), "g"), wanted, "{profile}");
            }
        }
    }

    #[test]
    fn a_group_says_what_it_lacks() {
        for (name, wanted) in [
            (
                "waits",
                "waits cannot pick a member: the file of its provider list is not read yet",
            ),
            (
                "fast",
                "fast cannot pick a member without far: Ssh is not supported yet",
            ),
            (
                "falls",
                "falls cannot pick a member without waits: the file of its provider list is not read yet",
            ),
            ("far", "Ssh is not supported yet"),
            ("picks", "Ssh is not supported yet"),
        ] {
            let tunnel = work(&profiles("type: select, proxies: [a]")[0]);
            let why = (tunnel.stations)
                .chain(&find(&tunnel, name), None, true)
                .refusal
                .unwrap();
            assert_eq!(why.why, wanted);
            assert!(why.is_final);
        }
    }

    /// Trying again is of no use, and nobody takes it for a proxy that does not work.
    #[tokio::test]
    async fn what_is_refused_is_refused_for_good() {
        let tunnel = work(&profiles("type: select, proxies: [a]")[0]);
        let session = Session::inner("x.example", 1);
        for (name, what) in [
            ("far", "far"),
            ("picks", "far"),
            ("waits", "waits"),
            ("fast", "far"),
        ] {
            let station = find(&tunnel, name);
            let stream = tunnel.connect_until(&station, &session, soon()).await.err();
            let chain = tunnel.stations.chain(&station, None, true);
            let (to, end) = ([192, 0, 2, 1].into(), tokio::time::Instant::now() + ENOUGH);
            let packets = tunnel.open_packets(chain, &session, to, end).await.err();
            for why in [stream, packets] {
                let why = why.expect(name);
                assert!(why.is_final, "{name}");
                assert_eq!(why.lacks().unwrap().name(), what, "{name}");
            }
        }
    }

    /// Packets that are refused end there. A rule that comes later would lead around what is lacked.
    #[test]
    fn packets_end_where_a_group_lacks_something() {
        let takes = |group: &str| {
            let tunnel = work(&profiles(group)[0]);
            tunnel.stations.takes_udp(&find(&tunnel, "g"))
        };
        for kind in TESTED.into_iter().chain(["fallback", "select"]) {
            assert!(takes(&format!("type: {kind}, proxies: [far, a]")), "{kind}");
            assert!(takes(&format!("type: {kind}, use: [list]")), "{kind}");
            assert!(
                takes(&format!("type: {kind}, proxies: [waits, PASS]")),
                "{kind}"
            );
            let off = format!("type: {kind}, proxies: [far, a], disable-udp: true");
            assert!(!takes(&off), "{kind}");
        }
        assert!(!takes("type: select, proxies: [PASS, far]"));
    }

    /// Each is looked at once, however many name it, and however deep it is.
    #[test]
    fn groups_within_groups_take_no_time() {
        let mut groups = "{name: g0, type: fallback, proxies: [a, far]}".to_owned();
        for at in 1..5000 {
            let below = at - 1;
            for (name, kind) in [("g", "url-test"), ("h", "load-balance")] {
                let names = if at == 1 {
                    "g0, g0".to_owned()
                } else {
                    format!("g{below}, h{below}")
                };
                groups += &format!(", {{name: {name}{at}, type: {kind}, proxies: [{names}]}}");
            }
        }
        let text = "proxies: [{name: a, type: direct}, {name: far, type: ssh, server: a, port: 1, username: a}]";
        let tunnel = work(&format!("{text}\nproxy-groups: [{groups}]"));
        assert!(way(&tunnel, "g4999").starts_with("a g0 "));
        note(&find(&tunnel, "a"), 0);
        lock(&find(&tunnel, "a").health).all.is_alive = false;
        assert_eq!(way(&tunnel, "g4999"), "lacks far");
    }

    /// If letting go of one let go of the next from within, each would need more stack.
    #[test]
    fn groups_within_groups_go_one_by_one() {
        let mut groups = "{name: g0, type: url-test, proxies: [a]}".to_owned();
        for at in 1..5000 {
            let below = at - 1;
            groups += &format!(", {{name: g{at}, type: url-test, proxies: [g{below}]}}");
        }
        let tunnel = work(&format!(
            "proxies: [{{name: a, type: direct}}]\nproxy-groups: [{groups}]"
        ));
        // Each remembers the fastest, which is held once more by that.
        assert!(way(&tunnel, "g4999").starts_with("a g0 "));
        let (outermost, innermost) = (find(&tunnel, "g4999"), Arc::downgrade(&find(&tunnel, "a")));
        drop(tunnel);
        assert!(innermost.upgrade().is_some());
        let small = std::thread::Builder::new().stack_size(128 << 10);
        let gone = small.spawn(move || drop(outermost)).unwrap();
        gone.join().unwrap();
        assert!(innermost.upgrade().is_none());
    }

    /// A page that says `204` to everyone, and notes what it is asked.
    async fn page() -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (address, asked) = (
            listener.local_addr().unwrap(),
            Arc::<Mutex<Vec<_>>>::default(),
        );
        let notes = Arc::clone(&asked);
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let mut buffer = [0; 1000];
                let count = client.read(&mut buffer).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buffer[..count]).into_owned();
                lock(&notes).push(head);
                let _ = client.write_all(b"HTTP/1.1 204 x\r\n\r\n").await;
            }
        });
        (address.to_string(), asked)
    }

    const ENOUGH: Duration = Duration::from_secs(60);

    fn soon() -> tokio::time::Instant {
        tokio::time::Instant::now() + ENOUGH
    }

    /// A test that came to what is lacked tells nothing, also once the way leads elsewhere.
    #[tokio::test]
    async fn a_member_is_not_left_for_a_test_that_this_core_failed() {
        let (address, _) = page().await;
        let url = format!("http://{address}/");
        for kind in ["fallback", "url-test"] {
            let tunnel = work(&format!(
                "proxies: [{{name: a, type: direct}}, {{name: b, type: direct}}, {{name: far, type: ssh, server: a, port: 1, username: a}}]
proxy-groups:
- {{name: g, type: {kind}, proxies: [inner, b], url: '{url}'}}
- {{name: inner, type: fallback, proxies: [a, far]}}"
            ));
            let (a, inner) = (find(&tunnel, "a"), find(&tunnel, "inner"));
            let set_alive = |is_alive| lock(&a.health).all.is_alive = is_alive;
            assert_eq!(way(&tunnel, "g"), "a inner g");
            set_alive(false);
            let any = Ranges::default();
            let tested = inner.test(&tunnel, &url, &any, ENOUGH).await;
            assert_eq!(
                tested,
                Err("inner cannot pick a member without far: Ssh is not supported yet".to_owned())
            );
            assert_eq!(way(&tunnel, "g"), "lacks far");
            set_alive(true);
            assert_eq!(way(&tunnel, "g"), "lacks far");
            assert_eq!(way(&tunnel, "inner"), "a inner");
            // Who is refused for that sees to another test.
            let session = Session::inner("x.example", 1);
            let why = tunnel
                .connect_until(&find(&tunnel, "g"), &session, soon())
                .await
                .err()
                .unwrap();
            assert!(why.lacks().is_some());
            let goes_on = async {
                while way(&tunnel, "g").starts_with("lacks") {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            timeout(ENOUGH, goes_on).await.expect(kind);
        }
    }

    #[tokio::test]
    async fn a_page_gets_the_login_of_its_address() {
        let (address, asked) = page().await;
        let tunnel = work("{}");
        let direct = find(&tunnel, "DIRECT");
        for (login, wanted) in [
            (["me:pw", "@"].concat(), Some("bWU6cHc=")),
            ("me@".to_owned(), Some("bWU6")),
            // What is escaped there is not any more.
            (["m%40e:p%3Aw", "@"].concat(), Some("bUBlOnA6dw==")),
            (String::new(), None),
        ] {
            let url = format!("http://{login}{address}/");
            let tested = direct.test(&tunnel, &url, &Ranges::default(), ENOUGH).await;
            assert!(tested.is_ok(), "{login}: {tested:?}");
            let head = lock(&asked).pop().unwrap();
            let field = head
                .lines()
                .find_map(|line| line.strip_prefix("Authorization: Basic "));
            assert_eq!(field, wanted, "{login}");
            assert!(head.contains(&format!("Host: {address}\r\n")), "{head}");
        }
    }

    /// Asks a page that keeps everyone waiting. Gives how long that took by a clock that goes as fast as nothing happens.
    async fn waited(kind: &str, members: &str, own: &str, port: u16) -> Duration {
        let tunnel = work(&format!(
            "proxies: [{{name: a, type: direct}}]
proxy-providers: {{own: {{type: inline, payload: [{{name: c, type: direct}}], {own}}}}}
proxy-groups: [{{name: g, type: fallback, {members}, url: 'http://127.0.0.1:{port}/'}}]"
        ));
        let stations = &tunnel.stations;
        let provider = match kind {
            "group" => &stations.groups["g"],
            _ => &stations.providers["own"],
        };
        let start = tokio::time::Instant::now();
        provider.check(&tunnel).await;
        let tested = &provider.stations().unwrap()[0];
        assert!(!tested.is_alive_for(&format!("http://127.0.0.1:{port}/")));
        start.elapsed()
    }

    #[tokio::test(start_paused = true)]
    async fn a_test_ends_when_the_profile_says() {
        // It takes connections, and nobody ever looks at them.
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = silent.local_addr().unwrap().port();
        for (kind, members, own, wanted) in [
            ("group", "proxies: [a], timeout: 700", "", 700),
            ("group", "proxies: [a], timeout: 20000", "", 20_000),
            ("group", "proxies: [a]", "", 5000),
            ("group", "proxies: [a], timeout: -1", "", 0),
            ("own", "use: [own], timeout: 700", "", 5000),
            (
                "own",
                "use: [own]",
                "health-check: {enable: true, timeout: 900}",
                900,
            ),
        ] {
            let took = waited(kind, members, own, port).await;
            let wanted = Duration::from_millis(wanted);
            let more = took.checked_sub(wanted).expect(members);
            assert!(more < Duration::from_millis(50), "{members}: {took:?}");
        }
    }

    /// It also says how long it may take to get there. Whoever opens a connection for a client waits for 5 seconds.
    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn a_test_may_take_longer_to_connect_than_a_client_waits() {
        use socket2::{Domain, Socket, Type};
        let any: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
        let full = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
        full.bind(&any.into()).unwrap();
        full.listen(0).unwrap();
        let address = full.local_addr().unwrap();
        // There is no room for more, and then the system says nothing.
        let _waiting: Vec<_> = (0..4)
            .map(|_| {
                let client = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
                client.set_nonblocking(true).unwrap();
                let _ = client.connect(&address);
                client
            })
            .collect();
        let port = address.as_socket().unwrap().port();
        let took = waited("group", "proxies: [a], timeout: 20000", "", port).await;
        assert!(took >= Duration::from_secs(20), "{took:?}");
    }

    #[test]
    fn providers_are_tested_with_the_pages_of_their_groups() {
        let tunnel = work(&format!(
            "proxy-providers:
  own: {{type: inline, payload: [{{name: c, type: direct}}, {{name: d, type: direct}}], health-check: {{enable: true, url: 'http://own.example/', interval: 7, expected-status: 204, lazy: false}}}}
  plain: {{type: inline, payload: [{{name: c, type: direct}}]}}
  far: {{type: http, url: 'http://192.0.2.1/list', path: list.yaml, payload: [{{name: c, type: direct}}], health-check: {{enable: true, url: 'http://own.example/', interval: 7}}}}
proxy-groups:
- {{name: g, type: select, use: [own, plain, far], url: ' {PAGE} ', interval: 9, filter: 'x` c ', expected-status: 200}}
- {{name: h, type: fallback, use: [own, plain], url: '{PAGE}', interval: 11}}
- {{name: i, type: fallback, use: [own, plain], url: 'http://own.example/', filter: nobody}}
- {{name: j, type: fallback, use: [plain]}}"
        ));
        let of = |name: &str| tunnel.stations.providers[name].plan();
        let (own, page) = ("http://own.example/", PAGE);
        assert_eq!(of("own"), format!("7s always: {own} 204 c d, {page} 200 c"));
        // It has no page, and none of its own to say how often.
        assert_eq!(of("plain"), format!("9s if used: {page} 200 c, {own} * "));
        assert_eq!(of("far"), format!("7s if used: {own} * , {page} 200 "));
    }

    #[tokio::test]
    async fn only_failures_that_tell_something_count() {
        let text = "proxies: [{name: a, type: direct}]
proxy-groups:
- {name: of, type: select, proxies: [a]}
- {name: picked, type: select, proxies: [of, a]}
- {name: fast, type: url-test, url: ' ', proxies: [of, a], max-failed-times: 3, timeout: 60000}
- {name: first, type: fallback, url: ' ', proxies: [of, a], max-failed-times: 3, timeout: 60000}
- {name: hasty, type: fallback, url: ' ', proxies: [of, a], max-failed-times: -1, timeout: 60000}";
        let tunnel = work(text);
        // Whether the group looks for a member anew after so many failures.
        let fail =
            async |member: &str, group: &str, network, why: &Failure, times: usize, is_old| {
                let (member, group) = (find(&tunnel, member), find(&tunnel, group));
                {
                    let mut memory = lock(&group.memory);
                    (memory.failed, memory.fast_since) = (0, Some(Instant::now()));
                }
                for time in 0..times {
                    let chain = [Arc::clone(&member), Arc::clone(&group)];
                    Stations::note_failure(&tunnel, &chain, network, why);
                    if time == 0 && is_old {
                        let then = Instant::now().checked_sub(Duration::from_secs(61));
                        lock(&group.memory).failed_since = Some(then.expect("a minute ago"));
                    }
                }
                // The test ends at once, as there is no page.
                while lock(&group.memory).is_testing {
                    tokio::task::yield_now().await;
                }
                lock(&group.memory).fast_since.is_none()
            };
        let looks_again = async |member, group, network, why, times| {
            fail(member, group, network, why, times, false).await
        };
        let (tcp, udp) = (Network::Tcp, Network::Udp);
        // What it says does not matter, but what it is.
        let any = &Failure::from("connection refused");
        let refused = &Failure::of_kind(std::io::ErrorKind::ConnectionRefused, String::new());
        for group in ["fast", "first"] {
            assert!(!looks_again("of", group, tcp, any, 2).await);
            assert!(looks_again("of", group, tcp, any, 3).await);
            assert!(looks_again("of", group, tcp, refused, 1).await);
            // The target is to blame.
            assert!(!looks_again("a", group, tcp, refused, 3).await);
        }
        // Of ways for packets only this kind of group takes note.
        assert!(looks_again("of", "fast", udp, refused, 1).await);
        assert!(looks_again("of", "fast", udp, any, 3).await);
        assert!(!looks_again("of", "first", udp, refused, 3).await);
        // Who picks a member stays with it.
        assert!(!looks_again("of", "picked", tcp, refused, 3).await);
        // The first was more than a minute ago. The count begins again with the third.
        assert!(!fail("of", "first", tcp, any, 4, true).await);
        assert!(fail("of", "first", tcp, any, 5, true).await);
        // Less than none is as good as none, but the first failure never counts.
        assert!(!looks_again("of", "hasty", tcp, any, 1).await);
        assert!(looks_again("of", "hasty", tcp, any, 2).await);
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

    /// A group on the way to a server learns of a failure by time as one that is asked itself.
    #[tokio::test]
    async fn a_dialer_that_takes_too_long_has_failed() {
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = silent.local_addr().unwrap().port();
        let profile = format!(
            "proxies:
- {{name: way, type: vless, server: a.example, port: 1, uuid: a, dialer-proxy: g}}
- {{name: slow, type: trojan, server: 127.0.0.1, port: {port}, password: a}}
proxy-groups: [{{name: g, type: url-test, proxies: [slow]}}]"
        );
        let config = Config::new(
            Profile::read(profile.as_bytes()).unwrap(),
            &Surroundings::default(),
        );
        let tunnel = Hub::new(config.unwrap()).unwrap().now();
        let end = tokio::time::Instant::now() + Duration::from_millis(100);
        let (way, session) = (
            tunnel.stations.get("way").unwrap(),
            Session::inner("b.example", 1),
        );
        let opened = tunnel.connect_until(way, &session, end).await;
        let why = opened.err().unwrap().why;
        assert_eq!(why, "a.example:1 connect error: context deadline exceeded");
        assert_eq!(lock(&tunnel.stations.get("g").unwrap().memory).failed, 1);
    }

    /// Whoever asks before any member was tested is refused, too: a group that leads to what is not spoken has no other way.
    #[test]
    fn a_member_whose_dialer_is_not_spoken_is_lacked_before_any_test() {
        for by in ["b", "h"] {
            let text = format!(
                "proxies:
- {{name: way, type: vless, server: a, port: 1, uuid: a, udp: true, dialer-proxy: {by}}}
- {{name: b, type: ssh, server: a, port: 1, username: a}}
- {{name: out, type: direct}}
proxy-groups:
- {{name: h, type: select, proxies: [b, out]}}
- {{name: falls, type: fallback, proxies: [way, out]}}
- {{name: fast, type: url-test, proxies: [way, out]}}
- {{name: picks, type: select, proxies: [way, out]}}
- {{name: turns, type: load-balance, strategy: round-robin, proxies: [way, out]}}
- {{name: hashes, type: load-balance, strategy: consistent-hashing, proxies: [out, way]}}
- {{name: sticks, type: load-balance, strategy: sticky-sessions, proxies: [out, way]}}
- {{name: deep, type: fallback, proxies: [turns, out]}}"
            );
            let tunnel = work(&text);
            for name in [
                "way", "falls", "fast", "picks", "turns", "hashes", "sticks", "deep",
            ] {
                for _ in 0..4 {
                    assert_eq!(way(&tunnel, name), "lacks b", "{name} by {by}");
                }
            }
        }
    }

    /// What a server asks for can only come out with a connection. Until a test says something else no group goes around that.
    #[test]
    fn what_comes_out_late_is_lacked_as_well() {
        let tunnel = work(&format!(
            "proxies:
- {{name: way, type: vless, server: a, port: 1, uuid: a}}
- {{name: on, type: vless, server: a, port: 1, uuid: a, dialer-proxy: way}}
- {{name: out, type: direct}}
proxy-groups:
- {{name: g, type: fallback, proxies: [way, out], url: '{PAGE}'}}
- {{name: h, type: url-test, proxies: [out, g], url: '{PAGE}'}}"
        ));
        let member = find(&tunnel, "way");
        assert_eq!(way(&tunnel, "g"), "way g");
        let failed = Failure::undone("a made-up cipher is not supported yet");
        (tunnel.stations).note_undone(&failed.of_station(&member), true);
        // It may still work. Only a test that came to that counts.
        assert_eq!(way(&tunnel, "g"), "way g");
        let state = State {
            is_alive: false,
            delay: 0,
            lacks: Some(Arc::downgrade(&member)),
        };
        lock(&member.health).pages.insert(PAGE.to_owned(), state);
        for name in ["g", "h"] {
            assert_eq!(way(&tunnel, name), "lacks way", "{name}");
        }
        let chain = tunnel.stations.chain(&find(&tunnel, "g"), None, true);
        assert_eq!(
            chain.refusal.unwrap().why,
            "g cannot pick a member without way: a made-up cipher is not supported yet"
        );
        note(&member, 5);
        assert_eq!(way(&tunnel, "g"), "way g");
    }
}
