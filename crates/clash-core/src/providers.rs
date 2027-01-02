//! Providers at work: they test their proxies.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;

use crate::config::{Group, ProxyProvider, Source};
use crate::rules::Ranges;
use crate::stations::{Station, join_all, patience};
use crate::tunnel::Tunnel;
use crate::url;

/// How many proxies of a provider are tested at a time.
const TESTS: usize = 10;
/// How long a test of all proxies is good for.
const TEST_LASTS: Duration = Duration::from_secs(1);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The page that proxies are tested with.
#[derive(Debug)]
struct Page {
    url: String,
    expected: Ranges<u16>,
}

/// Where the proxies of a provider come from.
enum ProxySource {
    /// A provider of the profile.
    Profile(Source),
    /// A group that names them.
    Group,
}

/// Proxies that are tested together.
pub struct Provider {
    name: String,
    source: ProxySource,
    stations: Arc<[Arc<Station>]>,
    page: Page,
    interval: Duration,
    is_lazy: bool,
    patience: Duration,
    /// When a connection last went through one of them.
    touched: Mutex<Option<Instant>>,
    /// When all were last tested. Held while they are.
    tested: tokio::sync::Mutex<Option<Instant>>,
}

impl fmt::Debug for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)
    }
}

impl Provider {
    fn new(name: &str, source: ProxySource, stations: Vec<Arc<Station>>, page: Page) -> Self {
        Self {
            name: name.to_owned(),
            source,
            stations: stations.into(),
            page,
            interval: Duration::ZERO,
            is_lazy: true,
            patience: patience(0),
            touched: Mutex::default(),
            tested: tokio::sync::Mutex::default(),
        }
    }

    /// Makes one of `proxy-providers`, with the proxies that the profile has itself. Its file is not read yet, and nothing
    /// is tested.
    pub fn of_profile(provider: &ProxyProvider) -> Self {
        let own = provider.proxies.iter();
        let stations = own.map(|one| Station::new(Arc::clone(one))).collect();
        let page = Page {
            url: String::new(),
            expected: Ranges::default(),
        };
        let source = ProxySource::Profile(provider.source.clone());
        Self::new(&provider.name, source, stations, page)
    }

    /// Makes one of the proxies that a group names.
    pub fn of_group(group: &Group, stations: Vec<Arc<Station>>) -> Self {
        let page = Page {
            url: group.url.clone(),
            expected: group.expected_status.clone(),
        };
        Self {
            interval: Duration::from_secs(u64::try_from(group.interval).unwrap_or(0)),
            is_lazy: group.lazy,
            patience: patience(group.timeout),
            ..Self::new(&group.name, ProxySource::Group, stations, page)
        }
    }

    /// The proxies it has.
    pub fn stations(&self) -> &Arc<[Arc<Station>]> {
        &self.stations
    }

    /// Whether its proxies are known. Those in a file are not, but for what stands in for them.
    pub(crate) fn was_read(&self) -> bool {
        match &self.source {
            ProxySource::Profile(source) => *source == Source::Inline || !self.stations.is_empty(),
            ProxySource::Group => true,
        }
    }

    /// Notes that it is in use. Then its proxies are tested even if it is lazy.
    pub(crate) fn touch(&self) {
        *lock(&self.touched) = Some(Instant::now());
    }

    /// Tests all proxies. Whoever asks again at once waits for the same tests.
    pub(crate) async fn check(&self, tunnel: &Arc<Tunnel>) {
        let mut tested = self.tested.lock().await;
        if tested.is_some_and(|last| last.elapsed() < TEST_LASTS) {
            return;
        }
        let (url, expected) = (self.page.url.trim(), &self.page.expected);
        if url.is_empty() {
            return;
        }
        let room = Semaphore::new(TESTS);
        join_all(self.stations.iter().map(|station| {
            let room = &room;
            async move {
                let _place = room.acquire().await;
                let (name, shown) = (station.name(), url::shown(url));
                tunnel
                    .log
                    .debug(|| format!("Health Checking, proxy: {name}, url: {shown}"));
                let result = station.test(tunnel, url, expected, self.patience).await;
                tunnel.log.debug(|| match result {
                    Ok(delay) => {
                        format!("Health Checked, proxy: {name}, url: {shown}, delay: {delay} ms")
                    }
                    Err(why) => {
                        format!("Health Checked, proxy: {name}, url: {shown}, error: {why}")
                    }
                });
            }
        }))
        .await;
        *tested = Some(Instant::now());
    }

    /// Tests all proxies again and again.
    pub(crate) fn keep_testing(self: &Arc<Self>, tunnel: &Arc<Tunnel>) {
        if self.interval.is_zero() {
            return;
        }
        let (provider, weak) = (Arc::clone(self), Arc::downgrade(tunnel));
        tunnel.spawn(async move {
            let mut turns = tokio::time::interval(provider.interval);
            turns.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut is_first = true;
            loop {
                turns.tick().await;
                let Some(tunnel) = weak.upgrade() else { return };
                let in_use =
                    lock(&provider.touched).is_some_and(|last| last.elapsed() < provider.interval);
                if is_first || !provider.is_lazy || in_use {
                    provider.check(&tunnel).await;
                } else {
                    tunnel
                        .log
                        .debug(|| "Skip once health check because we are lazy".to_owned());
                }
                is_first = false;
            }
        });
    }
}
