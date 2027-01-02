//! Providers at work: they test their proxies.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;

use crate::config::{Group, Page, ProxyProvider, Source};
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

/// Reads a number of seconds. None are less than that.
fn seconds(number: isize) -> Duration {
    Duration::from_secs(u64::try_from(number).unwrap_or(0))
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
    pages: Vec<Page>,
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
    fn new(name: &str, source: ProxySource, stations: Vec<Arc<Station>>, pages: Vec<Page>) -> Self {
        Self {
            name: name.to_owned(),
            source,
            stations: stations.into(),
            pages,
            interval: Duration::ZERO,
            is_lazy: true,
            patience: patience(0),
            touched: Mutex::default(),
            tested: tokio::sync::Mutex::default(),
        }
    }

    /// Makes one of `proxy-providers`, with the proxies that the profile has itself. Its file is not read yet.
    pub fn of_profile(provider: &ProxyProvider) -> Self {
        let own = provider.proxies.iter();
        let stations = own.map(|one| Station::new(Arc::clone(one))).collect();
        let source = ProxySource::Profile(provider.source.clone());
        let pages = provider.tests.pages.clone();
        Self {
            interval: seconds(provider.tests.interval),
            is_lazy: provider.health_check.lazy,
            patience: patience(provider.health_check.timeout),
            ..Self::new(&provider.name, source, stations, pages)
        }
    }

    /// Makes one of the proxies that a group names.
    pub fn of_group(group: &Group, stations: Vec<Arc<Station>>) -> Self {
        let page = Page::new(&group.url, group.expected_status.clone());
        Self {
            interval: seconds(group.interval),
            is_lazy: group.lazy,
            patience: patience(group.timeout),
            ..Self::new(&group.name, ProxySource::Group, stations, vec![page])
        }
    }

    /// The proxies it has.
    pub fn stations(&self) -> &Arc<[Arc<Station>]> {
        &self.stations
    }

    /// Whether all of its proxies are known. Those in a file are not, even if others stand in for them.
    pub(crate) fn was_read(&self) -> bool {
        match &self.source {
            ProxySource::Profile(source) => *source == Source::Inline,
            ProxySource::Group => true,
        }
    }

    /// Whether it has nothing, not even what stands in for its file.
    pub(crate) fn lacks_all(&self) -> bool {
        !self.was_read() && self.stations.is_empty()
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
        let room = Semaphore::new(TESTS);
        let mut tests = Vec::new();
        for page in self.pages.iter().filter(|page| !page.url.is_empty()) {
            for station in self.stations.iter().filter(|one| page.is_for(one.name())) {
                tests.push(self.test(tunnel, page, station, &room));
            }
        }
        if tests.is_empty() {
            return;
        }
        join_all(tests).await;
        *tested = Some(Instant::now());
    }

    /// Tests one proxy with a page, once there is room.
    async fn test(
        &self,
        tunnel: &Arc<Tunnel>,
        page: &Page,
        station: &Arc<Station>,
        room: &Semaphore,
    ) {
        let _place = room.acquire().await;
        let (name, shown) = (station.name(), url::shown(&page.url));
        tunnel
            .log
            .debug(|| format!("Health Checking, proxy: {name}, url: {shown}"));
        let result = station.test(tunnel, &page.url, &page.expected, self.patience);
        let result = result.await;
        tunnel.log.debug(|| match result {
            Ok(delay) => {
                format!("Health Checked, proxy: {name}, url: {shown}, delay: {delay} ms")
            }
            Err(why) => {
                format!("Health Checked, proxy: {name}, url: {shown}, error: {why}")
            }
        });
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
