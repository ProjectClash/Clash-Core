//! Providers at work: they test their proxies.

use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::config::{Group, Page, ProxyProvider, Source};
use crate::stations::{Station, join_all, patience};
use crate::tunnel::Tunnel;
use crate::url;

/// How many tests of a provider go on at a time.
const TESTS: usize = 10;
/// How long a test of all proxies is good for.
const TEST_LASTS: Duration = Duration::from_secs(1);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Proxies that are tested together: those of one of `proxy-providers`, or those that a group names.
pub struct Provider {
    name: String,
    stations: Arc<[Arc<Station>]>,
    /// Whether `stations` are its proxies. Those in a file are not known, as nobody reads it yet.
    is_read: bool,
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

/// Reads a number of seconds.
fn seconds(number: isize) -> Duration {
    Duration::from_secs(u64::try_from(number).unwrap_or(0))
}

impl Provider {
    /// Makes one of `proxy-providers`. If its proxies are in a file it has none, and not those of `payload` either: they only
    /// stand in for the others.
    pub fn of_profile(provider: &ProxyProvider) -> Self {
        let is_read = provider.source == Source::Inline;
        let own = provider.proxies.iter().filter(|_| is_read);
        let check = &provider.health_check;
        let mut pages = vec![Page::new(&check.url, &provider.expected_status)];
        pages.extend_from_slice(&provider.pages);
        pages.retain(|page| !page.url.is_empty());
        Self {
            name: provider.name.clone(),
            stations: own.map(|one| Station::new(Arc::clone(one))).collect(),
            is_read,
            pages,
            interval: seconds(provider.test_interval),
            is_lazy: check.lazy,
            patience: patience(check.timeout),
            touched: Mutex::default(),
            tested: tokio::sync::Mutex::default(),
        }
    }

    /// Makes one of the proxies that a group names.
    pub fn of_group(group: &Group, stations: Vec<Arc<Station>>) -> Self {
        let page = Page::new(&group.url, &group.expected_status);
        Self {
            name: group.name.clone(),
            stations: stations.into(),
            is_read: true,
            pages: Vec::from_iter((!page.url.is_empty()).then_some(page)),
            interval: seconds(group.interval),
            is_lazy: group.lazy,
            patience: patience(group.timeout),
            touched: Mutex::default(),
            tested: tokio::sync::Mutex::default(),
        }
    }

    /// Its name.
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// The proxies it has, if they are known.
    pub(crate) fn stations(&self) -> Option<&[Arc<Station>]> {
        self.is_read.then_some(&*self.stations)
    }

    /// Notes that it is in use. Then its proxies are tested even if it is lazy.
    pub(crate) fn touch(&self) {
        *lock(&self.touched) = Some(Instant::now());
    }

    /// All that is tested: each proxy with each page that is for it.
    fn tests(&self) -> Vec<(&Page, &Arc<Station>)> {
        let mut tests = Vec::new();
        for page in &self.pages {
            let own = self.stations.iter();
            let own = own.filter(|station| page.is_for(station.name()));
            tests.extend(own.map(|station| (page, station)));
        }
        tests
    }

    /// Tests all proxies with each page. Whoever asks again at once waits for the same tests.
    pub(crate) async fn check(&self, tunnel: &Arc<Tunnel>) {
        let mut tested = self.tested.lock().await;
        if tested.is_some_and(|last| last.elapsed() < TEST_LASTS) {
            return;
        }
        let tests = self.tests();
        let begun = AtomicUsize::new(0);
        let work = || async {
            while let Some((page, station)) = tests.get(begun.fetch_add(1, Ordering::Relaxed)) {
                self.test(tunnel, page, station).await;
            }
        };
        join_all((0..TESTS).map(|_| work())).await;
        *tested = Some(Instant::now());
    }

    async fn test(&self, tunnel: &Arc<Tunnel>, page: &Page, station: &Arc<Station>) {
        let (name, shown) = (station.name(), url::shown(&page.url));
        tunnel
            .log
            .debug(|| format!("Health Checking, proxy: {name}, url: {shown}"));
        let result = station
            .test(tunnel, &page.url, &page.expected, self.patience)
            .await;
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
        if self.interval.is_zero() || self.stations.is_empty() {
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

#[cfg(test)]
impl Provider {
    /// How often its proxies are tested, whether also while nobody uses them, and each page with its proxies.
    pub(crate) fn plan(&self) -> String {
        let tests = self.tests();
        let pages = self.pages.iter().map(|page| {
            let own = tests.iter().filter(|(one, _)| std::ptr::eq(*one, page));
            let own: Vec<_> = own.map(|(_, station)| station.name()).collect();
            let expected = (page.expected.0.iter()).map(|range| range.start().to_string());
            let expected = expected.reduce(|all, one| all + "," + &one);
            let expected = expected.as_deref().unwrap_or("*");
            format!("{} {expected} {}", page.url, own.join(" "))
        });
        let pages: Vec<_> = pages.collect();
        let when = if self.is_lazy { "if used" } else { "always" };
        format!("{:?} {when}: {}", self.interval, pages.join(", "))
    }
}
