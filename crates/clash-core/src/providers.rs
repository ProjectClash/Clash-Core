//! Providers at work: they load their files, fetch newer ones, and test their proxies.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant, SystemTime};
use std::{fs, io};

use md5::{Digest, Md5};
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};

use crate::config::{Group, Map, ProxyProvider, RuleProvider, Source};
use crate::rules::{Ranges, RuleSet};
use crate::stations::{Station, join_all, patience};
use crate::tunnel::Tunnel;
use crate::url;

/// How long a file may take.
const FETCH_TIME: Duration = Duration::from_secs(20);
/// How long a file may be if the profile names no limit.
const LARGEST: usize = 1 << 30;
/// How long to wait after a file could not be fetched. It doubles each time, up to the usual interval.
const RETRY: Duration = Duration::from_secs(10);
/// How often a file on this machine is looked at.
const LOOK: Duration = Duration::from_secs(5);
/// How many proxies of a provider are tested at a time.
const TESTS: usize = 10;
/// How long a test of all proxies is good for.
const TEST_LASTS: Duration = Duration::from_secs(1);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What became of a file that was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Read {
    /// It is another one than before.
    New,
    /// It is the same.
    Same,
}

/// The file of a provider.
#[derive(Debug)]
pub struct File {
    name: String,
    source: Source,
    interval: Duration,
    state: Mutex<FileState>,
    /// Held while it is read, so that no older one comes after a newer one.
    reading: tokio::sync::Mutex<()>,
}

#[derive(Debug, Default)]
struct FileState {
    digest: Option<String>,
    updated: Option<SystemTime>,
    failures: u32,
}

impl File {
    fn new(name: &str, source: &Source, interval: isize) -> Self {
        let state = FileState {
            // What a profile has itself is as new as the profile.
            updated: (*source == Source::Inline).then(SystemTime::now),
            ..FileState::default()
        };
        Self {
            name: name.to_owned(),
            source: source.clone(),
            interval: Duration::from_secs(u64::try_from(interval).unwrap_or(0)),
            state: Mutex::new(state),
            reading: tokio::sync::Mutex::default(),
        }
    }

    /// Where it comes from.
    pub fn source(&self) -> &Source {
        &self.source
    }

    /// When it was last known to be new.
    pub fn updated(&self) -> Option<SystemTime> {
        lock(&self.state).updated
    }

    fn path(&self) -> Option<&Path> {
        match &self.source {
            Source::File(path) | Source::Http { path, .. } => Some(path),
            Source::Inline => None,
        }
    }

    /// Whether it is too old.
    fn is_old(&self) -> bool {
        let updated = lock(&self.state).updated;
        updated.is_none_or(|time| time.elapsed().is_ok_and(|age| age > self.interval))
    }

    /// How long to wait for the next one.
    fn pause(&self, usual: Duration) -> Duration {
        match lock(&self.state).failures {
            0 => usual,
            failures => RETRY
                .min(self.interval)
                .saturating_mul(1 << (failures - 1).min(20))
                .min(usual),
        }
    }
}

fn digest(bytes: &[u8]) -> String {
    Md5::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Something that is made from a file.
pub trait FromFile: Send + Sync + 'static {
    /// The file.
    fn file(&self) -> &File;

    /// Makes it anew. This may take a while.
    ///
    /// # Errors
    /// Returns why the file is of no use. Then the old one stays.
    fn take(&self, tunnel: &Arc<Tunnel>, bytes: &[u8]) -> Result<(), String>;

    /// What to do once there is a new one.
    fn changed(self: Arc<Self>, _: &Arc<Tunnel>) {}
}

/// Takes the bytes of a file, if they are others than before.
async fn put<T: FromFile>(
    one: &Arc<T>,
    tunnel: &Arc<Tunnel>,
    bytes: Vec<u8>,
    keeps: bool,
) -> Result<Read, String> {
    let digest = digest(&bytes);
    let file = one.file();
    if lock(&file.state).digest.as_ref() == Some(&digest) {
        let mut state = lock(&file.state);
        state.updated = Some(SystemTime::now());
        state.failures = 0;
        if keeps && let Some(path) = file.path() {
            // The time of the copy tells the next start how old it is. Without it, it is fetched once more.
            let _ = fs::File::options()
                .append(true)
                .open(path)
                .and_then(|copy| copy.set_modified(SystemTime::now()));
        }
        return Ok(Read::Same);
    }
    let taken = {
        let (one, tunnel) = (Arc::clone(one), Arc::clone(tunnel));
        // A large list takes a while. Others go on meanwhile.
        tokio::task::spawn_blocking(move || {
            one.take(&tunnel, &bytes)?;
            if keeps && let Some(path) = one.file().path() {
                write(path, &bytes).map_err(|why| why.to_string())?;
            }
            Ok(())
        })
    };
    let taken = taken.await.unwrap_or_else(|why| Err(why.to_string()));
    let mut state = lock(&file.state);
    if let Err(why) = taken {
        state.failures += 1;
        return Err(why);
    }
    state.digest = Some(digest);
    state.updated = Some(SystemTime::now());
    state.failures = 0;
    drop(state);
    Arc::clone(one).changed(tunnel);
    Ok(Read::New)
}

/// Writes a file. It takes its place only once it is whole.
fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(folder) = path.parent() {
        fs::create_dir_all(folder)?;
    }
    let mut part = path.as_os_str().to_owned();
    part.push(".part");
    let part = PathBuf::from(part);
    fs::write(&part, bytes)?;
    fs::rename(part, path)
}

/// Reads the file, or fetches it again.
///
/// # Errors
/// Returns why there is no new one.
pub async fn update<T: FromFile>(one: &Arc<T>, tunnel: &Arc<Tunnel>) -> Result<Read, String> {
    let file = one.file();
    let _reading = file.reading.lock().await;
    let read = match &file.source {
        Source::Inline => {
            lock(&file.state).updated = Some(SystemTime::now());
            return Ok(Read::Same);
        }
        Source::File(path) => read_file(path).await.map(Some),
        Source::Http {
            url,
            proxy,
            header,
            size_limit,
            ..
        } => fetch(file, tunnel, (url, proxy), header, *size_limit).await,
    };
    match read {
        Ok(Some(bytes)) => {
            put(
                one,
                tunnel,
                bytes,
                matches!(file.source, Source::Http { .. }),
            )
            .await
        }
        Ok(None) => {
            let mut state = lock(&file.state);
            state.updated = Some(SystemTime::now());
            state.failures = 0;
            Ok(Read::Same)
        }
        Err(why) => {
            lock(&file.state).failures += 1;
            Err(why)
        }
    }
}

/// Fetches a file. Gives nothing if the server says that it is the same as before.
async fn fetch(
    file: &File,
    tunnel: &Arc<Tunnel>,
    (url, proxy): (&str, &str),
    header: &Map<Vec<String>>,
    size_limit: i64,
) -> Result<Option<Vec<u8>>, String> {
    let mut fields: Vec<(String, Vec<u8>)> = Vec::new();
    for (name, values) in header.iter() {
        fields.extend(
            values
                .iter()
                .map(|value| (name.to_owned(), value.clone().into_bytes())),
        );
    }
    let uses_tags = tunnel.config().profile.etag_support;
    let known = lock(&file.state).digest.clone();
    let tag = tunnel.store.get().tags.get(url).cloned();
    if let Some((tag, _)) = tag.filter(|(_, digest)| uses_tags && known.as_ref() == Some(digest)) {
        fields.push(("If-None-Match".to_owned(), tag.into_bytes()));
    }
    let asks_if_new = fields
        .last()
        .is_some_and(|(name, _)| name == "If-None-Match");
    let room = usize::try_from(size_limit)
        .ok()
        .filter(|limit| *limit > 0)
        .unwrap_or(LARGEST);
    let answer = timeout(FETCH_TIME, tunnel.get(url, proxy, fields, room)).await;
    let answer = answer.unwrap_or_else(|_| Err("context deadline exceeded".to_owned()))?;
    let usage = answer.get("subscription-userinfo");
    if !usage.is_empty() {
        tunnel
            .store
            .change(|kept| drop(kept.usage.insert(file.name.clone(), usage.to_owned())));
    }
    if asks_if_new && answer.status == 304 {
        return Ok(None);
    }
    if !(200..300).contains(&answer.status) {
        return Err(answer.shown_status());
    }
    if uses_tags {
        let tag = (answer.get("ETag").to_owned(), digest(&answer.body));
        tunnel.store.change(|kept| {
            if tag.0.is_empty() {
                kept.tags.remove(url);
            } else {
                kept.tags.insert(url.to_owned(), tag);
            }
        });
    }
    Ok(Some(answer.body))
}

/// Loads the copy of a file, or fetches the file if there is none, and looks for newer ones from then on.
///
/// # Errors
/// Returns why there is none. It is tried again later.
pub async fn start<T: FromFile>(one: &Arc<T>, tunnel: &Arc<Tunnel>) -> Result<(), String> {
    let file = one.file();
    let mut loaded = Err(String::new());
    if let Some(path) = file.path()
        && let Ok(bytes) = read_file(path).await
    {
        loaded = put(one, tunnel, bytes, false).await;
        // It is as old as the copy.
        let changed = fs::metadata(path).and_then(|copy| copy.modified()).ok();
        lock(&file.state).updated = changed;
    }
    let was_there = loaded.is_ok();
    if !was_there {
        lock(&file.state).failures = 0;
        loaded = update(one, tunnel).await;
    }
    let (weak, source) = (Arc::downgrade(tunnel), Arc::clone(one));
    match file.source {
        Source::Http { .. } if !file.interval.is_zero() => {
            let is_old = was_there && file.is_old();
            tunnel.spawn(async move { fetch_again(&source, &weak, is_old).await });
        }
        Source::File(_) => tunnel.spawn(async move { look_again(&source, &weak).await }),
        _ => {}
    }
    loaded.map(drop)
}

async fn read_file(path: &Path) -> Result<Vec<u8>, String> {
    let path = path.to_owned();
    let read = tokio::task::spawn_blocking(move || fs::read(path)).await;
    read.map_err(|why| why.to_string())?
        .map_err(|why| why.to_string())
}

/// Updates, and tells what came of it.
async fn update_and_tell<T: FromFile>(one: &Arc<T>, tunnel: &Arc<Tunnel>) {
    let name = &one.file().name;
    match update(one, tunnel).await {
        Ok(Read::New) => tunnel
            .log
            .info(|| format!("[Provider] {name}'s content update")),
        Ok(Read::Same) => tunnel
            .log
            .debug(|| format!("[Provider] {name}'s content doesn't change")),
        Err(why) => tunnel
            .log
            .error(|| format!("[Provider] {name} pull error: {why}")),
    }
}

/// Fetches a file again and again.
async fn fetch_again<T: FromFile>(one: &Arc<T>, tunnel: &Weak<Tunnel>, is_old: bool) {
    let file = one.file();
    if is_old && let Some(tunnel) = tunnel.upgrade() {
        let name = &file.name;
        tunnel
            .log
            .warn(|| format!("[Provider] {name} not updated for a long time, force refresh"));
        update_and_tell(one, &tunnel).await;
    }
    let age = file
        .updated()
        .and_then(|time| time.elapsed().ok())
        .unwrap_or_default();
    let mut usual = file.interval.saturating_sub(age);
    loop {
        sleep(file.pause(usual)).await;
        let Some(tunnel) = tunnel.upgrade() else {
            return;
        };
        update_and_tell(one, &tunnel).await;
        usual = file.interval;
    }
}

/// Reads a file of this machine again once it changed.
async fn look_again<T: FromFile>(one: &Arc<T>, tunnel: &Weak<Tunnel>) {
    let seen = || {
        let file = fs::metadata(one.file().path()?).ok()?;
        Some((file.modified().ok()?, file.len()))
    };
    let mut last = seen();
    loop {
        sleep(LOOK).await;
        let now = seen();
        if now.is_some() && now != last {
            let Some(tunnel) = tunnel.upgrade() else {
                return;
            };
            update_and_tell(one, &tunnel).await;
        }
        last = now;
    }
}

/// The page that proxies are tested with.
#[derive(Debug)]
struct Page {
    url: String,
    expected: Ranges<u16>,
}

/// Where the proxies of a provider come from.
pub enum ProxySource {
    /// A provider of the profile, by its name, with its file.
    Profile(Box<File>),
    /// A group that names them.
    Group,
}

/// Proxies that are tested together.
pub struct Provider {
    /// Its name.
    pub name: String,
    /// Where they come from.
    pub source: ProxySource,
    stations: Mutex<Arc<[Arc<Station>]>>,
    /// Counts how often they changed.
    version: AtomicU64,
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
            stations: Mutex::new(stations.into()),
            version: AtomicU64::new(0),
            page,
            interval: Duration::ZERO,
            is_lazy: true,
            patience: patience(0),
            touched: Mutex::default(),
            tested: tokio::sync::Mutex::default(),
        }
    }

    /// Makes one of `proxy-providers`.
    pub fn of_profile(provider: &ProxyProvider) -> Self {
        let own = provider.proxies.iter();
        let stations = own
            .map(|one| Station::new(Arc::clone(one), &provider.name))
            .collect();
        let file = File::new(&provider.name, &provider.source, provider.interval);
        let health = &provider.health_check;
        let page = Page {
            url: health.url.clone(),
            expected: if health.url.is_empty() {
                Ranges::default()
            } else {
                provider.expected_status.clone()
            },
        };
        // Without a page of its own there is no interval, unless a group brings one with its page.
        let has_page = !health.url.is_empty() || !provider.tests.is_empty();
        Self {
            interval: Duration::from_secs(
                u64::try_from(health.interval)
                    .ok()
                    .filter(|_| has_page)
                    .unwrap_or(0),
            ),
            is_lazy: health.lazy,
            patience: patience(health.timeout),
            ..Self::new(
                &provider.name,
                ProxySource::Profile(Box::new(file)),
                stations,
                page,
            )
        }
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

    /// Makes the one that has all proxies of the profile.
    pub fn of_all(stations: Vec<Arc<Station>>) -> Self {
        let page = Page {
            url: String::new(),
            expected: Ranges::default(),
        };
        Self::new("default", ProxySource::Group, stations, page)
    }

    /// The proxies it has now.
    #[must_use]
    pub fn stations(&self) -> Arc<[Arc<Station>]> {
        Arc::clone(&lock(&self.stations))
    }

    /// Whether its proxies are known. Those in a file are not before that was read once.
    pub(crate) fn was_read(&self) -> bool {
        match &self.source {
            ProxySource::Profile(file) => {
                *file.source() == Source::Inline
                    || self.version() > 0
                    || !self.stations().is_empty()
            }
            ProxySource::Group => true,
        }
    }

    /// Changes whenever the proxies do.
    pub(crate) fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }

    /// Notes that it is in use. Then its proxies are tested even if it is lazy.
    pub(crate) fn touch(&self) {
        *lock(&self.touched) = Some(Instant::now());
    }

    /// The page that its proxies are tested with.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.page.url
    }

    /// The answers that count as working.
    #[must_use]
    pub fn expected(&self) -> &Ranges<u16> {
        &self.page.expected
    }

    /// Tests all proxies. Whoever asks again at once waits for the same tests.
    pub(crate) async fn check(&self, tunnel: &Arc<Tunnel>) {
        let mut tested = self.tested.lock().await;
        if tested.is_some_and(|last| last.elapsed() < TEST_LASTS) {
            return;
        }
        let stations = self.stations();
        if stations.is_empty() {
            // Those that come soon are not to wait for the next turn.
            return;
        }
        let provider = tunnel.config().outbounds.providers.get(&self.name);
        let provider = provider.filter(|_| matches!(self.source, ProxySource::Profile(_)));
        let mut tests = Vec::new();
        let url = self.page.url.trim();
        if !url.is_empty() {
            tests.extend(
                stations
                    .iter()
                    .map(|station| (station, url, &self.page.expected)),
            );
        }
        for page in provider.iter().flat_map(|provider| &provider.tests) {
            let own = stations
                .iter()
                .filter(|station| page.is_for(station.name()));
            tests.extend(own.map(|station| (station, &*page.url, &page.expected_status)));
        }
        let room = Semaphore::new(TESTS);
        join_all(tests.into_iter().map(|(station, url, expected)| {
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

impl FromFile for Provider {
    fn file(&self) -> &File {
        match &self.source {
            ProxySource::Profile(file) => file,
            ProxySource::Group => &NO_FILE,
        }
    }

    fn take(&self, tunnel: &Arc<Tunnel>, bytes: &[u8]) -> Result<(), String> {
        let provider = tunnel.config().outbounds.providers.get(&self.name);
        let provider = provider.ok_or("there is no such provider")?;
        let proxies = provider.read_file(bytes).map_err(|why| why.0)?;
        let stations = proxies.into_iter().map(|one| Station::new(one, &self.name));
        *lock(&self.stations) = stations.collect();
        self.version.fetch_add(1, Ordering::Release);
        Ok(())
    }

    fn changed(self: Arc<Self>, tunnel: &Arc<Tunnel>) {
        if !self.interval.is_zero() {
            let then = Arc::clone(tunnel);
            tunnel.spawn(async move { self.check(&then).await });
        }
    }
}

/// Stands in where there is none.
static NO_FILE: std::sync::LazyLock<File> =
    std::sync::LazyLock::new(|| File::new("", &Source::Inline, 0));

/// One of `rule-providers` at work.
#[derive(Debug)]
pub struct RuleSource {
    /// Its name.
    pub name: String,
    file: File,
}

impl RuleSource {
    /// Makes one.
    pub fn new(provider: &RuleProvider) -> Self {
        Self {
            name: provider.name.clone(),
            file: File::new(&provider.name, &provider.source, provider.interval),
        }
    }
}

impl FromFile for RuleSource {
    fn file(&self) -> &File {
        &self.file
    }

    fn take(&self, tunnel: &Arc<Tunnel>, bytes: &[u8]) -> Result<(), String> {
        let config = tunnel.config();
        let provider = config
            .rule_providers
            .get(&self.name)
            .ok_or("there is no such provider")?;
        let mut warn = |why: String| tunnel.log.warn(|| why);
        let read = RuleSet::read(
            bytes,
            provider.behavior,
            provider.format,
            &config.geo,
            &mut warn,
        );
        provider.rules.put(read.map_err(|why| why.0)?);
        Ok(())
    }
}
