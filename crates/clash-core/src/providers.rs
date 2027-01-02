//! Providers at work: they test their proxies, and keep their files on the disk.

use std::collections::HashMap;
use std::fmt::{self, Write as _};
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use tokio::sync::Notify;
use tokio::time::MissedTickBehavior;

use crate::config::{Group, Outbound, Page, ProxyProvider, Source};
use crate::stations::{Station, join_all, patience};
use crate::tunnel::Tunnel;
use crate::url;

// It belongs beside the other modules in `lib.rs`.
#[path = "renewal.rs"]
pub mod renewal;

/// How many tests of a provider go on at a time.
const TESTS: usize = 10;
/// How long a test of all proxies is good for.
const TEST_LASTS: Duration = Duration::from_secs(1);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The proxies that the file of a provider brought while the profile was at work. Only the last ones are kept.
#[derive(Debug, Default)]
pub struct Arrivals {
    /// Counts how often there were new ones.
    version: AtomicU64,
    proxies: Mutex<Vec<Arc<Outbound>>>,
    came: Notify,
}

impl Arrivals {
    /// Takes new ones.
    pub(crate) fn put(&self, proxies: Vec<Arc<Outbound>>) {
        let mut place = lock(&self.proxies);
        let old = std::mem::replace(&mut *place, proxies);
        self.version.fetch_add(1, Ordering::Release);
        drop(place);
        drop(old);
        self.came.notify_one();
    }

    /// How often there were new ones. Asked for each connection, so this takes no lock.
    pub(crate) fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }

    /// The last ones, with how many times there were some.
    pub(crate) fn last(&self) -> (u64, Vec<Arc<Outbound>>) {
        let proxies = lock(&self.proxies);
        (self.version(), proxies.clone())
    }
}

/// The proxies of a provider, with the version that they are of.
#[derive(Clone)]
struct Later {
    version: u64,
    stations: Arc<[Arc<Station>]>,
}

/// Proxies that are tested together: those of one of `proxy-providers`, or those that a group names.
pub struct Provider {
    name: String,
    /// Those it began with.
    stations: Arc<[Arc<Station>]>,
    /// Whether `stations` are its proxies. Those in a file are not known if it was not there when the profile was put to work.
    is_read: bool,
    /// Whether its proxies are in a file, so that others may come.
    may_change: bool,
    arrivals: Arc<Arrivals>,
    /// Those that came later, once a group asked for them. Until then groups have the ones it began with, and these are tested.
    later: Mutex<Option<Later>>,
    /// Those that stand in for the file as long as it was not read.
    stand_ins: Arc<[Arc<Station>]>,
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
    /// Makes one of `proxy-providers`. If its proxies are in a file that was not read it has none, and not those of `payload`
    /// either: they only stand in for the others.
    pub fn of_profile(provider: &ProxyProvider) -> Self {
        let is_read = provider.source == Source::Inline || provider.is_loaded;
        let stand_ins = provider.proxies.iter().filter(|_| !is_read);
        let own = provider.proxies.iter().filter(|_| is_read);
        let check = &provider.health_check;
        let mut pages = vec![Page::new(&check.url, &provider.expected_status)];
        pages.extend_from_slice(&provider.pages);
        pages.retain(|page| !page.url.is_empty());
        Self {
            name: provider.name.clone(),
            stations: own.map(|one| Station::new(Arc::clone(one))).collect(),
            is_read,
            may_change: provider.source != Source::Inline,
            arrivals: Arc::clone(&provider.arrivals),
            later: Mutex::default(),
            stand_ins: (stand_ins.map(|one| Station::new(Arc::clone(one)))).collect(),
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
            may_change: false,
            arrivals: Arc::default(),
            later: Mutex::default(),
            stand_ins: Arc::default(),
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

    /// The proxies it has now, or what stands in for them as long as its file was not read. Whoever asked once is told of when there
    /// are others. One that is the same as before stays as it is, with all that is known of it.
    #[allow(
        dead_code,
        reason = "`stations` asks for it once the members of a group may change"
    )]
    pub(crate) fn members(&self) -> Arc<[Arc<Station>]> {
        let mut later = lock(&self.later);
        let known = later.get_or_insert_with(|| Later {
            version: 0,
            stations: Arc::clone(if self.is_read {
                &self.stations
            } else {
                &self.stand_ins
            }),
        });
        if known.version != self.arrivals.version() {
            let (version, proxies) = self.arrivals.last();
            let old: HashMap<_, _> = (known.stations.iter())
                .map(|station| (station.name(), station))
                .collect();
            let station = |one: Arc<Outbound>| match (old.get(one.name()), &*one) {
                (Some(old), Outbound::Proxy(new)) if matches!(&*old.outbound, Outbound::Proxy(known) if known == new) => {
                    Arc::clone(old)
                }
                _ => Station::new(one),
            };
            let stations = proxies.into_iter().map(station).collect();
            *known = Later { version, stations };
        }
        Arc::clone(&known.stations)
    }

    /// The proxies that groups have.
    fn in_use(&self) -> Arc<[Arc<Station>]> {
        let later = lock(&self.later);
        let later = later.as_ref().map(|later| &later.stations);
        Arc::clone(later.unwrap_or(&self.stations))
    }

    /// The proxies it began with, if they are known.
    pub(crate) fn stations(&self) -> Option<&[Arc<Station>]> {
        self.is_read.then_some(&*self.stations)
    }

    /// Notes that it is in use. Then its proxies are tested even if it is lazy.
    pub(crate) fn touch(&self) {
        *lock(&self.touched) = Some(Instant::now());
    }

    /// All that is tested: each proxy with each page that is for it.
    fn tests<'a>(&'a self, stations: &'a [Arc<Station>]) -> Vec<(&'a Page, &'a Arc<Station>)> {
        let mut tests = Vec::new();
        for page in &self.pages {
            let own = stations.iter();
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
        let stations = self.in_use();
        let tests = self.tests(&stations);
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
        let may_change = self.may_change;
        if !may_change && (self.interval.is_zero() || self.stations.is_empty()) {
            return;
        }
        let (provider, weak) = (Arc::clone(self), Arc::downgrade(tunnel));
        tunnel.spawn(async move {
            let is_tested = !provider.interval.is_zero();
            // Without an interval nobody waits for it.
            let every = provider.interval.max(Duration::from_secs(1));
            let mut turns = tokio::time::interval(every);
            turns.set_missed_tick_behavior(MissedTickBehavior::Delay);
            let (mut is_first, mut is_read) = (true, provider.is_read);
            loop {
                let has_come = tokio::select! {
                    _ = turns.tick(), if is_tested => false,
                    () = provider.arrivals.came.notified(), if may_change => true,
                };
                let Some(tunnel) = weak.upgrade() else { return };
                if has_come {
                    provider.follow(&tunnel, !is_read, is_tested).await;
                    is_read = true;
                    continue;
                }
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

    /// Does what has to be done once other proxies came, if groups ask for them. `are_first` says that something stood in for
    /// them until now.
    async fn follow(&self, tunnel: &Arc<Tunnel>, are_first: bool, is_tested: bool) {
        if lock(&self.later).is_none() {
            return;
        }
        self.members();
        if are_first {
            self.end_stand_ins(tunnel);
        }
        if is_tested {
            self.tested.lock().await.take();
            self.check(tunnel).await;
        }
    }

    /// Ends the connections that went through what stood in for its proxies.
    fn end_stand_ins(&self, tunnel: &Arc<Tunnel>) {
        for open in tunnel.connections.all() {
            if self.stood_in(&tunnel.config().outbounds.by_name, &open.chain) {
                open.close();
            }
        }
    }

    /// Whether a connection goes through what stands in for its proxies. Its stations come with the last first.
    fn stood_in(&self, by_name: &HashMap<String, Arc<Outbound>>, chain: &[String]) -> bool {
        chain.windows(2).any(|pair| {
            let [member, group] = pair else { return false };
            let Some(Outbound::Group(group)) = by_name.get(group).map(|one| &**one) else {
                return false;
            };
            // A name that the group has itself means that proxy.
            group.providers.contains(&self.name)
                && !group.proxies.contains(member)
                && (self.stand_ins.iter().any(|one| one.name() == member)
                    || group.empty_fallback == *member)
        })
    }
}

/// What tells a file from another one without reading it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    length: u64,
    /// When it was last changed, in nanoseconds since 1970.
    changed: u128,
}

impl Stamp {
    fn of(file: &fs::Metadata) -> Self {
        let changed = file.modified().unwrap_or(UNIX_EPOCH);
        let changed = changed.duration_since(UNIX_EPOCH).unwrap_or_default();
        Self {
            length: file.len(),
            changed: changed.as_nanos(),
        }
    }

    /// That of the file at a place, if there is one.
    pub fn at(path: &Path) -> Option<Self> {
        let file = fs::metadata(path).ok()?;
        file.is_file().then(|| Self::of(&file))
    }

    /// When the file was last changed.
    pub fn time(self) -> SystemTime {
        let nanos = u64::try_from(self.changed).unwrap_or(u64::MAX);
        UNIX_EPOCH + Duration::from_nanos(nanos)
    }

    /// Reads two words.
    fn read<'a>(mut words: impl Iterator<Item = &'a str>) -> Option<Self> {
        Some(Self {
            length: words.next()?.parse().ok()?,
            changed: words.next()?.parse().ok()?,
        })
    }
}

impl fmt::Display for Stamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.length, self.changed)
    }
}

/// What is known about the file at a place. It lies beside the file, if there is something to say.
#[derive(Debug, Default, PartialEq)]
pub struct Note {
    /// What the server calls the file with this stamp, and what tells the address of the server.
    pub tag: Option<(Stamp, String, String)>,
    /// The length and the digest of a file with which the process ended while it was read.
    fatal: Option<(u64, String)>,
}

/// How long a tag may be that is kept.
const LONGEST_TAG: usize = 1024;

impl Note {
    fn read(text: &str) -> Self {
        let mut note = Self::default();
        for line in text.lines() {
            let mut words = line.splitn(5, ' ');
            match words.next() {
                Some("tag") => {
                    let stamp = Stamp::read(&mut words);
                    if let (Some(stamp), Some(from), Some(tag)) =
                        (stamp, words.next(), words.next())
                    {
                        note.tag = Some((stamp, from.to_owned(), tag.to_owned()));
                    }
                }
                Some("fatal") => {
                    let length = words.next().and_then(|word| word.parse().ok());
                    if let (Some(length), Some(digest)) = (length, words.next()) {
                        note.fatal = Some((length, digest.to_owned()));
                    }
                }
                _ => {}
            }
        }
        note
    }

    fn write(&self) -> String {
        let mut text = String::new();
        if let Some((stamp, from, tag)) = &self.tag {
            let _ = writeln!(text, "tag {stamp} {from} {tag}");
        }
        if let Some((length, digest)) = &self.fatal {
            let _ = writeln!(text, "fatal {length} {digest}");
        }
        text
    }

    /// Whether a tag can be kept and sent again.
    pub fn takes(tag: &str) -> bool {
        !tag.is_empty()
            && tag.len() <= LONGEST_TAG
            && tag.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
    }
}

/// Where the file of a provider is kept on the disk. What belongs to it lies beside it:
///
/// - `.part`: what has come so far of a newer one;
/// - `.building`: there only while something is made of the file or the part. If it is there at the start, that ended the process;
/// - `.note`: see [`Note`].
#[derive(Debug)]
pub struct Place {
    /// The file.
    pub path: PathBuf,
    locks: Arc<Locks>,
}

/// Held by whoever works at a place, whatever core or profile that is for.
#[derive(Debug, Default)]
struct Locks {
    /// While something comes.
    coming: Mutex<()>,
    /// While something is made of what is there, which never waits for anyone.
    building: Mutex<()>,
}

static LOCKS: LazyLock<Mutex<HashMap<PathBuf, Weak<Locks>>>> = LazyLock::new(Mutex::default);

/// The names of what lies beside a file end with these.
pub const BESIDE: [&str; 4] = [".part", ".building", ".note", ".note.part"];

/// The digest of a file, in hex.
fn digest(mut file: impl Read) -> io::Result<String> {
    let (mut digest, mut buffer) = (Sha256::new(), vec![0; PIECE]);
    loop {
        match file.read(&mut buffer)? {
            0 => return Ok(hex(&digest.finalize())),
            count => digest.update(&buffer[..count]),
        }
    }
}

/// Writes bytes in hex.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// How much of a file is read or written at once.
const PIECE: usize = 64 << 10;

/// Which file something is made of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Which {
    /// That which is there.
    Kept,
    /// That which came.
    Part,
}

/// Why nothing was made of a file.
#[derive(Debug)]
pub enum NotBuilt {
    /// It cannot be opened.
    Closed(String),
    /// The process ended the last time.
    Fatal,
}

/// Takes the mark away, also if what it stands for panics.
struct Mark(PathBuf);

impl Drop for Mark {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

impl Place {
    pub fn new(path: PathBuf) -> Self {
        let mut all = lock(&LOCKS);
        all.retain(|_, locks| locks.strong_count() > 0);
        let known = all.get(&path).and_then(Weak::upgrade);
        let locks = known.unwrap_or_else(|| {
            let locks = Arc::default();
            all.insert(path.clone(), Arc::downgrade(&locks));
            locks
        });
        Self { path, locks }
    }

    fn beside(&self, end: &str) -> PathBuf {
        let mut path = self.path.clone().into_os_string();
        path.push(end);
        path.into()
    }

    fn of(&self, which: Which) -> PathBuf {
        match which {
            Which::Kept => self.path.clone(),
            Which::Part => self.beside(".part"),
        }
    }

    pub fn note(&self) -> Note {
        // There is none, mostly.
        fs::read_to_string(self.beside(".note"))
            .map_or_else(|_| Note::default(), |text| Note::read(&text))
    }

    /// Writes the note. It is a help only, so that nothing fails if it cannot be written.
    pub fn set_note(&self, note: &Note) {
        let path = self.beside(".note");
        if *note == Note::default() {
            let _ = fs::remove_file(path);
            return;
        }
        // One that is cut short says nothing wrong: a digest or a tag that is not whole fits nothing. But it would be lost.
        let new = self.beside(".note.part");
        let written = fs::write(&new, note.write()).and_then(|()| fs::rename(&new, &path));
        if written.is_err() {
            let _ = fs::remove_file(&new);
        }
    }

    /// Looks for what an earlier process left behind. Gives what something was made of when it ended, if that is still there.
    pub fn recover(&self) -> Option<Which> {
        let _building = lock(&self.locks.building);
        // If something comes right now, the part is not left behind.
        let coming = self.locks.coming.try_lock();
        let mark = self.beside(".building");
        let mut left = None;
        if let Ok(text) = fs::read_to_string(&mark) {
            let (which, stamp) = text.split_once(' ').unwrap_or_default();
            let which = if which == "part" {
                Which::Part
            } else {
                Which::Kept
            };
            let stamp = Stamp::read(stamp.split(' '));
            left = (stamp.is_some() && Stamp::at(&self.of(which)) == stamp).then_some(which);
            if left == Some(Which::Part) {
                // It is gone after this. Only one part is read at a time, so there is no doubt that it was this one.
                self.blame(Which::Part);
            }
            let _ = fs::remove_file(&mark);
        }
        if coming.is_ok() {
            let _ = fs::remove_file(self.of(Which::Part));
        }
        left
    }

    /// Notes that a file ended the process, with its digest, so that nobody tries the same one again.
    pub fn blame(&self, which: Which) {
        let path = self.of(which);
        let length = fs::metadata(&path).map(|file| file.len());
        if let (Ok(length), Ok(digest)) = (length, File::open(&path).and_then(digest)) {
            let fatal = Some((length, digest));
            self.set_note(&Note {
                fatal,
                ..self.note()
            });
        }
    }

    /// Makes something of a file, unless that ended the process before. Gives the stamp of the file, too.
    pub fn build<T>(
        &self,
        which: Which,
        build: impl FnOnce(File) -> T,
    ) -> Result<(T, Stamp), NotBuilt> {
        let closed = |why: io::Error| NotBuilt::Closed(why.to_string());
        let _building = lock(&self.locks.building);
        let path = self.of(which);
        let file = File::open(&path).map_err(closed)?;
        let known = file.metadata().map_err(closed)?;
        let stamp = Stamp::of(&known);
        if let Some((length, fatal)) = self.note().fatal
            && length == stamp.length
            && File::open(&path)
                .and_then(digest)
                .is_ok_and(|own| own == fatal)
        {
            return Err(NotBuilt::Fatal);
        }
        let which = if which == Which::Part { "part" } else { "kept" };
        // Where nothing can be written, it goes without.
        let mark = Mark(self.beside(".building"));
        let _ = fs::write(&mark.0, format!("{which} {stamp}"));
        let built = build(file);
        drop(mark);
        Ok((built, stamp))
    }

    /// Waits until what came is on the disk. Without this a machine that stops may have the new name with nothing behind it.
    pub fn finish_part(&self) -> io::Result<()> {
        File::open(self.of(Which::Part))?.sync_all()
    }

    /// Puts what came in the place of what is there. Gives the stamp of it.
    pub fn replace(&self) -> io::Result<Option<Stamp>> {
        let part = self.of(Which::Part);
        if fs::symlink_metadata(&self.path).is_ok_and(|file| file.is_symlink()) {
            // A link stays one, and the file it leads to is the one that changes. That one may lie on another disk.
            let target = fs::canonicalize(&self.path)?;
            let mut beside = target.clone().into_os_string();
            beside.push(".part");
            let copied = fs::copy(&part, &beside).and_then(|_| fs::rename(&beside, &target));
            if copied.is_err() {
                let _ = fs::remove_file(&beside);
            }
            copied?;
        } else {
            fs::rename(part, &self.path)?;
        }
        let note = self.note();
        if note.fatal.is_some() {
            self.set_note(&Note {
                fatal: None,
                ..note
            });
        }
        Ok(Stamp::at(&self.path))
    }

    /// Notes that the file is as new as it can be. The next start sees by that how old it is.
    pub fn touch(&self) -> Option<Stamp> {
        // If that is not possible, it is fetched once more then.
        let _ = (File::options().append(true).open(&self.path))
            .and_then(|file| file.set_modified(SystemTime::now()));
        Stamp::at(&self.path)
    }
}

/// A newer file while it comes. As long as it is the same as the one that is there, nothing is written.
pub struct Incoming<'a> {
    place: &'a Place,
    /// Held as long as it comes, and as long as the part is there.
    _coming: MutexGuard<'a, ()>,
    /// The one that is there.
    old: Option<BufReader<File>>,
    part: Option<BufWriter<File>>,
    /// How much came.
    length: u64,
}

impl<'a> Incoming<'a> {
    /// Begins. If another one is on its way to the same place, this waits until that is over.
    pub fn new(place: &'a Place) -> Self {
        let coming = lock(&place.locks.coming);
        let old = File::open(&place.path).ok();
        Self {
            place,
            _coming: coming,
            old: old.map(|file| BufReader::with_capacity(PIECE, file)),
            part: None,
            length: 0,
        }
    }

    pub fn add(&mut self, bytes: &[u8]) -> io::Result<()> {
        if self.part.is_none() && !self.is_same(bytes) {
            self.part_ways()?;
        }
        if let Some(part) = &mut self.part {
            part.write_all(bytes)?;
        }
        self.length += bytes.len() as u64;
        Ok(())
    }

    /// Whether the next bytes are those of the file that is there.
    fn is_same(&mut self, mut bytes: &[u8]) -> bool {
        let Some(old) = &mut self.old else {
            return false;
        };
        while !bytes.is_empty() {
            let known = match io::BufRead::fill_buf(old) {
                Ok(known) if !known.is_empty() => known,
                _ => return false,
            };
            let count = known.len().min(bytes.len());
            if known[..count] != bytes[..count] {
                return false;
            }
            bytes = &bytes[count..];
            io::BufRead::consume(old, count);
        }
        true
    }

    /// Begins a file of its own with what was the same.
    fn part_ways(&mut self) -> io::Result<()> {
        self.old = None;
        if let Some(folder) = self.place.path.parent() {
            fs::create_dir_all(folder)?;
        }
        let mut part = File::create(self.place.of(Which::Part))?;
        if self.length > 0 {
            let same = File::open(&self.place.path)?.take(self.length);
            if io::copy(&mut { same }, &mut part)? != self.length {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
        self.part = Some(BufWriter::with_capacity(PIECE, part));
        Ok(())
    }

    /// Ends it. Gives where what came is: in the file that was there, or in the part.
    pub fn finish(&mut self) -> io::Result<Which> {
        if let Some(old) = &mut self.old
            && io::BufRead::fill_buf(old)?.is_empty()
        {
            return Ok(Which::Kept);
        }
        if self.part.is_none() {
            self.part_ways()?;
        }
        if let Some(part) = &mut self.part {
            part.flush()?;
        }
        Ok(Which::Part)
    }

    /// Opens what came.
    pub fn open(&self, which: Which) -> io::Result<File> {
        File::open(self.place.of(which))
    }
}

/// What is not put in its place by then is of no use.
impl Drop for Incoming<'_> {
    fn drop(&mut self) {
        if self.part.take().is_some() {
            let _ = fs::remove_file(self.place.of(Which::Part));
        }
    }
}

#[cfg(test)]
impl Provider {
    /// How often its proxies are tested, whether also while nobody uses them, and each page with its proxies.
    pub(crate) fn plan(&self) -> String {
        let tests = self.tests(&self.stations);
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::{Note, Provider, Stamp};
    use crate::config::raw::Profile;
    use crate::config::{Config, Outbound, Surroundings};
    use crate::tunnel::{Hub, Tunnel};

    fn hub(text: &str) -> Hub {
        let profile = Profile::read(text.as_bytes()).unwrap();
        Hub::new(Config::new(profile, &Surroundings::default()).unwrap()).unwrap()
    }

    fn read(tunnel: &Tunnel, text: &str) -> Vec<Arc<Outbound>> {
        let provider = &tunnel.config().outbounds.providers["far"];
        provider.read_file(text.as_bytes()).unwrap()
    }

    #[test]
    fn members_change_once_someone_asks_for_them() {
        let hub = hub("proxy-providers:
  far: {type: http, url: 'http://192.0.2.1/', path: far.yaml, payload: [{name: a, type: direct}]}");
        let tunnel = hub.now();
        let config = &tunnel.config().outbounds.providers["far"];
        let provider = Provider::of_profile(config);
        assert!(provider.stations().is_none(), "what stands in is no member");
        let names = || Vec::from_iter(provider.members().iter().map(|one| one.name().to_owned()));
        assert_eq!(names(), ["a"]);
        let put = |text: &str| config.arrivals.put(read(&tunnel, text));
        put("proxies: [{name: a, type: direct}, {name: b, type: direct}]");
        let first = provider.members();
        assert_eq!(names(), ["a", "b"]);
        assert!(Arc::ptr_eq(&first, &provider.members()));
        // Those that are the same stay, with what is known of them.
        put(
            "proxies: [{name: b, type: direct}, {name: a, type: direct, interface-name: x}, {name: c, type: direct}]",
        );
        let second = provider.members();
        assert_eq!(names(), ["b", "a", "c"]);
        assert!(Arc::ptr_eq(&first[1], &second[0]));
        assert!(!Arc::ptr_eq(&first[0], &second[1]));
        assert_eq!(provider.in_use().len(), 3);

        // Nobody has asked this one, so what it began with is tested.
        let other = Provider::of_profile(config);
        assert!(other.in_use().is_empty());
    }

    #[test]
    fn what_stood_in_is_left_once_there_are_members() {
        let hub = hub("proxies: [{name: own, type: direct}, {name: rest, type: direct}]
proxy-providers:
  far: {type: http, url: 'http://192.0.2.1/', path: far.yaml, payload: [{name: a, type: direct}, {name: own, type: direct}]}
  near: {type: inline, payload: [{name: a, type: direct}]}
proxy-groups:
- {name: by-far, type: select, use: [far], empty-fallback: rest}
- {name: by-both, type: select, use: [far], proxies: [own]}
- {name: by-near, type: select, use: [near]}");
        let tunnel = hub.now();
        let outbounds = &tunnel.config().outbounds;
        let provider = Provider::of_profile(&outbounds.providers["far"]);
        for (chain, wanted) in [
            (&["a", "by-far"][..], true),
            (&["rest", "by-far"], true),
            (&["own", "by-far"], true),
            (&["a", "by-far", "above"], true),
            (&["own", "by-both"], false),
            (&["a", "by-near"], false),
            (&["a"], false),
            (&["b", "by-far"], false),
        ] {
            let chain: Vec<_> = chain.iter().map(|name| (*name).to_owned()).collect();
            assert_eq!(
                provider.stood_in(&outbounds.by_name, &chain),
                wanted,
                "{chain:?}"
            );
        }
    }

    #[test]
    fn a_note_says_what_was_written() {
        let stamp = Stamp {
            length: 5,
            changed: 7,
        };
        let tag = Some((stamp, "abc".to_owned(), "W/\"a b\"".to_owned()));
        let fatal = Some((9, "def".to_owned()));
        for note in [
            Note::default(),
            Note {
                tag: tag.clone(),
                fatal: None,
            },
            Note { tag, fatal },
        ] {
            assert_eq!(Note::read(&note.write()), note);
        }
        for odd in [
            "tag",
            "tag 1",
            "tag a b c d",
            "tag 1 2 c",
            "fatal",
            "fatal x y",
            "fatal 1",
            "what 1 2",
        ] {
            assert_eq!(Note::read(odd), Note::default(), "{odd}");
        }
        let long = "a".repeat(1025);
        for (tag, is_taken) in [
            ("\"a b\"", true),
            ("", false),
            ("a\nfatal 1 b", false),
            ("é", false),
            (&long, false),
        ] {
            assert_eq!(Note::takes(tag), is_taken, "{tag}");
        }
    }
}
