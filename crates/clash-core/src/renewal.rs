//! The files of providers: loaded when a profile is put to work, and renewed while it is.
//!
//! What one address gives is fetched once for all providers that name it with the same `proxy` and `header`. It is written to
//! the disk as it comes, and takes the place of the older file only once one of them can use it.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufReader, Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use md5::Md5;
use sha2::{Digest, Sha256};
use tokio::sync::{Notify, Semaphore, SemaphorePermit, mpsc};
use tokio::time::{Instant, sleep, timeout_at};

use crate::config::raw::{COMPATIBLE_WITH, LogLevel};
use crate::config::{Config, Outbound, Source};
use crate::providers::{BESIDE, Incoming, NotBuilt, Note, Place, Stamp, Which, hex};
use crate::rules::{Format, RuleSet};
use crate::stream::{BoxStream, Holding};
use crate::tunnel::{Session, Tunnel};
use crate::web::{Coming, fetch_by};

/// How many files are fetched at a time, beside those that take longer than [`PATIENCE`].
const AT_ONCE: usize = 4;
/// How long it may take until a file begins to come, and how long nothing at all may come.
const PATIENCE: Duration = Duration::from_secs(20);
/// What has to come in a second on average. Each of these buys a second more.
const SLOWEST: u64 = 16 << 10;
/// How long a file may be if the profile names no limit.
const LARGEST: u64 = 128 << 20;
/// How long to wait after a file could not be fetched, before it doubles.
const RETRY: Duration = Duration::from_secs(10);
/// How long to wait at most if the profile names no interval.
const LONGEST_RETRY: Duration = Duration::from_secs(3600);
/// How often a file on this machine is looked at.
const LOOK: Duration = Duration::from_secs(1);
/// How many pieces of a file may wait for the disk.
const PIECES: usize = 4;
/// How many of the entries that are left out of a file are told of.
const TOLD: usize = 20;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a provider gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    Proxies,
    Rules,
}

impl Kind {
    /// The folder for the files of those that name no place.
    fn folder(self) -> &'static str {
        match self {
            Self::Proxies => "proxies",
            Self::Rules => "rules",
        }
    }
}

/// What was made of a file.
enum Made {
    Proxies(Vec<Arc<Outbound>>),
    Rules(RuleSet),
}

/// A provider that uses a file.
#[derive(Debug)]
struct User {
    kind: Kind,
    name: String,
    /// How long a file may be for it. 0 for no limit of its own.
    limit: u64,
    /// Whether the core fetches the file from the web.
    is_fetched: bool,
    /// How often it wants a newer one.
    interval: Duration,
    /// The stamp of the file that it has in use.
    loaded: Mutex<Option<Stamp>>,
}

/// A place for a file, and who uses what is there.
#[derive(Debug)]
struct Kept {
    /// Not there if nobody said in which folder the core keeps its files. Then the file is held in memory while it is read.
    place: Option<Place>,
    users: Vec<User>,
    /// Whether the core fetched the file itself, so that the time of it says how new it is.
    is_fetched: bool,
    /// What a file in memory was.
    digest: Mutex<Option<Vec<u8>>>,
}

/// Where a file comes from.
#[derive(Debug, PartialEq)]
enum Where {
    /// From this machine.
    Disk,
    Web {
        url: String,
        proxy: String,
        fields: Vec<(String, Vec<u8>)>,
    },
}

/// Stands for an error that says too much.
const HIDDEN: &str = "what is wrong is not told, as that repeats a part of the address";
/// How many letters in a row tell that a text repeats a key. Errors about YAML quote less than that of what a file says.
const REPEATED: usize = 8;

impl Where {
    /// Whether a text repeats something that only the profile and the server should know.
    fn is_in(&self, text: &str) -> bool {
        let Self::Web { url, fields, .. } = self else {
            return false;
        };
        // The server itself is no secret.
        let rest = url.split_once("://").map_or(&**url, |(_, rest)| rest);
        let (host, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
        let login = host.rsplit_once('@').map_or("", |(login, _)| login);
        let clear = crate::url::Url::parse(url).unwrap_or_default();
        let (name, password) = clear.user.clone().unwrap_or_default();
        let mut secrets = vec![
            login,
            path,
            &clear.path,
            &name,
            password.as_deref().unwrap_or(""),
        ];
        let values = fields.iter().filter(|(name, _)| name != "User-Agent");
        secrets.extend(values.filter_map(|(_, value)| std::str::from_utf8(value).ok()));
        let text = text.to_ascii_lowercase();
        secrets.iter().any(|secret| {
            let secret = secret.to_ascii_lowercase();
            let mut parts = secret.split(|letter| "/?&=:;, ".contains(letter));
            parts.any(|part| {
                let mut runs = part.as_bytes().windows(REPEATED);
                runs.any(|run| text.as_bytes().windows(REPEATED).any(|one| one == run))
            })
        })
    }
}

/// A file that comes from one place, for all that want it.
#[derive(Debug)]
struct Origin {
    from: Where,
    kept: Vec<Kept>,
    state: Mutex<State>,
    /// Held while it is fetched.
    fetching: tokio::sync::Mutex<()>,
    /// It was fetched, and not because its time had come.
    was_asked: Notify,
}

#[derive(Debug, Default)]
struct State {
    /// How often it failed since it last went well.
    failures: u32,
    /// When it was last known to be new.
    updated: Option<SystemTime>,
    /// Whether it was tried once more because a way out works. Once is enough until it goes well again.
    is_hurried: bool,
    /// The stamp of the file on this machine that was last looked at.
    tried: Option<Stamp>,
}

/// The files of all providers of a profile.
#[derive(Debug, Default)]
pub struct Files {
    origins: Vec<Arc<Origin>>,
    /// What is to be told once someone can listen.
    said: Mutex<Vec<(LogLevel, String)>>,
}

/// What came of a file for one provider.
type Result1 = Result<bool, String>;

/// Loads and renews the files of providers, for one profile after the other.
#[derive(Debug)]
pub struct Renewal {
    /// The folder of the core, once it is known.
    home: Mutex<Option<PathBuf>>,
    /// What a file may still be put in its place for: the profile at work. Held while that is done.
    now: Mutex<(Weak<Tunnel>, Arc<Files>)>,
    /// Whether files on this machine are looked at.
    watches: AtomicBool,
    /// Held while something is made of a file that came.
    building: Mutex<()>,
    /// Who may fetch something.
    room: Semaphore,
    /// How many files came so far. Each shows that there is a way out.
    came: AtomicU64,
}

impl Default for Renewal {
    fn default() -> Self {
        Self {
            home: Mutex::default(),
            now: Mutex::default(),
            // An app there hands a file over, or says when to read it again.
            watches: AtomicBool::new(cfg!(any(not(target_vendor = "apple"), target_os = "macos"))),
            building: Mutex::default(),
            room: Semaphore::new(AT_ONCE),
            came: AtomicU64::new(0),
        }
    }
}

/// What a provider of either kind says about its file.
struct Wanted<'a> {
    kind: Kind,
    name: &'a str,
    source: &'a Source,
    interval: isize,
}

fn wanted(config: &Config) -> impl Iterator<Item = Wanted<'_>> {
    let proxies = (config.outbounds.providers.iter()).map(|(name, one)| Wanted {
        kind: Kind::Proxies,
        name,
        source: &one.source,
        interval: one.interval,
    });
    let rules = (config.rule_providers.iter()).map(|(name, one)| Wanted {
        kind: Kind::Rules,
        name,
        source: &one.source,
        interval: one.interval,
    });
    proxies.chain(rules)
}

/// Writes the name of a field as Go does: each word with one large letter.
fn canonical(name: &str) -> String {
    let is_token = |byte: u8| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte);
    if !name.bytes().all(is_token) {
        return name.to_owned();
    }
    let mut is_first = true;
    let change = |letter: char| {
        let changed = if is_first {
            letter.to_ascii_uppercase()
        } else {
            letter.to_ascii_lowercase()
        };
        is_first = letter == '-';
        changed
    };
    name.chars().map(change).collect()
}

/// The fields that a request for a file has, in the order in which Go writes them.
fn fields_of(source: &Source, user_agent: &str) -> Vec<(String, Vec<u8>)> {
    let Source::Http { url, header, .. } = source else {
        return Vec::new();
    };
    // Several spellings may be meant for one field.
    let mut fields: BTreeMap<String, Vec<Vec<u8>>> = BTreeMap::new();
    for (name, values) in header.iter() {
        let values = values.iter().map(|value| value.trim().as_bytes().to_vec());
        fields.entry(canonical(name)).or_default().extend(values);
    }
    let agent = fields
        .remove("User-Agent")
        .and_then(|all| all.into_iter().next());
    let agent = agent.filter(|agent| !agent.is_empty());
    let agent = agent.unwrap_or_else(|| user_agent.as_bytes().to_vec());
    // The address says these, or nobody does.
    for own in ["Host", "Content-Length", "Transfer-Encoding", "Trailer"] {
        fields.remove(own);
    }
    if crate::url::Url::parse(url).is_ok_and(|url| url.user.is_some()) {
        fields.remove("Authorization");
    }
    let mut all = Vec::new();
    if !agent.is_empty() {
        all.push(("User-Agent".to_owned(), agent));
    }
    for (name, values) in fields {
        all.extend(values.into_iter().map(|value| (name.clone(), value)));
    }
    all
}

impl Files {
    /// Finds out what files there are, and who uses each.
    fn new(config: &Config, home: Option<&Path>) -> Self {
        let mut origins: Vec<Origin> = Vec::new();
        let path_of = |place: &Option<Place>| place.as_ref().map(|place| place.path.clone());
        // `config` empties the field once it has given it to the geodata. Until it stays, `global-ua` does not reach this place.
        let agent = match &*config.profile.global_ua {
            "" => format!("clash.meta/{COMPATIBLE_WITH}"),
            own => own.to_owned(),
        };
        for one in wanted(config) {
            let (from, path, limit) = match one.source {
                Source::Inline => continue,
                Source::File(path) => (Where::Disk, Some(path.clone()), 0),
                Source::Http {
                    url,
                    path,
                    proxy,
                    size_limit,
                    ..
                } => {
                    let name = || hex(&Md5::digest(url.as_bytes()));
                    let usual = || Some(home?.join(one.kind.folder()).join(name()));
                    let from = Where::Web {
                        url: url.clone(),
                        proxy: proxy.clone(),
                        fields: fields_of(one.source, &agent),
                    };
                    let limit = u64::try_from(*size_limit).unwrap_or(0);
                    (from, path.clone().or_else(usual), limit)
                }
            };
            let user = User {
                kind: one.kind,
                name: one.name.to_owned(),
                limit,
                is_fetched: from != Where::Disk,
                interval: Duration::from_secs(u64::try_from(one.interval).unwrap_or(0)),
                loaded: Mutex::default(),
            };
            let (place, is_fetched) = (path.map(Place::new), from != Where::Disk);
            let same = origins.iter_mut().find(|origin| {
                let is_same_file = || {
                    origin
                        .kept
                        .iter()
                        .any(|kept| path_of(&kept.place) == path_of(&place))
                };
                let is_kept = |kept: &Kept| kept.place.is_some() == place.is_some();
                origin.from == from
                    && origin.kept.iter().all(is_kept)
                    && (from != Where::Disk || is_same_file())
            });
            let origin = match same {
                Some(origin) => origin,
                None => origins.push_mut(Origin {
                    from,
                    kept: Vec::new(),
                    state: Mutex::default(),
                    fetching: tokio::sync::Mutex::default(),
                    was_asked: Notify::new(),
                }),
            };
            match origin
                .kept
                .iter_mut()
                .find(|kept| path_of(&kept.place) == path_of(&place))
            {
                Some(kept) => kept.users.push(user),
                None => origin.kept.push(Kept {
                    place,
                    users: vec![user],
                    is_fetched,
                    digest: Mutex::default(),
                }),
            }
        }
        for origin in &mut origins {
            // Whoever works at several places takes them in this order, so that no two wait for each other.
            origin.kept.sort_by_key(|kept| path_of(&kept.place));
        }
        Self {
            origins: origins.into_iter().map(Arc::new).collect(),
            said: Mutex::default(),
        }
    }

    fn say(&self, level: LogLevel, text: String) {
        lock(&self.said).push((level, text));
    }

    /// Reads what lies on the disk, on all cores.
    fn load(&self, config: &mut Config) {
        let kept: Vec<_> = (self.origins.iter())
            .flat_map(|origin| origin.kept.iter().map(move |kept| (origin, kept)))
            .collect();
        // Several may have been read when the last process ended, and only one of them is to blame. So these are read one by one,
        // and if that ends this process, too, there is no doubt.
        let places = || kept.iter().filter_map(|(_, kept)| kept.place.as_ref());
        let left: Vec<_> = (places().filter_map(|place| Some((place, place.recover()?)))).collect();
        let mut suspects = HashSet::new();
        match left[..] {
            [(place, Which::Kept)] => place.blame(Which::Kept),
            _ => suspects.extend(left.iter().map(|(place, _)| &*place.path)),
        }
        let is_suspect = |kept: &Kept| {
            let place = kept.place.as_ref();
            place.is_some_and(|place| suspects.contains(&*place.path))
        };
        let (apart, kept): (Vec<_>, Vec<_>) =
            (kept.iter().copied()).partition(|(_, kept)| is_suspect(kept));
        let next = AtomicUsize::new(0);
        let made = Mutex::new(Vec::new());
        let (shared, files) = (&*config, &kept);
        let work = || {
            while let Some((origin, kept)) = files.get(next.fetch_add(1, Ordering::Relaxed)) {
                let all = self.load_one(origin, kept, shared);
                lock(&made).extend(all);
            }
        };
        let cores = std::thread::available_parallelism().map_or(1, usize::from);
        std::thread::scope(|scope| {
            for _ in 1..cores.min(kept.len()) {
                // If there can be no other thread, this one does all.
                let _ = std::thread::Builder::new().spawn_scoped(scope, work);
            }
            work();
        });
        for (origin, kept) in apart {
            lock(&made).extend(self.load_one(origin, kept, shared));
        }
        let made = made.into_inner().unwrap_or_else(PoisonError::into_inner);
        for (name, made) in made {
            match made {
                Made::Proxies(proxies) => {
                    if let Some(provider) = config.outbounds.providers.get_mut(name) {
                        provider.proxies = proxies;
                        provider.is_loaded = true;
                    }
                }
                Made::Rules(rules) => {
                    if let Some(provider) = config.rule_providers.get(name) {
                        provider.rules.put(rules);
                    }
                }
            }
        }
    }

    /// Reads one file for all its users.
    fn load_one<'a>(
        &self,
        origin: &Origin,
        kept: &'a Kept,
        config: &Config,
    ) -> Vec<(&'a str, Made)> {
        let Some(place) = &kept.place else {
            return Vec::new();
        };
        lock(&origin.state).tried = Stamp::at(&place.path);
        if origin.from != Where::Disk && Stamp::at(&place.path).is_none() {
            return Vec::new();
        }
        let mut all = Vec::new();
        let built = place.build(Which::Kept, |file| {
            (kept.users.iter())
                .map(|user| user.make(config, BufReader::with_capacity(64 << 10, &file), false))
                .collect::<Vec<_>>()
        });
        let failed = |user: &User, why: &str| {
            let name = &user.name;
            let why = if origin.from.is_in(why) { HIDDEN } else { why };
            let level = match origin.from {
                Where::Disk => LogLevel::Error,
                Where::Web { .. } => LogLevel::Warning,
            };
            self.say(
                level,
                format!("[Provider] {name}: its file is of no use: {why}"),
            );
        };
        match built {
            Ok((made, stamp)) => {
                for (user, (made, said)) in kept.users.iter().zip(made) {
                    for why in said {
                        self.say(LogLevel::Warning, why);
                    }
                    match made {
                        Ok(made) => {
                            *lock(&user.loaded) = Some(stamp);
                            all.push((&*user.name, made));
                        }
                        Err(why) => failed(user, &why),
                    }
                }
                let mut state = lock(&origin.state);
                // Of several, the oldest says when they have to be renewed.
                let updated = state
                    .updated
                    .map_or(stamp.time(), |other| other.min(stamp.time()));
                state.updated = Some(updated);
            }
            Err(why) => {
                let why = why.to_string();
                kept.users.iter().for_each(|user| failed(user, &why));
            }
        }
        all
    }

    fn find(&self, kind: Kind, name: &str) -> Option<&Arc<Origin>> {
        let is_it = |user: &User| user.kind == kind && user.name == name;
        (self.origins.iter()).find(|origin| origin.users().any(is_it))
    }
}

impl std::fmt::Display for NotBuilt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Closed(why) => f.write_str(why),
            Self::Fatal => {
                f.write_str("the core ended while it read the same one, so it waits for another")
            }
        }
    }
}

impl User {
    /// Makes of a file what this provider gives. What is left out of the file is told beside it. `comes` says that the file is not
    /// one that was kept, so that the limit of the provider counts.
    fn make(
        &self,
        config: &Config,
        mut file: impl io::BufRead + io::Seek + Send,
        comes: bool,
    ) -> (Result<Made, String>, Vec<String>) {
        let (mut said, mut count) = (Vec::new(), 0);
        // What a server wrote is not told word for word, as it may repeat its address.
        let told = if self.is_fetched { 0 } else { TOLD };
        let mut warn = |why: String| {
            count += 1;
            if count <= told {
                said.push(why);
            }
        };
        let made = (|| {
            // The users of a file read it one after the other.
            let length = file
                .seek(io::SeekFrom::End(0))
                .map_err(|why| why.to_string())?;
            file.rewind().map_err(|why| why.to_string())?;
            if comes && self.limit > 0 && length > self.limit {
                return Err(too_large(self.limit));
            }
            let gone = || "there is no such provider".to_owned();
            match self.kind {
                Kind::Proxies => {
                    let provider = config.outbounds.providers.get(&self.name);
                    let read = provider.ok_or_else(gone)?.read_from(file);
                    read.map(Made::Proxies).map_err(|why| why.0)
                }
                Kind::Rules => {
                    let provider = config.rule_providers.get(&self.name).ok_or_else(gone)?;
                    let (behavior, format) = (provider.behavior, provider.format);
                    if self.is_fetched && format == Format::Text && is_page(&mut file)? {
                        return Err("it is a page, and no list".to_owned());
                    }
                    let read =
                        RuleSet::read_from(&mut file, behavior, format, &config.geo, &mut warn);
                    let read = read.map_err(|why| why.0)?;
                    if self.is_fetched && read.count() <= 0 {
                        return Err("it has no entry".to_owned());
                    }
                    if self.is_fetched && format == Format::Text && length <= LONGEST_WORDS {
                        file.rewind().map_err(|why| why.to_string())?;
                        if is_prose(&mut file) {
                            return Err("it is a text, and no list".to_owned());
                        }
                    }
                    Ok(Made::Rules(read))
                }
            }
        })();
        if count > told && made.is_ok() {
            let (name, more) = (&self.name, count - told);
            said.push(format!("[Provider] {name}: {more} entries were left out"));
        }
        (made, said)
    }

    /// Puts to work what was made.
    fn put(&self, config: &Config, made: Made) {
        match made {
            Made::Proxies(proxies) => {
                if let Some(provider) = config.outbounds.providers.get(&self.name) {
                    provider.arrivals.put(proxies);
                }
            }
            Made::Rules(rules) => {
                if let Some(provider) = config.rule_providers.get(&self.name) {
                    provider.rules.put(rules);
                }
            }
        }
    }
}

/// How long a file is at most that is looked at for words. What servers say in place of a file is short.
const LONGEST_WORDS: u64 = 4096;

/// Whether most lines of a file are several words, as in a sentence. No entry has a space in it, but each passes for a domain.
fn is_prose(file: impl io::BufRead) -> bool {
    let (mut words, mut entries) = (0, 0);
    for line in file.split(b'\n').map_while(Result::ok) {
        let line = line.trim_ascii();
        match line.first() {
            None | Some(b'#') => {}
            _ if line.starts_with(b"//") => {}
            _ if line.contains(&b' ') => words += 1,
            _ => entries += 1,
        }
    }
    words > entries
}

/// Whether a file begins like a page or an object of JSON, with which servers say that something is wrong. Most lines of one pass
/// for domains.
fn is_page(file: &mut impl io::BufRead) -> Result<bool, String> {
    let start = file.fill_buf().map_err(|why| why.to_string())?;
    let start = start.strip_prefix(b"\xef\xbb\xbf").unwrap_or(start);
    Ok(matches!(
        start.trim_ascii_start().first(),
        Some(b'<' | b'{')
    ))
}

fn too_large(limit: u64) -> String {
    format!("the file is longer than {limit} bytes")
}

/// What came, and where it is.
enum Came {
    /// On the disk.
    At(Which),
    /// In memory.
    Held(Vec<u8>),
}

/// What is passed to the thread that writes to the disk.
enum Piece {
    Bytes(Bytes),
    End,
}

/// What came of a file: for each provider whether there is something new, or why there is nothing.
type Outcome<'a> = Vec<(&'a User, Result1)>;

impl Kept {
    /// Puts to work what came, and keeps it if anyone can use it.
    fn take(
        &self,
        came: &Came,
        renewal: &Renewal,
        tunnel: &Arc<Tunnel>,
    ) -> Result<Outcome<'_>, String> {
        let config = tunnel.config();
        let (built, place, which) = match (came, &self.place) {
            (Came::At(which), Some(place)) => {
                if *which == Which::Kept && self.is_loaded(place) {
                    let stamp = self.touch(place);
                    return Ok(self.same(stamp));
                }
                // One at a time, so that memory holds no more than one, and it is known which one ended the process.
                let _building = lock(&renewal.building);
                let built = place.build(*which, |file| {
                    (self.users.iter())
                        .map(|user| {
                            user.make(
                                config,
                                BufReader::with_capacity(64 << 10, &file),
                                self.is_fetched,
                            )
                        })
                        .collect::<Vec<_>>()
                });
                let (built, _) = built.map_err(|why| why.to_string())?;
                (built, Some(place), *which)
            }
            (Came::Held(bytes), _) => {
                let digest = Sha256::digest(bytes).to_vec();
                if lock(&self.digest).as_ref() == Some(&digest) {
                    return Ok(self.same(None));
                }
                let users = self.users.iter();
                let built = users
                    .map(|user| user.make(config, Cursor::new(bytes), true))
                    .collect::<Vec<_>>();
                if built.iter().all(|(made, _)| made.is_ok()) {
                    *lock(&self.digest) = Some(digest);
                }
                (built, None, Which::Part)
            }
            (Came::At(_), None) => return Err("there is no place for the file".to_owned()),
        };
        if which == Which::Part
            && let Some(place) = place
        {
            place.finish_part().map_err(|why| why.to_string())?;
        }
        // From here on the profile cannot change, and none that is over puts anything in its place.
        let now = lock(&renewal.now);
        if !std::ptr::eq(now.0.as_ptr(), Arc::as_ptr(tunnel)) {
            return Err("another profile is at work".to_owned());
        }
        let mut stamp = None;
        if let Some(place) = place
            && built.iter().any(|(made, _)| made.is_ok())
        {
            stamp = match which {
                Which::Kept => self.touch(place),
                Which::Part => place.replace().map_err(|why| why.to_string())?,
            };
        }
        let mut all = Vec::new();
        for (user, (made, said)) in self.users.iter().zip(built) {
            for why in said {
                tunnel.log.warn(|| why);
            }
            let result = made.map(|made| {
                user.put(config, made);
                *lock(&user.loaded) = stamp;
                true
            });
            all.push((user, result));
        }
        Ok(all)
    }

    /// Notes that a file is as new as it can be. One that the core did not fetch stays as it is.
    fn touch(&self, place: &Place) -> Option<Stamp> {
        if self.is_fetched {
            place.touch()
        } else {
            Stamp::at(&place.path)
        }
    }

    /// Whether all have in use what is there.
    fn is_loaded(&self, place: &Place) -> bool {
        let there = Stamp::at(&place.path);
        there.is_some() && self.users.iter().all(|user| *lock(&user.loaded) == there)
    }

    /// Notes that there is nothing new.
    fn same(&self, stamp: Option<Stamp>) -> Outcome<'_> {
        let note = |user: &User| *lock(&user.loaded) = stamp;
        self.users
            .iter()
            .inspect(|user| note(user))
            .map(|user| (user, Ok(false)))
            .collect()
    }
}

impl Origin {
    /// The tag that a server gave to the file that all have in use.
    fn tag(&self) -> Option<String> {
        let Where::Web { url, .. } = &self.from else {
            return None;
        };
        let from = hex(&Md5::digest(url.as_bytes()));
        let mut tags = self.kept.iter().map(|kept| {
            let place = kept.place.as_ref()?;
            let (stamp, known, tag) = place.note().tag?;
            (known == from && Stamp::at(&place.path) == Some(stamp) && kept.is_loaded(place))
                .then_some(tag)
        });
        let first = tags.next()??;
        tags.all(|other| other.as_ref() == Some(&first))
            .then_some(first)
    }

    /// Notes what a server calls the file that is there now.
    fn set_tag(&self, tag: &str) {
        let Where::Web { url, .. } = &self.from else {
            return;
        };
        let from = hex(&Md5::digest(url.as_bytes()));
        for place in self.kept.iter().filter_map(|kept| kept.place.as_ref()) {
            let stamp = Stamp::at(&place.path).filter(|_| Note::takes(tag));
            let tag = stamp.map(|stamp| (stamp, from.clone(), tag.to_owned()));
            let known = place.note();
            if tag != known.tag {
                place.set_note(&Note { tag, ..known });
            }
        }
    }

    /// How long the file may be for the one that takes the most.
    fn limit(&self) -> u64 {
        let users = self.kept.iter().flat_map(|kept| &kept.users);
        let limits = users.map(|user| if user.limit == 0 { LARGEST } else { user.limit });
        limits.max().unwrap_or(LARGEST)
    }

    /// Takes the pieces of a file as they come, and puts to work what they make. This runs on a thread of its own.
    fn receive(
        &self,
        mut pieces: mpsc::Receiver<Piece>,
        renewal: &Renewal,
        tunnel: &Arc<Tunnel>,
    ) -> Result<Outcome<'_>, String> {
        let next = || match pieces.blocking_recv() {
            Some(Piece::Bytes(bytes)) => Ok(Some(bytes)),
            Some(Piece::End) => Ok(None),
            None => Err(io::ErrorKind::UnexpectedEof.into()),
        };
        self.receive_from(next, renewal, tunnel)
    }

    fn receive_from(
        &self,
        mut next: impl FnMut() -> io::Result<Option<Bytes>>,
        renewal: &Renewal,
        tunnel: &Arc<Tunnel>,
    ) -> Result<Outcome<'_>, String> {
        let shown = |why: io::Error| why.to_string();
        let Some((first, others)) = self.kept.split_first() else {
            return Ok(Vec::new());
        };
        let Some(place) = &first.place else {
            let mut held = Vec::new();
            while let Some(bytes) = next().map_err(shown)? {
                held.extend_from_slice(&bytes);
            }
            let came = Came::Held(held);
            let all = self
                .kept
                .iter()
                .map(|kept| kept.take(&came, renewal, tunnel));
            return Ok(all
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .flatten()
                .collect());
        };
        let mut incoming = Incoming::new(place);
        while let Some(bytes) = next().map_err(shown)? {
            incoming.add(&bytes).map_err(shown)?;
        }
        let which = incoming.finish().map_err(shown)?;
        // All others get it before the part may be gone.
        let mut outcome = Vec::new();
        for kept in others {
            let Some(place) = &kept.place else { continue };
            let mut file = incoming.open(which).map_err(shown)?;
            let mut other = Incoming::new(place);
            copy(&mut file, &mut other).map_err(shown)?;
            let which = other.finish().map_err(shown)?;
            outcome.extend(kept.take_or_fail(which, renewal, tunnel));
        }
        outcome.extend(first.take_or_fail(which, renewal, tunnel));
        Ok(outcome)
    }

    /// How long to wait for the next turn, as far as is known now. Nothing if there is none.
    fn pause(&self) -> Option<Duration> {
        let state = lock(&self.state);
        let users = || self.kept.iter().flat_map(|kept| &kept.users);
        let interval = users()
            .map(|user| user.interval)
            .filter(|one| !one.is_zero())
            .min();
        if state.failures > 0 {
            let first = interval.map_or(RETRY, |interval| interval.min(RETRY));
            let pause = first.saturating_mul(1 << state.failures.min(20));
            return Some(pause.min(interval.unwrap_or(LONGEST_RETRY)));
        }
        let Some(updated) = state.updated else {
            return Some(Duration::ZERO);
        };
        if users().any(|user| lock(&user.loaded).is_none())
            && self.kept.iter().any(|kept| kept.place.is_some())
        {
            return Some(Duration::ZERO);
        }
        // One from the future is as good as new.
        let age = updated.elapsed().unwrap_or_default();
        interval.map(|interval| interval.saturating_sub(age))
    }
}

impl Kept {
    /// The same as `take`. What is wrong with the file is wrong for all its users.
    fn take_or_fail(&self, which: Which, renewal: &Renewal, tunnel: &Arc<Tunnel>) -> Outcome<'_> {
        self.take(&Came::At(which), renewal, tunnel)
            .unwrap_or_else(|why| {
                self.users
                    .iter()
                    .map(|user| (user, Err(why.clone())))
                    .collect()
            })
    }
}

/// What came of a file for each provider, by its name.
type Results = Vec<(String, Result1)>;

fn named(outcome: Outcome<'_>) -> Results {
    (outcome.into_iter())
        .map(|(user, result)| (user.name.clone(), result))
        .collect()
}

/// Does something that may wait for the disk, or takes long.
async fn aside<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let done = tokio::task::spawn_blocking(work).await;
    done.unwrap_or_else(|why| Err(why.to_string()))
}

/// Connects to a server of files, by the proxy that the provider names or by the rules. There is no other way.
async fn open(
    tunnel: Arc<Tunnel>,
    proxy: String,
    host: String,
    port: u16,
) -> io::Result<BoxStream> {
    let mut session = Session::inner(&host, port);
    session.special_proxy = proxy;
    match tunnel.open(session).await {
        Some((guard, stream)) => Ok(Box::new(Holding(stream, guard))),
        // The log says why.
        None => Err(io::Error::other("there is no way to the server")),
    }
}

fn too_late() -> String {
    "context deadline exceeded".to_owned()
}

impl Renewal {
    /// Knows the folder of the core from now on.
    pub fn set_home(&self, home: &Path) {
        if !home.as_os_str().is_empty() {
            *lock(&self.home) = Some(home.to_owned());
        }
    }

    /// Reads the files of a profile that are on the disk. What they have is put into the profile, which is not at work yet.
    pub fn load(&self, config: &mut Config) -> Arc<Files> {
        let mut providers = config.outbounds.providers.values();
        if let Some(provider) = providers.next() {
            self.set_home(&provider.home);
        }
        let files = Files::new(config, lock(&self.home).as_deref());
        files.load(config);
        Arc::new(files)
    }

    /// Goes on with the files of a profile that is at work now. What still comes for an earlier one is dropped.
    pub fn start(self: &Arc<Self>, tunnel: &Arc<Tunnel>, files: Arc<Files>) {
        for (level, text) in lock(&files.said).drain(..) {
            match level {
                LogLevel::Error => tunnel.log.error(|| text),
                _ => tunnel.log.warn(|| text),
            }
        }
        *lock(&self.now) = (Arc::downgrade(tunnel), Arc::clone(&files));
        let (watched, fetched): (Vec<_>, Vec<_>) =
            (files.origins.iter().cloned()).partition(|origin| origin.from == Where::Disk);
        for origin in fetched {
            let (renewal, weak) = (Arc::clone(self), Arc::downgrade(tunnel));
            tunnel.spawn(async move { renewal.keep(&origin, &weak).await });
        }
        if self.watches.load(Ordering::Relaxed) && !watched.is_empty() {
            let (renewal, weak) = (Arc::clone(self), Arc::downgrade(tunnel));
            tunnel.spawn(async move { renewal.watch(&watched, &weak).await });
        }
        let (renewal, tunnel) = (Arc::clone(self), Arc::downgrade(tunnel));
        tokio::task::spawn_blocking(move || renewal.sweep(&tunnel));
    }

    /// Whether files on this machine are looked at. It counts from the next profile on.
    pub fn set_watching(&self, watches: bool) {
        self.watches.store(watches, Ordering::Relaxed);
    }

    /// Takes away the files that no provider of the profile names any more, of those that the core found a name for itself.
    fn sweep(&self, tunnel: &Weak<Tunnel>) {
        let Some(home) = lock(&self.home).clone() else {
            return;
        };
        let now = lock(&self.now);
        if !now.0.ptr_eq(tunnel) {
            return;
        }
        let kept = now.1.origins.iter().flat_map(|origin| &origin.kept);
        let places = kept.filter_map(|kept| kept.place.as_ref());
        let named: HashSet<_> = places.map(|place| place.path.as_path()).collect();
        for kind in [Kind::Proxies, Kind::Rules] {
            let folder = home.join(kind.folder());
            for file in fs::read_dir(&folder).into_iter().flatten().flatten() {
                let name = file.file_name();
                let Some(name) = name.to_str() else { continue };
                let Some((own, end)) = name.split_at_checked(32) else {
                    continue;
                };
                let is_own = own.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
                let is_known = end.is_empty() || BESIDE.contains(&end);
                if is_own && is_known && !named.contains(folder.join(own).as_path()) {
                    let _ = fs::remove_file(file.path());
                }
            }
        }
    }

    /// Fetches a file whenever its time has come, for as long as the profile is at work.
    async fn keep(self: &Arc<Self>, origin: &Arc<Origin>, tunnel: &Weak<Tunnel>) {
        if origin.is_old()
            && let Some(tunnel) = tunnel.upgrade()
        {
            for user in origin.users() {
                let name = &user.name;
                (tunnel.log).warn(|| {
                    format!("[Provider] {name} not updated for a long time, force refresh")
                });
            }
        }
        loop {
            self.wait(origin, tunnel).await;
            let Some(tunnel) = tunnel.upgrade() else {
                return;
            };
            self.renew(origin, &tunnel, false).await;
        }
    }

    /// Waits until a file has to be fetched.
    async fn wait(&self, origin: &Origin, tunnel: &Weak<Tunnel>) {
        // What shows that a way out works: something came from a server, or a file did.
        let seen = || {
            let tunnel = tunnel.upgrade();
            let came = tunnel.map(|one| one.connections.total.down.load(Ordering::Relaxed));
            (came, self.came.load(Ordering::Relaxed))
        };
        'again: loop {
            let Some(pause) = origin.pause() else {
                origin.was_asked.notified().await;
                continue;
            };
            let (begin, before) = (Instant::now(), seen());
            loop {
                let left = pause.saturating_sub(begin.elapsed());
                if left.is_zero() {
                    return;
                }
                let may_hurry = {
                    let state = lock(&origin.state);
                    state.failures > 0 && !state.is_hurried
                };
                let step = if may_hurry { left.min(LOOK) } else { left };
                tokio::select! {
                    () = sleep(step) => {}
                    () = origin.was_asked.notified() => continue 'again,
                }
                if may_hurry && seen() != before {
                    lock(&origin.state).is_hurried = true;
                    return;
                }
            }
        }
    }

    /// Reads files on this machine again once they changed.
    async fn watch(self: &Arc<Self>, watched: &[Arc<Origin>], tunnel: &Weak<Tunnel>) {
        let paths: Vec<_> = (watched.iter().flat_map(|origin| &origin.kept))
            .filter_map(|kept| kept.place.as_ref().map(|place| place.path.clone()))
            .collect();
        let paths: Arc<[_]> = paths.into();
        let mut before = vec![None; paths.len()];
        loop {
            sleep(LOOK).await;
            let paths = Arc::clone(&paths);
            let look = move || Ok(paths.iter().map(|path| Stamp::at(path)).collect::<Vec<_>>());
            let Ok(stamps) = aside(look).await else {
                continue;
            };
            for ((origin, now), before) in watched.iter().zip(stamps).zip(&mut before) {
                // If it still changes, someone is writing it.
                let is_done = now.is_some() && now == *before;
                *before = now;
                if is_done && lock(&origin.state).tried != now {
                    let Some(tunnel) = tunnel.upgrade() else {
                        return;
                    };
                    self.renew(origin, &tunnel, false).await;
                }
            }
        }
    }

    /// Fetches a file, or reads it again if it is on this machine, and tells what came of it.
    ///
    /// If it `is_asked` for by someone who waits, it does not wait for the files of others.
    async fn renew(
        self: &Arc<Self>,
        origin: &Arc<Origin>,
        tunnel: &Arc<Tunnel>,
        is_asked: bool,
    ) -> Results {
        let _fetching = origin.fetching.lock().await;
        let renewed = match &origin.from {
            Where::Disk => {
                let (renewal, origin) = (Arc::clone(self), Arc::clone(origin));
                let tunnel = Arc::clone(tunnel);
                aside(move || origin.read_again(&renewal, &tunnel).map(named)).await
            }
            Where::Web { .. } => {
                // It is never closed.
                let room = match is_asked {
                    true => None,
                    false => self.room.acquire().await.ok(),
                };
                self.fetch(origin, tunnel, room).await
            }
        };
        let mut results = renewed.unwrap_or_else(|why| {
            let failed = |user: &User| (user.name.clone(), Err(why.clone()));
            origin.users().map(failed).collect()
        });
        origin.hide_keys(&mut results);
        self.note(origin, &results);
        tell(&results, tunnel);
        results
    }

    /// Notes what came of a file that was fetched.
    fn note(&self, origin: &Origin, results: &Results) {
        let mut state = lock(&origin.state);
        if results.iter().all(|(_, result)| result.is_ok()) {
            state.failures = 0;
            state.is_hurried = false;
            state.updated = Some(SystemTime::now());
            self.came.fetch_add(1, Ordering::Relaxed);
        } else {
            state.failures = state.failures.saturating_add(1);
        }
    }

    async fn fetch(
        self: &Arc<Self>,
        origin: &Arc<Origin>,
        tunnel: &Arc<Tunnel>,
        mut room: Option<SemaphorePermit<'_>>,
    ) -> Result<Results, String> {
        let Where::Web { url, proxy, fields } = &origin.from else {
            return Ok(Vec::new());
        };
        let mut fields = fields.clone();
        let uses_tags = tunnel.config().profile.etag_support;
        let mut tag = None;
        if uses_tags {
            let origin = Arc::clone(origin);
            tag = aside(move || Ok(origin.tag())).await?;
        }
        if let Some(tag) = &tag {
            fields.retain(|(name, _)| name != "If-None-Match");
            fields.push(("If-None-Match".to_owned(), tag.clone().into_bytes()));
        }
        let begin = Instant::now();
        let open = |host, port| open(Arc::clone(tunnel), proxy.clone(), host, port);
        let coming = timeout_at(begin + PATIENCE, fetch_by(open, url, fields)).await;
        let coming = coming.map_err(|_| too_late())?;
        let mut coming = coming.map_err(|why| why.to_string())?;
        if let ("304", Some(tag)) = (&*coming.status, tag) {
            let origin = Arc::clone(origin);
            return aside(move || Ok(named(origin.unchanged(&tag)))).await;
        }
        if !coming.status.starts_with('2') {
            return Err(format!("the server answers with status {}", coming.status));
        }
        let coding = coming.get("Content-Encoding").trim();
        if !coding.is_empty() && !coding.eq_ignore_ascii_case("identity") {
            return Err("the server has packed the file, though nobody asked for that".to_owned());
        }
        let tag = coming.get("ETag").to_owned();
        let limit = origin.limit();
        if coming.length().is_some_and(|length| length > limit) {
            return Err(too_large(limit));
        }
        let (sender, pieces) = mpsc::channel(PIECES);
        let worker = {
            let (renewal, origin) = (Arc::clone(self), Arc::clone(origin));
            let tunnel = Arc::clone(tunnel);
            tokio::task::spawn_blocking(move || {
                let outcome = origin.receive(pieces, &renewal, &tunnel)?;
                if uses_tags && outcome.iter().all(|(_, result)| result.is_ok()) {
                    origin.set_tag(&tag);
                }
                Ok(named(outcome))
            })
        };
        // If this is dropped, the thread hears of it, and drops what came.
        {
            let passing = pass_on(&mut coming, &sender, begin, limit);
            tokio::pin!(passing);
            // One that takes long goes on beside the others, and not in their place.
            match timeout_at(begin + PATIENCE, &mut passing).await {
                Ok(passed) => passed?,
                Err(_) => {
                    drop(room.take());
                    passing.await?;
                }
            }
        }
        drop(sender);
        worker.await.unwrap_or_else(|why| Err(why.to_string()))
    }

    /// Finds the file of a provider of the profile at work.
    fn find(&self, kind: Kind, name: &str) -> Result<(Arc<Tunnel>, Arc<Origin>), String> {
        let now = lock(&self.now);
        let tunnel = now.0.upgrade().ok_or("the core is not open")?;
        let found = now.1.find(kind, name);
        let origin = found.ok_or_else(|| format!("provider {name} has no file"))?;
        Ok((tunnel, Arc::clone(origin)))
    }

    /// Looks for a newer file of one provider at once. Gives whether there was one.
    pub async fn renew_one(self: &Arc<Self>, kind: Kind, name: &str) -> Result1 {
        let (tunnel, origin) = self.find(kind, name)?;
        let results = self.renew(&origin, &tunnel, true).await;
        origin.was_asked.notify_one();
        result_of(&origin, results, kind, name)
    }

    /// Takes a file that someone else has fetched for one provider. Gives whether it is a newer one.
    pub async fn hand_over(self: &Arc<Self>, kind: Kind, name: &str, file: &Path) -> Result1 {
        let (tunnel, origin) = self.find(kind, name)?;
        let _fetching = origin.fetching.lock().await;
        let handed = {
            let (renewal, origin) = (Arc::clone(self), Arc::clone(&origin));
            let (tunnel, file, name) = (Arc::clone(&tunnel), file.to_owned(), name.to_owned());
            aside(move || {
                let outcome = origin.take_over(kind, &name, &file, &renewal, &tunnel)?;
                Ok(named(outcome))
            })
            .await
        };
        let mut results = handed.unwrap_or_else(|why| vec![(name.to_owned(), Err(why))]);
        origin.hide_keys(&mut results);
        // One that is of no use says nothing about the server.
        if results.iter().all(|(_, result)| result.is_ok()) {
            self.note(&origin, &results);
        }
        tell(&results, &tunnel);
        origin.was_asked.notify_one();
        result_of(&origin, results, kind, name)
    }

    /// Has to be called when the network changed: what failed before is tried again at once.
    pub fn network_changed(&self) {
        for origin in &lock(&self.now).1.origins {
            let mut state = lock(&origin.state);
            if state.failures > 0 {
                state.failures = 0;
                state.is_hurried = false;
                state.updated = None;
                drop(state);
                origin.was_asked.notify_one();
            }
        }
    }
}

fn tell(results: &Results, tunnel: &Tunnel) {
    for (name, result) in results {
        match result {
            Ok(true) => (tunnel.log).info(|| format!("[Provider] {name}'s content update")),
            Ok(false) => {
                (tunnel.log).debug(|| format!("[Provider] {name}'s content doesn't change"));
            }
            Err(why) => (tunnel.log).error(|| format!("[Provider] {name} pull error: {why}")),
        }
    }
}

/// What came of a file for one provider. A name may be that of one for proxies and of one for rules.
fn result_of(origin: &Origin, results: Results, kind: Kind, name: &str) -> Result1 {
    let users = origin.users().filter(|user| user.name == name);
    let at = users.take_while(|user| user.kind != kind).count();
    let mut own = results.into_iter().filter(|(own, _)| own == name);
    let result = own.nth(at).map(|(_, result)| result);
    result.unwrap_or_else(|| Err(format!("provider {name} has no file")))
}

/// Passes the pieces of a file on to the thread that writes them. If that one has ended, it says itself why.
async fn pass_on(
    coming: &mut Coming,
    to: &mpsc::Sender<Piece>,
    begin: Instant,
    limit: u64,
) -> Result<(), String> {
    let mut count = 0;
    loop {
        let earned = begin + PATIENCE + Duration::from_secs(count / SLOWEST);
        let end = earned.min(Instant::now() + PATIENCE);
        let piece = timeout_at(end, coming.next())
            .await
            .map_err(|_| too_late())?;
        let piece = match piece.map_err(|why| why.to_string())? {
            Some(bytes) => {
                count += bytes.len() as u64;
                if count > limit {
                    return Err(too_large(limit));
                }
                Piece::Bytes(bytes)
            }
            None => Piece::End,
        };
        let is_end = matches!(piece, Piece::End);
        if to.send(piece).await.is_err() || is_end {
            return Ok(());
        }
    }
}

impl Origin {
    fn users(&self) -> impl Iterator<Item = &User> {
        self.kept.iter().flat_map(|kept| &kept.users)
    }

    /// Takes the words out of errors that repeat a part of the address, or of what is sent with it: there may be a key in them.
    fn hide_keys(&self, results: &mut Results) {
        for (_, result) in results {
            if let Err(why) = result
                && self.from.is_in(why)
            {
                HIDDEN.clone_into(why);
            }
        }
    }

    /// Whether what was loaded should have been renewed already.
    fn is_old(&self) -> bool {
        let updated = lock(&self.state).updated;
        updated.is_some() && self.pause().is_some_and(|pause| pause.is_zero())
    }

    /// Notes that a server says that nothing changed.
    fn unchanged(&self, tag: &str) -> Outcome<'_> {
        let mut outcome = Vec::new();
        for kept in &self.kept {
            let Some(place) = &kept.place else { continue };
            if kept.is_loaded(place) {
                outcome.extend(kept.same(kept.touch(place)));
            }
        }
        self.set_tag(tag);
        outcome
    }

    /// Reads a file on this machine again.
    fn read_again(&self, renewal: &Renewal, tunnel: &Arc<Tunnel>) -> Result<Outcome<'_>, String> {
        let mut outcome = Vec::new();
        for kept in &self.kept {
            let place = kept.place.as_ref();
            lock(&self.state).tried = place.and_then(|place| Stamp::at(&place.path));
            outcome.extend(kept.take_or_fail(Which::Kept, renewal, tunnel));
        }
        Ok(outcome)
    }

    /// Takes a file that lies elsewhere, for the place of one provider.
    fn take_over(
        &self,
        kind: Kind,
        name: &str,
        file: &Path,
        renewal: &Renewal,
        tunnel: &Arc<Tunnel>,
    ) -> Result<Outcome<'_>, String> {
        let shown = |why: io::Error| why.to_string();
        let is_it = |user: &User| user.kind == kind && user.name == name;
        let kept = self.kept.iter().find(|kept| kept.users.iter().any(is_it));
        let Some(kept) = kept else {
            return Ok(Vec::new());
        };
        let mut file = File::open(file).map_err(shown)?;
        let Some(place) = &kept.place else {
            let mut held = Vec::new();
            file.read_to_end(&mut held).map_err(shown)?;
            return kept.take(&Came::Held(held), renewal, tunnel);
        };
        let mut incoming = Incoming::new(place);
        copy(&mut file, &mut incoming).map_err(shown)?;
        let which = incoming.finish().map_err(shown)?;
        let outcome = kept.take(&Came::At(which), renewal, tunnel);
        if !kept.is_fetched {
            // It is known already when someone looks for changes.
            lock(&self.state).tried = Stamp::at(&place.path);
        }
        outcome
    }
}

fn copy(from: &mut File, to: &mut Incoming<'_>) -> io::Result<()> {
    let mut piece = vec![0; 64 << 10];
    loop {
        match from.read(&mut piece)? {
            0 => return Ok(()),
            count => to.add(&piece[..count])?,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::{Duration, SystemTime};

    use super::{Files, Where, canonical, lock};
    use crate::config::raw::Profile;
    use crate::config::{Config, Surroundings};
    use crate::providers::Stamp;

    fn files(text: &str) -> Files {
        let profile = Profile::read(format!("rule-providers: {{{text}}}").as_bytes()).unwrap();
        let config = Config::new(profile, &Surroundings::default()).unwrap();
        Files::new(&config, Some(Path::new("/home")))
    }

    #[test]
    fn pauses_grow_until_the_usual_one() {
        for (interval, pauses) in [
            (3600, [20, 40, 80, 160, 320, 640, 1280, 2560, 3600, 3600]),
            (25, [20, 25, 25, 25, 25, 25, 25, 25, 25, 25]),
            (4, [4; 10]),
            (0, [20, 40, 80, 160, 320, 640, 1280, 2560, 3600, 3600]),
        ] {
            let files = files(&format!(
                "a: {{type: http, behavior: domain, url: 'http://192.0.2.1', interval: {interval}}}"
            ));
            let origin = &files.origins[0];
            assert_eq!(origin.pause(), Some(Duration::ZERO), "there is nothing yet");
            for (failures, wanted) in (1..).zip(pauses) {
                lock(&origin.state).failures = failures;
                assert_eq!(origin.pause(), Some(Duration::from_secs(wanted)));
            }
            lock(&origin.state).failures = u32::MAX;
            let last = Duration::from_secs(pauses[9]);
            assert_eq!(origin.pause(), Some(last));
        }
    }

    #[test]
    fn a_file_is_renewed_when_it_is_old() {
        let files = files(
            "a: {type: http, behavior: domain, url: 'http://192.0.2.1', interval: 100},
             b: {type: http, behavior: ipcidr, url: 'http://192.0.2.1', interval: 50, path: b},
             c: {type: http, behavior: domain, url: 'http://192.0.2.2'}",
        );
        let [both, never] = &files.origins[..] else {
            panic!("{files:?}")
        };
        let now = SystemTime::now();
        for origin in [both, never] {
            // What is in use matters only in so far as there is something.
            let stamp = Stamp::at(Path::new(file!())).or(Stamp::at(Path::new("Cargo.toml")));
            origin.users().for_each(|user| *lock(&user.loaded) = stamp);
        }
        let pause = |age: i64| {
            let second = Duration::from_secs(age.unsigned_abs());
            let updated = if age < 0 { now + second } else { now - second };
            lock(&both.state).updated = Some(updated);
            (both.pause().unwrap().as_secs_f64().round(), both.is_old())
        };
        assert_eq!(pause(0), (50.0, false));
        assert_eq!(pause(30), (20.0, false));
        assert_eq!(pause(50), (0.0, true));
        assert_eq!(pause(5000), (0.0, true));
        assert_eq!(pause(-5000), (50.0, false), "the clock was wrong");
        lock(&never.state).updated = Some(now - Duration::from_secs(5000));
        assert_eq!((never.pause(), never.is_old()), (None, false));
    }

    #[test]
    fn what_differs_on_the_way_is_fetched_apart() {
        let one =
            |more: &str| format!("type: http, behavior: domain, url: 'http://192.0.2.1'{more}");
        let text = [
            one(""),
            one(", path: a, size-limit: 5, interval: 7"),
            one(", header: {user-agent: [clash.meta/v1.19.36]}"),
            one(", proxy: DIRECT"),
            one(", header: {a: [b]}"),
            one(", header: {A: [b], host: [c], content-length: ['1']}"),
            one(", path: a, proxy: DIRECT"),
            "type: file, behavior: domain, path: a".to_owned(),
            "type: file, behavior: ipcidr, path: ./a".to_owned(),
            "type: file, behavior: domain, path: b".to_owned(),
            "type: inline, behavior: domain".to_owned(),
        ];
        let text = text
            .iter()
            .enumerate()
            .map(|(at, one)| format!("n{at:02}: {{{one}}}"));
        let files = files(&text.collect::<Vec<_>>().join(", "));
        let shown = files.origins.iter().map(|origin| {
            let names: Vec<_> = origin.users().map(|user| &user.name[1..]).collect();
            (
                names.join(" "),
                origin.kept.len(),
                origin.from == Where::Disk,
            )
        });
        let wanted = [
            ("00 02 01", 2, false),
            ("03 06", 2, false),
            ("04 05", 1, false),
            ("07 08", 1, true),
            ("09", 1, true),
        ];
        let wanted = wanted.map(|(names, count, is_disk)| (names.to_owned(), count, is_disk));
        let mut shown: Vec<_> = shown.collect();
        shown.iter_mut().for_each(|(names, ..)| {
            let mut all: Vec<_> = names.split(' ').collect();
            all.sort_unstable();
            *names = all.join(" ");
        });
        let wanted = wanted.map(|(names, a, b)| (names.replace("02 01", "01 02"), a, b));
        assert_eq!(shown, wanted);
    }

    #[test]
    fn names_of_fields_are_written_as_go_does() {
        for (name, wanted) in [
            ("x-api-KEY", "X-Api-Key"),
            ("accept", "Accept"),
            ("a b", "a b"),
            ("-a", "-A"),
        ] {
            assert_eq!(canonical(name), wanted);
        }
    }
}
