//! Finds data files in the folder of the core, and gets from the web those that are missing or broken.
//!
//! A file that is there is replaced only by one that came whole, is what it should be, and is on the disk already.

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::Data;
use crate::Error;
use crate::rules::text::{self, equal_fold, quote};
use crate::url::{NO_URL, Query, Url};

/// What the core asks the web for. All of it may hold a key, so what it shows of itself for debugging is the server alone.
#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    /// The address, which starts with `http:` or `https:` and names a host.
    pub url: String,
    /// The name and password in the address, to be sent as `Basic` authorization.
    pub login: Option<(String, String)>,
    /// What the core is to call itself. Nothing is said if it is empty.
    pub user_agent: String,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let url = Url::parse(&self.url).map_or_else(|_| NO_URL.to_owned(), |url| server(&url));
        f.debug_struct("Request")
            .field("url", &url)
            .finish_non_exhaustive()
    }
}

/// Why a request failed. The core shows the words, and takes out of them whatever may be a part of an address, but for the
/// scheme and the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FetchError {
    /// There was no answer.
    NoAnswer(String),
    /// The answer ended early.
    CutShort(String),
}

/// The way to the files: the disk, and the web.
pub trait Host: Send + Sync {
    /// Writes the body of an answer to `out`, whatever its status. The core sees by itself whether that is of any use.
    ///
    /// # Errors
    /// Returns why there is none, or not all of it.
    fn fetch(&self, request: &Request, out: &mut dyn Write) -> Result<(), FetchError>;

    /// Opens a file. As long as nobody says otherwise it is mapped, if the system can do that and the folder can be written
    /// to. The system can drop the pages of a mapped file at any time, and a phone does not count them as memory of the
    /// process. Whatever happens to the file later does not change what was opened.
    ///
    /// # Errors
    /// Returns what the system says.
    fn open(&self, path: &Path) -> io::Result<Data> {
        #[cfg(all(unix, target_pointer_width = "64"))]
        if let Ok(file) = map(path) {
            return Ok(file);
        }
        Ok(Arc::new(fs::read(path)?))
    }
}

/// Maps a copy of a file that nobody else can reach, as it has no name any more. If somebody cut the file itself short, the
/// next look behind its new end would end this process.
///
/// Where the file system can share the content between two files, the copy takes no room and no time.
#[cfg(all(unix, target_pointer_width = "64"))]
fn map(path: &Path) -> io::Result<Data> {
    Part::clean(path);
    let copy = Part::beside(path);
    fs::copy(path, &copy.0)?;
    let file = File::open(&copy.0)?;
    fs::remove_file(&copy.0)?;
    Ok(Arc::new(mapped::Mapped::new(&file)?))
}

#[cfg(all(unix, target_pointer_width = "64"))]
mod mapped {
    #![allow(unsafe_code, reason = "the standard library maps no files")]

    use std::ffi::{c_int, c_void};
    use std::fs::File;
    use std::io;
    use std::os::fd::AsRawFd;
    use std::ptr::{self, NonNull};

    // SAFETY: these are the functions of POSIX. Places within a file have 64 bits on every system with pointers of 64 bits.
    unsafe extern "C" {
        fn mmap(
            at: *mut c_void,
            length: usize,
            protection: c_int,
            flags: c_int,
            file: c_int,
            offset: i64,
        ) -> *mut c_void;
        fn munmap(at: *mut c_void, length: usize) -> c_int;
    }

    /// The same on Linux, the systems of Apple and the BSDs.
    const PROT_READ: c_int = 1;
    const MAP_PRIVATE: c_int = 2;

    /// A file in the address space of this process, to be read only.
    pub struct Mapped {
        at: NonNull<u8>,
        length: usize,
    }

    // SAFETY: nobody writes to the bytes, so all threads may read them, and any may give them back.
    unsafe impl Send for Mapped {}
    // SAFETY: as above.
    unsafe impl Sync for Mapped {}

    impl Mapped {
        /// Maps a whole file, which nobody else may have a way to: it must not change or get shorter. The system refuses an
        /// empty one.
        pub fn new(file: &File) -> io::Result<Self> {
            let length = usize::try_from(file.metadata()?.len()).map_err(io::Error::other)?;
            // SAFETY: the system picks a place that is free, and the file is open.
            let at = unsafe {
                let file = file.as_raw_fd();
                mmap(ptr::null_mut(), length, PROT_READ, MAP_PRIVATE, file, 0)
            };
            // It says -1 if it fails.
            match NonNull::new(at.cast::<u8>()) {
                Some(at) if at.as_ptr().addr() != usize::MAX => Ok(Self { at, length }),
                _ => Err(io::Error::last_os_error()),
            }
        }
    }

    impl AsRef<[u8]> for Mapped {
        fn as_ref(&self) -> &[u8] {
            // SAFETY: so many bytes are mapped there until this is dropped. They are those of a file that has no name, and that
            // only this process had open, to read it. So nobody changes them.
            unsafe { std::slice::from_raw_parts(self.at.as_ptr(), self.length) }
        }
    }

    impl Drop for Mapped {
        fn drop(&mut self) {
            // SAFETY: this is what was mapped, and nobody borrows it any more.
            unsafe { munmap(self.at.as_ptr().cast(), self.length) };
        }
    }
}

/// The folder of the core.
pub(super) struct Home {
    pub folder: PathBuf,
    pub host: Arc<dyn Host>,
}

/// A data file as mihomo knows it, and what is made of it.
pub(super) struct Kind<T> {
    /// The names it may have, in letters of any size. The last is the one it gets.
    pub names: &'static [&'static str],
    /// What errors call it: at first, and once it had to be replaced.
    pub called: (&'static str, &'static str),
    /// Opens it.
    pub make: fn(Data) -> Result<T, Error>,
    /// Whether the reference takes it, which looks at little of it.
    pub is_taken: fn(&T) -> bool,
    /// Whether all of it is what it should be.
    pub is_whole: fn(&T) -> bool,
}

impl<T> Kind<T> {
    pub fn name(&self) -> &'static str {
        self.names.last().copied().unwrap_or_default()
    }

    /// Whether the core can use it, and the reference as well. Only such a one may take the place of another.
    fn is_good(&self, made: &T) -> bool {
        (self.is_taken)(made) && (self.is_whole)(made)
    }

    fn open(&self, host: &dyn Host, path: &Path) -> Result<T, Error> {
        (self.make)(host.open(path).map_err(|why| Error(why.to_string()))?)
    }
}

/// Where a file is on the web, and who asks for it.
pub(super) type From<'a> = (&'a str, &'a str);

impl Home {
    /// Opens a file as the reference does. If it is missing it is fetched first, and once more if nothing good can be made of
    /// it. What comes then is taken as it is, but it stays on the disk only if it is good.
    pub fn open<T>(&self, kind: &Kind<T>, from: From<'_>) -> Result<T, Error> {
        let (path, (first, later)) = (self.find(kind), kind.called);
        let is_there = path.exists();
        let made = if is_there {
            kind.open(&*self.host, &path)
        } else {
            fetch(kind, &*self.host, from, &path).map_err(missing(first))?
        };
        match made.ok().filter(kind.is_taken) {
            Some(made) => Ok(made),
            None => fetch(kind, &*self.host, from, &path).map_err(missing(later))?,
        }
    }

    /// Opens a file if it is there and good, without asking the web.
    pub fn look<T>(&self, kind: &Kind<T>) -> Option<T> {
        let made = kind.open(&*self.host, &self.find(kind));
        made.ok().filter(|made| kind.is_good(made))
    }

    /// Gets a file by way of `host`, and only a good one.
    pub fn renew<T>(&self, kind: &Kind<T>, host: &dyn Host, from: From<'_>) -> Result<T, Error> {
        let made = fetch(kind, host, from, &self.find(kind)).map_err(missing(kind.called.0))??;
        if kind.is_good(&made) {
            return Ok(made);
        }
        let name = kind.name();
        Err(Error(format!(
            "what came for {name} is something else, or broken"
        )))
    }

    /// Where a file is, or is to be.
    fn find<T>(&self, kind: &Kind<T>) -> PathBuf {
        let files = fs::read_dir(&self.folder).into_iter().flatten().flatten();
        let mut found: Vec<_> = files
            .filter(|file| file.file_type().is_ok_and(|kind| !kind.is_dir()))
            .filter_map(|file| file.file_name().into_string().ok())
            .filter(|file| kind.names.iter().any(|name| equal_fold(name, file)))
            .collect();
        found.sort_unstable();
        self.folder
            .join(found.first().map_or(kind.name(), String::as_str))
    }
}

fn missing(called: &'static str) -> impl Fn(String) -> Error {
    move |why| Error(format!("can't download {called}: {why}"))
}

/// Gets a file and opens it. If it is good, it takes the place of the one at `path`.
fn fetch<T>(
    kind: &Kind<T>,
    host: &dyn Host,
    (url, user_agent): From<'_>,
    path: &Path,
) -> Result<Result<T, Error>, String> {
    let told = |why: io::Error| why.to_string();
    let (request, asked) = request(url, user_agent)?;
    let (part, mut file) = Part::create(path).map_err(told)?;
    (host.fetch(&request, &mut file)).map_err(|why| asked.told(&why))?;
    let made = kind.open(host, &part.0);
    if made.as_ref().is_ok_and(|made| kind.is_good(made)) {
        part.replace(&file, path).map_err(told)?;
    }
    Ok(made)
}

/// The path of a file that is being written, which no other has. The file goes with this, unless it took another place.
struct Part(PathBuf);

impl Part {
    /// Nobody writes for that long, so what is older was left behind by a process that was killed.
    const LONG_AGO: Duration = Duration::from_hours(1);

    /// A path next to the file, and nothing at it yet.
    fn beside(path: &Path) -> Self {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let (process, count) = (std::process::id(), COUNT.fetch_add(1, Ordering::Relaxed));
        // Two containers may share a folder, and the process may have the same number in both.
        let now = (SystemTime::now().duration_since(UNIX_EPOCH)).map_or(0, |now| now.as_nanos());
        let mut name = path.as_os_str().to_owned();
        name.push(format!(".{process}-{count}-{now}.part"));
        Self(name.into())
    }

    /// Makes a file that only its owner may read.
    fn create(path: &Path) -> io::Result<(Self, File)> {
        Self::clean(path);
        let part = Self::beside(path);
        let mut options = File::options();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options.open(&part.0)?;
        Ok((part, file))
    }

    /// Takes away what was left behind.
    fn clean(path: &Path) {
        let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else {
            return;
        };
        // A part that is looked at is mapped as well, and its copy has both names.
        let is_ours =
            |word: &str| word == "part" || word.bytes().all(|b| b.is_ascii_digit() || b == b'-');
        let is_part = |file: OsString| {
            let rest = (file.to_str())
                .and_then(|file| file.strip_prefix(name.to_str()?)?.strip_prefix('.'))
                .filter(|rest| rest.ends_with("part"));
            rest.is_some_and(|rest| rest.split('.').all(is_ours))
        };
        for file in fs::read_dir(folder).into_iter().flatten().flatten() {
            let age = || file.metadata().ok()?.modified().ok()?.elapsed().ok();
            if is_part(file.file_name()) && age().is_some_and(|age| age > Self::LONG_AGO) {
                let _ = fs::remove_file(file.path());
            }
        }
    }

    /// Puts the file at `path` once it is on the disk, so that a loss of power leaves the old one or the new one.
    fn replace(self, file: &File, path: &Path) -> io::Result<()> {
        file.sync_all()?;
        fs::rename(&self.0, path)?;
        // Not every system can do that with a folder. The file is whole in any case.
        if let Some(folder) = path.parent().and_then(|folder| File::open(folder).ok()) {
            let _ = folder.sync_all();
        }
        Ok(())
    }
}

impl Drop for Part {
    fn drop(&mut self) {
        // After it took another place there is none.
        let _ = fs::remove_file(&self.0);
    }
}

/// Checks an address as Go does before it asks. Of one that is none nothing is said, as nobody knows what is what in it.
fn request(url: &str, user_agent: &str) -> Result<(Request, Asked), String> {
    let mut url = Url::parse(url).map_err(|_| NO_URL.to_owned())?;
    if let Some(host) = url.host.strip_suffix(':') {
        url.host = host.to_owned();
    }
    let shown = quote(&server(&url));
    let refuse = |why: String| Err(format!("Get {shown}: {why}"));
    if url.scheme != "http" && url.scheme != "https" {
        let scheme = quote(&url.scheme);
        return refuse(format!("unsupported protocol scheme {scheme}"));
    }
    if user_agent
        .bytes()
        .any(|byte| byte != b'\t' && byte.is_ascii_control())
    {
        return refuse(r#"net/http: invalid header field value for "User-Agent""#.to_owned());
    }
    if url.host.is_empty() {
        return refuse("http: no Host in request URL".to_owned());
    }
    url.fragment.clear();
    let request = Request {
        url: url.to_string(),
        login: (url.user.clone()).map(|(name, password)| (name, password.unwrap_or_default())),
        user_agent: user_agent.to_owned(),
    };
    Ok((request, Asked(url)))
}

/// What may be shown of an address. Its login, path and query may each hold a key.
fn server(url: &Url) -> String {
    let slashes = if url.host.is_empty() { "" } else { "//" };
    let colon = if url.scheme.is_empty() { "" } else { ":" };
    format!("{}{colon}{slashes}{}", url.scheme, url.host)
}

/// An address that was asked for, and may not be told.
struct Asked(Url);

impl Asked {
    /// Says why a request failed.
    fn told(&self, why: &FetchError) -> String {
        match why {
            FetchError::NoAnswer(why) => {
                let shown = quote(&server(&self.0));
                format!("Get {shown}: {}", self.without_keys(why))
            }
            FetchError::CutShort(why) => self.without_keys(why),
        }
    }

    /// The words of somebody else, who may quote this address, a part of it, or one that a server pointed to. What stands
    /// in quotes, looks like a part of an address or is one of this goes.
    fn without_keys(&self, why: &str) -> String {
        let keys = self.keys();
        let (mut out, mut rest) = (String::with_capacity(why.len()), why);
        while let Some(first) = rest.chars().next() {
            let is_quoted = opens_quote(out.chars().next_back(), first);
            let length = if is_quoted {
                end_of_quoted(rest)
            } else if first.is_whitespace() {
                first.len_utf8()
            } else {
                end_of_word(rest)
            };
            let (word, behind) = rest.split_at(length);
            let is_part = word.contains(['/', '\\', '?', '=', '&', '%', '@', '#']);
            let is_hidden = is_quoted || is_part || keys.iter().any(|key| has(word, key));
            out.push_str(if is_hidden { "***" } else { word });
            rest = behind;
        }
        out
    }

    /// The words of the address that may be a key, as they are written and as they are meant, in lower case. Nobody can tell
    /// a key from any other word, so that a reason may lose one that both have.
    fn keys(&self) -> Vec<String> {
        let url = &self.0;
        let written = url.path_and_query();
        let (path, query) = written.split_once('?').unwrap_or((&written, ""));
        let values = || query.split(['&', '=']);
        let meant = values().map(|value| Query::parse(&format!("={value}")).0.get("").to_owned());
        let (name, password) = (url.user_name(), url.password().unwrap_or_default());
        // As it is sent.
        let sent = crate::base64::encode(format!("{name}:{password}").as_bytes());
        let login = url.login();
        let all = (path.split('/').chain(url.path.split('/'))).chain(values());
        let all = all.chain(login.split(':')).chain([name, password]);
        let all =
            (all.map(str::to_owned).chain(meant)).chain([sent.trim_end_matches('=').to_owned()]);
        let words = |key: String| {
            let words = key.split_whitespace().map(text::lower);
            words.collect::<Vec<_>>()
        };
        all.flat_map(words).collect()
    }
}

/// Whether a word has a key in it, in letters of any size. A short one has to be all of the word, or hardly any would be left.
fn has(word: &str, key: &str) -> bool {
    let word = text::lower(word);
    if key.len() < 4 {
        word.trim_matches(|c: char| c.is_ascii_punctuation()) == key
    } else {
        word.contains(key)
    }
}

/// An apostrophe within a word opens nothing.
fn opens_quote(last: Option<char>, c: char) -> bool {
    matches!(c, '"' | '`') || c == '\'' && !last.is_some_and(char::is_alphanumeric)
}

/// Where a quoted text ends. One that is not closed goes on to the end.
fn end_of_quoted(text: &str) -> usize {
    let mut letters = text.char_indices();
    let first = letters.next().map(|(_, c)| c);
    while let Some((at, c)) = letters.next() {
        if c == '\\' {
            letters.next();
        } else if Some(c) == first {
            return at + c.len_utf8();
        }
    }
    text.len()
}

/// Where a word ends, which is not empty.
fn end_of_word(text: &str) -> usize {
    let mut last = None;
    for (at, c) in text.char_indices() {
        if last.is_some() && (c.is_whitespace() || opens_quote(last, c)) {
            return at;
        }
        last = Some(c);
    }
    text.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A login, a path, a query and a fragment that all hold a key. Parted, as no link with a login may stand here.
    fn address() -> String {
        let login = ["https://us%2Fer", ":", "pass%2Dword", "@"].concat();
        format!("{login}files.example:8443/latest/path-key/GeoSite.dat?sign=query%2Dkey&x=ab#part")
    }

    /// Everything of it that is nobody's business.
    const KEYS: [&str; 10] = [
        "us/er",
        "us%2Fer",
        "pass-word",
        "pass%2Dword",
        "path-key",
        "GeoSite.dat",
        "query-key",
        "query%2Dkey",
        "sign",
        "ab",
    ];

    fn told(why: &str) -> [String; 2] {
        let (_, asked) = request(&address(), "test").unwrap();
        let [no_answer, cut] = [FetchError::NoAnswer, FetchError::CutShort];
        [no_answer, cut].map(|kind| asked.told(&kind(why.to_owned())))
    }

    #[test]
    fn no_key_is_told() {
        let whole = address();
        let other = "https://cdn.example/other-key/a b?c=other-key";
        let mut told_all = Vec::new();
        for text in [&*whole, other].into_iter().chain(KEYS) {
            for why in [
                text.to_owned(),
                format!("parse {}: invalid port", quote(text)),
                format!("parse \"{text}"),
                format!("asked '{text}' in vain"),
                format!("asked `{text}`, and got 403"),
                format!("host='{text}'"),
                format!("({text}): EOF"),
                format!("it can't be {}", quote(text)),
            ] {
                // A text with a space in it has to be quoted, or nobody knows where it ends.
                if !text.contains(' ') || why.contains(['"', '\'', '`']) {
                    told_all.extend(told(&why));
                }
            }
        }
        // A short word may be a key as well, and nobody quotes one with a space in it.
        let (_, asked) = request(
            "https://files.example/hunter/my%20secret/Other-Key/GeoSite.dat",
            "",
        )
        .unwrap();
        for (why, shown) in [
            ("no such bucket: hunter", "no such bucket: ***"),
            ("no bucket my secret here", "no bucket *** *** here"),
            ("no bucket other-key", "no bucket ***"),
        ] {
            assert_eq!(asked.without_keys(why), shown);
        }
        // The login may come back as it was sent.
        let login = crate::base64::encode(b"us/er:pass-word");
        told_all.extend(told(&login));
        told_all.extend(told(login.trim_end_matches('=')));
        // Another address, of which nothing is known here.
        for why in [
            "404 at https://cdn.example/other-key",
            "404 at /other-key",
            "404 for ?other-key",
            r#"parse "other-key": no scheme"#,
            r#"parse "a\"other-key": no scheme"#,
        ] {
            told_all.extend(told(why));
        }
        for told in told_all {
            let rest = told.replace("files.example:8443", "");
            let rest = rest.to_lowercase();
            for key in
                KEYS.into_iter()
                    .chain(["other-key", "part", "a b", login.trim_end_matches('=')])
            {
                let words = rest.split(|c: char| !c.is_alphanumeric());
                let is_told = if key.len() < 4 {
                    words.into_iter().any(|word| word == key)
                } else {
                    rest.contains(&key.to_lowercase())
                };
                assert!(!is_told, "{key} in {told}");
            }
        }
    }

    #[test]
    fn the_reason_stays() {
        for why in [
            "EOF",
            "dial tcp 192.0.2.1:443: connect: connection refused",
            "Connection refused (os error 111)",
            "the download broke; it isn't the server's fault",
            "stopped after 10 redirects",
            "h\u{e4}ngt  noch",
        ] {
            let shown = format!("Get \"https://files.example:8443\": {why}");
            assert_eq!(told(why), [shown, why.to_owned()]);
        }
        assert_eq!(told("404 at /x: no")[1], "404 at *** no");
        for quote in ['"', '`', '\''] {
            let why = format!("parse {quote}x{quote}: invalid port");
            assert_eq!(told(&why)[1], "parse ***: invalid port");
        }
    }

    #[test]
    fn an_address_that_is_refused_is_not_told() {
        let split = |parts: &[&str]| parts.concat();
        for (url, why) in [
            // The login has a slash that should have been escaped.
            (
                split(&["https://me:se", "/cret", "@files.example/x"]),
                NO_URL,
            ),
            (split(&["https://files.example/secret%zz"]), NO_URL),
            (split(&["https://files.example/a#secret%zz"]), NO_URL),
            (split(&["https://files.example/secret\n"]), NO_URL),
            (split(&[":secret"]), NO_URL),
            (
                split(&["files.example/secret"]),
                r#"Get "": unsupported protocol scheme """#,
            ),
            (
                split(&["ftp://me", ":secret", "@files.example/secret?secret"]),
                r#"Get "ftp://files.example": unsupported protocol scheme "ftp""#,
            ),
            (
                split(&["//files.example/secret"]),
                r#"Get "//files.example": unsupported protocol scheme """#,
            ),
            (
                split(&["https:secret"]),
                r#"Get "https:": http: no Host in request URL"#,
            ),
        ] {
            assert_eq!(request(&url, "").map(|_| ()).unwrap_err(), why);
        }
        let why = request(&address(), "a\nb").map(|_| ()).unwrap_err();
        let shown = r#"Get "https://files.example:8443": net/http: invalid header field value for "User-Agent""#;
        assert_eq!(why, shown);
    }

    #[test]
    fn a_request_does_not_show_its_keys() {
        let (request, _) = request(&address(), "agent-key").unwrap();
        let shown = format!("{request:?}");
        assert!(shown.contains("https://files.example:8443"), "{shown}");
        let keys = KEYS.into_iter().filter(|key| key.len() > 2);
        for key in keys.chain(["agent-key"]) {
            assert!(!shown.contains(key), "{key} in {shown}");
        }
    }
}
