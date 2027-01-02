//! Finds data files in the folder of the core, and gets from the web those that are missing or broken.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use super::Data;
use crate::Error;
use crate::rules::text::{equal_fold, quote};
use crate::url::Url;

/// What the core asks the web for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The address, which starts with `http:` or `https:` and names a host.
    pub url: String,
    /// The name and password in the address, to be sent as `Basic` authorization.
    pub login: Option<(String, String)>,
    /// What the core is to call itself. Nothing is said if it is empty.
    pub user_agent: String,
}

/// Why a request failed.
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

    /// Opens a file. A mapped one does not count as memory of this process on every system.
    ///
    /// # Errors
    /// Returns what the system says.
    fn open(&self, path: &Path) -> io::Result<Data> {
        Ok(Arc::new(fs::read(path)?))
    }
}

/// The folder of the core.
pub(super) struct Home {
    pub folder: PathBuf,
    pub host: Arc<dyn Host>,
}

/// A data file as mihomo knows it.
pub(super) struct Kind {
    /// The names it may have, in letters of any size. The last is the one it gets.
    pub names: &'static [&'static str],
    /// What errors call it: at first, and once it had to be replaced.
    pub called: (&'static str, &'static str),
}

impl Home {
    /// Opens a file and makes something of it. If it is missing it is fetched first, and once more if nothing good can be
    /// made of it. What comes then is taken as it is.
    pub fn open<T>(
        &self,
        kind: &Kind,
        (url, user_agent): (&str, &str),
        make: impl Fn(Data) -> Result<T, Error>,
        is_good: impl Fn(&T) -> bool,
    ) -> Result<T, Error> {
        let (first, later) = kind.called;
        let missing = |called: &str| {
            let called = called.to_owned();
            move |why| Error(format!("can't download {called}: {why}"))
        };
        let path = self.find(kind.names);
        if !path.exists() {
            self.fetch(url, user_agent, &path).map_err(missing(first))?;
        }
        if let Some(made) = self.read(&path, &make).ok().filter(is_good) {
            return Ok(made);
        }
        fs::remove_file(&path)
            .map_err(|why| Error(format!("can't remove invalid {later}: {why}")))?;
        let path = self.find(kind.names);
        self.fetch(url, user_agent, &path).map_err(missing(later))?;
        self.read(&path, &make)
    }

    fn read<T>(&self, path: &Path, make: impl Fn(Data) -> Result<T, Error>) -> Result<T, Error> {
        make(self.host.open(path).map_err(|why| Error(why.to_string()))?)
    }

    fn find(&self, names: &[&str]) -> PathBuf {
        let files = fs::read_dir(&self.folder).into_iter().flatten().flatten();
        let mut found: Vec<_> = files
            .filter(|file| file.file_type().is_ok_and(|kind| !kind.is_dir()))
            .filter_map(|file| file.file_name().into_string().ok())
            .filter(|file| names.iter().any(|name| equal_fold(name, file)))
            .collect();
        found.sort_unstable();
        let usual = names.last().copied().unwrap_or_default();
        self.folder
            .join(found.first().map_or(usual, String::as_str))
    }

    /// How long ago a file was written.
    pub fn age(&self, kind: &Kind) -> Option<Duration> {
        let about = fs::metadata(self.find(kind.names)).ok()?;
        about.modified().ok()?.elapsed().ok()
    }

    /// Puts bytes in the place of a file, once they are all written. Gives whether they are others than before.
    pub fn put(&self, kind: &Kind, bytes: &[u8]) -> io::Result<bool> {
        let path = self.find(kind.names);
        if fs::read(&path).is_ok_and(|old| old == bytes) {
            return Ok(false);
        }
        let mut part = path.as_os_str().to_owned();
        part.push(".part");
        fs::write(&part, bytes)?;
        fs::rename(&part, &path)?;
        Ok(true)
    }

    /// Gets a file. It takes its place only once it is whole.
    fn fetch(&self, url: &str, user_agent: &str, path: &Path) -> Result<(), String> {
        let (request, shown) = request(url, user_agent)?;
        let mut part = path.as_os_str().to_owned();
        part.push(".part");
        let part = PathBuf::from(part);
        let fetched = fs::File::create(&part)
            .map_err(|why| FetchError::CutShort(why.to_string()))
            .and_then(|mut file| self.host.fetch(&request, &mut file))
            .and_then(|()| {
                fs::rename(&part, path).map_err(|why| FetchError::CutShort(why.to_string()))
            });
        fetched.map_err(|why| {
            // There may be none, and it does no harm.
            let _ = fs::remove_file(&part);
            match why {
                FetchError::NoAnswer(why) => format!("Get {shown}: {why}"),
                FetchError::CutShort(why) => why,
            }
        })
    }
}

/// Checks an address as Go does before it asks. Gives it as errors show it, too: without the password.
fn request(url: &str, user_agent: &str) -> Result<(Request, String), String> {
    let mut url = Url::parse(url)?;
    if let Some(host) = url.host.strip_suffix(':') {
        url.host = host.to_owned();
    }
    let shown = quote(&url.without_password());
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
        login: (url.user).map(|(name, password)| (name, password.unwrap_or_default())),
        user_agent: user_agent.to_owned(),
    };
    Ok((request, shown))
}
