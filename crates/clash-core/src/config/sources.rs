//! Files that a profile takes in, and where they may be.

use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use md5::Digest;

use super::fields::{self, Names};
use super::{Map, Value};
use crate::Error;
use crate::age::Keys;
use crate::error::error;
use crate::geo::Geo;
use crate::rules::{Behavior, Format, RuleSet, Shelf};

/// What a profile is read with besides its own text.
#[derive(Debug, Default)]
pub struct Surroundings {
    /// The folder the core keeps its files in. A profile names files by their way from here.
    pub home: PathBuf,
    /// Other folders that a profile may name files in.
    pub safe_paths: Vec<PathBuf>,
    /// The geodata.
    pub geo: Geo,
    /// Keys that open the files of proxy providers, besides those the profile names.
    pub keys: Keys,
    /// The addresses of this machine, or `None` if they are not known. Without one of IPv6 that others can reach, the
    /// core hands out none itself.
    pub addresses: Option<Vec<IpAddr>>,
}

fn is_safe(home: &PathBuf, others: &[PathBuf], path: &Path) -> bool {
    (std::iter::once(home).chain(others)).any(|safe| path.starts_with(clean(safe)))
}

fn refuse<T>(home: &PathBuf, others: &[PathBuf], path: &str) -> Result<T, Error> {
    let safe = std::iter::once(home).chain(others);
    let safe: Vec<_> = safe.map(|path| path.to_string_lossy()).collect();
    let safe = safe.join(" ");
    error(format!(
        "path is not subpath of home directory or SAFE_PATHS: {path} \n allowed paths: [{safe}]"
    ))
}

/// Finds a file from the folder of the core on, and refuses one that is neither there nor in one of the others.
pub(super) fn safe_path(home: &PathBuf, others: &[PathBuf], path: &str) -> Result<PathBuf, Error> {
    let path = clean(&home.join(path));
    if is_safe(home, others, &path) {
        return Ok(path);
    }
    refuse(home, others, &path.to_string_lossy())
}

impl Surroundings {
    /// The path of a file that a profile names.
    ///
    /// # Errors
    /// Returns that the file is in none of the folders where one may be.
    pub fn path(&self, path: &str) -> Result<PathBuf, Error> {
        safe_path(&self.home, &self.safe_paths, path)
    }

    fn is_safe(&self, path: &Path) -> bool {
        is_safe(&self.home, &self.safe_paths, path)
    }

    fn refuse<T>(&self, path: &str) -> Result<T, Error> {
        refuse(&self.home, &self.safe_paths, path)
    }

    /// Checks where the web page of the API is to be put.
    pub(super) fn check_ui(&self, folder: &str, name: &str) -> Result<(), Error> {
        if !folder.is_empty() && !self.is_safe(&clean(&self.home.join(folder))) {
            return self.refuse(folder);
        }
        let stays = !name.starts_with('/') && !clean(Path::new(name)).starts_with("..");
        if !name.is_empty() && !stays {
            return error(format!("external UI name is not local: {name}"));
        }
        Ok(())
    }

    /// Whether this machine can be reached by IPv6, as far as is known.
    pub(super) fn has_ipv6(&self) -> bool {
        let is_global = |ip: &IpAddr| match ip.to_canonical() {
            IpAddr::V4(_) => false,
            IpAddr::V6(ip) => {
                !(ip.is_unspecified()
                    || ip.is_loopback()
                    || ip.is_multicast()
                    || ip.is_unicast_link_local())
            }
        };
        (self.addresses.as_ref()).is_none_or(|all| all.iter().any(is_global))
    }
}

/// Takes `.` and `..` out of a path without looking at any file.
fn clean(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                Some(Component::Normal(_)) => drop(out.pop()),
                Some(Component::RootDir | Component::Prefix(_)) => {}
                _ => out.push(part),
            },
            _ => out.push(part),
        }
    }
    out
}

/// Where the file of a provider is.
#[derive(Clone, Debug, PartialEq)]
pub enum Source {
    /// On this machine.
    File(PathBuf),
    /// On the web.
    Http {
        /// Its address.
        url: String,
        /// Where a copy is kept.
        path: PathBuf,
        /// The proxy or group it is fetched through. Empty for the way that the rules give.
        proxy: String,
        /// Sent with the request.
        header: Map<Vec<String>>,
        /// How many bytes are read at most. 0 for no limit.
        size_limit: i64,
    },
    /// There is none: the profile has it all.
    Inline,
}

impl Source {
    /// The name of its kind, as the API shows it.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::File(_) => "File",
            Self::Http { .. } => "HTTP",
            Self::Inline => "Inline",
        }
    }

    /// Finds what `type` says. Gives nothing for a word that is no kind of source.
    pub(super) fn read(
        kind: &str,
        path: &str,
        folder: &str,
        web: Web,
        surroundings: &Surroundings,
    ) -> Result<Option<Self>, Error> {
        Ok(Some(match kind {
            "file" => Self::File(surroundings.path(path)?),
            "http" => Self::Http {
                path: match path {
                    // The name of the file is a digest of the address, as in mihomo, so that an old copy is found.
                    "" => surroundings.home.join(folder).join(digest(&web.url)),
                    path => surroundings.path(path)?,
                },
                url: web.url,
                proxy: web.proxy,
                header: web.header,
                size_limit: web.size_limit,
            },
            "inline" => Self::Inline,
            _ => return Ok(None),
        }))
    }
}

/// The digest of a text, in hexadecimal digits.
fn digest(text: &str) -> String {
    let bytes = md5::Md5::digest(text.as_bytes());
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// What a provider on the web is fetched with.
pub(super) struct Web {
    pub url: String,
    pub proxy: String,
    pub header: Map<Vec<String>>,
    pub size_limit: i64,
}

fields! {
    RuleProviderFields as "provider.ruleProviderSchema" {
        kind: String = must "type",
        behavior: String = must "behavior",
        path: String = "path",
        url: String = "url",
        proxy: String = "proxy",
        format: String = "format",
        interval: isize = "interval",
        size_limit: i64 = "size-limit",
        payload: Vec<String> = "payload",
        header: Map<Vec<String>> = "header",
        path_in_bundle: String = "path-in-bundle",
    }
}

/// One of `rule-providers`: a file that lists what `RULE-SET` matches.
#[derive(Debug)]
pub struct RuleProvider {
    /// Its name.
    pub name: String,
    /// What it lists.
    pub behavior: Behavior,
    /// How its file is written.
    pub format: Format,
    /// Where the file is.
    pub source: Source,
    /// How often the file is read again, in seconds. 0 for never.
    pub interval: isize,
    /// Where the file is in the archive of rule sets that comes with an app. Empty for nowhere.
    pub path_in_bundle: String,
    /// The entries that the profile has itself.
    pub payload: Vec<String>,
    /// The rules of an `inline` provider, or those of `payload`, which stand in until the file is there.
    pub rules: Arc<Shelf>,
}

impl RuleProvider {
    pub(super) fn read(
        name: &str,
        map: &Map<Value>,
        (surroundings, geo): (&Surroundings, &Geo),
        warn: &mut dyn FnMut(String),
    ) -> Result<Self, Error> {
        let mut fields = RuleProviderFields::default();
        fields::read(map, Names::AnyCase, &mut fields).map_err(Error)?;
        let behavior = Behavior::from_name(&fields.behavior)?;
        let format = Format::from_name(&fields.format)?;
        let web = Web {
            url: fields.url,
            proxy: fields.proxy,
            header: fields.header,
            size_limit: fields.size_limit,
        };
        let Some(source) = Source::read(&fields.kind, &fields.path, "rules", web, surroundings)?
        else {
            return error(format!("unsupported vehicle type: {}", fields.kind));
        };
        let payload = fields.payload.iter().map(String::as_str);
        let rules = RuleSet::from_entries(payload, behavior, geo, warn);
        Ok(Self {
            name: name.to_owned(),
            behavior,
            format,
            source,
            interval: fields.interval,
            path_in_bundle: fields.path_in_bundle,
            rules: Arc::new(Shelf::new(rules)),
            payload: fields.payload,
        })
    }
}
