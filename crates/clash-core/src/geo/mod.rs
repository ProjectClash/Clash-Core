//! The data files behind `GEOSITE`, `GEOIP` and `IP-ASN`.

mod home;
mod lists;
mod mmdb;
mod regexp;

use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::Error;
use crate::addresses::AddressSet;
pub use home::{FetchError, Host, Request};
use home::{Home, Kind};
pub(crate) use lists::SiteMatcher;
pub(crate) use mmdb::Database;
pub(crate) use regexp::{Named, compile_named};

/// The bytes of a file: read into memory, or mapped, which keeps them out of the memory a system counts.
pub type Data = Arc<dyn AsRef<[u8]> + Send + Sync>;

/// The data files that rules may ask for. Those that are missing are only missed by the rules that need them.
///
/// Copies share the files and what was read of them.
#[derive(Clone, Default)]
pub struct Geo {
    files: Arc<Mutex<Files>>,
    home: Option<Arc<Home>>,
    settings: Settings,
}

#[derive(Default)]
struct Files {
    sites: Option<Data>,
    addresses: Option<Data>,
    countries: Option<Arc<Database>>,
    asn: Option<Arc<Database>>,
    // Many rules may name one list, and reading it takes time and memory.
    site_lists: HashMap<String, Arc<SiteMatcher>>,
    address_lists: HashMap<String, Arc<AddressSet>>,
}

/// What a profile says about data files. It matters to those that the core finds by itself.
#[derive(Clone, Default)]
pub(crate) struct Settings {
    /// Whether `GEOIP` is to use `GeoIP.dat`, and no database.
    pub uses_lists: bool,
    pub sites_url: String,
    pub addresses_url: String,
    pub countries_url: String,
    pub asn_url: String,
    pub user_agent: String,
}

impl fmt::Debug for Geo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let files = self.files();
        f.debug_struct("Geo")
            .field("sites", &files.sites.is_some())
            .field("addresses", &files.addresses.is_some())
            .field("countries", &files.countries.is_some())
            .field("asn", &files.asn.is_some())
            .field("home", &self.home.as_ref().map(|home| &home.folder))
            .finish_non_exhaustive()
    }
}

/// Where `GEOIP` looks.
pub(crate) enum Countries {
    List(Arc<AddressSet>),
    Database(Arc<Database>),
}

const SITES: Kind = Kind {
    names: &["GeoSite.dat"],
    called: ("GeoSite.dat", "GeoSite.dat"),
};
const ADDRESSES: Kind = Kind {
    names: &["GeoIP.dat"],
    called: ("GeoIP.dat", "GeoIP.dat"),
};
const COUNTRIES: Kind = Kind {
    names: &["Country.mmdb", "geoip.db", "geoip.metadb"],
    called: ("MMDB", "MMDB"),
};
const ASN: Kind = Kind {
    names: &["ASN.mmdb"],
    called: ("ASN.mmdb", "ASN"),
};
/// The list that every file has to have.
const EVERY_FILE_HAS: &str = "cn";

impl Geo {
    /// Uses the data files in a folder, by the names that mihomo gives them. Those that are missing or broken are fetched
    /// once a rule asks for them, from where the profile says.
    #[must_use]
    pub fn in_folder(folder: impl Into<PathBuf>, host: Arc<dyn Host>) -> Self {
        Self {
            home: Some(Arc::new(Home {
                folder: folder.into(),
                host,
            })),
            ..Self::default()
        }
    }

    /// Uses `GeoSite.dat` for `GEOSITE`.
    #[must_use]
    pub fn with_sites(self, file: Data) -> Self {
        self.files().sites = Some(file);
        self
    }

    /// Uses `GeoIP.dat` for `GEOIP`, as `geodata-mode` asks for. It goes before a database of countries.
    #[must_use]
    pub fn with_address_lists(self, file: Data) -> Self {
        self.files().addresses = Some(file);
        self
    }

    /// Uses a database of countries for `GEOIP`: `Country.mmdb`, `geoip.db` or `geoip.metadb`.
    ///
    /// # Errors
    /// Returns why the file is no such database.
    pub fn with_countries(self, file: Data) -> Result<Self, Error> {
        self.files().countries = Some(Arc::new(Database::open(file)?));
        Ok(self)
    }

    /// Uses a database of autonomous systems for `IP-ASN`.
    ///
    /// # Errors
    /// Returns why the file is no such database.
    pub fn with_asn(self, file: Data) -> Result<Self, Error> {
        self.files().asn = Some(Arc::new(Database::open(file)?));
        Ok(self)
    }

    /// The same files, used as a profile says.
    pub(crate) fn with_settings(&self, settings: Settings) -> Self {
        Self {
            settings,
            ..self.clone()
        }
    }

    fn files(&self) -> MutexGuard<'_, Files> {
        self.files.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Finds a file in the folder, if there is one and nobody has given the file.
    fn find<T>(
        &self,
        held: &mut Option<T>,
        (kind, url): (&Kind, &str),
        make: impl Fn(Data) -> Result<T, Error>,
        is_good: impl Fn(&T) -> bool,
    ) -> Result<(), Error> {
        if let (None, Some(home)) = (&held, &self.home) {
            let from = (url, &*self.settings.user_agent);
            *held = Some(home.open(kind, from, make, is_good)?);
        }
        Ok(())
    }

    /// Finds what `GEOSITE` names: `list`, `!list`, `list@attribute`. Returns whether the answer is to be turned round.
    pub(crate) fn sites(&self, name: &str) -> Result<(Arc<SiteMatcher>, bool), Error> {
        let mut files = self.files();
        let files = &mut *files;
        let from = (&SITES, &*self.settings.sites_url);
        self.find(&mut files.sites, from, Ok, |file| {
            lists::sites((**file).as_ref(), EVERY_FILE_HAS, &[]).is_ok()
        })?;
        let (name, not) = negated(name);
        let error = |why: String| Err(Error(format!("load GeoSite data error, {why}")));
        if name.is_empty() {
            return error("country code could not be empty".to_owned());
        }
        let name = crate::rules::text::lower(name);
        let mut parts = name.split('@').map(str::trim);
        let list = parts.next().unwrap_or_default();
        let attributes: Vec<_> = parts.filter(|part| !part.is_empty()).collect();
        if list.is_empty() {
            return error(format!("empty listname in rule: {name}"));
        }
        let key = [&[list], attributes.as_slice()].concat().join("@");
        if let Some(list) = files.site_lists.get(&key) {
            return Ok((Arc::clone(list), not));
        }
        let Some(file) = &files.sites else {
            return error("there is no GeoSite.dat".to_owned());
        };
        match lists::sites((**file).as_ref(), list, &attributes) {
            Ok(list) => {
                let list = Arc::new(list);
                files.site_lists.insert(key, Arc::clone(&list));
                Ok((list, not))
            }
            Err(why) => error(why),
        }
    }

    /// Finds what `GEOIP` names, in lower case. Returns whether the answer is to be turned round.
    pub(crate) fn countries(&self, name: &str) -> Result<(Countries, bool), Error> {
        let mut files = self.files();
        let files = &mut *files;
        if self.home.is_some() && !self.settings.uses_lists {
            let from = (&COUNTRIES, &*self.settings.countries_url);
            self.find(&mut files.countries, from, database, |_| true)?;
        } else {
            let from = (&ADDRESSES, &*self.settings.addresses_url);
            self.find(&mut files.addresses, from, Ok, |file| {
                lists::addresses((**file).as_ref(), EVERY_FILE_HAS).is_ok()
            })?;
        }
        let lists =
            (files.addresses.as_ref()).filter(|_| self.home.is_none() || self.settings.uses_lists);
        let Some(file) = lists else {
            return match &files.countries {
                Some(database) => Ok((Countries::Database(Arc::clone(database)), false)),
                None => Err(Error("there is no database of countries".to_owned())),
            };
        };
        if name.is_empty() {
            return Err(Error("[GeoIP] country code could not be empty".to_owned()));
        }
        let (name, not) = negated(name);
        if let Some(list) = files.address_lists.get(name) {
            return Ok((Countries::List(Arc::clone(list)), not));
        }
        let list = lists::addresses((**file).as_ref(), name)
            .map_err(|why| Error(format!("[GeoIP] {why}")))?;
        let list = Arc::new(list);
        files
            .address_lists
            .insert(name.to_owned(), Arc::clone(&list));
        Ok((Countries::List(list), not))
    }

    pub(crate) fn asn(&self) -> Result<Arc<Database>, Error> {
        let mut files = self.files();
        let from = (&ASN, &*self.settings.asn_url);
        self.find(&mut files.asn, from, database, |_| true)?;
        (files.asn.clone()).ok_or_else(|| Error("there is no database of networks".to_owned()))
    }
}

fn database(file: Data) -> Result<Arc<Database>, Error> {
    Ok(Arc::new(Database::open(file)?))
}

fn negated(name: &str) -> (&str, bool) {
    match name.strip_prefix('!') {
        Some(name) => (name, true),
        None => (name, false),
    }
}
