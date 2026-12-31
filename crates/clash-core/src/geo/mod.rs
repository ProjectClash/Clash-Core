//! The data files behind `GEOSITE`, `GEOIP` and `IP-ASN`.

mod home;
mod lists;
mod mmdb;
mod regexp;

use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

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

/// One of the data files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Which {
    Sites,
    Addresses,
    Countries,
    Asn,
}

impl Which {
    /// What messages call it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Sites => "GeoSite",
            Self::Addresses => "GeoIP",
            Self::Countries => "MMDB",
            Self::Asn => "ASN",
        }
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

    /// The files that rules asked for so far, and where newer ones are.
    pub(crate) fn in_use(&self) -> Vec<(Which, String)> {
        let (files, settings) = (self.files(), &self.settings);
        if self.home.is_none() {
            return Vec::new();
        }
        [
            (Which::Sites, files.sites.is_some(), &settings.sites_url),
            (
                Which::Addresses,
                files.addresses.is_some(),
                &settings.addresses_url,
            ),
            (
                Which::Countries,
                files.countries.is_some(),
                &settings.countries_url,
            ),
            (Which::Asn, files.asn.is_some(), &settings.asn_url),
        ]
        .into_iter()
        .filter(|(_, is_used, _)| *is_used)
        .map(|(which, _, url)| (which, url.clone()))
        .collect()
    }

    /// How long ago the oldest of the files that rules asked for was written.
    pub(crate) fn age(&self) -> Option<Duration> {
        let home = self.home.as_ref()?;
        let files = self.files();
        let used = [
            (&SITES, files.sites.is_some()),
            (&ADDRESSES, files.addresses.is_some()),
            (&COUNTRIES, files.countries.is_some()),
            (&ASN, files.asn.is_some()),
        ];
        let used = used.into_iter().filter(|(_, is_used)| *is_used);
        used.filter_map(|(kind, _)| home.age(kind)).max()
    }

    /// Puts a newer file in the place of one in the folder. Those that read the old one go on with it. Gives whether it is
    /// another one.
    ///
    /// # Errors
    /// Returns why the file is of no use. Then the old one stays.
    pub(crate) fn put(&self, which: Which, bytes: Vec<u8>) -> Result<bool, String> {
        let name = which.name();
        let Some(home) = &self.home else {
            return Err(format!(
                "can't save {name} database file: there is no folder"
            ));
        };
        let invalid = |why: String| format!("invalid {name} database file: {why}");
        let kind = match which {
            Which::Sites => {
                lists::sites(&bytes, EVERY_FILE_HAS, &[]).map_err(invalid)?;
                &SITES
            }
            Which::Addresses => {
                lists::addresses(&bytes, EVERY_FILE_HAS).map_err(invalid)?;
                &ADDRESSES
            }
            Which::Countries | Which::Asn => {
                Database::open(Arc::new(bytes.clone())).map_err(|why| invalid(why.0))?;
                if which == Which::Asn {
                    &ASN
                } else {
                    &COUNTRIES
                }
            }
        };
        (home.put(kind, &bytes)).map_err(|why| format!("can't save {name} database file: {why}"))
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
