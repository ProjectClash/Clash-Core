//! The data files behind `GEOSITE`, `GEOIP` and `IP-ASN`.

mod lists;
mod mmdb;
mod regexp;

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use crate::addresses::AddressSet;
pub(crate) use lists::SiteMatcher;
pub(crate) use mmdb::Database;

/// The bytes of a file: read into memory, or mapped, which keeps them out of the memory a system counts.
pub type Data = Arc<dyn AsRef<[u8]> + Send + Sync>;

/// Why a data file, or a list in it, cannot be used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeoError(pub(crate) String);

impl fmt::Display for GeoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for GeoError {}

/// The data files that rules may ask for. Those that are missing are only missed by the rules that need them.
#[derive(Default)]
pub struct Geo {
    sites: Option<Data>,
    addresses: Option<Data>,
    countries: Option<Arc<Database>>,
    asn: Option<Arc<Database>>,
    // Many rules may name one list, and reading it takes time and memory.
    site_lists: Mutex<HashMap<String, Arc<SiteMatcher>>>,
    address_lists: Mutex<HashMap<String, Arc<AddressSet>>>,
}

impl fmt::Debug for Geo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Geo")
            .field("sites", &self.sites.is_some())
            .field("addresses", &self.addresses.is_some())
            .field("countries", &self.countries.is_some())
            .field("asn", &self.asn.is_some())
            .finish()
    }
}

/// Where `GEOIP` looks.
pub(crate) enum Countries {
    List(Arc<AddressSet>),
    Database(Arc<Database>),
}

impl Geo {
    /// Uses `GeoSite.dat` for `GEOSITE`.
    #[must_use]
    pub fn with_sites(mut self, file: Data) -> Self {
        self.sites = Some(file);
        self
    }

    /// Uses `GeoIP.dat` for `GEOIP`, as `geodata-mode` asks for. It goes before a database of countries.
    #[must_use]
    pub fn with_address_lists(mut self, file: Data) -> Self {
        self.addresses = Some(file);
        self
    }

    /// Uses a database of countries for `GEOIP`: `Country.mmdb`, `geoip.db` or `geoip.metadb`.
    ///
    /// # Errors
    /// Returns why the file is no such database.
    pub fn with_countries(mut self, file: Data) -> Result<Self, GeoError> {
        self.countries = Some(Arc::new(Database::open(file)?));
        Ok(self)
    }

    /// Uses a database of autonomous systems for `IP-ASN`.
    ///
    /// # Errors
    /// Returns why the file is no such database.
    pub fn with_asn(mut self, file: Data) -> Result<Self, GeoError> {
        self.asn = Some(Arc::new(Database::open(file)?));
        Ok(self)
    }

    /// Finds what `GEOSITE` names: `list`, `!list`, `list@attribute`. Returns whether the answer is to be turned round.
    pub(crate) fn sites(&self, name: &str) -> Result<(Arc<SiteMatcher>, bool), GeoError> {
        let (name, not) = negated(name);
        let error = |why: String| Err(GeoError(format!("load GeoSite data error, {why}")));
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
        let mut lists = self
            .site_lists
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(list) = lists.get(&key) {
            return Ok((Arc::clone(list), not));
        }
        let Some(file) = &self.sites else {
            return error("there is no GeoSite.dat".to_owned());
        };
        match lists::sites((**file).as_ref(), list, &attributes) {
            Ok(list) => {
                let list = Arc::new(list);
                lists.insert(key, Arc::clone(&list));
                Ok((list, not))
            }
            Err(why) => error(why),
        }
    }

    /// Finds what `GEOIP` names, in lower case. Returns whether the answer is to be turned round.
    pub(crate) fn countries(&self, name: &str) -> Result<(Countries, bool), GeoError> {
        let Some(file) = &self.addresses else {
            return match &self.countries {
                Some(database) => Ok((Countries::Database(Arc::clone(database)), false)),
                None => Err(GeoError("there is no database of countries".to_owned())),
            };
        };
        let (name, not) = negated(name);
        let mut lists = self
            .address_lists
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(list) = lists.get(name) {
            return Ok((Countries::List(Arc::clone(list)), not));
        }
        let list = lists::addresses((**file).as_ref(), name)
            .map_err(|why| GeoError(format!("[GeoIP] {why}")))?;
        let list = Arc::new(list);
        lists.insert(name.to_owned(), Arc::clone(&list));
        Ok((Countries::List(list), not))
    }

    pub(crate) fn asn(&self) -> Result<Arc<Database>, GeoError> {
        (self.asn.clone()).ok_or_else(|| GeoError("there is no database of networks".to_owned()))
    }
}

fn negated(name: &str) -> (&str, bool) {
    match name.strip_prefix('!') {
        Some(name) => (name, true),
        None => (name, false),
    }
}
