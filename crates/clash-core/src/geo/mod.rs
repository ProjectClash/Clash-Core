//! The data files behind `GEOSITE`, `GEOIP` and `IP-ASN`.

mod home;
mod lists;
mod mmdb;
mod regexp;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use crate::Error;
use crate::addresses::AddressSet;
pub use home::{FetchError, Host, Request};
use home::{Home, Kind};
use lists::SiteList;
pub(crate) use lists::SiteMatcher;
pub(crate) use mmdb::Database;
use mmdb::Reader;
pub(crate) use regexp::{Named, compile_named};

/// The bytes of a file: read into memory, or mapped, which keeps them out of the memory a system counts.
pub type Data = Arc<dyn AsRef<[u8]> + Send + Sync>;

/// The data files that rules may ask for. Those that are missing are only missed by the rules that need them.
///
/// Copies share the files and what was read of them.
#[derive(Clone, Default)]
pub struct Geo {
    shared: Arc<Shared>,
    place: Place,
    settings: Settings,
}

/// Where the files come from that nobody gave.
#[derive(Clone, Default)]
enum Place {
    #[default]
    Nowhere,
    /// Nowhere either, but rules are taken as if the files came later.
    Unopened,
    Folder(Arc<Home>, Missing),
}

/// What is done when a rule asks for a data file that is missing or broken. Whoever starts the core says so: nothing here
/// tells where it runs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Missing {
    /// It is fetched while the profile is read, which waits for it. So does the reference.
    #[default]
    Fetched,
    /// Reading a profile never asks the web. The rule is taken and fits nothing, whether its list is turned round by `!` or
    /// not, until [`Geo::fetch_missing`] has put the file in use. That is for an extension of a phone, which has to start
    /// without a network. A list that the file does not have, or that cannot be read, is no reason to refuse the profile
    /// either: `fetch_missing` tells of it.
    ///
    /// What a logic rule makes of it is not for the files to say: `NOT` still turns round that nothing fits.
    Later,
}

/// A data file that a profile needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Needed {
    /// The name it has in the folder of the core, if it is not there by another one that it may have.
    pub name: &'static str,
    /// Whether it is in use. If not, the rules that need it fit nothing.
    pub is_there: bool,
}

#[derive(Default)]
struct Shared {
    files: Mutex<Files>,
    /// Held while files are fetched in the background, so that nobody fetches one twice.
    fetching: Mutex<()>,
}

#[derive(Default)]
struct Files {
    sites: Option<Data>,
    addresses: Option<Data>,
    countries: Option<Arc<Reader>>,
    asn: Option<Arc<Reader>>,
    // Many rules may name one list, and reading it takes time and memory. It goes with the last of them.
    site_lists: HashMap<String, Weak<SiteList>>,
    address_lists: HashMap<String, Weak<AddressSet>>,
    /// The files that were asked for, and the rules that wait for each.
    asked: BTreeMap<File, Vec<Waiting>>,
    /// The files that were not there when the profile that is read now asked for them, so that it looks only once.
    absent: BTreeSet<File>,
}

/// One of the files. A profile that needs several fetches them in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum File {
    Sites,
    Addresses,
    Countries,
    Asn,
}

impl File {
    fn name(self) -> &'static str {
        match self {
            Self::Sites => SITES.name(),
            Self::Addresses => ADDRESSES.name(),
            Self::Countries => COUNTRIES.name(),
            Self::Asn => ASN.name(),
        }
    }
}

/// What to do for a rule once its file is there. There is nothing to do for one that is gone.
enum Waiting {
    /// Finds the list with this key.
    Sites(String, Weak<SiteMatcher>),
    /// Finds the list that is named like this, maybe with a `!`.
    Addresses(String, Weak<Database>),
    Database(Weak<Database>),
}

impl Waiting {
    fn is_over(&self) -> bool {
        match self {
            Self::Sites(_, rule) => rule.strong_count() == 0,
            Self::Addresses(_, rule) | Self::Database(rule) => rule.strong_count() == 0,
        }
    }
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
            .field("place", &self.place)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Nowhere => f.write_str("Nowhere"),
            Self::Unopened => f.write_str("Unopened"),
            Self::Folder(home, missing) => (f.debug_tuple("Folder"))
                .field(&home.folder)
                .field(missing)
                .finish(),
        }
    }
}

/// Where `GEOIP` looks.
pub(crate) enum Countries {
    List(Arc<AddressSet>),
    Database(Arc<Database>),
}

const SITES: Kind<Data> = Kind {
    names: &["GeoSite.dat"],
    called: ("GeoSite.dat", "GeoSite.dat"),
    make: Ok,
    is_taken: |file| lists::has_sites((**file).as_ref(), EVERY_FILE_HAS),
    is_whole: |file| lists::are_sites((**file).as_ref()),
};
const ADDRESSES: Kind<Data> = Kind {
    names: &["GeoIP.dat"],
    called: ("GeoIP.dat", "GeoIP.dat"),
    make: Ok,
    is_taken: |file| lists::has_addresses((**file).as_ref(), EVERY_FILE_HAS),
    is_whole: |file| lists::are_addresses((**file).as_ref()),
};
const COUNTRIES: Kind<Arc<Reader>> = Kind {
    names: &["Country.mmdb", "geoip.db", "geoip.metadb"],
    called: ("MMDB", "MMDB"),
    make: |file| Reader::open(file).map(Arc::new),
    is_taken: |_| true,
    is_whole: |file| file.is_of_countries(),
};
const ASN: Kind<Arc<Reader>> = Kind {
    names: &["ASN.mmdb"],
    called: ("ASN.mmdb", "ASN"),
    make: |file| Reader::open(file).map(Arc::new),
    is_taken: |_| true,
    is_whole: |file| file.is_of_networks(),
};
/// The list that every file has to have.
const EVERY_FILE_HAS: &str = "cn";

impl Geo {
    /// Uses the data files in a folder, by the names that mihomo gives them. Those that are missing or broken are fetched
    /// once a rule asks for them, from where the profile says.
    #[must_use]
    pub fn in_folder(folder: impl Into<PathBuf>, host: Arc<dyn Host>) -> Self {
        let folder = folder.into();
        Self {
            place: Place::Folder(Arc::new(Home { folder, host }), Missing::default()),
            ..Self::default()
        }
    }

    /// Says what is done about files of the folder that are missing or broken.
    #[must_use]
    pub fn when_missing(mut self, what: Missing) -> Self {
        if let Place::Folder(_, missing) = &mut self.place {
            *missing = what;
        }
        self
    }

    /// Opens and fetches nothing. A profile that is read with it takes its rules as if all files came later, so that
    /// [`needed`](Self::needed) tells afterwards which ones it needs.
    #[must_use]
    pub fn unopened() -> Self {
        Self {
            place: Place::Unopened,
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
        self.files().countries = Some(Arc::new(Reader::open(file)?));
        Ok(self)
    }

    /// Uses a database of autonomous systems for `IP-ASN`.
    ///
    /// # Errors
    /// Returns why the file is no such database.
    pub fn with_asn(self, file: Data) -> Result<Self, Error> {
        self.files().asn = Some(Arc::new(Reader::open(file)?));
        Ok(self)
    }

    /// The same files, used as a profile says.
    pub(crate) fn with_settings(&self, settings: Settings) -> Self {
        let mut files = self.files();
        files.absent.clear();
        files.forget_what_is_over();
        files.site_lists.retain(|_, list| list.strong_count() > 0);
        (files.address_lists).retain(|_, list| list.strong_count() > 0);
        drop(files);
        Self {
            settings,
            ..self.clone()
        }
    }

    /// The data files that the profiles read with this one asked for. It opens and fetches none.
    #[must_use]
    pub fn needed(&self) -> Vec<Needed> {
        let files = self.files();
        let needed = files.asked.keys().map(|&file| Needed {
            name: file.name(),
            is_there: match file {
                File::Sites => files.sites.is_some(),
                File::Addresses => files.addresses.is_some(),
                File::Countries => files.countries.is_some(),
                File::Asn => files.asn.is_some(),
            },
        });
        needed.collect()
    }

    /// Fetches the files that rules wait for, by way of `host`, and puts them in use: the rules fit from then on, and the
    /// profile need not be read again. A file that is there by now is not fetched. One that is broken stays until the new
    /// one is whole and on the disk.
    ///
    /// It waits for the web, and holds up neither the rules nor the reading of a profile. So it has to be called from a
    /// thread that may wait, once the core runs, with a `host` that goes through it. Whoever calls it says when to try again.
    ///
    /// Returns what went wrong, for the log. Without rules that wait it does nothing.
    pub fn fetch_missing(&self, host: &dyn Host) -> Vec<Error> {
        let Place::Folder(home, _) = &self.place else {
            return Vec::new();
        };
        let _only_one = (self.shared.fetching.lock()).unwrap_or_else(PoisonError::into_inner);
        let waiting: Vec<File> = {
            let mut files = self.files();
            files.forget_what_is_over();
            let waiting = files.asked.iter().filter(|(_, rules)| !rules.is_empty());
            waiting.map(|(&file, _)| file).collect()
        };
        let mut wrong = Vec::new();
        for file in waiting {
            let settings = &self.settings;
            let got = match file {
                File::Sites => self.get((home, host), &SITES, &settings.sites_url, |files| {
                    &mut files.sites
                }),
                File::Addresses => {
                    let url = &settings.addresses_url;
                    self.get((home, host), &ADDRESSES, url, |files| &mut files.addresses)
                }
                File::Countries => {
                    let url = &settings.countries_url;
                    self.get((home, host), &COUNTRIES, url, |files| &mut files.countries)
                }
                File::Asn => self.get((home, host), &ASN, &settings.asn_url, |files| {
                    &mut files.asn
                }),
            };
            match got {
                Ok(()) => wrong.extend(self.files().put_in_use(file)),
                Err(why) => wrong.push(why),
            }
        }
        wrong
    }

    /// Opens a file for [`fetch_missing`](Self::fetch_missing), if nobody else has by now.
    fn get<T>(
        &self,
        (home, host): (&Home, &dyn Host),
        kind: &Kind<T>,
        url: &str,
        place: fn(&mut Files) -> &mut Option<T>,
    ) -> Result<(), Error> {
        if place(&mut self.files()).is_some() {
            return Ok(());
        }
        // Nobody else may have to wait for the web.
        let got = match home.look(kind) {
            Some(file) => file,
            None => home.renew(kind, host, (url, &self.settings.user_agent))?,
        };
        *place(&mut self.files()) = Some(got);
        Ok(())
    }

    fn files(&self) -> MutexGuard<'_, Files> {
        (self.shared.files.lock()).unwrap_or_else(PoisonError::into_inner)
    }

    /// Finds a file if nobody has given it. Returns whether the rule has to wait for it.
    fn find<T>(
        &self,
        files: &mut Files,
        file: File,
        (kind, url): (&Kind<T>, &str),
        place: fn(&mut Files) -> &mut Option<T>,
    ) -> Result<bool, Error> {
        files.asked.entry(file).or_default();
        if place(files).is_some() {
            return Ok(false);
        }
        match &self.place {
            Place::Nowhere => Ok(false),
            Place::Unopened => Ok(true),
            Place::Folder(home, Missing::Fetched) => {
                let from = (url, &*self.settings.user_agent);
                *place(files) = Some(home.open(kind, from)?);
                Ok(false)
            }
            Place::Folder(home, Missing::Later) => {
                if !files.absent.contains(&file) {
                    *place(files) = home.look(kind);
                }
                let waits = place(files).is_none();
                if waits {
                    files.absent.insert(file);
                }
                Ok(waits)
            }
        }
    }

    /// Finds what `GEOSITE` names: `list`, `!list`, `list@attribute`. Returns whether the answer is to be turned round. One
    /// that waits for its file does that by itself, as until then it is not to fit at all.
    pub(crate) fn sites(&self, name: &str) -> Result<(Arc<SiteMatcher>, bool), Error> {
        let mut files = self.files();
        let from = (&SITES, &*self.settings.sites_url);
        let waits = self.find(&mut files, File::Sites, from, |files| &mut files.sites)?;
        let (name, not) = negated(name);
        if name.is_empty() {
            return Err(no_sites("country code could not be empty".to_owned()));
        }
        let name = crate::rules::text::lower(name);
        let mut parts = name.split('@').map(str::trim);
        let list = parts.next().unwrap_or_default();
        let attributes = parts.filter(|part| !part.is_empty());
        if list.is_empty() {
            return Err(no_sites(format!("empty listname in rule: {name}")));
        }
        let key = [list].into_iter().chain(attributes);
        let key = key.collect::<Vec<_>>().join("@");
        if !waits {
            match files.site_list(&key) {
                Ok(list) => return Ok((Arc::new(list.into()), not)),
                Err(why) if !self.comes_later() => return Err(why),
                Err(_) => {}
            }
        }
        let rule = Arc::new(SiteMatcher::waiting(not));
        files.wait(File::Sites, Waiting::Sites(key, Arc::downgrade(&rule)));
        Ok((rule, false))
    }

    /// Finds what `GEOIP` names, in lower case. Returns whether the answer is to be turned round, as `sites` does.
    pub(crate) fn countries(&self, name: &str) -> Result<(Countries, bool), Error> {
        let mut files = self.files();
        let settings = &self.settings;
        let uses_lists = match self.place {
            Place::Nowhere => files.addresses.is_some(),
            _ => settings.uses_lists,
        };
        let waits = if uses_lists {
            let from = (&ADDRESSES, &*settings.addresses_url);
            self.find(&mut files, File::Addresses, from, |files| {
                &mut files.addresses
            })?
        } else {
            let from = (&COUNTRIES, &*settings.countries_url);
            self.find(&mut files, File::Countries, from, |files| {
                &mut files.countries
            })?
        };
        if !uses_lists {
            let database = match &files.countries {
                Some(file) => Arc::new(Arc::clone(file).into()),
                None if waits => files.wait_for_database(File::Countries),
                None => return Err(Error("there is no database of countries".to_owned())),
            };
            return Ok((Countries::Database(database), false));
        }
        if name.is_empty() {
            return Err(Error("[GeoIP] country code could not be empty".to_owned()));
        }
        if !waits {
            let (name, not) = negated(name);
            match files.address_list(name) {
                Ok(list) => return Ok((Countries::List(list), not)),
                Err(why) if !self.comes_later() => return Err(why),
                Err(_) => {}
            }
        }
        let rule = Arc::new(Database::waiting());
        let waiting = Waiting::Addresses(name.to_owned(), Arc::downgrade(&rule));
        files.wait(File::Addresses, waiting);
        Ok((Countries::Database(rule), false))
    }

    /// Whether a file holds up no profile, also by what it lacks. `fetch_missing` says then what that is.
    fn comes_later(&self) -> bool {
        matches!(self.place, Place::Folder(_, Missing::Later))
    }

    pub(crate) fn asn(&self) -> Result<Arc<Database>, Error> {
        let mut files = self.files();
        let from = (&ASN, &*self.settings.asn_url);
        let waits = self.find(&mut files, File::Asn, from, |files| &mut files.asn)?;
        match &files.asn {
            Some(file) => Ok(Arc::new(Arc::clone(file).into())),
            None if waits => Ok(files.wait_for_database(File::Asn)),
            None => Err(Error("there is no database of networks".to_owned())),
        }
    }
}

impl Files {
    /// Lets go of what is kept for rules that are gone.
    fn forget_what_is_over(&mut self) {
        for rules in self.asked.values_mut() {
            rules.retain(|rule| !rule.is_over());
        }
    }

    fn wait(&mut self, file: File, rule: Waiting) {
        self.asked.entry(file).or_default().push(rule);
    }

    fn wait_for_database(&mut self, file: File) -> Arc<Database> {
        let rule = Arc::new(Database::waiting());
        self.wait(file, Waiting::Database(Arc::downgrade(&rule)));
        rule
    }

    /// Gives a file that came to the rules that wait for it. Returns what they asked for and it does not have.
    fn put_in_use(&mut self, file: File) -> Vec<Error> {
        let mut wrong = Vec::new();
        let rules = self.asked.get_mut(&file).map(std::mem::take);
        for rule in rules.into_iter().flatten() {
            let done = match rule {
                Waiting::Sites(key, rule) => {
                    (rule.upgrade()).map(|rule| self.site_list(&key).map(|list| rule.put(list)))
                }
                Waiting::Addresses(name, rule) => rule.upgrade().map(|rule| {
                    let (name, not) = negated(&name);
                    self.address_list(name).map(|list| rule.put_list(list, not))
                }),
                Waiting::Database(rule) => {
                    let database = match file {
                        File::Asn => &self.asn,
                        _ => &self.countries,
                    };
                    if let (Some(rule), Some(database)) = (rule.upgrade(), database) {
                        rule.put(Arc::clone(database));
                    }
                    None
                }
            };
            if let Some(Err(why)) = done
                && !wrong.contains(&why)
            {
                wrong.push(why);
            }
        }
        wrong
    }

    /// Finds the domains of a list, which have all of the attributes behind its name.
    fn site_list(&mut self, key: &str) -> Result<Arc<SiteList>, Error> {
        if let Some(list) = self.site_lists.get(key).and_then(Weak::upgrade) {
            return Ok(list);
        }
        let Some(file) = &self.sites else {
            return Err(no_sites("there is no GeoSite.dat".to_owned()));
        };
        let mut parts = key.split('@');
        let name = parts.next().unwrap_or_default();
        let attributes: Vec<_> = parts.collect();
        let list = lists::sites((**file).as_ref(), name, &attributes).map_err(no_sites)?;
        let list = Arc::new(list);
        (self.site_lists).insert(key.to_owned(), Arc::downgrade(&list));
        Ok(list)
    }

    fn address_list(&mut self, name: &str) -> Result<Arc<AddressSet>, Error> {
        if let Some(list) = self.address_lists.get(name).and_then(Weak::upgrade) {
            return Ok(list);
        }
        let wrong = |why: String| Error(format!("[GeoIP] {why}"));
        let Some(file) = &self.addresses else {
            return Err(wrong("there is no GeoIP.dat".to_owned()));
        };
        let list = Arc::new(lists::addresses((**file).as_ref(), name).map_err(wrong)?);
        (self.address_lists).insert(name.to_owned(), Arc::downgrade(&list));
        Ok(list)
    }
}

fn no_sites(why: String) -> Error {
    Error(format!("load GeoSite data error, {why}"))
}

fn negated(name: &str) -> (&str, bool) {
    match name.strip_prefix('!') {
        Some(name) => (name, true),
        None => (name, false),
    }
}
