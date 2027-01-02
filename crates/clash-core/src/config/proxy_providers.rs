//! `proxy-providers`: files that list more proxies.

use std::collections::HashSet;
use std::sync::Arc;

use fancy_regex::Regex;

use super::decode::read_into;
use super::fields::{self, Names};
use super::outbounds::{Outbound, Proxy};
use super::overrides::Overrides;
use super::share_links;
use super::sources::Web;
use super::{Map, Source, Surroundings, Value};
use crate::Error;
use crate::age::{self, Keys};
use crate::error::error;
use crate::rules::pattern::{self, Replacer};
use crate::rules::{Ranges, ranges, text};

settings! {
    ProviderFile as "provider.ProxySchema" {
        proxies: Option<Vec<Map<Value>>> = "proxies",
    }
}

fields! {
    /// `health-check` of a provider.
    HealthCheck as "provider.healthCheckSchema" {
        enable: bool = must "enable",
        url: String = "url",
        interval: isize = "interval",
        timeout: isize = "timeout",
        lazy: bool = "lazy" or true,
        expected_status: String = "expected-status",
    }

    ProviderFields as "provider.proxyProviderSchema" {
        kind: String = must "type",
        path: String = "path",
        url: String = "url",
        proxy: String = "proxy",
        interval: isize = "interval",
        filter: String = "filter",
        exclude_filter: String = "exclude-filter",
        exclude_type: String = "exclude-type",
        dialer_proxy: String = "dialer-proxy",
        size_limit: i64 = "size-limit",
        payload: Vec<Map<Value>> = "payload",
        age_secret_key: String = "age-secret-key",
        health_check: HealthCheck = "health-check",
        overrides: Overrides = "override",
        header: Map<Vec<String>> = "header",
    }
}

/// A page that the proxies of a provider are tested with.
#[derive(Clone, Debug, Default)]
pub struct Page {
    /// Where it is.
    pub url: String,
    /// The answers that count as working.
    pub expected: Ranges<u16>,
    /// Only proxies with such a name are tested, if there are any.
    filters: Vec<Regex>,
}

impl Page {
    /// A page for all proxies.
    #[must_use]
    pub fn new(url: &str, expected: Ranges<u16>) -> Self {
        Self {
            url: url.trim().to_owned(),
            expected,
            filters: Vec::new(),
        }
    }

    /// Whether a proxy is tested with it.
    #[must_use]
    pub fn is_for(&self, name: &str) -> bool {
        self.filters.is_empty() || self.filters.iter().any(|filter| matches(filter, name))
    }
}

/// How the proxies of a provider are tested, by what it says and what the groups say that use it.
#[derive(Debug, Default)]
pub struct Tests {
    /// How often, in seconds. 0 for not at all.
    pub interval: isize,
    /// Each page that they are tested with.
    pub pages: Vec<Page>,
}

/// One of `proxy-providers`: a file that lists proxies.
#[derive(Debug)]
pub struct ProxyProvider {
    /// Its name.
    pub name: String,
    /// Where the file is.
    pub source: Source,
    /// How often the file is read again, in seconds. 0 for never.
    pub interval: isize,
    /// How its proxies are tested.
    pub health_check: HealthCheck,
    /// The answers that count as working.
    pub expected_status: Ranges<u16>,
    /// The same, with what its groups add.
    pub tests: Tests,
    /// The proxies of an `inline` provider, or those of `payload`, which stand in until the file is there.
    pub proxies: Vec<Arc<Outbound>>,
    /// What to change in each proxy.
    pub overrides: Overrides,
    renames: Vec<Replacer>,
    filters: Vec<Regex>,
    exclude_filters: Vec<Regex>,
    exclude_types: Vec<String>,
    dialer_proxy: String,
    keys: Keys,
}

impl ProxyProvider {
    pub(super) fn read(
        name: &str,
        map: &Map<Value>,
        surroundings: &Surroundings,
    ) -> Result<Self, Error> {
        let mut fields = ProviderFields::default();
        fields::read(map, Names::AnyCase, &mut fields).map_err(Error)?;
        let mut health_check = fields.health_check;
        let expected_status = ranges(&health_check.expected_status)?;
        if !health_check.enable {
            health_check.interval = 0;
        } else if health_check.interval == 0 {
            health_check.interval = 300;
        }
        let exclude_filters = filters(&fields.exclude_filter, "excludeFilter")?;
        let filters = filters(&fields.filter, "filter")?;
        let keys = match &*fields.age_secret_key {
            "" => Keys::default(),
            own => Keys::read(own)
                .map_err(|why| Error(format!("invalid age-secret-key: {}", why.0)))?,
        };
        let web = Web {
            url: fields.url,
            proxy: fields.proxy,
            header: fields.header,
            size_limit: fields.size_limit,
        };
        let Some(source) = Source::read(&fields.kind, &fields.path, web, surroundings)? else {
            return error(format!("unsupport vehicle type: {}", fields.kind));
        };
        let mut tests = Tests::default();
        if !health_check.url.is_empty() {
            tests.interval = health_check.interval;
            let page = Page::new(&health_check.url, expected_status.clone());
            tests.pages.push(page);
        }
        let mut provider = Self {
            name: name.to_owned(),
            source,
            interval: fields.interval,
            health_check,
            expected_status,
            tests,
            proxies: Vec::new(),
            renames: fields.overrides.renames().map_err(Error)?,
            overrides: fields.overrides,
            filters,
            exclude_filters,
            exclude_types: types(&fields.exclude_type),
            dialer_proxy: fields.dialer_proxy,
            keys: keys.and(&surroundings.keys),
        };
        if !fields.payload.is_empty() || provider.source == Source::Inline {
            provider.proxies = provider.take(&fields.payload)?;
        }
        Ok(provider)
    }

    /// Has the proxies tested with the page of a group, too. A page that is known already stays as it is, but for the names.
    /// The group says how often if the provider does not.
    pub(super) fn add_page(
        &mut self,
        url: &str,
        expected: &Ranges<u16>,
        names: &str,
        interval: isize,
    ) -> Result<(), Error> {
        let page = Page::new(url, expected.clone());
        if page.url.is_empty() || page.url == self.health_check.url {
            return Ok(());
        }
        if self.tests.interval == 0 {
            self.tests.interval = interval;
        }
        let pages = &mut self.tests.pages;
        let at = pages.iter().position(|known| known.url == page.url);
        let at = at.unwrap_or_else(|| {
            pages.push(page);
            pages.len() - 1
        });
        let names: Vec<_> = (names.split('`').map(str::trim))
            .filter(|name| !name.is_empty())
            .collect();
        pages[at]
            .filters
            .extend(filters(&names.join("`"), "filter")?);
        Ok(())
    }

    /// Reads the file of the provider: a list under the key `proxies`, or share links. It may be encrypted with age.
    ///
    /// # Errors
    /// Returns why the file as a whole cannot be used.
    pub fn read_file(&self, text: &[u8]) -> Result<Vec<Arc<Outbound>>, Error> {
        let text = &*age::decrypt(text, &self.keys)?;
        let mut file = ProviderFile::default();
        let list = match read_into(text, &mut file) {
            Ok(()) => file.proxies,
            Err(no_yaml) => Some(
                share_links::read(text).map_err(|why| Error(format!("{}, {why}", no_yaml.0)))?,
            ),
        };
        match list {
            Some(list) => self.take(&list),
            None => error("file must have a `proxies` field"),
        }
    }

    /// Picks from a list of proxies those that the provider lets through.
    ///
    /// # Errors
    /// Returns what is wrong with one of them, or that none is left.
    pub fn take(&self, list: &[Map<Value>]) -> Result<Vec<Arc<Outbound>>, Error> {
        let mut seen = HashSet::new();
        let mut proxies = Vec::new();
        for turn in 0..self.filters.len().max(1) {
            for (at, fields) in list.iter().enumerate() {
                let is_kind = |kind| match fields.get("type") {
                    Some(Value::Text(own)) => text::equal_fold(own, kind),
                    _ => true,
                };
                let Some(Value::Text(name)) = fields.get("name") else {
                    continue;
                };
                let excluded = |filter: &Regex| matches(filter, name);
                if self.exclude_types.iter().any(|kind| is_kind(kind))
                    || self.exclude_filters.iter().any(excluded)
                    || (self.filters.get(turn)).is_some_and(|filter| !matches(filter, name))
                    || !seen.insert(name)
                {
                    continue;
                }
                let mut fields = fields.clone();
                if !self.dialer_proxy.is_empty() {
                    let through = Value::Text(self.dialer_proxy.as_str().into());
                    fields.insert("dialer-proxy", through);
                }
                (self.overrides.apply(&self.renames, &mut fields))
                    .map_err(|why| Error(format!("proxy {at} override error: {why}")))?;
                let proxy = Proxy::read(&fields)
                    .map_err(|why| Error(format!("proxy {at} error: {}", why.0)))?;
                proxies.push(Arc::new(Outbound::Proxy(proxy)));
            }
        }
        match proxies.is_empty() {
            true if !self.filters.is_empty() => {
                error("doesn't match any proxy, please check your filter")
            }
            true => error("file doesn't have any proxy"),
            false => Ok(proxies),
        }
    }
}

pub fn matches(filter: &Regex, name: &str) -> bool {
    filter.is_match(name).unwrap_or(false)
}

/// Reads filters: patterns parted by a backtick.
pub fn filters(patterns: &str, what: &str) -> Result<Vec<Regex>, Error> {
    let compile = |filter| {
        pattern::compile(filter, false).map_err(|why| Error(format!("invalid {what} regex: {why}")))
    };
    if patterns.is_empty() {
        return Ok(Vec::new());
    }
    patterns.split('`').map(compile).collect()
}

/// Reads names of types.
pub fn types(names: &str) -> Vec<String> {
    match names {
        "" => Vec::new(),
        names => names.split('|').map(str::to_owned).collect(),
    }
}

#[cfg(test)]
mod tests {
    use crate::config::raw::Profile;
    use crate::config::{Config, Surroundings};

    /// How often a provider is tested, and with which pages: of each the names that it is for, and whether it wants 204.
    fn tests(check: &str, groups: &str) -> (isize, Vec<(String, String, bool)>) {
        let text = format!(
            "proxy-providers: {{own: {{type: inline, payload: [{{name: a, type: direct}}, {{name: b, type: direct}}]{check}}}}}
proxy-groups: [{groups}]"
        );
        let profile = Profile::read(text.as_bytes()).unwrap();
        let config = Config::new(profile, &Surroundings::default()).unwrap();
        let tests = &config.outbounds.providers["own"].tests;
        let pages = tests.pages.iter().map(|page| {
            let names = ["a", "b"].into_iter().filter(|name| page.is_for(name));
            let wants_204 = page.expected.holds(&204) && !page.expected.holds(&200);
            (page.url.clone(), names.collect(), wants_204)
        });
        (tests.interval, pages.collect())
    }

    #[test]
    fn groups_add_their_pages() {
        let check = |more: &str| format!(", health-check: {{enable: true, {more}}}");
        let group = |name: &str, more: &str| {
            format!("{{name: {name}, type: fallback, use: [own], {more}}}")
        };
        let page =
            |url: &str, names: &str, wants_204| (url.to_owned(), names.to_owned(), wants_204);
        // Without a page of its own, a provider is not tested. A group that names none adds none.
        assert_eq!(
            tests(&check("interval: 7"), &group("g", "interval: 5")),
            (0, vec![])
        );
        assert_eq!(
            tests(&check("url: p"), &group("g", "interval: 5")),
            (300, vec![page("p", "ab", false)])
        );
        // The group says how often only if nobody did before.
        let groups = [
            group(
                "g",
                "url: ' q ', interval: 5, filter: a, expected-status: 204",
            ),
            group("h", "url: q, interval: 6, filter: ' `c'"),
            group("i", "url: r, interval: 6, filter: '`'"),
        ]
        .join(", ");
        let all = vec![page("q", "a", true), page("r", "ab", false)];
        assert_eq!(tests("", &groups), (5, all.clone()));
        let (interval, pages) = tests(&check("url: p, interval: 9"), &groups);
        assert_eq!((interval, &pages[1..]), (9, &all[..]));
        let twice = [
            group("g", "url: q, interval: 5, filter: a"),
            group("h", "url: q, filter: b"),
        ]
        .join(", ");
        assert_eq!(tests("", &twice), (5, vec![page("q", "ab", false)]));
        // Its own page stays its own.
        let same = group("g", "url: p, interval: 5, filter: a");
        let off = ", health-check: {enable: false, url: p}";
        assert_eq!(tests(off, &same), (0, vec![page("p", "ab", false)]));
    }
}
