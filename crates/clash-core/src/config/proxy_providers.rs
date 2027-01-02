//! `proxy-providers`: files that list more proxies.

use std::collections::HashSet;
use std::io::{BufRead, Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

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
use crate::providers::Arrivals;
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

/// A page that proxies are tested with.
#[derive(Clone, Debug, Default)]
pub struct Page {
    /// Where it is.
    pub url: String,
    /// The answers that count as working.
    pub expected: Ranges<u16>,
    /// The names of the proxies it is for. Empty for all.
    filters: Vec<Regex>,
}

impl Page {
    /// A page for all proxies.
    pub(crate) fn new(url: &str, expected: &Ranges<u16>) -> Self {
        Self {
            url: url.trim().to_owned(),
            expected: expected.clone(),
            filters: Vec::new(),
        }
    }

    /// Whether a proxy is tested with it.
    pub(crate) fn is_for(&self, name: &str) -> bool {
        self.filters.is_empty() || self.filters.iter().any(|filter| matches(filter, name))
    }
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
    /// The pages of the groups that use it.
    pub pages: Vec<Page>,
    /// How often its proxies are tested, in seconds. 0 for not at all. If it does not say so itself, a group does.
    pub test_interval: isize,
    /// The proxies of an `inline` provider, or those of `payload`, which stand in until the file is there.
    pub proxies: Vec<Arc<Outbound>>,
    /// Whether `proxies` are those of the file, as it was there when the profile was put to work.
    pub(crate) is_loaded: bool,
    /// What the file brought since then.
    pub(crate) arrivals: Arc<Arrivals>,
    /// The folder of the core. A file on the web is kept there if the profile names no place for it.
    pub(crate) home: PathBuf,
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
        let mut provider = Self {
            name: name.to_owned(),
            source,
            interval: fields.interval,
            pages: Vec::new(),
            test_interval: if health_check.url.is_empty() {
                0
            } else {
                health_check.interval
            },
            health_check,
            expected_status,
            proxies: Vec::new(),
            is_loaded: false,
            arrivals: Arc::default(),
            home: surroundings.home.clone(),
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

    /// Notes that a group uses it, and has a page of its own. Where two groups have the same one, that of the first counts,
    /// and it is for all proxies that either has a filter for.
    pub(super) fn add_page(
        &mut self,
        url: &str,
        expected: &Ranges<u16>,
        filter: &str,
        interval: isize,
    ) {
        let page = Page::new(url, expected);
        if page.url.is_empty() || page.url == self.health_check.url {
            return;
        }
        if self.test_interval == 0 {
            self.test_interval = interval;
        }
        let parts = filter.trim().split('`').map(str::trim);
        // One that is broken is an error of the group.
        let own = parts
            .filter(|part| !part.is_empty())
            .filter_map(|part| pattern::compile(part, false).ok());
        let at = self.pages.iter().position(|known| known.url == page.url);
        let at = at.unwrap_or_else(|| {
            self.pages.push(page);
            self.pages.len() - 1
        });
        self.pages[at].filters.extend(own);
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

    /// Reads the file of the provider as it goes: of a whole profile only the proxies are kept, and of these one part after the
    /// other is made to what the core works with. So it takes little more memory than what comes out of it.
    ///
    /// # Errors
    /// Returns why the file as a whole cannot be used, in the same words as [`read_file`](Self::read_file).
    pub fn read_from(
        &self,
        mut file: impl BufRead + Seek + Send,
    ) -> Result<Vec<Arc<Outbound>>, Error> {
        let broken = |why: std::io::Error| Error(why.to_string());
        let start = file.stream_position().map_err(broken)?;
        if let Some(proxies) = self.read_parts(&mut file, PART) {
            return Ok(proxies);
        }
        // It is something else, or something is wrong with it. Only a look at all of it can tell what.
        let end = file.seek(SeekFrom::End(0)).map_err(broken)?;
        let too_large = || error("the file is too large to be read as a whole");
        if end - start > LARGEST_WHOLE {
            return too_large();
        }
        file.seek(SeekFrom::Start(start)).map_err(broken)?;
        let mut text = Vec::with_capacity(usize::try_from(end - start).unwrap_or(0));
        file.read_to_end(&mut text).map_err(broken)?;
        if has_too_many(&text) {
            return too_large();
        }
        self.read_file(&text)
    }

    /// Reads a file that is a plain list or a plain profile, part by part. Gives nothing if it is not, or if anything is wrong.
    /// A list is cut where a part is so long. The parts do not need each other, so all cores read them if there are many.
    fn read_parts(
        &self,
        file: &mut (impl BufRead + Send),
        most: usize,
    ) -> Option<Vec<Arc<Outbound>>> {
        let (cutter, done) = (Mutex::new(Cutter::new(file, most)), Mutex::new(Vec::new()));
        let (is_plain, count) = (AtomicBool::new(true), AtomicUsize::new(0));
        let next = || lock(&cutter).next();
        let work = |first: Option<(usize, Vec<u8>)>| {
            let mut part = first;
            while let Some((at, text)) = part.take() {
                match self.read_part(&text).filter(|_| is_plain.load(Relaxed)) {
                    Some(proxies) => {
                        let more = proxies.as_ref().map_or(0, Vec::len);
                        if count.fetch_add(more, Relaxed) + more > MOST_PROXIES {
                            return is_plain.store(false, Relaxed);
                        }
                        lock(&done).push((at, proxies));
                    }
                    None => return is_plain.store(false, Relaxed),
                }
                part = next();
            }
        };
        let first = next();
        std::thread::scope(|scope| {
            let cores = std::thread::available_parallelism().map_or(1, usize::from);
            for _ in 1..cores {
                // Most files are done before another thread has begun.
                let Some(part) = next() else { break };
                let part = Arc::new(Mutex::new(Some(part)));
                let other = Arc::clone(&part);
                let begun = std::thread::Builder::new()
                    .spawn_scoped(scope, move || work(lock(&other).take()));
                if begun.is_err() {
                    let part = lock(&part).take();
                    work(part);
                }
            }
            work(first);
        });
        if !is_plain.load(Relaxed) || lock(&cutter).is_odd {
            return None;
        }
        let mut done = done.into_inner().unwrap_or_else(PoisonError::into_inner);
        done.sort_unstable_by_key(|(at, _)| *at);
        let mut taking = Taking::new(self);
        let mut has_any = false;
        for (_, proxies) in done {
            has_any |= proxies.is_some();
            proxies
                .into_iter()
                .flatten()
                .for_each(|one| taking.add(one));
        }
        taking.finish().ok().filter(|_| has_any)
    }

    /// Reads one part. Gives nothing if it is broken, and no proxies if it is not about any.
    fn read_part(&self, text: &[u8]) -> Option<Option<Vec<One>>> {
        if has_too_many(text) {
            return None;
        }
        let mut held = ProviderFile::default();
        read_into(text, &mut held).ok()?;
        match (held.proxies, text.starts_with(b"proxies:")) {
            (Some(list), true) => {
                let one = |fields| self.pick(0, fields);
                Some(Some(list.into_iter().filter_map(one).collect()))
            }
            (None, false) => Some(None),
            _ => None,
        }
    }

    /// Picks from a list of proxies those that the provider lets through.
    ///
    /// # Errors
    /// Returns what is wrong with one of them, or that none is left.
    pub fn take(&self, list: &[Map<Value>]) -> Result<Vec<Arc<Outbound>>, Error> {
        if list.len() > MOST_PROXIES {
            return error("the file has too many proxies");
        }
        let mut taking = Taking::new(self);
        for (at, fields) in list.iter().enumerate() {
            if let Some(one) = self.pick(at, fields.clone()) {
                taking.add(one);
            }
        }
        taking.finish()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How long a file may be that has to be held as a whole, with all that it says.
const LARGEST_WHOLE: u64 = 32 << 20;
/// How many values may be held at once. Each takes some hundred bytes, and as few as two in the file.
const MOST_VALUES: usize = 2_000_000;

/// Whether a text may have more values than that: no more than one goes before each of these, and one behind the last.
fn has_too_many(text: &[u8]) -> bool {
    let ends = |byte: &&u8| matches!(byte, b',' | b'\n' | b'\r' | b':' | b'[' | b'{');
    text.len() > MOST_VALUES && text.iter().filter(ends).count() > MOST_VALUES
}

/// How many proxies a file may have. Each takes more than a kilobyte for as long as the profile is at work.
const MOST_PROXIES: usize = 250_000;

/// How long a part is that is read at once.
const PART: usize = 32 << 10;

/// Cuts a YAML file into parts that mean the same each by itself: a key at the top with what is below it, or with some of the
/// items below it.
///
/// That holds for plain files only. Whatever a part could need from another one is an error within it: an alias without its
/// anchor, or a quote without its end. Then the file is read as a whole.
#[derive(Default)]
struct Parts {
    /// The part so far.
    held: Vec<u8>,
    /// How long the line with the key is, if only items can stand below it.
    head: Option<usize>,
    /// How far the items are from the edge.
    edge: Option<usize>,
    keys: HashSet<Vec<u8>>,
    /// Whether there was a mark that a document begins.
    is_begun: bool,
}

impl Parts {
    /// Takes the next line. Gives the part before it if that ends here, and else an empty one. Gives nothing at all if the file is
    /// not plain.
    fn add(&mut self, line: &[u8], most: usize) -> Option<Vec<u8>> {
        // A return by itself ends a line, too.
        let returns = line.iter().filter(|byte| **byte == b'\r').count();
        if returns > usize::from(line.ends_with(b"\r\n")) {
            return None;
        }
        let edge = line.iter().take_while(|byte| **byte == b' ').count();
        let text = line[edge..].trim_ascii_end();
        let mut done = Vec::new();
        if text.is_empty() || text[0] == b'#' {
            if !self.held.is_empty() {
                self.held.extend_from_slice(line);
                return Some(done);
            }
            // Nobody else reads it. It may hold what is no text, or the end of a line that is none here.
            let is_odd = |c: char| c.is_control() || ('\u{2028}'..='\u{2029}').contains(&c);
            let is_odd =
                |c| is_odd(c) && c != '\t' || matches!(c, '\u{feff}' | '\u{fffe}'..='\u{ffff}');
            let text = std::str::from_utf8(text).ok()?;
            return (!text.contains(is_odd)).then_some(done);
        }
        let is_item = text[0] == b'-' && matches!(text.get(1), None | Some(b' '));
        if edge == 0 && !is_item {
            if text == b"---" && self.keys.is_empty() && !self.is_begun {
                self.is_begun = true;
                return Some(done);
            }
            let end = text.iter().position(|byte| *byte == b':')?;
            let (key, rest) = (&text[..end], &text[end + 1..]);
            let is_plain = |byte: &u8| byte.is_ascii_alphanumeric() || b"-_".contains(byte);
            let may_begin = key.first()?.is_ascii_alphabetic();
            if !may_begin || !key.iter().all(is_plain) || rest.first().is_some_and(|b| *b != b' ') {
                return None;
            }
            if !self.keys.insert(key.to_vec()) {
                return None;
            }
            done = std::mem::take(&mut self.held);
            let rest = rest.trim_ascii();
            self.head = (rest.is_empty() || rest[0] == b'#').then_some(line.len());
            self.edge = None;
        } else {
            if self.held.is_empty() || text[0] == b'\t' {
                return None;
            }
            if let Some(head) = self.head {
                match self.edge {
                    None if is_item => self.edge = Some(edge),
                    None => self.head = None,
                    Some(own) if edge == own && is_item && self.held.len() >= most => {
                        let next = self.held[..head].to_vec();
                        done = std::mem::replace(&mut self.held, next);
                    }
                    Some(_) => {}
                }
            }
        }
        self.held.extend_from_slice(line);
        if self.held.len() as u64 > LARGEST_WHOLE {
            return None;
        }
        Some(done)
    }
}

/// Cuts a file into parts as they are asked for.
struct Cutter<'a, F> {
    file: &'a mut F,
    most: usize,
    parts: Parts,
    line: Vec<u8>,
    count: usize,
    is_done: bool,
    /// Whether the file is not plain. Then there are no more parts.
    is_odd: bool,
}

impl<'a, F: BufRead> Cutter<'a, F> {
    fn new(file: &'a mut F, most: usize) -> Self {
        Self {
            file,
            most,
            parts: Parts::default(),
            line: Vec::new(),
            count: 0,
            is_done: false,
            is_odd: false,
        }
    }

    /// The next part, with its number.
    fn next(&mut self) -> Option<(usize, Vec<u8>)> {
        while !self.is_done && !self.is_odd {
            self.line.clear();
            let mut rest = self.file.by_ref().take(LARGEST_WHOLE);
            let part = match rest.read_until(b'\n', &mut self.line) {
                Ok(0) => {
                    self.is_done = true;
                    Some(std::mem::take(&mut self.parts.held))
                }
                Ok(_) => self.parts.add(&self.line, self.most),
                Err(_) => None,
            };
            match part {
                Some(part) if part.is_empty() => {}
                Some(part) => {
                    self.count += 1;
                    return Some((self.count, part));
                }
                None => self.is_odd = true,
            }
        }
        None
    }
}

/// A proxy that the provider lets through, unless there is another one with its name before it.
struct One {
    name: Box<str>,
    /// The number of the filter that lets it through.
    turn: usize,
    made: Result<Arc<Outbound>, Error>,
}

/// Picks proxies one after the other.
struct Taking<'a> {
    provider: &'a ProxyProvider,
    seen: HashSet<Box<str>>,
    /// Those that each filter lets through, as they stand in the order of the filters.
    turns: Vec<Vec<Arc<Outbound>>>,
    /// The first thing that is wrong in this order, and with which filter.
    wrong: Option<(usize, Error)>,
}

impl<'a> Taking<'a> {
    fn new(provider: &'a ProxyProvider) -> Self {
        Self {
            provider,
            seen: HashSet::new(),
            turns: vec![Vec::new(); provider.filters.len().max(1)],
            wrong: None,
        }
    }

    fn add(&mut self, one: One) {
        if !self.seen.insert(one.name) {
            return;
        }
        match one.made {
            Ok(proxy) => self.turns[one.turn].push(proxy),
            Err(why) => {
                let is_first = |(first, _): &(usize, Error)| one.turn < *first;
                if self.wrong.as_ref().is_none_or(is_first) {
                    self.wrong = Some((one.turn, why));
                }
            }
        }
    }

    fn finish(self) -> Result<Vec<Arc<Outbound>>, Error> {
        if let Some((_, why)) = self.wrong {
            return Err(why);
        }
        let mut turns = self.turns.into_iter();
        let mut proxies = turns.next().unwrap_or_default();
        proxies.extend(turns.flatten());
        proxies.shrink_to_fit();
        match proxies.is_empty() {
            true if !self.provider.filters.is_empty() => {
                error("doesn't match any proxy, please check your filter")
            }
            true => error("file doesn't have any proxy"),
            false => Ok(proxies),
        }
    }
}

impl ProxyProvider {
    /// Makes a proxy of its fields if the provider lets it through.
    fn pick(&self, at: usize, mut fields: Map<Value>) -> Option<One> {
        let is_kind = |kind| match fields.get("type") {
            Some(Value::Text(own)) => text::equal_fold(own, kind),
            _ => true,
        };
        let Some(Value::Text(name)) = fields.get("name") else {
            return None;
        };
        let excluded = |filter: &Regex| matches(filter, name);
        if self.exclude_types.iter().any(|kind| is_kind(kind))
            || self.exclude_filters.iter().any(excluded)
        {
            return None;
        }
        let turn = match &*self.filters {
            [] => 0,
            filters => filters.iter().position(|filter| matches(filter, name))?,
        };
        let name = name.clone();
        let made = self.make(at, &mut fields);
        Some(One { name, turn, made })
    }

    /// Makes one proxy of its fields and of what the provider changes in them.
    fn make(&self, at: usize, fields: &mut Map<Value>) -> Result<Arc<Outbound>, Error> {
        if !self.dialer_proxy.is_empty() {
            let through = Value::Text(self.dialer_proxy.as_str().into());
            fields.insert("dialer-proxy", through);
        }
        (self.overrides.apply(&self.renames, fields))
            .map_err(|why| Error(format!("proxy {at} override error: {why}")))?;
        let proxy =
            Proxy::read(fields).map_err(|why| Error(format!("proxy {at} error: {}", why.0)))?;
        Ok(Arc::new(Outbound::Proxy(proxy)))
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
    use std::io::Cursor;
    use std::path::Path;

    use super::{Outbound, ProxyProvider, read_into};
    use crate::config::raw::Profile;
    use crate::config::{Config, Map, Surroundings, Value};

    fn provider(fields: &str) -> ProxyProvider {
        try_provider(fields).unwrap()
    }

    fn try_provider(fields: &str) -> Result<ProxyProvider, crate::Error> {
        let mut map = Map::<Value>::default();
        read_into(fields.as_bytes(), &mut map).unwrap();
        for (name, value) in [("type", "file"), ("path", "a")] {
            map.set(name, value);
        }
        ProxyProvider::read("test", &map, &Surroundings::default())
    }

    /// Reads a file in the smallest parts there are and as a whole, which have to agree. Gives whether parts were enough.
    fn compare(provider: &ProxyProvider, text: &[u8]) -> bool {
        let shown = |all: Vec<std::sync::Arc<Outbound>>| format!("{all:?}");
        let whole = provider.read_file(text).map(shown);
        let parts = provider.read_parts(&mut Cursor::new(text), 1).map(shown);
        let shown_text = String::from_utf8_lossy(text);
        if let Some(parts) = &parts {
            assert_eq!(whole.as_ref().ok(), Some(parts), "{shown_text}");
        }
        let read = provider.read_from(Cursor::new(text)).map(shown);
        assert_eq!(read, whole, "{shown_text}");
        parts.is_some()
    }

    #[test]
    fn parts_say_what_the_whole_file_says() {
        let root =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../parity/links/cases/files.json");
        let cases = std::fs::read(root).unwrap();
        let cases: serde_json::Value = serde_json::from_slice(&cases).unwrap();
        let mut count = 0;
        for case in cases["files"].as_object().unwrap().values() {
            // Some are about what is wrong with the provider itself.
            let provider = try_provider(case["provider"].as_str().unwrap());
            if let (Some(text), Ok(provider)) = (case["text"].as_str(), provider) {
                count += usize::from(compare(&provider, text.as_bytes()));
            }
        }
        assert!(count > 20, "only {count} files were read in parts");
    }

    #[test]
    fn what_a_part_needs_from_another_is_not_lost() {
        let plain = provider("{filter: 'b`a'}");
        let item = |name: &str| format!("  - {{name: {name}, type: direct}}\n");
        let list = |more: &str| format!("proxies:\n{}{}{more}", item("a1"), item("b1"));
        let rules = "rules:\n- MATCH,DIRECT\n- DOMAIN,a.example,DIRECT\n";
        for (text, is_plain) in [
            (list(""), true),
            (
                format!("# all\n\n---\nmode: rule\n{}{rules}", list("")),
                true,
            ),
            (
                format!("{rules}dns:\n  enable: true\n{}", list("# end")),
                true,
            ),
            (list("").replace("  -", "-"), true),
            (list("").replace('\n', "\r\n"), true),
            (
                list("  - name: a2\n    type: socks5\n    server: |-\n      - x\n    port: 1\n"),
                true,
            ),
            (list("").trim_end().to_owned(), true),
            // The first of a name counts, and the others need not even be right.
            (
                list("  - {name: a1, type: nothing}\n  - {type: nothing}\n  - \n"),
                true,
            ),
            (list("  - {name: a2, type: nothing}\n"), false),
            (list("  - {name: a2\n"), false),
            (list(" - {name: a2, type: direct}\n"), false),
            (list("- {name: a2, type: direct}\n"), false),
            (list("  name: a\n"), false),
            (list("rules: [\n"), false),
            (format!("{}proxies: []\n", list("")), false),
            (format!("{}{}", list(""), list("")), false),
            (format!("{}---\n{}", list(""), rules), false),
            (format!("---\n---\n{}", list("")), false),
            (format!("#\u{85}{}", list("")), false),
            (format!("# \u{1}\n{}", list("")), false),
            (format!("a: b\rproxies: []\n{}", list("")), false),
            (format!("a: b\u{85}proxies: []\n{rules}"), false),
            (
                format!("a: &a {{name: a2, type: direct}}\n{}", list("  - *a\n")),
                false,
            ),
            (format!("a: 'b\nproxies:\n  - c'\n{}", list("")), false),
            (format!("a: |\n  - b\n  - c\n{}", list("")), true),
            (format!("? a\n: b\n{}", list("")), false),
            (format!("'mode': rule\n{}", list("")), false),
            ("proxies:\n".to_owned(), false),
            ("proxies: null\n".to_owned(), false),
            ("proxies: {a: b}\n".to_owned(), false),
            ("mode: rule\n".to_owned(), false),
            (String::new(), false),
            ("proxies: [{name: a, type: direct}]\n".to_owned(), true),
        ] {
            assert_eq!(compare(&plain, text.as_bytes()), is_plain, "{text}");
        }
        assert!(!compare(
            &plain,
            b"# \xff\nproxies:\n- {name: a, type: direct}\n"
        ));
        assert!(!compare(
            &plain,
            b"proxies:\n- {name: \xff, type: direct}\n"
        ));
    }

    #[test]
    fn a_file_has_no_more_proxies_than_memory_has_room_for() {
        use std::fmt::Write;

        let plain = provider("{}");
        let mut text = "proxies:\n".to_owned();
        for number in 0..=super::MOST_PROXIES {
            let _ = writeln!(text, "- {{name: n{number}, type: direct}}");
        }
        assert_eq!(
            plain.read_from(Cursor::new(&text)).unwrap_err().0,
            "the file has too many proxies"
        );
    }

    #[test]
    fn a_file_of_commas_is_not_held_as_values() {
        let plain = provider("{}");
        let many = "a,".repeat(super::MOST_VALUES + 1);
        for text in [
            format!("proxies: [{many}]\n"),
            format!("[{many}]"),
            format!("rules: [{many}]\n"),
        ] {
            let refused = plain.read_from(Cursor::new(text)).unwrap_err();
            assert_eq!(refused.0, "the file is too large to be read as a whole");
        }
        let long = format!(
            "proxies:\n  - {{name: {}, type: direct}}\n",
            "a".repeat(3_000_000)
        );
        assert_eq!(plain.read_from(Cursor::new(long)).unwrap().len(), 1);
    }

    #[test]
    fn no_order_of_lines_is_read_differently_in_parts() {
        let lines = [
            "proxies:\n",
            "proxies:\n",
            "- {name: a, type: direct}\n",
            "  - {name: b, type: direct}\n",
            "  - {name: c, type: direct}\n",
            "  - {name: &x d, type: direct}\n",
            "  - name: e\n",
            "    type: direct\n",
            "    server: 'f\n",
            "      - g'\n",
            "  - {name: *x , type: direct}\n",
            "  - |\n",
            "    - h\n",
            "  i: j\n",
            "rules:\n",
            "- k\n",
            "l: m\n",
            "n: \"\n",
            "\"\n",
            "# 'o\n",
            "\n",
            "---\n",
            "...\n",
            "p: [\n",
            "]\n",
            "q: >\n",
            "\tr\n",
            "  - \n",
            "s:\n",
        ];
        let plain = provider("{}");
        let (mut state, mut count) = (1_u64, 0);
        for _ in 0..12_000 {
            let mut text = String::from("proxies:\n");
            let mut next = |below: usize| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                usize::try_from(state >> 33).unwrap() % below
            };
            text += lines[next(2) + 2];
            for _ in 0..next(6) {
                text += lines[next(lines.len())];
            }
            count += u32::from(compare(&plain, text.as_bytes()));
        }
        assert!(count > 1000, "only {count} files were read in parts");
    }

    /// How often a provider is tested, and with which pages of its groups: of each the names that it is for, and whether it wants 204.
    fn tests(check: &str, groups: &str) -> (isize, Vec<(String, String, bool)>) {
        let text = format!(
            "proxy-providers: {{own: {{type: inline, payload: [{{name: a, type: direct}}, {{name: b, type: direct}}]{check}}}}}
proxy-groups: [{groups}]"
        );
        let profile = Profile::read(text.as_bytes()).unwrap();
        let config = Config::new(profile, &Surroundings::default()).unwrap();
        let own = &config.outbounds.providers["own"];
        let pages = own.pages.iter().map(|page| {
            let names = ["a", "b"].into_iter().filter(|name| page.is_for(name));
            let wants_204 = page.expected.holds(&204) && !page.expected.holds(&200);
            (page.url.clone(), names.collect(), wants_204)
        });
        (own.test_interval, pages.collect())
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
            (300, vec![])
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
        assert_eq!((interval, pages), (9, all));
        let twice = [
            group("g", "url: q, interval: 5, filter: a"),
            group("h", "url: q, filter: b"),
        ]
        .join(", ");
        assert_eq!(tests("", &twice), (5, vec![page("q", "ab", false)]));
        // Its own page stays its own.
        let same = group("g", "url: p, interval: 5, filter: a");
        let off = ", health-check: {enable: false, url: p}";
        assert_eq!(tests(off, &same), (0, vec![]));
    }
}
