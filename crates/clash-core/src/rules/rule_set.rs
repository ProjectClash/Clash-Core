//! The files of `rule-providers`.

use std::fmt;
use std::io::Read;
use std::net::{IpAddr, Ipv6Addr};

use ruzstd::decoding::StreamingDecoder;

use super::matcher::Query;
use super::parse::{self, Fields};
use super::{Need, Rule, text};
use crate::addresses::AddressSet;
use crate::domains::{self, DomainSet};
use crate::geo::Geo;
use crate::yaml::{self, Kind, Node};

/// What the entries of a rule set are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Behavior {
    /// Domain patterns.
    Domain,
    /// Networks.
    IpCidr,
    /// Rules without their target.
    Classical,
}

/// How a rule set is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// A list under the key `payload`.
    Yaml,
    /// One entry a line.
    Text,
    /// mihomo's binary format, for domains and networks only.
    Mrs,
}

/// Why a rule set cannot be used, in mihomo's words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSetError(String);

impl fmt::Display for RuleSetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RuleSetError {}

fn error<T>(message: impl Into<String>) -> Result<T, RuleSetError> {
    Err(RuleSetError(message.into()))
}

impl Behavior {
    /// Finds one by its name in a profile.
    ///
    /// # Errors
    /// Returns that there is none with this name.
    pub fn from_name(name: &str) -> Result<Self, RuleSetError> {
        match name {
            "domain" => Ok(Self::Domain),
            "ipcidr" => Ok(Self::IpCidr),
            "classical" => Ok(Self::Classical),
            _ => error(format!("unsupported behavior type: {name}")),
        }
    }
}

impl Format {
    /// Finds one by its name in a profile. Without a name it is YAML.
    ///
    /// # Errors
    /// Returns that there is none with this name.
    pub fn from_name(name: &str) -> Result<Self, RuleSetError> {
        match name {
            "" | "yaml" => Ok(Self::Yaml),
            "text" => Ok(Self::Text),
            "mrs" => Ok(Self::Mrs),
            _ => error(format!("unsupported format type: {name}")),
        }
    }
}

/// One rule set, ready to be asked.
#[derive(Debug)]
pub struct RuleSet {
    count: i64,
    entries: Entries,
}

#[derive(Debug)]
enum Entries {
    Domains(DomainSet),
    Addresses(AddressSet),
    Rules(Vec<Rule>),
}

impl RuleSet {
    /// Reads the file of a rule set. `warn` gets a message for each entry that is left out.
    ///
    /// # Errors
    /// Returns why the file as a whole cannot be used.
    pub fn read(
        file: &[u8],
        behavior: Behavior,
        format: Format,
        geo: &Geo,
        warn: &mut dyn FnMut(String),
    ) -> Result<Self, RuleSetError> {
        let mut entries = Collector::new(behavior, geo, warn);
        match format {
            Format::Mrs => return binary(file, behavior),
            Format::Text => {
                for line in lines(file) {
                    let line = String::from_utf8_lossy(line);
                    let line = line.trim();
                    if !line.is_empty() && !line.starts_with('#') && !line.starts_with("//") {
                        entries.insert(line);
                    }
                }
            }
            Format::Yaml => from_yaml(file, &mut entries)?,
        }
        Ok(entries.finish())
    }

    /// Takes the entries of an `inline` provider. `warn` gets a message for each one that is left out.
    pub fn from_entries<'a>(
        payload: impl IntoIterator<Item = &'a str>,
        behavior: Behavior,
        geo: &Geo,
        warn: &mut dyn FnMut(String),
    ) -> Self {
        let mut entries = Collector::new(behavior, geo, warn);
        for entry in payload {
            entries.insert(entry);
        }
        entries.finish()
    }

    /// What stands in for a rule set that could not be read. As in mihomo, a set of networks still asks for the
    /// address, though it has none to compare it with.
    #[must_use]
    pub fn empty(behavior: Behavior) -> Self {
        Self::from_entries([], behavior, &Geo::default(), &mut |_| {})
    }

    /// How many entries it says it has.
    #[must_use]
    pub fn count(&self) -> i64 {
        self.count
    }

    pub(super) fn matches(&self, query: Query<'_>) -> Result<bool, Need> {
        match &self.entries {
            Entries::Domains(set) => Ok(set.contains(&text::lower(query.connection.rule_host()))),
            Entries::Addresses(set) => {
                Ok((query.destination()?).is_some_and(|ip| set.contains(ip)))
            }
            Entries::Rules(rules) => {
                for rule in rules {
                    if rule.matcher.matches(query)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
        }
    }
}

struct Collector<'a> {
    count: i64,
    list: List,
    geo: &'a Geo,
    warn: &'a mut dyn FnMut(String),
}

enum List {
    Domains(domains::Builder),
    Addresses(AddressSet),
    Rules(Vec<Rule>),
}

impl<'a> Collector<'a> {
    fn new(behavior: Behavior, geo: &'a Geo, warn: &'a mut dyn FnMut(String)) -> Self {
        let list = match behavior {
            Behavior::Domain => List::Domains(domains::Builder::default()),
            Behavior::IpCidr => List::Addresses(AddressSet::default()),
            Behavior::Classical => List::Rules(Vec::new()),
        };
        Self {
            count: 0,
            list,
            geo,
            warn,
        }
    }

    fn insert(&mut self, entry: &str) {
        if entry.is_empty() {
            return;
        }
        let added = match &mut self.list {
            List::Domains(set) => {
                let added = if entry.contains('/') {
                    let entry = text::quote(entry);
                    Err(format!("invalid domain {entry}: slash is not allowed"))
                } else {
                    set.insert(entry)
                };
                added.map_err(|why| format!("skip invalid domain from rule provider: {why}"))
            }
            List::Addresses(set) => parse::prefix(entry)
                .map(|(ip, bits)| set.insert(ip, bits))
                .map_err(|_| format!("invalid Ipcidr:[{entry}]")),
            List::Rules(rules) => rule(entry, self.geo)
                .map(|rule| rules.push(rule))
                .map_err(|why| format!("parse classical rule [{entry}] error: {why}")),
        };
        match added {
            Ok(()) => self.count += 1,
            Err(why) => (self.warn)(why),
        }
    }

    fn finish(self) -> RuleSet {
        RuleSet {
            count: self.count,
            entries: match self.list {
                List::Domains(set) => Entries::Domains(set.build()),
                List::Addresses(set) => Entries::Addresses(set.finish()),
                List::Rules(rules) => Entries::Rules(rules),
            },
        }
    }
}

fn rule(line: &str, geo: &Geo) -> Result<Rule, String> {
    let fields = Fields::split(line, false);
    if matches!(fields.kind.as_str(), "MATCH" | "RULE-SET" | "SUB-RULE") {
        let kind = fields.kind;
        return Err(format!(
            "unsupported rule type on classical rule-set: {kind}"
        ));
    }
    parse::parse(fields, geo, 0).map_err(|why| why.0)
}

/// The lines of a file, each with its line break.
fn lines(file: &[u8]) -> impl Iterator<Item = &[u8]> {
    file.split_inclusive(|&byte| byte == b'\n')
}

/// Reads a YAML file line by line, each as if it was the only one below the key. So a broken line costs no more than
/// itself, and a large file no more memory than its entries.
fn from_yaml(file: &[u8], entries: &mut Collector<'_>) -> Result<(), RuleSetError> {
    let mut document: Vec<u8> = Vec::new();
    let mut head = 0;
    let mut found = Payload::default();
    for line in lines(file) {
        if head == 0 && !line.ends_with(b"\n") {
            return error("file must have a `payload` field");
        }
        if line.trim_ascii().first().is_none_or(|&byte| byte == b'#') {
            continue;
        }
        if head == 0 {
            document.clear();
            document.extend_from_slice(line);
            document.extend_from_slice(b"  - ''");
            if found.read(&document).is_some() && found.has_any() {
                head = line.len();
            }
            continue;
        }
        document.truncate(head);
        if matches!(document.as_slice(), b"payload:\n" | b"payload:\r\n")
            && let Some(entry) = simple_item(line)
        {
            entries.insert(entry);
            continue;
        }
        document.extend_from_slice(line);
        if found.read(&document).is_some() {
            entries.insert(found.first());
        }
    }
    Ok(())
}

/// Reads `- entry` and `- 'entry'` where nothing in them asks for the YAML parser, which takes several times as long.
fn simple_item(line: &[u8]) -> Option<&str> {
    let line = std::str::from_utf8(line).ok()?;
    let line = line.strip_suffix('\n').unwrap_or(line);
    let line = line.strip_suffix('\r').unwrap_or(line);
    let item = line.trim_start_matches(' ').strip_prefix("- ")?;
    let item = item.trim_matches(' ');
    let inside = |quote| item.strip_prefix(quote)?.strip_suffix(quote);
    if let Some(entry) = inside('\'').or_else(|| inside('"')) {
        let plain = |b: u8| matches!(b, b' '..=b'~') && !matches!(b, b'\'' | b'"' | b'\\');
        return entry.bytes().all(plain).then_some(entry);
    }
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-./,_()*+".contains(&b);
    let is_plain = item.starts_with(|c: char| c.is_ascii_alphanumeric())
        && item.bytes().all(plain)
        && !item.eq_ignore_ascii_case("null");
    is_plain.then_some(item)
}

/// The two lists a file may have. They keep what an earlier line gave them, as they do in mihomo.
#[derive(Default)]
struct Payload {
    payload: Vec<String>,
    rules: Vec<String>,
}

impl Payload {
    /// Returns `None` when the document is not what mihomo can read into its lists.
    fn read(&mut self, document: &[u8]) -> Option<()> {
        let Some(root) = yaml::read(document).ok()? else {
            return Some(());
        };
        let Kind::Map(pairs) = &root.kind else {
            return (root.tag == "!!null").then_some(());
        };
        let mut seen = Vec::new();
        for (key, value) in pairs {
            let key = key.text()?;
            if seen.contains(&key) {
                return None;
            }
            match key.as_str() {
                "payload" => self.payload = strings(value)?,
                "rules" => self.rules = strings(value)?,
                _ => {}
            }
            seen.push(key);
        }
        Some(())
    }

    fn has_any(&self) -> bool {
        !self.payload.is_empty() || !self.rules.is_empty()
    }

    fn first(&self) -> &str {
        (self.payload.first().or(self.rules.first())).map_or("", String::as_str)
    }
}

fn strings(node: &Node) -> Option<Vec<String>> {
    match &node.kind {
        Kind::List(items) => items.iter().map(|item| item.text()).collect(),
        Kind::Scalar(_) if node.tag == "!!null" => Some(Vec::new()),
        _ => None,
    }
}

fn binary(file: &[u8], behavior: Behavior) -> Result<RuleSet, RuleSetError> {
    /// More than this no window of the reference's writer is, and its reader takes no more either.
    const MAX_WINDOW: u64 = 64 << 20;
    if behavior == Behavior::Classical {
        return error("invalid format");
    }
    if file.is_empty() {
        return error("EOF");
    }
    if !file.starts_with(b"\x28\xb5\x2f\xfd") {
        return error("invalid input: magic number mismatch");
    }
    let content = StreamingDecoder::new_with_max_window_size(file, MAX_WINDOW)
        .map_err(|why| RuleSetError(why.to_string()))?;
    let mut content = Content(content);

    if content.array()? != *b"MRS\x01" {
        return error("invalid MrsMagic bytes");
    }
    let [kind] = content.array()?;
    if kind != u8::from(behavior == Behavior::IpCidr) {
        return error("invalid behavior");
    }
    let count = i64::from_be_bytes(content.array()?);
    let Ok(extra) = u64::try_from(i64::from_be_bytes(content.array()?)) else {
        return error("length is invalid");
    };
    content.bytes(extra)?;
    if content.array()? != [1] {
        return error("version is invalid");
    }
    let entries = if behavior == Behavior::Domain {
        let leaves = content.words()?;
        let shape = content.words()?;
        let length = content.length()?;
        let edges = content.bytes(length)?;
        let Some(set) = DomainSet::from_parts(leaves, shape, edges) else {
            return error("the domains make no tree");
        };
        Entries::Domains(set)
    } else {
        let ip = |bytes| IpAddr::from(Ipv6Addr::from_octets(bytes)).to_canonical();
        let mut set = AddressSet::default();
        for _ in 0..content.length()? {
            let (first, last) = (content.array()?, content.array()?);
            // The addresses of IPv4 may have moved, so the ranges have to be sorted. mihomo does not, and then misses some.
            set.insert_range(ip(first), ip(last));
        }
        Entries::Addresses(set.finish())
    };
    Ok(RuleSet { count, entries })
}

/// Reads what a binary rule set holds. Ending early is told apart as Go does it: `EOF` before a value.
struct Content<R>(R);

impl<R: Read> Content<R> {
    fn array<const N: usize>(&mut self) -> Result<[u8; N], RuleSetError> {
        let mut bytes = [0; N];
        let mut filled = 0;
        while filled < N {
            match self.0.read(&mut bytes[filled..]) {
                Ok(0) => return error(if filled == 0 { "EOF" } else { "unexpected EOF" }),
                Ok(count) => filled += count,
                Err(why) => return error(why.to_string()),
            }
        }
        Ok(bytes)
    }

    /// Reads a number of bytes. Memory grows with what is there, not with what the file claims.
    fn bytes(&mut self, length: u64) -> Result<Vec<u8>, RuleSetError> {
        let mut bytes = Vec::new();
        let read = (self.0.by_ref().take(length)).read_to_end(&mut bytes);
        match read {
            Ok(count) if count as u64 == length => Ok(bytes),
            Ok(0) => error("EOF"),
            Ok(_) => error("unexpected EOF"),
            Err(why) => error(why.to_string()),
        }
    }

    fn length(&mut self) -> Result<u64, RuleSetError> {
        match u64::try_from(i64::from_be_bytes(self.array()?)) {
            Ok(length @ 1..) => Ok(length),
            _ => error("length is invalid"),
        }
    }

    fn words(&mut self) -> Result<Vec<u64>, RuleSetError> {
        let length = self.length()?;
        (0..length)
            .map(|_| self.array().map(u64::from_be_bytes))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The short way has to give what the long one gives, or leave the line to it.
    #[test]
    fn simple_items_are_what_the_parser_says() {
        let pieces = [
            "a", "null", "~", "-", " ", "'", "\"", "#", ":", ",", ".", "*", "1", "\\", "+", "/",
            "\t", "(", "é", "<<",
        ];
        let (mut state, mut simple) = (1_u32, 0);
        for _ in 0..60_000 {
            let mut item = String::new();
            let mut next = |below: u32| {
                state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                (state >> 16) % below
            };
            let quote = ["", "'", "\""][next(3) as usize];
            for _ in 0..next(5) {
                item.push_str(pieces[next(20) as usize]);
            }
            let line = format!("  - {quote}{item}{quote}\n");
            let Some(entry) = simple_item(line.as_bytes()) else {
                continue;
            };
            simple += 1;
            let mut found = Payload::default();
            let read = found.read(format!("payload:\n{line}").as_bytes());
            assert_eq!(read.map(|()| found.first()), Some(entry), "{line}");
        }
        assert!(simple > 10_000, "only {simple} lines were simple");
    }
}
