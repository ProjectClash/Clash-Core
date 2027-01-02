//! The files of `rule-providers`.

use std::io::{BufRead, Read};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, PoisonError, RwLock};

use ruzstd::decoding::StreamingDecoder;

use super::matcher::{Query, Side};
use super::parse::{self, Fields};
use super::{Need, Rule, RuleList, text};
use crate::Error;
use crate::addresses::AddressSet;
use crate::config::decode::read_into;
use crate::domains::{self, DomainSet};
use crate::error::error;
use crate::geo::Geo;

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

impl Behavior {
    /// Finds one by its name in a profile.
    ///
    /// # Errors
    /// Returns that there is none with this name.
    pub fn from_name(name: &str) -> Result<Self, Error> {
        match name {
            "domain" => Ok(Self::Domain),
            "ipcidr" => Ok(Self::IpCidr),
            "classical" => Ok(Self::Classical),
            _ => error(format!("unsupported behavior type: {name}")),
        }
    }

    /// Its name, as the API shows it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Domain => "Domain",
            Self::IpCidr => "IPCIDR",
            Self::Classical => "Classical",
        }
    }
}

impl Format {
    /// Finds one by its name in a profile. Without a name it is YAML.
    ///
    /// # Errors
    /// Returns that there is none with this name.
    pub fn from_name(name: &str) -> Result<Self, Error> {
        match name {
            "" | "yaml" => Ok(Self::Yaml),
            "text" => Ok(Self::Text),
            "mrs" => Ok(Self::Mrs),
            _ => error(format!("unsupported format type: {name}")),
        }
    }
}

/// One rule set, ready to be asked.
///
/// Rules, filters of names and policies of DNS hold it for as long as a profile is at work. What its file brings later is
/// [put](Self::put) in it, so that none of them has to be made anew.
#[derive(Debug)]
pub struct RuleSet {
    /// What it was made with. It counts until there is something else.
    first: Content,
    /// What came later, if anything did.
    later: OnceLock<Box<[Place]>>,
}

/// One of several places for what came later. They all hold the same. Every connection asks every set, and if all threads took one
/// lock for that, they would wait for each other's caches most of the time. So threads that ask at the same time go to different
/// places, each with a piece of memory of its own.
#[derive(Debug)]
#[repr(align(128))]
struct Place(RwLock<Arc<Content>>);

/// How many places there are.
const PLACES: usize = 8;

/// The place that this thread goes to.
fn own_place() -> usize {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static OWN: usize = NEXT.fetch_add(1, Ordering::Relaxed) % PLACES;
    }
    OWN.with(|own| *own)
}

#[derive(Debug)]
struct Content {
    count: i64,
    entries: Entries,
}

#[derive(Debug)]
enum Entries {
    Domains(DomainSet),
    Addresses(AddressSet),
    Rules(RuleList),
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
    ) -> Result<Self, Error> {
        Self::read_from(file, behavior, format, geo, warn)
    }

    /// The same for a file that is read as it goes, and never held as a whole.
    ///
    /// # Errors
    /// Returns why the file as a whole cannot be used.
    pub fn read_from(
        file: impl BufRead,
        behavior: Behavior,
        format: Format,
        geo: &Geo,
        warn: &mut dyn FnMut(String),
    ) -> Result<Self, Error> {
        let mut entries = Collector::new(behavior, geo, warn);
        match format {
            Format::Mrs => return binary(file, behavior, LARGEST_CONTENT),
            Format::Text => each_line(file, |line| {
                let line = String::from_utf8_lossy(line);
                let line = line.trim();
                if !line.is_empty() && !line.starts_with('#') && !line.starts_with("//") {
                    entries.insert_from_file(line)?;
                }
                Ok(())
            })?,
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

    fn new(count: i64, entries: Entries) -> Self {
        Self {
            first: Content { count, entries },
            later: OnceLock::new(),
        }
    }

    /// Puts the entries of another one in the place of its own, for all that hold it.
    pub fn put(&self, other: Self) {
        let new = Arc::new(other.first);
        let places = self.later.get_or_init(|| {
            let place = || Place(RwLock::new(Arc::clone(&new)));
            std::iter::repeat_with(place).take(PLACES).collect()
        });
        let write = |Place(place): &Place| {
            let mut place = place.write().unwrap_or_else(PoisonError::into_inner);
            std::mem::replace(&mut *place, Arc::clone(&new))
        };
        let Some((Place(first), others)) = places.split_first() else {
            return;
        };
        // Held until all are done, so that of two who put something the last one has every place.
        let mut first = first.write().unwrap_or_else(PoisonError::into_inner);
        let old: Vec<_> = others.iter().map(write).collect();
        let last = std::mem::replace(&mut *first, Arc::clone(&new));
        // A large one takes a while to take apart. Nobody waits for that.
        drop(first);
        drop((old, last));
    }

    /// Does something with the entries that count now.
    fn with<T>(&self, act: impl FnOnce(&Content) -> T) -> T {
        match self.later.get() {
            None => act(&self.first),
            Some(places) => {
                let place = places[own_place()].0.read();
                act(&place.unwrap_or_else(PoisonError::into_inner))
            }
        }
    }

    /// How many entries it says it has.
    #[must_use]
    pub fn count(&self) -> i64 {
        self.with(|content| content.count)
    }

    /// The entries it was made with, if they are rules.
    pub(crate) fn rules(&self) -> &[Rule] {
        match &self.first.entries {
            Entries::Rules(rules) => rules.rules(),
            Entries::Domains(_) | Entries::Addresses(_) => &[],
        }
    }

    pub(super) fn matches(&self, query: Query<'_, '_>) -> Result<bool, Need> {
        self.with(|content| match &content.entries {
            Entries::Domains(set) => Ok(set.contains(query.host)),
            Entries::Addresses(set) => Ok((query.address(Side::Destination { resolve: true })?)
                .is_some_and(|ip| set.contains(ip))),
            Entries::Rules(rules) => Ok(rules.search(0, query)?.is_some()),
        })
    }
}

struct Collector<'a> {
    count: i64,
    behavior: Behavior,
    /// What all entries weighed so far.
    weight: u64,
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
            behavior,
            weight: 0,
            list,
            geo,
            warn,
        }
    }

    /// Takes an entry of a file, unless there are too many.
    fn insert_from_file(&mut self, entry: &str) -> Result<(), Error> {
        self.weight += weight(entry, self.behavior);
        if self.weight > HEAVIEST {
            return error("the file has too many entries");
        }
        self.insert(entry);
        Ok(())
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
        let entries = match self.list {
            List::Domains(set) => Entries::Domains(set.build()),
            List::Addresses(set) => Entries::Addresses(set.finish()),
            List::Rules(rules) => Entries::Rules(RuleList::new(rules)),
        };
        RuleSet::new(self.count, entries)
    }
}

fn rule(line: &str, geo: &Geo) -> Result<Rule, String> {
    let fields = Fields::split(line, false);
    if matches!(&*fields.kind, "MATCH" | "RULE-SET" | "SUB-RULE") {
        let kind = fields.kind;
        return Err(format!(
            "unsupported rule type on classical rule-set: {kind}"
        ));
    }
    parse::parse(fields, geo, 0).map_err(|why| why.0)
}

/// How long a line may be. No entry is that long, and a file without an end of a line is not to be held as a whole.
const LONGEST_LINE: u64 = 1 << 20;

/// How much the entries of a file may weigh in all: two million names, or a million rules. What is made of them stays in memory,
/// where a rule takes some hundred bytes even if its line has ten.
const HEAVIEST: u64 = 4_000_000;

/// What an entry weighs: more the longer it is, and a pattern far more, as it is compiled.
fn weight(entry: &str, behavior: Behavior) -> u64 {
    let length = entry.len() as u64 / 64;
    match behavior {
        Behavior::Domain | Behavior::IpCidr => 2 + length,
        Behavior::Classical if entry.contains("REGEX") => 2000 + 16 * length,
        Behavior::Classical => 4 + 16 * length,
    }
}

/// Goes through the lines of a file, each with its line break.
fn each_line(
    mut file: impl BufRead,
    mut take: impl FnMut(&[u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut line = Vec::new();
    loop {
        line.clear();
        match (&mut file).take(LONGEST_LINE).read_until(b'\n', &mut line) {
            Ok(0) => return Ok(()),
            Ok(count) if count as u64 == LONGEST_LINE => return error("a line is too long"),
            Ok(_) => take(&line)?,
            Err(why) => return error(why.to_string()),
        }
    }
}

/// Reads a YAML file line by line, each as if it was the only one below the key. So a broken line costs no more than
/// itself, and a large file no more memory than its entries.
fn from_yaml(file: impl BufRead, entries: &mut Collector<'_>) -> Result<(), Error> {
    let mut document: Vec<u8> = Vec::new();
    let mut head = 0;
    let mut found = Payload::default();
    each_line(file, |line| {
        if head == 0 && !line.ends_with(b"\n") {
            return error("file must have a `payload` field");
        }
        if line.trim_ascii().first().is_none_or(|&byte| byte == b'#') {
            return Ok(());
        }
        if head == 0 {
            document.clear();
            document.extend_from_slice(line);
            document.extend_from_slice(b"  - ''");
            if read_into(&document, &mut found).is_ok() && found.has_any() {
                head = line.len();
            }
            return Ok(());
        }
        document.truncate(head);
        if matches!(document.as_slice(), b"payload:\n" | b"payload:\r\n")
            && let Some(entry) = simple_item(line)
        {
            entries.insert_from_file(entry)?;
            return Ok(());
        }
        document.extend_from_slice(line);
        if read_into(&document, &mut found).is_ok() {
            entries.insert_from_file(found.first())?;
        }
        Ok(())
    })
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

settings! {
    /// The two lists a file may have. They keep what an earlier line gave them, as they do in mihomo.
    Payload as "provider.RulePayload" {
        payload: Vec<String> = "payload",
        rules: Vec<String> = "rules",
    }
}

impl Payload {
    fn has_any(&self) -> bool {
        !self.payload.is_empty() || !self.rules.is_empty()
    }

    fn first(&self) -> &str {
        (self.payload.first().or(self.rules.first())).map_or("", String::as_str)
    }
}

/// How much a binary rule set may hold once it is unpacked: that of ten million names. A few bytes can say far more.
const LARGEST_CONTENT: u64 = 256 << 20;

fn binary(mut file: impl BufRead, behavior: Behavior, most: u64) -> Result<RuleSet, Error> {
    /// More than this no window of the reference's writer is, and its reader takes no more either.
    const MAX_WINDOW: u64 = 64 << 20;
    if behavior == Behavior::Classical {
        return error("invalid format");
    }
    let start = file.fill_buf().map_err(|why| Error(why.to_string()))?;
    if start.is_empty() {
        return error("EOF");
    }
    if !start.starts_with(b"\x28\xb5\x2f\xfd") {
        return error("invalid input: magic number mismatch");
    }
    let content = StreamingDecoder::new_with_max_window_size(file, MAX_WINDOW)
        .map_err(|why| Error(why.to_string()))?;
    let mut content = Binary(content.take(most));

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
    Ok(RuleSet::new(count, entries))
}

/// Reads what a binary rule set holds. Ending early is told apart as Go does it: `EOF` before a value.
struct Binary<R>(R);

impl<R: Read> Binary<R> {
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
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
    fn bytes(&mut self, length: u64) -> Result<Vec<u8>, Error> {
        let mut bytes = Vec::new();
        let read = (self.0.by_ref().take(length)).read_to_end(&mut bytes);
        match read {
            Ok(count) if count as u64 == length => Ok(bytes),
            Ok(0) => error("EOF"),
            Ok(_) => error("unexpected EOF"),
            Err(why) => error(why.to_string()),
        }
    }

    fn length(&mut self) -> Result<u64, Error> {
        match u64::try_from(i64::from_be_bytes(self.array()?)) {
            Ok(length @ 1..) => Ok(length),
            _ => error("length is invalid"),
        }
    }

    fn words(&mut self) -> Result<Vec<u64>, Error> {
        let length = self.length()?;
        (0..length)
            .map(|_| self.array().map(u64::from_be_bytes))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn whoever_holds_a_set_has_what_was_put_in_it() {
        let set = |names: &[&str]| {
            let names = names.iter().copied();
            RuleSet::from_entries(names, Behavior::Domain, &Geo::default(), &mut |_| {})
        };
        let held = Arc::new(set(&["a.example"]));
        let has = |name: &str| {
            held.with(|content| match &content.entries {
                Entries::Domains(set) => set.contains(name),
                _ => false,
            })
        };
        // More threads than there are places, so that each place is asked.
        let all_have = |name: &str| {
            std::thread::scope(|scope| {
                let asked: Vec<_> = (0..2 * PLACES).map(|_| scope.spawn(|| has(name))).collect();
                let said: Vec<_> = asked.into_iter().map(|one| one.join().unwrap()).collect();
                assert!(said.iter().all(|one| *one == said[0]), "{said:?}");
                said[0]
            })
        };
        assert!(all_have("a.example") && held.count() == 1);
        for names in [["b.example", "c.example"], ["d.example", "e.example"]] {
            held.put(set(&names));
            assert!(all_have(names[0]) && all_have(names[1]) && !all_have("a.example"));
            assert_eq!(held.count(), 2);
        }
        assert!(!has("b.example"));
    }

    /// Writes a binary rule set that says it has `length` zeros before its version. They take four bytes for 128 KB.
    fn packed(length: usize) -> Vec<u8> {
        const BLOCK: usize = 128 << 10;
        let mut file = b"\x28\xb5\x2f\xfd\x00\x38".to_vec();
        let mut block = |kind: usize, length: usize, bytes: &[u8], is_last: usize| {
            let head = is_last | kind << 1 | length << 3;
            file.extend(&head.to_le_bytes()[..3]);
            file.extend(bytes);
        };
        let mut head = b"MRS\x01\x00".to_vec();
        head.extend(0_i64.to_be_bytes());
        head.extend(i64::try_from(length).unwrap().to_be_bytes());
        block(0, head.len(), &head, 0);
        assert!(length.is_multiple_of(BLOCK));
        (0..length / BLOCK).for_each(|_| block(1, BLOCK, &[0], 0));
        block(0, 1, &[9], 1);
        file
    }

    #[test]
    fn a_small_file_cannot_become_a_large_one() {
        let file = packed(1 << 20);
        assert!(file.len() < 100);
        let read = |most| binary(&*file, Behavior::Domain, most).unwrap_err().0;
        assert_eq!(read(2 << 20), "version is invalid");
        assert_eq!(read(1 << 20), "unexpected EOF");
    }

    /// How much is made of a file has a bound, whatever it holds.
    #[test]
    fn a_file_has_no_more_entries_than_memory_has_room_for() {
        let read = |line: &str, count: u64, behavior, format| {
            let file = Cursor::new(line.repeat(usize::try_from(count).unwrap()));
            let read = RuleSet::read_from(file, behavior, format, &Geo::default(), &mut |_| {});
            read.map(|set| set.count()).map_err(|why| why.0)
        };
        let many = || Err("the file has too many entries".to_owned());
        let (domain, classical) = (Behavior::Domain, Behavior::Classical);
        let most = HEAVIEST / 2;
        assert_eq!(read("a b.\n", most, domain, Format::Text), Ok(0));
        assert_eq!(read("a b.\n", most + 1, domain, Format::Text), many());
        assert_eq!(
            read("DST-PORT,x\n", HEAVIEST / 4 + 1, classical, Format::Text),
            many()
        );
        assert_eq!(
            read("DOMAIN-REGEX,a\n", 2001, classical, Format::Text),
            many()
        );
        let long = format!("AND,(({}(A,b))),x\n", "(A,b),".repeat(1000));
        assert_eq!(read(&long, 5000, classical, Format::Text), many());
        let list = format!(
            "payload:\n{}",
            "- a\n".repeat(usize::try_from(most + 1).unwrap())
        );
        assert_eq!(read(&list, 1, Behavior::IpCidr, Format::Yaml), many());
        let line = "a".repeat(1 << 20);
        assert!(read(&line, 1, domain, Format::Text).is_err_and(|why| why == "a line is too long"));
    }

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
            let read = read_into(format!("payload:\n{line}").as_bytes(), &mut found);
            assert_eq!(read.map(|()| found.first()), Ok(entry), "{line}");
        }
        assert!(simple > 10_000, "only {simple} lines were simple");
    }
}
