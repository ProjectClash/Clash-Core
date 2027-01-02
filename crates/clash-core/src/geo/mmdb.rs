//! Databases in the format of MaxMind: a tree over the bits of an address whose ends point to records.

use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

use super::Data;
use crate::Error;
use crate::addresses::AddressSet;

const MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";
/// Zeros between the tree and the records.
const GAP: usize = 16;

/// What the records of a database of countries hold, told by its type.
#[derive(Debug, PartialEq)]
enum Records {
    /// `{"country": {"iso_code": "CN"}}`
    MaxMind,
    /// `"cn"`
    Sing,
    /// `"cn"` or `["cn", "private"]`
    Meta,
    /// `{"autonomous_system_number": 64496}`
    Asn,
    /// `{"asn": "AS64496"}`
    IpInfoAsn,
}

pub struct Reader {
    file: Data,
    records: Records,
    /// Where the data starts and ends in the file.
    data: (usize, usize),
    nodes: usize,
    /// Bits in one of the two halves of a node.
    record_size: usize,
    only_v4: bool,
    /// The node that all addresses of IPv4 are below.
    v4_start: usize,
}

/// What a rule on countries or networks asks. It may have to wait for its file, and as long it holds no address.
#[derive(Debug)]
pub struct Database(OnceLock<Source>);

#[derive(Debug)]
enum Source {
    File(Arc<Reader>),
    /// One list of `GeoIP.dat`. The second part turns the answer round.
    List(Arc<AddressSet>, bool),
}

impl From<Arc<Reader>> for Database {
    fn from(file: Arc<Reader>) -> Self {
        Self(Source::File(file).into())
    }
}

impl Database {
    /// One whose file is not there yet.
    pub fn waiting() -> Self {
        Self(OnceLock::new())
    }

    /// Takes the file it waited for.
    pub fn put(&self, file: Arc<Reader>) {
        // If another one came first, that is as good.
        let _ = self.0.set(Source::File(file));
    }

    /// Takes the list it waited for.
    pub fn put_list(&self, list: Arc<AddressSet>, not: bool) {
        let _ = self.0.set(Source::List(list, not));
    }

    /// Tells whether an address belongs to a country, given in lower case.
    pub fn is_in(&self, ip: IpAddr, country: &str) -> bool {
        match self.0.get() {
            Some(Source::File(file)) => file.is_in(ip, country),
            Some(Source::List(list, not)) => list.contains(ip) != *not,
            None => false,
        }
    }

    /// Tells whether an address belongs to a network with this number. Those that belong to none count as 0.
    pub fn is_from(&self, ip: IpAddr, asn: &str) -> bool {
        matches!(self.0.get(), Some(Source::File(file)) if file.is_from(ip, asn))
    }
}

impl std::fmt::Debug for Reader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reader")
            .field("records", &self.records)
            .field("nodes", &self.nodes)
            .finish_non_exhaustive()
    }
}

impl Reader {
    pub fn open(file: Data) -> Result<Self, Error> {
        let error = |why: &str| Error(format!("error opening database: {why}"));
        let bytes = (*file).as_ref();
        let end = bytes
            .windows(MARKER.len())
            .rposition(|window| window == MARKER)
            .ok_or_else(|| error("invalid MaxMind DB file"))?;
        let metadata = Section(&bytes[end + MARKER.len()..]);
        let number = |key| metadata.field(0, key).and_then(|at| metadata.number(at));
        let size = |key| number(key).and_then(|number| usize::try_from(number).ok());
        let kind = metadata
            .field(0, "database_type")
            .and_then(|at| metadata.text(at))
            .unwrap_or_default();
        let records = match kind {
            "sing-geoip" => Records::Sing,
            "Meta-geoip0" => Records::Meta,
            "GeoLite2-ASN" | "DBIP-ASN-Lite (compat=GeoLite2-ASN)" => Records::Asn,
            "ipinfo generic_asn_free.mmdb" => Records::IpInfoAsn,
            _ => Records::MaxMind,
        };
        let invalid = || error("the MaxMind DB contains invalid metadata");
        let nodes = size("node_count").ok_or_else(invalid)?;
        let record_size = size("record_size").ok_or_else(invalid)?;
        if !matches!(record_size, 24 | 28 | 32) {
            return Err(error(&format!("unknown record size: {record_size}")));
        }
        let start = nodes
            .checked_mul(record_size / 4)
            .and_then(|tree| tree.checked_add(GAP))
            .filter(|&start| start <= end)
            .ok_or_else(invalid)?;
        let version = number("ip_version");
        let mut database = Self {
            records,
            data: (start, end),
            nodes,
            record_size,
            only_v4: version == Some(4),
            v4_start: 0,
            file: Data::clone(&file),
        };
        if version == Some(6) {
            for _ in 0..96 {
                if database.v4_start >= nodes {
                    break;
                }
                database.v4_start = database.child(bytes, database.v4_start, false);
            }
        }
        Ok(database)
    }

    /// Whether it is whole and may be of countries.
    pub fn is_of_countries(&self) -> bool {
        (self.names("country") || !self.names("asn")) && self.is_whole()
    }

    /// Whether it is whole and may be of networks.
    pub fn is_of_networks(&self) -> bool {
        let is_other = ["country", "city", "geoip"]
            .iter()
            .any(|word| self.names(word));
        (self.names("asn") || !is_other) && self.is_whole()
    }

    /// Whether its type has a word in it. There are many types, and of one that has no such word nobody knows.
    fn names(&self, word: &str) -> bool {
        let about = self.about();
        let kind = about
            .field(0, "database_type")
            .and_then(|at| about.text(at));
        kind.is_some_and(|kind| crate::rules::text::lower(kind).contains(word))
    }

    /// What the file says of itself.
    fn about(&self) -> Section<'_> {
        Section(&(*self.file).as_ref()[self.data.1 + MARKER.len()..])
    }

    /// Goes through all nodes and all records, and sees whether each leads to a place within the file. What the file says of
    /// itself stands at its end, so that one that was cut ends within that, if it has any of it.
    fn is_whole(&self) -> bool {
        let (start, end) = self.data;
        let bytes = (*self.file).as_ref();
        let is_in_place =
            |to: usize| to <= self.nodes || (GAP..GAP + end - start).contains(&(to - self.nodes));
        let node = |node| {
            [false, true]
                .into_iter()
                .all(|right| is_in_place(self.child(bytes, node, right)))
        };
        (bytes[start - GAP..start].iter()).all(|&byte| byte == 0)
            && (0..self.nodes).all(node)
            && self.section().is_whole()
            && self.about().is_whole()
    }

    fn section(&self) -> Section<'_> {
        Section(&(*self.file).as_ref()[self.data.0..self.data.1])
    }

    /// Where a node leads to. Both halves are read four bytes at a time, and behind the last node is the gap.
    fn child(&self, file: &[u8], node: usize, right: bool) -> usize {
        let at = node * (self.record_size / 4);
        let number = |at: usize| match file.get(at..at + 4) {
            Some(&[a, b, c, d]) => u32::from_be_bytes([a, b, c, d]),
            _ => 0,
        };
        let number = match (self.record_size, right) {
            (24, _) => number(at + usize::from(right) * 3) >> 8,
            (28, false) => {
                let number = number(at);
                number >> 8 | (number & 0xf0) << 20
            }
            (28, true) => number(at + 3) & 0x0fff_ffff,
            _ => number(at + usize::from(right) * 4),
        };
        number as usize
    }

    /// Finds the record of an address.
    fn find(&self, ip: IpAddr) -> Option<(Section<'_>, usize)> {
        let (mut bits, width, mut node) = match ip.to_canonical() {
            IpAddr::V4(ip) => (u128::from(ip.to_bits()) << 96, 32, self.v4_start),
            IpAddr::V6(_) if self.only_v4 => return None,
            IpAddr::V6(ip) => (ip.to_bits(), 128, 0),
        };
        let file = (*self.file).as_ref();
        for _ in 0..width {
            if node >= self.nodes {
                break;
            }
            node = self.child(file, node, bits >> 127 == 1);
            bits <<= 1;
        }
        let at = node.checked_sub(self.nodes)?.checked_sub(GAP)?;
        Some((Section(&file[self.data.0..self.data.1]), at))
    }

    /// Tells whether an address belongs to a country, given in lower case.
    pub fn is_in(&self, ip: IpAddr, country: &str) -> bool {
        let Some((data, at)) = self.find(ip) else {
            return false;
        };
        match self.records {
            Records::Sing => data.text(at) == Some(country),
            Records::Meta => match data.text(at) {
                Some(code) => code == country,
                None => data.items(at).any(|at| data.text(at) == Some(country)),
            },
            _ => data
                .field(at, "country")
                .and_then(|at| data.field(at, "iso_code"))
                .and_then(|at| data.text(at))
                .is_some_and(|code| is_lower_of(country, code)),
        }
    }

    /// Tells whether an address belongs to a network with this number. Those that belong to none count as 0.
    pub fn is_from(&self, ip: IpAddr, asn: &str) -> bool {
        let record = self.find(ip);
        let field = |key| {
            let (data, at) = record.as_ref()?;
            Some((data, data.field(*at, key)?))
        };
        match self.records {
            Records::Asn => {
                let number = field("autonomous_system_number")
                    .and_then(|(data, at)| data.number(at))
                    .and_then(|number| u32::try_from(number).ok());
                is_number(asn, number.unwrap_or(0))
            }
            Records::IpInfoAsn => {
                let number = field("asn").and_then(|(data, at)| data.text(at)?.get(2..));
                number == Some(asn)
            }
            _ => false,
        }
    }
}

/// Whether a text is another one in lower case.
fn is_lower_of(lower: &str, text: &str) -> bool {
    if text.is_ascii() {
        let text = text.bytes().map(|byte| byte.to_ascii_lowercase());
        return text.eq(lower.bytes());
    }
    crate::rules::text::lower(text) == lower
}

/// Whether a text is a number as it is usually written.
fn is_number(text: &str, number: u32) -> bool {
    let is_usual = text == "0" || !text.starts_with(['0', '+']);
    is_usual && text.parse() == Ok(number)
}

/// A part of the file that holds values. A place outside of it, or a value of another kind, gives `None`.
#[derive(Clone, Copy)]
struct Section<'a>(&'a [u8]);

const POINTER: u8 = 1;
const TEXT: u8 = 2;
const MAP: u8 = 7;
const LIST: u8 = 11;
const BOOL: u8 = 14;

impl<'a> Section<'a> {
    fn take(self, at: usize, length: usize) -> Option<&'a [u8]> {
        self.0.get(at..)?.get(..length)
    }

    fn big_endian(self, at: usize, length: usize) -> Option<usize> {
        let bytes = self.take(at, length)?.iter();
        Some(bytes.fold(0, |all, &byte| all << 8 | usize::from(byte)))
    }

    /// Reads what kind of value stands at a place, how large it is, and where its content starts. For a pointer, the
    /// size is where it leads to.
    fn head(self, at: usize) -> Option<(u8, usize, usize)> {
        let first = *self.0.get(at)?;
        let mut at = at + 1;
        let mut kind = first >> 5;
        if kind == POINTER {
            let (low, length) = (usize::from(first & 7), usize::from(first >> 3 & 3) + 1);
            let value = self.big_endian(at, length)?;
            let target = match length {
                1 => low << 8 | value,
                2 => (low << 16 | value) + 2048,
                3 => (low << 24 | value) + 526_336,
                _ => value,
            };
            return Some((kind, target, at + length));
        }
        if kind == 0 {
            kind = self.0.get(at)?.checked_add(7)?;
            at += 1;
        }
        let size = usize::from(first & 31);
        let (size, length) = match size {
            0..29 => (size, 0),
            29 => (29 + self.big_endian(at, 1)?, 1),
            30 => (285 + self.big_endian(at, 2)?, 2),
            _ => (65_821 + self.big_endian(at, 3)?, 3),
        };
        Some((kind, size, at + length))
    }

    /// As `head`, of the value a pointer leads to. No pointer leads to another.
    fn value(self, at: usize) -> Option<(u8, usize, usize)> {
        match self.head(at)? {
            (POINTER, target, _) => self.head(target).filter(|head| head.0 != POINTER),
            head => Some(head),
        }
    }

    fn text(self, at: usize) -> Option<&'a str> {
        match self.value(at)? {
            (TEXT, length, at) => std::str::from_utf8(self.take(at, length)?).ok(),
            _ => None,
        }
    }

    fn number(self, at: usize) -> Option<u64> {
        match self.value(at)? {
            // Unsigned numbers of 16, 32 and 64 bits, and a signed one of 32.
            (5 | 6 | 9, length @ 0..=8, at) => self.big_endian(at, length).map(|n| n as u64),
            (8, length @ 0..=4, at) => {
                let number = self.big_endian(at, length)? as u64;
                (number < 1 << 31).then_some(number)
            }
            _ => None,
        }
    }

    /// Finds a field of a map.
    fn field(self, at: usize, name: &str) -> Option<usize> {
        let (MAP, count, mut at) = self.value(at)? else {
            return None;
        };
        for _ in 0..count {
            let value = self.after(at)?;
            if self.text(at)? == name {
                return Some(value);
            }
            at = self.after(value)?;
        }
        None
    }

    fn items(self, at: usize) -> impl Iterator<Item = usize> {
        let (count, first) = match self.value(at) {
            Some((LIST, count, at)) => (count, Some(at)),
            _ => (0, None),
        };
        std::iter::successors(first, move |&at| self.after(at)).take(count)
    }

    /// Whether it is made of values, one behind the other, up to its end.
    fn is_whole(self) -> bool {
        self.left_at_end() == Some(0)
    }

    /// How many values its maps and lists lack where it ends, or nothing if it ends within one or has something else.
    fn left_at_end(self) -> Option<usize> {
        let (mut at, mut left) = (0, 0_usize);
        while at < self.0.len() {
            let (kind, size, content) = self.head(at)?;
            let (within, length) = match kind {
                POINTER if size >= self.0.len() => return None,
                POINTER | BOOL => (0, 0),
                MAP => (size.checked_mul(2)?, 0),
                LIST => (size, 0),
                ..=15 => (0, size),
                _ => return None,
            };
            left = left.saturating_sub(1).checked_add(within)?;
            at = content.checked_add(length)?;
        }
        (at == self.0.len()).then_some(left)
    }

    /// Where the next value starts.
    fn after(self, mut at: usize) -> Option<usize> {
        let mut left = 1_usize;
        while left > 0 {
            left -= 1;
            let (kind, size, content) = self.head(at)?;
            at = content;
            match kind {
                POINTER | BOOL => {}
                MAP => left = left.checked_add(size.checked_mul(2)?)?,
                LIST => left = left.checked_add(size)?,
                _ => at = at.checked_add(size)?,
            }
        }
        Some(at)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    /// A database of one node. The upper half of IPv4 belongs to the record at the start, and the lower half to nobody.
    fn file(halves: [u8; 6], data: &[u8], about: &[u8]) -> Vec<u8> {
        let numbers = b"\x4anode_count\xa1\x01\x4brecord_size\xa1\x18\x4aip_version\xa1\x04";
        let kind = b"\x4ddatabase_type\x4asing-geoip";
        [
            &halves[..],
            &[0; GAP],
            data,
            MARKER,
            b"\xe4",
            numbers,
            kind,
            about,
        ]
        .concat()
    }

    fn open(file: &[u8]) -> Result<Reader, Error> {
        Reader::open(Arc::new(file.to_vec()))
    }

    const HALVES: [u8; 6] = [0, 0, 1, 0, 0, 17];
    /// `cn`, and a list with a place of it in it.
    const DATA: &[u8] = b"\x42cn\x01\x04\x20\x00";

    #[test]
    fn a_whole_file_leads_nowhere_else() {
        let [low, high] = ["192.0.2.1", "1.0.0.1"].map(|ip| ip.parse().unwrap());
        let whole = open(&file(HALVES, DATA, b"")).unwrap();
        assert!(whole.is_of_countries() && !whole.is_of_networks());
        assert!(whole.is_in(low, "cn") && !whole.is_in(high, "cn"));
        for (halves, data, about) in [
            // Into the gap, behind the end, and to the left as well.
            ([0, 0, 1, 0, 0, 2], DATA, &b""[..]),
            ([0, 0, 1, 0, 0, 16], DATA, b""),
            ([0, 0, 1, 0, 0, 17 + DATA.len() as u8], DATA, b""),
            ([1, 0, 0, 0, 0, 17], DATA, b""),
            // A record that ends early, a list that does, one of a kind that there is not, and a way out of the file.
            (HALVES, b"\x42c", b""),
            (HALVES, b"\x42cn\x02\x04\x20\x00", b""),
            (HALVES, b"\x42cn\x00\x09", b""),
            (HALVES, b"\x42cn\x20\x05", b""),
            (HALVES, DATA, b"\x41"),
            (HALVES, DATA, b"\x41aa"),
        ] {
            let bad = open(&file(halves, data, about)).unwrap();
            assert!(!bad.is_of_countries(), "{halves:?} {data:?} {about:?}");
        }
        let mut in_gap = file(HALVES, DATA, b"");
        in_gap[6 + GAP - 1] = 1;
        assert!(!open(&in_gap).unwrap().is_of_countries());
    }

    /// A database of something else does not take the place of a good one.
    #[test]
    fn the_type_tells_what_a_file_is_about() {
        for (kind, countries, networks) in [
            (b"sing-geoip", true, false),
            (b"My-Country", true, false),
            (b"All-Cities", true, true),
            (b"A-City-One", true, false),
            (b"My-ASN-One", false, true),
            (b"ASNCountry", true, true),
            (b"Some-Other", true, true),
        ] {
            let mut file = file(HALVES, DATA, b"");
            let at = file.len() - kind.len();
            file[at..].copy_from_slice(kind);
            let file = open(&file).unwrap();
            let is_of = (file.is_of_countries(), file.is_of_networks());
            assert_eq!(is_of, (countries, networks), "{kind:?}");
        }
    }

    #[test]
    fn any_byte_may_be_wrong() {
        let good = file(HALVES, DATA, b"");
        let ips = ["192.0.2.1", "1.0.0.1", "2001:db8::1"].map(|ip| ip.parse().unwrap());
        for (at, value) in (0..good.len()).flat_map(|at| (0..=255).map(move |value| (at, value))) {
            let mut bad = good.clone();
            bad[at] = value;
            if let Ok(bad) = open(&bad) {
                let _ = bad.is_of_countries();
                let _ = ips.map(|ip| (bad.is_in(ip, "cn"), bad.is_from(ip, "1")));
            }
        }
    }

    #[test]
    fn a_number_is_compared_as_it_is_written() {
        let numbers = [0, 1, 10, 64_496, u32::MAX];
        let texts = [
            "",
            "0",
            "00",
            "+0",
            "-0",
            "1",
            "01",
            "+1",
            " 1",
            "1 ",
            "10",
            "64496",
            "064496",
            "4294967295",
            "4294967296",
        ];
        for (number, text) in numbers.iter().flat_map(|n| texts.map(|text| (*n, text))) {
            assert_eq!(
                is_number(text, number),
                number.to_string() == text,
                "{text}"
            );
        }
        for (lower, text) in [
            ("cn", "CN"),
            ("cn", "cn"),
            ("cn", "CNN"),
            ("cn", "C"),
            ("CN", "CN"),
            ("\u{e4}", "\u{c4}"),
        ] {
            assert_eq!(
                is_lower_of(lower, text),
                crate::rules::text::lower(text) == lower
            );
        }
    }

    /// Only a database of hundreds of megabytes makes use of the upper bits.
    #[test]
    fn a_node_keeps_all_bits_of_its_halves() {
        let halves = |record_size, node: &[u8]| {
            let database = Reader {
                file: Arc::new([]),
                records: Records::Sing,
                data: (0, 0),
                nodes: 1,
                record_size,
                only_v4: false,
                v4_start: 0,
            };
            // What follows is not to matter.
            let file = [node, &[0xff; GAP]].concat();
            (
                database.child(&file, 0, false),
                database.child(&file, 0, true),
            )
        };
        assert_eq!(halves(24, &[1, 2, 3, 4, 5, 6]), (0x01_0203, 0x04_0506));
        let node = [1, 2, 3, 0xab, 4, 5, 6];
        assert_eq!(halves(28, &node), (0xa01_0203, 0xb04_0506));
        let node = [1, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(halves(32, &node), (0x0102_0304, 0x0506_0708));
    }
}
