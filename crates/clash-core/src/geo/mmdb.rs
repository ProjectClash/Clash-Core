//! Databases in the format of MaxMind: a tree over the bits of an address whose ends point to records.

use std::net::IpAddr;

use super::Data;
use crate::Error;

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

pub struct Database {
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

impl std::fmt::Debug for Database {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Database")
            .field("records", &self.records)
            .field("nodes", &self.nodes)
            .finish_non_exhaustive()
    }
}

impl Database {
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
                database.v4_start = database.child(database.v4_start, false);
            }
        }
        Ok(database)
    }

    fn child(&self, node: usize, right: bool) -> usize {
        let size = self.record_size / 4;
        let node = &(*self.file).as_ref()[node * size..][..size];
        let number = |bytes: &[u8]| {
            bytes
                .iter()
                .fold(0, |all, &byte| all << 8 | usize::from(byte))
        };
        match (self.record_size, right) {
            (28, false) => number(&node[..3]) | usize::from(node[3] >> 4) << 24,
            (28, true) => number(&node[4..]) | usize::from(node[3] & 15) << 24,
            (_, false) => number(&node[..size / 2]),
            (_, true) => number(&node[size / 2..]),
        }
    }

    /// Finds the record of an address.
    fn find(&self, ip: IpAddr) -> Option<(Section<'_>, usize)> {
        let (mut bits, width, mut node) = match ip.to_canonical() {
            IpAddr::V4(ip) => (u128::from(ip.to_bits()) << 96, 32, self.v4_start),
            IpAddr::V6(_) if self.only_v4 => return None,
            IpAddr::V6(ip) => (ip.to_bits(), 128, 0),
        };
        for _ in 0..width {
            if node >= self.nodes {
                break;
            }
            node = self.child(node, bits >> 127 == 1);
            bits <<= 1;
        }
        let section = Section(&(*self.file).as_ref()[self.data.0..self.data.1]);
        let at = node.checked_sub(self.nodes)?.checked_sub(GAP)?;
        Some((section, at))
    }

    /// The countries that an address belongs to, as rules write them.
    pub fn countries(&self, ip: IpAddr) -> Vec<String> {
        let Some((data, at)) = self.find(ip) else {
            return Vec::new();
        };
        let text = |at| data.text(at).map(str::to_owned);
        match self.records {
            Records::Sing => text(at).into_iter().collect(),
            Records::Meta => match text(at) {
                Some(code) => vec![code],
                None => data.items(at).filter_map(text).collect(),
            },
            _ => (data.field(at, "country"))
                .and_then(|at| data.field(at, "iso_code"))
                .and_then(|at| data.text(at))
                .filter(|code| !code.is_empty())
                .map(crate::rules::text::lower)
                .into_iter()
                .collect(),
        }
    }

    /// The number of the network that an address belongs to, or 0, and who runs it, with a space between them.
    pub fn network(&self, ip: IpAddr) -> String {
        let record = self.find(ip);
        let field = |key| {
            let (data, at) = record.as_ref()?;
            Some((data, data.field(*at, key)?))
        };
        let text = |key| {
            field(key)
                .and_then(|(data, at)| data.text(at))
                .unwrap_or_default()
        };
        match self.records {
            Records::Asn => {
                let number = field("autonomous_system_number")
                    .and_then(|(data, at)| data.number(at))
                    .and_then(|number| u32::try_from(number).ok());
                let owner = text("autonomous_system_organization");
                format!("{} {owner}", number.unwrap_or(0))
            }
            Records::IpInfoAsn => {
                format!("{} {}", text("asn").get(2..).unwrap_or(""), text("name"))
            }
            _ => " ".to_owned(),
        }
    }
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

    /// Only a database of hundreds of megabytes makes use of the upper bits.
    #[test]
    fn a_node_keeps_all_bits_of_its_halves() {
        let halves = |record_size, node: &[u8]| {
            let database = Database {
                file: Arc::new(node.to_vec()),
                records: Records::Sing,
                data: (0, 0),
                nodes: 1,
                record_size,
                only_v4: false,
                v4_start: 0,
            };
            (database.child(0, false), database.child(0, true))
        };
        assert_eq!(halves(24, &[1, 2, 3, 4, 5, 6]), (0x01_0203, 0x04_0506));
        let node = [1, 2, 3, 0xab, 4, 5, 6];
        assert_eq!(halves(28, &node), (0xa01_0203, 0xb04_0506));
        let node = [1, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(halves(32, &node), (0x0102_0304, 0x0506_0708));
    }
}
