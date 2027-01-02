//! `GeoSite.dat` and `GeoIP.dat`: lists by name, in the wire format of Protocol Buffers.

use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

use regex_automata::meta::Regex;

use super::regexp;
use crate::addresses::AddressSet;
use crate::domains::{self, DomainSet};
use crate::rules::text;

/// What a rule on a list of domains asks. It may have to wait for its file, and as long no domain fits.
#[derive(Debug)]
pub struct SiteMatcher {
    list: OnceLock<Arc<SiteList>>,
    /// Whether the answer is turned round, once there is one.
    not: bool,
}

impl From<Arc<SiteList>> for SiteMatcher {
    fn from(list: Arc<SiteList>) -> Self {
        let (list, not) = (list.into(), false);
        Self { list, not }
    }
}

impl SiteMatcher {
    /// One whose file is not there yet.
    pub fn waiting(not: bool) -> Self {
        let list = OnceLock::new();
        Self { list, not }
    }

    /// Takes the list it waited for.
    pub fn put(&self, list: Arc<SiteList>) {
        // If another one came first, that is as good.
        let _ = self.list.set(list);
    }

    /// Tells whether a domain fits, given in lower case.
    pub fn contains(&self, domain: &str) -> bool {
        (self.list.get()).is_some_and(|list| list.contains(domain) != self.not)
    }
}

/// The domains of one list.
#[derive(Debug)]
pub struct SiteList {
    domains: DomainSet,
    keywords: Vec<String>,
    patterns: Vec<Regex>,
}

impl SiteList {
    /// Tells whether the list holds a domain, given in lower case.
    pub fn contains(&self, domain: &str) -> bool {
        self.domains.contains(domain)
            || self.keywords.iter().any(|keyword| domain.contains(keyword))
            || self.patterns.iter().any(|pattern| pattern.is_match(domain))
    }
}

/// Reads the domains of a list that have all of the attributes.
pub fn sites(file: &[u8], name: &str, attributes: &[&str]) -> Result<SiteList, String> {
    let mut set = domains::Builder::default();
    let (mut keywords, mut patterns) = (Vec::new(), Vec::new());
    let mut suffix = String::new();
    each_site(file, name, attributes, |kind, value| {
        match kind {
            0 => keywords.push(value.to_owned()),
            1 => patterns.push(regexp::compile(value)?),
            2 => {
                suffix.clear();
                suffix.push_str("+.");
                suffix.push_str(value);
                set.insert(&suffix)?;
            }
            3 => set.insert(value)?,
            _ => {}
        }
        Ok(())
    })?;
    Ok(SiteList {
        domains: set.build(),
        keywords,
        patterns,
    })
}

/// Whether `sites` can read all of a list. It goes through the list and keeps nothing of it.
pub fn has_sites(file: &[u8], name: &str) -> bool {
    let is_good = |kind, value: &str| match kind {
        1 => regexp::compile(value).map(drop),
        2 | 3 if is_plain(value) => Ok(()),
        2 => domains::split(&format!("+.{value}")).map(drop),
        3 => domains::split(value).map(drop),
        _ => Ok(()),
    };
    each_site(file, name, &[], is_good).is_ok()
}

/// Whether a domain is one of those that are no pattern and cannot be wrong, as nearly all are.
fn is_plain(domain: &str) -> bool {
    let mut last = b'.';
    for byte in domain.bytes() {
        let is_fine = byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.' && last != b'.';
        if !is_fine {
            return false;
        }
        last = byte;
    }
    last != b'.'
}

/// Goes through the domains of a list that have all of the attributes, each with its kind.
fn each_site(
    file: &[u8],
    name: &str,
    attributes: &[&str],
    mut each: impl FnMut(u64, &str) -> Result<(), String>,
) -> Result<(), String> {
    const FILE: &str = "GeoSite.dat";
    let failed = |why: &str| format!("failed to decode geodata file: {FILE}, base error: {why}");
    let broken = || failed(BROKEN);
    let list = find(file, name).map_err(|()| broken())?;
    let list = list.ok_or_else(|| failed(&format!("list {name} not found in {FILE}")))?;
    let mut keys = Vec::new();
    for field in Fields(list) {
        let (2, Field::Bytes(domain)) = field.ok_or_else(broken)? else {
            continue;
        };
        let (mut kind, mut value) = (0, "");
        keys.clear();
        for field in Fields(domain) {
            match field.ok_or_else(broken)? {
                (1, Field::Number(number)) => kind = number,
                (2, Field::Bytes(bytes)) => {
                    value = std::str::from_utf8(bytes).map_err(|_| broken())?;
                }
                (3, Field::Bytes(attribute)) => {
                    for field in Fields(attribute) {
                        if let (1, Field::Bytes(key)) = field.ok_or_else(broken)? {
                            keys.push(std::str::from_utf8(key).map_err(|_| broken())?);
                        }
                    }
                }
                _ => {}
            }
        }
        let has = |attribute: &&str| keys.iter().any(|key| text::equal_fold(key, attribute));
        if attributes.iter().all(has) {
            each(kind, value)?;
        }
    }
    Ok(())
}

/// Reads the networks of a list.
pub fn addresses(file: &[u8], name: &str) -> Result<AddressSet, String> {
    let mut set = AddressSet::default();
    each_network(file, name, |ip, bits| set.insert(ip, bits))?;
    Ok(set.finish())
}

/// Whether `addresses` can read all of a list. It goes through the list and keeps nothing of it.
pub fn has_addresses(file: &[u8], name: &str) -> bool {
    each_network(file, name, |_, _| {}).is_ok()
}

fn each_network(file: &[u8], name: &str, mut each: impl FnMut(IpAddr, u8)) -> Result<(), String> {
    const FILE: &str = "GeoIP.dat";
    let failed = |why: &str| format!("failed to decode geodata file: {FILE}, base error: {why}");
    let broken = || failed(BROKEN);
    let list = find(file, name).map_err(|()| broken())?;
    let list = list.ok_or_else(|| failed(&format!("country code {name} not found in {FILE}")))?;
    for field in Fields(list) {
        let (2, Field::Bytes(network)) = field.ok_or_else(broken)? else {
            continue;
        };
        let (mut ip, mut bits) = (None, 0);
        for field in Fields(network) {
            match field.ok_or_else(broken)? {
                (1, Field::Bytes(bytes)) => {
                    let v4 = <[u8; 4]>::try_from(bytes).map(IpAddr::from);
                    ip = v4
                        .or_else(|_| <[u8; 16]>::try_from(bytes).map(IpAddr::from))
                        .ok();
                }
                (2, Field::Number(number)) => bits = number,
                _ => {}
            }
        }
        let ip = ip.ok_or("error when loading GeoIP: invalid IP")?;
        let width = if ip.is_ipv4() { 32 } else { 128 };
        match u8::try_from(bits) {
            Ok(bits) if bits <= width => each(ip, bits),
            _ => return Err("error when loading GeoIP: not valid ipcidr range".to_owned()),
        }
    }
    Ok(())
}

/// Whether a file is whole and holds lists of domains. It goes through the bytes and keeps none.
pub fn are_sites(file: &[u8]) -> bool {
    are_lists(file, |domain| {
        let mut has_value = false;
        for field in Fields(domain) {
            match field? {
                (1, Field::Number(_)) => {}
                (2, Field::Bytes(value)) => {
                    has_value = !std::str::from_utf8(value).ok()?.is_empty();
                }
                (3, Field::Bytes(attribute)) => {
                    for field in Fields(attribute) {
                        if let (1, Field::Bytes(key)) = field? {
                            std::str::from_utf8(key).ok()?;
                        }
                    }
                }
                (1..=3, _) => return None,
                _ => {}
            }
        }
        has_value.then_some(())
    })
}

/// Whether a file is whole and holds lists of networks.
pub fn are_addresses(file: &[u8]) -> bool {
    are_lists(file, |network| {
        let (mut width, mut bits) = (None, 0);
        for field in Fields(network) {
            match field? {
                (1, Field::Bytes(ip)) => width = Some(ip.len() as u64 * 8),
                (2, Field::Number(number)) => bits = number,
                (1 | 2, _) => return None,
                _ => {}
            }
        }
        let width = width.filter(|width| matches!(width, 32 | 128))?;
        (bits <= width).then_some(())
    })
}

/// Goes through all lists of a file. Each needs a name, and `entry` looks at each of its entries.
fn are_lists(file: &[u8], entry: impl Fn(&[u8]) -> Option<()>) -> bool {
    let list = |list| {
        let mut is_named = false;
        for field in Fields(list) {
            match field? {
                (1, Field::Bytes(name)) => is_named = !std::str::from_utf8(name).ok()?.is_empty(),
                (2, Field::Bytes(content)) => entry(content)?,
                (1 | 2, _) => return None,
                _ => {}
            }
        }
        is_named.then_some(())
    };
    let mut is_empty = true;
    for field in Fields(file) {
        match field {
            Some((1, Field::Bytes(content))) if list(content).is_some() => is_empty = false,
            Some((2.., _)) => {}
            _ => return false,
        }
    }
    !is_empty
}

/// What the reference says of a message that breaks off or makes no sense.
const BROKEN: &str = "proto: cannot parse invalid wire-format data";

/// Finds the first list with this name, without reading the others. Fails if the file is broken before that.
fn find<'a>(file: &'a [u8], name: &str) -> Result<Option<&'a [u8]>, ()> {
    let mut fields = Fields(file);
    loop {
        let start = fields.0;
        let field = match fields.next() {
            None => return Ok(None),
            // The reference skips a list by its length alone, and finds the end of the file behind it.
            Some(None) if is_other_list(start, name) => return Ok(None),
            Some(field) => field.ok_or(())?,
        };
        let (1, Field::Bytes(list)) = field else {
            continue;
        };
        let this = Fields(list)
            .map_while(|field| field)
            .find_map(|field| match field {
                (1, Field::Bytes(name)) => Some(name),
                _ => None,
            });
        let this = std::str::from_utf8(this.unwrap_or_default());
        if this.is_ok_and(|this| text::equal_fold(this, name)) {
            return Ok(Some(list));
        }
    }
}

/// Whether a list that breaks off does so before its name begins, or is not the one that is looked for.
fn is_other_list(list: &[u8], name: &str) -> bool {
    let mut rest = Fields(list);
    let mut length = 0;
    // The list with its length, and in it the name with its own.
    for _ in 0..2 {
        match rest.0.split_first() {
            None => return true,
            Some((10, behind)) => rest.0 = behind,
            Some(_) => return false,
        }
        let ends = rest.0.iter().all(|byte| *byte >= 0x80);
        match rest.number() {
            Some(number) => length = number,
            None => return ends,
        }
    }
    let is_empty = rest.0.is_empty();
    match Fields::take(&mut rest, length) {
        Some(this) => !std::str::from_utf8(this).is_ok_and(|this| text::equal_fold(this, name)),
        None => is_empty,
    }
}

enum Field<'a> {
    Number(u64),
    Bytes(&'a [u8]),
}

/// The fields of a message with their numbers. Gives one `None` where the message is broken, and ends.
struct Fields<'a>(&'a [u8]);

impl<'a> Iterator for Fields<'a> {
    type Item = Option<(u64, Field<'a>)>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_empty() {
            return None;
        }
        let field = self.read();
        if field.is_none() {
            self.0 = &[];
        }
        Some(field)
    }
}

impl<'a> Fields<'a> {
    fn read(&mut self) -> Option<(u64, Field<'a>)> {
        let key = self.number()?;
        let field = match key & 7 {
            0 => Field::Number(self.number()?),
            1 => Field::Bytes(self.take(8)?),
            2 => {
                let length = self.number()?;
                Field::Bytes(self.take(length)?)
            }
            5 => Field::Bytes(self.take(4)?),
            _ => return None,
        };
        Some((key >> 3, field))
    }

    fn take(&mut self, length: u64) -> Option<&'a [u8]> {
        let (bytes, rest) = self.0.split_at_checked(usize::try_from(length).ok()?)?;
        self.0 = rest;
        Some(bytes)
    }

    fn number(&mut self) -> Option<u64> {
        let mut value = 0;
        for shift in (0..64).step_by(7) {
            let (&byte, rest) = self.0.split_first()?;
            self.0 = rest;
            value |= u64::from(byte & 0x7f) << shift;
            if byte < 0x80 {
                return Some(value);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(key: u8, content: &[u8]) -> Vec<u8> {
        let length = u8::try_from(content.len()).expect("short");
        [&[key << 3 | 2, length][..], content].concat()
    }

    /// What may take the place of a file has to be one of its kind, in all of its lists.
    #[test]
    fn a_whole_file_has_nothing_wrong_in_it() {
        assert!(are_sites(SITES) && are_addresses(ADDRESSES));
        assert!(!are_sites(ADDRESSES) && !are_addresses(SITES));
        assert!(!are_sites(b"") && !are_addresses(b""));
        let with = |entry: &[u8]| [field(1, b"CN"), field(2, entry)].concat();
        let behind = |file: &[u8], list: &[u8]| [file, &field(1, list)].concat();

        let domain = field(2, b"a.com");
        let attribute = |key: &[u8]| [&domain[..], &field(3, &field(1, key))].concat();
        let later = [&domain[..], &field(9, b"new")].concat();
        for good in [&domain[..], &attribute(b"x"), &later] {
            assert!(are_sites(&behind(SITES, &with(good))), "{good:?}");
        }
        for bad in [
            &b""[..],
            b"\x08\x03",
            &field(1, b"x"),
            &field(2, b""),
            &field(2, b"\xff"),
            b"\x10\x01",
            &[&domain[..], b"\x18\x01"].concat(),
            &attribute(b"\xff"),
            &[&domain[..], &field(3, b"\x0a\x05")].concat(),
        ] {
            assert!(!are_sites(&behind(SITES, &with(bad))), "{bad:?}");
        }

        let network = |ip: &[u8], bits: &[u8]| [&field(1, ip)[..], &[16], bits].concat();
        for good in [
            network(&[0; 4], &[32]),
            network(&[0; 16], &[0x80, 1]),
            field(1, &[0; 4]),
        ] {
            assert!(are_addresses(&behind(ADDRESSES, &with(&good))), "{good:?}");
        }
        for bad in [
            network(&[0; 4], &[33]),
            network(&[0; 16], &[0x81, 1]),
            network(&[0; 5], &[8]),
            network(b"", &[0]),
            vec![16, 1],
            vec![8, 1, 16, 1],
            [field(1, &[0; 4]), field(2, b"8")].concat(),
        ] {
            assert!(!are_addresses(&behind(ADDRESSES, &with(&bad))), "{bad:?}");
        }

        for list in [
            &b""[..],
            &field(1, b""),
            &field(1, b"\xff"),
            b"\x08\x01",
            b"\x0a",
        ] {
            assert!(!are_sites(&behind(SITES, list)), "{list:?}");
            assert!(!are_addresses(&behind(ADDRESSES, list)), "{list:?}");
        }
        // A field that is not known says nothing, and a list may be empty.
        assert!(are_sites(&[SITES, &field(9, b"new")].concat()));
        assert!(are_sites(&behind(SITES, &field(1, b"EMPTY"))));
        assert!(!are_sites(&[SITES, b"\x08\x01"].concat()));
    }

    /// The check that builds no list agrees with what builds it, whatever a list holds.
    #[test]
    fn a_list_is_good_if_it_can_be_read() {
        let (mut good, mut bad) = (0, 0);
        for value in [
            "a.example",
            "A-1.example",
            "a",
            "",
            ".",
            ".a",
            "a.",
            "a..b",
            " a",
            "a ",
            "a_b.example",
            "+.a",
            "+",
            "a.+.b",
            "*.a",
            "a*.b",
            "b\u{fc}cher.example",
            "(",
            "a{2,1}",
            "^a$",
            "1.2",
        ] {
            for kind in 0..=5 {
                let domain = [&[8, kind][..], &field(2, value.as_bytes())].concat();
                let list = [field(1, b"CN"), field(2, &domain)].concat();
                let file = field(1, &list);
                let can_be_read = sites(&file, "cn", &[]).is_ok();
                assert_eq!(has_sites(&file, "cn"), can_be_read, "{kind} {value}");
                *(if can_be_read { &mut good } else { &mut bad }) += 1;
            }
        }
        assert!(good > 20 && bad > 20, "{good} and {bad}");
        for end in 0..=ADDRESSES.len() {
            let file = &ADDRESSES[..end];
            assert_eq!(has_addresses(file, "cn"), addresses(file, "cn").is_ok());
        }
    }

    /// One list `cn` with a full domain and a network written by hand.
    const SITES: &[u8] = b"\x0a\x0f\x0a\x02CN\x12\x09\x08\x03\x12\x05a.com";
    const ADDRESSES: &[u8] = b"\x0a\x0e\x0a\x02CN\x12\x08\x0a\x04\xc0\x00\x02\x00\x10\x18";

    #[test]
    fn a_file_cut_short_is_an_error_and_no_more() {
        assert!(sites(SITES, "cn", &[]).is_ok_and(|list| list.contains("a.com")));
        for end in 0..SITES.len() {
            assert!(sites(&SITES[..end], "cn", &[]).is_err(), "{end}");
        }
        let ip = "192.0.2.1".parse().expect("an address");
        assert!(addresses(ADDRESSES, "cn").is_ok_and(|list| list.contains(ip)));
        for end in 0..ADDRESSES.len() {
            assert!(addresses(&ADDRESSES[..end], "cn").is_err(), "{end}");
        }
    }

    #[test]
    fn any_byte_may_be_wrong() {
        for (at, value) in (0..SITES.len()).flat_map(|at| (0..=255).map(move |value| (at, value))) {
            let mut file = SITES.to_vec();
            file[at] = value;
            let _ = sites(&file, "cn", &["ads"]);
            let mut file = ADDRESSES.to_vec();
            if let Some(byte) = file.get_mut(at) {
                *byte = value;
            }
            let _ = addresses(&file, "cn");
        }
    }
}
