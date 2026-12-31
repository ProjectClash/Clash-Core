//! `GeoSite.dat` and `GeoIP.dat`: lists by name, in the wire format of Protocol Buffers.

use std::net::IpAddr;

use regex_automata::meta::Regex;

use super::regexp;
use crate::addresses::AddressSet;
use crate::domains::{self, DomainSet};
use crate::rules::text;

/// The domains of one list.
#[derive(Debug)]
pub struct SiteMatcher {
    domains: DomainSet,
    keywords: Vec<String>,
    patterns: Vec<Regex>,
    /// How many entries it has.
    pub count: usize,
}

impl SiteMatcher {
    /// Tells whether the list holds a domain, given in lower case.
    pub fn contains(&self, domain: &str) -> bool {
        self.domains.contains(domain)
            || self.keywords.iter().any(|keyword| domain.contains(keyword))
            || self.patterns.iter().any(|pattern| pattern.is_match(domain))
    }
}

/// Reads the domains of a list that have all of the attributes.
pub fn sites(file: &[u8], name: &str, attributes: &[&str]) -> Result<SiteMatcher, String> {
    const FILE: &str = "GeoSite.dat";
    let failed = |why: &str| format!("failed to decode geodata file: {FILE}, base error: {why}");
    let broken = || failed(BROKEN);
    let list = find(file, name).map_err(|()| broken())?;
    let list = list.ok_or_else(|| failed(&format!("list {name} not found in {FILE}")))?;
    let mut set = domains::Builder::default();
    let (mut keywords, mut patterns, mut count) = (Vec::new(), Vec::new(), 0);
    for field in Fields(list) {
        let (2, Field::Bytes(domain)) = field.ok_or_else(broken)? else {
            continue;
        };
        let (mut kind, mut value, mut keys) = (0, "", Vec::new());
        for field in Fields(domain) {
            match field.ok_or_else(broken)? {
                (1, Field::Number(number)) => kind = number,
                (2, Field::Bytes(bytes)) => {
                    value = std::str::from_utf8(bytes).map_err(|_| broken())?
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
        if !attributes.iter().all(has) {
            continue;
        }
        count += 1;
        match kind {
            0 => keywords.push(value.to_owned()),
            1 => patterns.push(regexp::compile(value)?),
            2 => set.insert(&format!("+.{value}"))?,
            3 => set.insert(value)?,
            _ => {}
        }
    }
    Ok(SiteMatcher {
        domains: set.build(),
        keywords,
        patterns,
        count,
    })
}

/// Reads the networks of a list.
pub fn addresses(file: &[u8], name: &str) -> Result<AddressSet, String> {
    const FILE: &str = "GeoIP.dat";
    let failed = |why: &str| format!("failed to decode geodata file: {FILE}, base error: {why}");
    let broken = || failed(BROKEN);
    let list = find(file, name).map_err(|()| broken())?;
    let list = list.ok_or_else(|| failed(&format!("country code {name} not found in {FILE}")))?;
    let mut set = AddressSet::default();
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
            Ok(bits) if bits <= width => set.insert(ip, bits),
            _ => return Err("error when loading GeoIP: not valid ipcidr range".to_owned()),
        }
    }
    Ok(set.finish())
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
