//! Which names an issuer may sign for. What looks at chains refuses everything if there is a limit for a directory, or for a
//! mailbox or a link that the server has. This reads the limits of the issuer that a profile names as Go does.

use std::net::IpAddr;

use super::issuer::{ADDRESS, HOST, LINK, MAILBOX, SEQUENCE, expect, maybe, names, take};
use crate::url::Url;

/// The parts of an issuer's limits: what it may sign for, and what it may not.
const ALLOWED: u8 = 0xa0;
const REFUSED: u8 = 0xa1;

/// The limits of an issuer.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Limits {
    hosts: Lists,
    addresses: Lists,
    mailboxes: Lists,
    links: Lists,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Lists {
    allowed: Vec<Limit>,
    refused: Vec<Limit>,
}

#[derive(Debug, PartialEq, Eq)]
enum Limit {
    /// A domain and those below it, or only those below it if there is a dot in front.
    Domain(String),
    Mailbox(Mailbox),
    /// An address, and its mask behind it.
    Net(Vec<u8>),
}

#[derive(Debug, PartialEq, Eq)]
struct Mailbox {
    /// Without quotes and backslashes.
    local: Vec<u8>,
    domain: String,
}

impl Limits {
    /// Reads what is in the extension. Gives none for what Go does not read either.
    pub fn read(mut extension: &[u8]) -> Option<Self> {
        let mut limits = Self::default();
        let mut is_empty = true;
        for part in [ALLOWED, REFUSED] {
            let mut all = maybe(&mut extension, part).unwrap_or_default();
            is_empty &= all.is_empty();
            while !all.is_empty() {
                let (kind, held) = take(&mut expect(&mut all, SEQUENCE)?)?;
                let domain = || text(held).filter(|text| is_limit(text));
                let (lists, limit) = match kind {
                    HOST => (&mut limits.hosts, Limit::Domain(domain()?.to_owned())),
                    MAILBOX if held.contains(&b'@') => {
                        let limit = Mailbox::read(text(held)?)?;
                        (&mut limits.mailboxes, Limit::Mailbox(limit))
                    }
                    MAILBOX => (&mut limits.mailboxes, Limit::Domain(domain()?.to_owned())),
                    LINK => {
                        let domain = domain().filter(|text| text.parse::<IpAddr>().is_err())?;
                        (&mut limits.links, Limit::Domain(domain.to_owned()))
                    }
                    ADDRESS => {
                        let net = is_net(held).then(|| held.to_owned())?;
                        (&mut limits.addresses, Limit::Net(net))
                    }
                    // Nobody looks at it.
                    _ => continue,
                };
                match part {
                    ALLOWED => lists.allowed.push(limit),
                    _ => lists.refused.push(limit),
                }
            }
        }
        // Each part is there once at most, in this order, and nothing else is.
        (extension.is_empty() && !is_empty).then_some(limits)
    }

    /// Whether a certificate may be for all that it is for. A name that cannot be compared is not allowed, whatever the
    /// limits are.
    pub fn allow(&self, certificate: &[u8]) -> bool {
        let Some(names) = names(certificate) else {
            return false;
        };
        names.iter().all(|(kind, held)| match (*kind, text(held)) {
            (ADDRESS, _) => {
                is_address(held)
                    && self
                        .addresses
                        .allow(|limit| limit.has_address(held), |_| false)
            }
            (HOST, Some(name)) => is_name(name) && self.hosts.allow_in(name, |_| false),
            (MAILBOX, Some(name)) => Mailbox::read(name).is_some_and(|name| {
                let is_it = |limit: &Mailbox| {
                    limit.local == name.local && limit.domain.eq_ignore_ascii_case(&name.domain)
                };
                self.mailboxes.allow_in(&name.domain, is_it)
            }),
            (LINK, Some(link)) => {
                host(link).is_some_and(|host| self.links.allow_in(&host, |_| false))
            }
            (HOST | MAILBOX | LINK, None) => false,
            _ => true,
        })
    }
}

impl Lists {
    /// Whether a name is allowed: one of what is allowed fits it, if there is any, and none of what is refused fits it
    /// or is meant by it.
    fn allow(&self, fits: impl Fn(&Limit) -> bool, is_meant: impl Fn(&Limit) -> bool) -> bool {
        (self.allowed.is_empty() || self.allowed.iter().any(&fits))
            && !(self.refused.iter()).any(|limit| fits(limit) || is_meant(limit))
    }

    /// The same for a name in a domain. `is_it` compares it with a whole mailbox.
    fn allow_in(&self, domain: &str, is_it: impl Fn(&Mailbox) -> bool) -> bool {
        let fits = |limit: &Limit| match limit {
            Limit::Domain(limit) => is_in(limit, domain),
            Limit::Mailbox(limit) => is_it(limit),
            Limit::Net(_) => false,
        };
        // A star stands for one that is refused, too.
        let is_meant = |limit: &Limit| match limit {
            Limit::Domain(limit) if domain.starts_with('*') => {
                (domain.find('.').zip(limit.find('.')))
                    .is_some_and(|(name, of)| domain[name..].eq_ignore_ascii_case(&limit[of..]))
            }
            _ => false,
        };
        self.allow(fits, is_meant)
    }
}

impl Limit {
    fn has_address(&self, address: &[u8]) -> bool {
        let Self::Net(net) = self else {
            return false;
        };
        let (start, mask) = net.split_at(net.len() / 2);
        let mut all = start.iter().zip(address).zip(mask);
        start.len() == address.len() && all.all(|((one, other), mask)| (one ^ other) & mask == 0)
    }
}

impl Mailbox {
    /// Reads one as Go does: in front of the `@` is something in quotes, or letters and some signs with single dots in
    /// between. What is behind a backslash stands for itself.
    fn read(text: &str) -> Option<Self> {
        let mut bytes = text.bytes();
        let mut local = Vec::new();
        if text.starts_with('"') {
            bytes.next();
            loop {
                match bytes.next()? {
                    b'"' => break,
                    b'\\' => local.push(bytes.next().filter(|one| !b"\0\n\r".contains(one))?),
                    b'\0' | b'\t' | b'\n' | b'\r' => return None,
                    one => local.push(one),
                }
            }
            bytes.next().filter(|one| *one == b'@')?;
        } else {
            loop {
                match bytes.next()? {
                    b'@' => break,
                    b'\\' => local.push(bytes.next()?),
                    one if one.is_ascii_alphanumeric() => local.push(one),
                    one if b"!#$%&'*+-/=?^_`{|}~.".contains(&one) => local.push(one),
                    _ => return None,
                }
            }
            if local.split(|one| *one == b'.').any(<[u8]>::is_empty) {
                return None;
            }
        }
        let domain = &text[text.len() - bytes.len()..];
        (is_name(domain) && !domain.contains('@')).then(|| Self {
            local,
            domain: domain.to_owned(),
        })
    }
}

/// Whether a domain is this one or below it, or only below it if there is a dot in front.
fn is_in(limit: &str, domain: &str) -> bool {
    let (limit, domain) = (limit.as_bytes(), domain.as_bytes());
    let Some(before) = domain.len().checked_sub(limit.len()) else {
        return false;
    };
    let is_whole_part = before == 0 || domain[before - 1] == b'.' || limit.first() == Some(&b'.');
    limit.is_empty() || is_whole_part && domain[before..].eq_ignore_ascii_case(limit)
}

/// The text of a name, which has to be ASCII.
fn text(held: &[u8]) -> Option<&str> {
    str::from_utf8(held).ok().filter(|text| text.is_ascii())
}

/// What Go takes for the name of a host. None at all is one, too.
fn is_name(text: &str) -> bool {
    let is_good = |part: &str| !part.is_empty() && part.bytes().all(|one| one.is_ascii_graphic());
    text.is_empty() || text.split('.').all(is_good)
}

fn is_limit(text: &str) -> bool {
    text != "." && is_name(text.strip_prefix('.').unwrap_or(text))
}

/// An address of IPv4 is not written as one of IPv6.
fn is_address(held: &[u8]) -> bool {
    match held.len() {
        4 => true,
        16 => !held.starts_with(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]),
        _ => false,
    }
}

/// An address and its mask, which has no gaps.
fn is_net(held: &[u8]) -> bool {
    let (address, mask) = held.split_at(held.len() / 2);
    let bits = mask
        .iter()
        .fold(0, |all: u128, byte| all << 8 | u128::from(*byte));
    let all = bits.count_ones() + bits.trailing_zeros().min(8 * mask.len() as u32);
    held.len().is_multiple_of(2) && is_address(address) && all == 8 * mask.len() as u32
}

/// The host of a link, which has to have one that is no address. Go takes one that has nothing but a port.
fn host(link: &str) -> Option<String> {
    let host = Url::parse(link).ok()?.host;
    let name = match host.split_once(':') {
        Some((name, port)) => {
            let is_parted = !port.contains(':') && !host.contains(['[', ']']);
            is_parted.then_some(name)?
        }
        _ => &host,
    };
    let is_address = name.starts_with('[') && name.ends_with(']') || name.parse::<IpAddr>().is_ok();
    (!host.is_empty() && is_name(&host) && is_name(name) && !is_address).then(|| name.to_owned())
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, CustomExtension, KeyPair};

    use super::{ADDRESS, ALLOWED, HOST, LINK, Limits, MAILBOX, REFUSED, SEQUENCE};

    fn tagged(tag: u8, held: &[u8]) -> Vec<u8> {
        [&[tag, 0x81, held.len() as u8], held].concat()
    }

    /// A certificate for these names.
    fn made(names: &[(u8, &str)]) -> Vec<u8> {
        made_with(names, false)
    }

    /// With names that have to be understood, or not.
    fn made_with(names: &[(u8, &str)], is_critical: bool) -> Vec<u8> {
        let names: Vec<u8> = (names.iter())
            .flat_map(|(kind, name)| tagged(*kind, name.as_bytes()))
            .collect();
        made_of(&names, is_critical)
    }

    fn made_of(names: &[u8], is_critical: bool) -> Vec<u8> {
        let names = tagged(SEQUENCE, names);
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        let mut names = CustomExtension::from_oid_content(&[2, 5, 29, 17], names);
        names.set_criticality(is_critical);
        params.custom_extensions = vec![names];
        let made = params.self_signed(&KeyPair::generate().unwrap());
        made.unwrap().der().to_vec()
    }

    fn limits(part: u8, all: &[(u8, &str)]) -> Vec<u8> {
        let all: Vec<u8> = (all.iter())
            .flat_map(|(kind, limit)| tagged(SEQUENCE, &tagged(*kind, limit.as_bytes())))
            .collect();
        tagged(part, &all)
    }

    /// As Go 1.27 says, with which the same was asked of 250,000 chains that were made by chance.
    #[test]
    fn a_name_is_in_a_limit_or_not() {
        for (kind, limit, name, is_in) in [
            (HOST, "a.test", "a.test", true),
            (HOST, "a.test", "b.A.test", true),
            (HOST, "a.test", "ba.test", false),
            (HOST, ".a.test", "a.test", false),
            (HOST, "*.a.test", "b.a.test", false),
            (MAILBOX, "a.test", "me@a.test", true),
            (MAILBOX, "a.test", "me@A.Test", true),
            (MAILBOX, "a.test", "me@b.a.test", true),
            (MAILBOX, "a.test", "me@ba.test", false),
            (MAILBOX, "a.test", "me@test", false),
            (MAILBOX, ".a.test", "me@a.test", false),
            (MAILBOX, ".a.test", "me@b.a.test", true),
            (MAILBOX, "", "me@a.test", true),
            (MAILBOX, "me@a.test", "me@A.test", true),
            (MAILBOX, "me@a.test", "Me@a.test", false),
            (MAILBOX, "me@a.test", "me@b.a.test", false),
            (MAILBOX, "\"me\"@a.test", "m\\e@a.test", true),
            (LINK, "a.test", "https://a.test/b", true),
            (LINK, "a.test", "https://b.A.test:80", true),
            (LINK, "a.test", "https://user@c.test/a.test", false),
            (LINK, ".a.test", "https://a.test", false),
        ] {
            let certificate = made(&[(kind, name)]);
            for (part, expected) in [(ALLOWED, is_in), (REFUSED, !is_in)] {
                let read = Limits::read(&limits(part, &[(kind, limit)])).unwrap();
                let case = format!("{part:x} {limit} {name}");
                assert_eq!(read.allow(&certificate), expected, "{case}");
            }
            // One that is for something else says nothing about it.
            for other in [HOST, MAILBOX, LINK]
                .into_iter()
                .filter(|other| *other != kind)
            {
                let read = Limits::read(&limits(ALLOWED, &[(other, "x.test")])).unwrap();
                assert!(read.allow(&certificate), "{limit} {name}");
            }
        }
    }

    #[test]
    fn one_of_what_is_allowed_is_enough_and_one_that_is_refused_too() {
        let allowed = limits(ALLOWED, &[(MAILBOX, "a.test"), (MAILBOX, "b.test")]);
        let refused = limits(REFUSED, &[(MAILBOX, "x.b.test"), (MAILBOX, "no@a.test")]);
        let read = Limits::read(&[allowed, refused].concat()).unwrap();
        // A link has no mailbox, so that an `@` in its limit says nothing else.
        let links = Limits::read(&limits(REFUSED, &[(LINK, "me@b.a.test")])).unwrap();
        assert!(!links.allow(&made(&[(LINK, "https://*.a.test")])));
        for (names, is_allowed) in [
            (&["me@a.test"][..], true),
            (&["me@b.test", "me@a.test"], true),
            (&["me@a.test", "me@c.test"], false),
            (&["me@x.b.test"], false),
            (&["no@a.test"], false),
            // It stands for one that is refused.
            (&["me@*.b.test"], false),
            (&["me@*.B.test"], false),
            (&["me@*.a.test"], true),
            (&[], true),
        ] {
            let all: Vec<_> = names.iter().map(|name| (MAILBOX, *name)).collect();
            assert_eq!(read.allow(&made(&all)), is_allowed, "{names:?}");
        }
    }

    /// If it cannot be compared nobody knows whether it is allowed, whatever the limits are for.
    #[test]
    fn what_cannot_be_compared_is_refused() {
        let read = Limits::read(&limits(REFUSED, &[(HOST, "x.test")])).unwrap();
        for (kind, name, is_good) in [
            (MAILBOX, "me@a.test", true),
            (MAILBOX, "a.b+c@a.test", true),
            (MAILBOX, "a.test", false),
            (MAILBOX, "@a.test", false),
            (MAILBOX, "a..b@a.test", false),
            (MAILBOX, "me@a.test.", false),
            (MAILBOX, "me@a@b.test", false),
            (MAILBOX, "me you@a.test", false),
            (MAILBOX, "\"me \\\" you\"@a.test", true),
            (MAILBOX, "\"me@a.test", false),
            (MAILBOX, "\"me\"you@a.test", false),
            (MAILBOX, "\"me\tyou\"@a.test", false),
            (MAILBOX, "m\\ e@a.test", true),
            (MAILBOX, "me\\", false),
            (MAILBOX, "me", false),
            (HOST, "b.test", true),
            (HOST, ".b.test", false),
            (HOST, "b..test", false),
            (HOST, "b.test.", false),
            (HOST, "\u{e9}.test", false),
            (ADDRESS, "abcd", true),
            (ADDRESS, "abcde", false),
            (LINK, "https://a.test]", true),
            (LINK, "https://a.test]:80", false),
            (LINK, "\u{e9}://a.test", false),
            (LINK, "spiffe://a.test/b", true),
            (LINK, "https://:80", true),
            (LINK, "https://a.test:", true),
            (LINK, "urn:a", false),
            (LINK, "a.test", false),
            (LINK, "https://192.0.2.1", false),
            (LINK, "https://[2001:db8::1]:80", false),
            (LINK, "https://a.test.", false),
        ] {
            assert_eq!(read.allow(&made(&[(kind, name)])), is_good, "{name}");
        }
        assert!(!read.allow(b"none"));
        for name in ["c.test", "c..test"] {
            let is_good = read.allow(&made_with(&[(HOST, name)], true));
            assert_eq!(is_good, name == "c.test");
        }
    }

    #[test]
    fn limits_that_go_does_not_read_are_none() {
        for (kind, limit, is_good) in [
            (MAILBOX, "a.test", true),
            (MAILBOX, "me@", true),
            (MAILBOX, "@a.test", false),
            (MAILBOX, "a..test", false),
            (MAILBOX, "a.test.", false),
            (MAILBOX, ".", false),
            (MAILBOX, "..a", false),
            (MAILBOX, "\u{e9}.test", false),
            (MAILBOX, "\"me\"@a.test", true),
            (HOST, ".a.test", true),
            (HOST, "a..test", false),
            (LINK, "a.test", true),
            (LINK, "192.0.2.1", false),
            (LINK, "https://a.test", true),
            (LINK, "a test", false),
        ] {
            for part in [ALLOWED, REFUSED] {
                let read = Limits::read(&limits(part, &[(kind, limit)]));
                assert_eq!(read.is_some(), is_good, "{limit}");
            }
        }
        let whole = limits(ALLOWED, &[(MAILBOX, "a.test")]);
        for end in 1..whole.len() {
            assert_eq!(Limits::read(&whole[..end]), None, "{end}");
        }
    }

    /// What is allowed comes first, then what is refused, and nothing else.
    #[test]
    fn limits_are_in_their_places() {
        const DIRECTORY: u8 = 0xa4;
        let of = |part| limits(part, &[(HOST, "a.test"), (MAILBOX, "a.test")]);
        let (allowed, refused) = (of(ALLOWED), of(REFUSED));
        let other = limits(0xa2, &[(DIRECTORY, "")]);
        let empty = limits(ALLOWED, &[]);
        for (parts, is_good) in [
            (&[&allowed, &refused][..], true),
            (&[&allowed], true),
            (&[&refused], true),
            (&[&empty, &refused], true),
            (&[&refused, &allowed], false),
            (&[&allowed, &allowed], false),
            (&[&refused, &refused], false),
            (&[&allowed, &refused, &other], false),
            (&[&other], false),
            (&[&empty], false),
            (&[], false),
        ] {
            let extension = parts.iter().copied().flatten().copied().collect::<Vec<_>>();
            assert_eq!(Limits::read(&extension).is_some(), is_good, "{parts:x?}");
        }
    }

    #[test]
    fn a_mask_has_no_gaps() {
        let mapped = [&[0; 10][..], &[0xff; 2], &[192, 0, 2, 0], &[0xff; 16]].concat();
        for (held, is_good) in [
            (&[192, 0, 2, 0, 0xff, 0xff, 0xff, 0][..], true),
            (&[192, 0, 2, 0, 0xff, 0xff, 0xff, 0xff], true),
            (&[0; 8], true),
            (&[192, 0, 2, 0, 0xff, 0, 0xff, 0], false),
            (&[192, 0, 2, 0, 0, 0, 0, 1], false),
            (&[192, 0, 2, 0, 0xff, 0xff, 0xff, 0xfd], false),
            (&[0; 32], true),
            (&[0xff; 32], true),
            (&mapped, false),
            (&[192, 0, 2, 0], false),
            (&[0; 9], false),
            (&[], false),
        ] {
            let extension = tagged(ALLOWED, &tagged(SEQUENCE, &tagged(ADDRESS, held)));
            assert_eq!(Limits::read(&extension).is_some(), is_good, "{held:?}");
        }
    }

    #[test]
    fn an_address_is_in_a_net_or_not() {
        let limit = |net: &[u8]| tagged(SEQUENCE, &tagged(ADDRESS, net));
        let four = limit(&[192, 0, 2, 5, 0xff, 0xff, 0xff, 0xfe]);
        let six = limit(&[&[0x20, 1, 0xd, 0xb8][..], &[0; 12], &[0xff; 4], &[0; 12]].concat());
        let any = limit(&[0; 8]);
        let [is_4, is_5, is_6] = [4, 5, 6].map(|last| vec![192, 0, 2, last]);
        let is_six = [&[0x20, 1, 0xd, 0xb8][..], &[7; 12]].concat();
        let other = [&[0x20, 1, 0xd, 0xb9][..], &[7; 12]].concat();
        for (limits, address, is_in) in [
            (&four, &is_4, true),
            (&four, &is_5, true),
            (&four, &is_6, false),
            (&four, &is_six, false),
            (&six, &is_six, true),
            (&six, &other, false),
            (&six, &is_4, false),
            (&any, &is_4, true),
            (&any, &is_six, false),
        ] {
            let certificate = made_of(&tagged(ADDRESS, address), false);
            for (part, expected) in [(ALLOWED, is_in), (REFUSED, !is_in)] {
                let read = Limits::read(&tagged(part, limits)).unwrap();
                assert_eq!(read.allow(&certificate), expected, "{limits:?} {address:?}");
            }
        }
    }
}
