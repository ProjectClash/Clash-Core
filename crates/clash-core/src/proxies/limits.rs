//! Which mailboxes and links an issuer may sign for. What looks at chains knows limits for hosts and addresses only, and
//! refuses everything if there is one for a directory, or for a mailbox or a link that the server has. This reads those of
//! the issuer that a profile names as Go does, and leaves the rest of them to it.

use std::net::IpAddr;

use super::issuer::{ADDRESS, HOST, LINK, MAILBOX, SEQUENCE, expect, names, take};
use crate::url::Url;

/// The parts of an issuer's limits: what it may sign for, and what it may not.
const ALLOWED: u8 = 0xa0;
const REFUSED: u8 = 0xa1;

/// The limits of an issuer.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Limits {
    /// Those for hosts and addresses, written as they were.
    pub others: Vec<u8>,
    mailboxes: Limit,
    links: Limit,
}

/// Domains, those below them if there is a dot in front, or whole mailboxes.
#[derive(Debug, Default, PartialEq, Eq)]
struct Limit {
    allowed: Vec<String>,
    refused: Vec<String>,
}

impl Limits {
    /// Reads what is in the extension. Gives none for what Go does not read either.
    pub fn read(mut extension: &[u8]) -> Option<Self> {
        let mut limits = Self::default();
        while !extension.is_empty() {
            let (part, mut all) = take(&mut extension)?;
            let mut kept = Vec::new();
            while !all.is_empty() {
                let (kind, held) = take(&mut expect(&mut all, SEQUENCE)?)?;
                let limit = match kind {
                    MAILBOX => &mut limits.mailboxes,
                    LINK => &mut limits.links,
                    HOST | ADDRESS => {
                        kept.extend(tagged(SEQUENCE, &tagged(kind, held)));
                        continue;
                    }
                    // Nobody looks at it.
                    _ => continue,
                };
                let text = str::from_utf8(held).ok().filter(|text| text.is_ascii())?;
                let is_good = match kind {
                    MAILBOX if text.contains('@') => mailbox(text).is_some(),
                    LINK if text.parse::<IpAddr>().is_ok() => false,
                    _ => text != "." && is_name(text.strip_prefix('.').unwrap_or(text)),
                };
                let list = match part {
                    ALLOWED => &mut limit.allowed,
                    REFUSED => &mut limit.refused,
                    _ => return None,
                };
                list.push(is_good.then(|| text.to_owned())?);
            }
            if !kept.is_empty() {
                limits.others.extend(tagged(part, &kept));
            }
        }
        Some(limits)
    }

    /// Whether a certificate may be for the mailboxes and links that it is for. One of these that cannot be compared is
    /// not allowed, whatever the limits are.
    pub fn allow(&self, certificate: &[u8]) -> bool {
        let Some(names) = names(certificate) else {
            return false;
        };
        names.iter().all(|(kind, held)| {
            let text = str::from_utf8(held).unwrap_or_default();
            match *kind {
                MAILBOX => mailbox(text).is_some_and(|(local, domain)| {
                    self.mailboxes.allows(domain, |limit| {
                        mailbox(limit).is_some_and(|whole| {
                            whole.0 == local && whole.1.eq_ignore_ascii_case(domain)
                        })
                    })
                }),
                LINK => host(text).is_some_and(|host| self.links.allows(&host, |_| false)),
                _ => true,
            }
        })
    }
}

impl Limit {
    fn allows(&self, domain: &str, is_whole: impl Fn(&str) -> bool) -> bool {
        let fits = |limit: &String| is_whole(limit) || !limit.contains('@') && is_in(limit, domain);
        // A name with a star is refused as well if it stands for one that is.
        let stands_for = |limit: &String| {
            let parent = domain.starts_with('*').then(|| domain.find('.')).flatten();
            let of_limit = limit.find('.').filter(|_| !limit.contains('@'));
            (parent.zip(of_limit))
                .is_some_and(|(name, of)| domain[name..].eq_ignore_ascii_case(&limit[of..]))
        };
        (self.allowed.is_empty() || self.allowed.iter().any(fits))
            && !(self.refused.iter()).any(|limit| fits(limit) || stands_for(limit))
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

/// What Go takes for the name of a host. None at all is one, too.
fn is_name(text: &str) -> bool {
    let is_good = |part: &str| !part.is_empty() && part.bytes().all(|one| one.is_ascii_graphic());
    text.is_empty() || text.split('.').all(is_good)
}

/// Parts a mailbox. One in quotes, or with a backslash, is none here.
fn mailbox(text: &str) -> Option<(&str, &str)> {
    let (local, domain) = text.split_once('@')?;
    let is_good = |part: &str| {
        let is_good =
            |one: u8| one.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&one);
        !part.is_empty() && part.bytes().all(is_good)
    };
    let is_good = local.split('.').all(is_good) && is_name(domain) && !domain.contains('@');
    is_good.then_some((local, domain))
}

/// The host of a link, which has to have one that is no address. Go takes one that has nothing but a port.
fn host(link: &str) -> Option<String> {
    let host = (Url::parse(link).ok()?.host).to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let name = match host.split_once(':') {
        Some((name, port)) if !port.contains(':') => name,
        Some(_) => return None,
        None => &host,
    };
    let is_good = is_name(name) && name.parse::<IpAddr>().is_err();
    is_good.then(|| name.to_owned())
}

/// Writes a value with its tag and its length.
fn tagged(tag: u8, held: &[u8]) -> Vec<u8> {
    let length = held.len().to_be_bytes();
    let length = &length[length.iter().take_while(|byte| **byte == 0).count()..];
    let mut all = vec![tag];
    match length {
        [] => all.push(0),
        [short @ 0..=0x7f] => all.push(*short),
        long => {
            all.push(0x80 | long.len() as u8);
            all.extend(long);
        }
    }
    all.extend(held);
    all
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, CustomExtension, KeyPair};

    use super::{ADDRESS, ALLOWED, HOST, LINK, Limits, MAILBOX, REFUSED, SEQUENCE, tagged};

    /// A certificate for these names.
    fn made(names: &[(u8, &str)]) -> Vec<u8> {
        let names: Vec<u8> = (names.iter())
            .flat_map(|(kind, name)| tagged(*kind, name.as_bytes()))
            .collect();
        let names = tagged(SEQUENCE, &names);
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.custom_extensions = vec![CustomExtension::from_oid_content(&[2, 5, 29, 17], names)];
        let made = params.self_signed(&KeyPair::generate().unwrap());
        made.unwrap().der().to_vec()
    }

    fn limits(part: u8, all: &[(u8, &str)]) -> Vec<u8> {
        let all: Vec<u8> = (all.iter())
            .flat_map(|(kind, limit)| tagged(SEQUENCE, &tagged(*kind, limit.as_bytes())))
            .collect();
        tagged(part, &all)
    }

    /// As Go 1.27 says, with which the same was asked of 200,000 chains that were made by chance.
    #[test]
    fn a_name_is_in_a_limit_or_not() {
        for (kind, limit, name, is_in) in [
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
            (LINK, "a.test", "https://a.test/b", true),
            (LINK, "a.test", "https://b.A.test:80", true),
            (LINK, "a.test", "https://user@c.test/a.test", false),
            (LINK, ".a.test", "https://a.test", false),
        ] {
            let certificate = made(&[(HOST, "c.test"), (kind, name)]);
            for (part, expected) in [(ALLOWED, is_in), (REFUSED, !is_in)] {
                let read = Limits::read(&limits(part, &[(kind, limit)])).unwrap();
                let case = format!("{part:x} {limit} {name}");
                assert_eq!(read.allow(&certificate), expected, "{case}");
            }
            // One that is for something else says nothing about it.
            for other in [(HOST, "x.test"), (MAILBOX ^ LINK ^ kind, "x.test")] {
                let read = Limits::read(&limits(ALLOWED, &[other])).unwrap();
                assert!(read.allow(&certificate), "{limit} {name}");
            }
        }
    }

    #[test]
    fn one_of_what_is_allowed_is_enough_and_one_that_is_refused_too() {
        let allowed = limits(ALLOWED, &[(MAILBOX, "a.test"), (MAILBOX, "b.test")]);
        let refused = limits(REFUSED, &[(MAILBOX, "x.b.test"), (MAILBOX, "no@a.test")]);
        let read = Limits::read(&[allowed, refused].concat()).unwrap();
        for (names, is_allowed) in [
            (&["me@a.test"][..], true),
            (&["me@b.test", "me@a.test"], true),
            (&["me@a.test", "me@c.test"], false),
            (&["me@x.b.test"], false),
            (&["no@a.test"], false),
            // It stands for one that is refused.
            (&["me@*.b.test"], false),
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
            (MAILBOX, "\"me\"@a.test", false),
            (MAILBOX, "m\\e@a.test", false),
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
        assert_eq!(Limits::read(&limits(0xa2, &[(MAILBOX, "a.test")])), None);
    }

    /// What looks at the chain gets them as they were, and nothing else.
    #[test]
    fn those_for_hosts_and_addresses_are_kept() {
        const DIRECTORY: u8 = 0xa4;
        let long = "a".repeat(300);
        let net = "\u{0}".repeat(8);
        let kept = |part| limits(part, &[(HOST, "a.test"), (ADDRESS, &net), (HOST, &long)]);
        let all = [
            limits(
                ALLOWED,
                &[
                    (HOST, "a.test"),
                    (MAILBOX, "b.test"),
                    (ADDRESS, &net),
                    (DIRECTORY, ""),
                    (HOST, &long),
                ],
            ),
            kept(REFUSED),
        ];
        let read = Limits::read(&all.concat()).unwrap();
        assert_eq!(read.others, [kept(ALLOWED), kept(REFUSED)].concat());
        let other = limits(REFUSED, &[(DIRECTORY, ""), (LINK, "a.test")]);
        assert!(Limits::read(&other).unwrap().others.is_empty());
    }
}
