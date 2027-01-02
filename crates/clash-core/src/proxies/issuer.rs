//! Whether a certificate that a profile names may sign others. What looks at the rest of a chain takes the last one as it
//! is: neither when it ends nor what it is for.

use std::time::{Duration, UNIX_EPOCH};

use rustls::pki_types::{SubjectPublicKeyInfoDer, UnixTime};
use rustls::{CertificateError, Error};

use crate::time::written;

const INTEGER: u8 = 0x02;
const BOOLEAN: u8 = 0x01;
pub const BITS: u8 = 0x03;
const OCTETS: u8 = 0x04;
pub const NAME: u8 = 0x06;
const SHORT_TIME: u8 = 0x17;
const LONG_TIME: u8 = 0x18;
pub const SEQUENCE: u8 = 0x30;
pub const VERSION: u8 = 0xa0;
pub const EXTENSIONS: u8 = 0xa3;

/// What a certificate is for, by the names of the extensions that say so.
const KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const NAMES: &[u8] = &[0x55, 0x1d, 0x11];
const PURPOSES: &[u8] = &[0x55, 0x1d, 0x25];
const LIMITS: &[u8] = &[0x55, 0x1d, 0x1e];
/// The kinds of names that Go reads: of a mailbox, a host, a link and an address.
pub const MAILBOX: u8 = 0x81;
pub const HOST: u8 = 0x82;
pub const LINK: u8 = 0x86;
pub const ADDRESS: u8 = 0x87;
const KINDS: [u8; 4] = [MAILBOX, HOST, LINK, ADDRESS];
/// The purposes that are for servers: this one, and any.
pub const SERVERS: [&[u8]; 2] = [
    &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01],
    &[0x55, 0x1d, 0x25, 0x00],
];
/// What may be critical of what Go knows of `2.5.29`, by the last number. A certificate that has to be understood and has something else is no good.
const KNOWN: [u8; 10] = [15, 17, 19, 30, 31, 32, 33, 36, 37, 54];
/// The bit of a key usage that lets a key sign certificates, and all nine that there are.
const SIGNS: u16 = 0x0400;
const USES: u16 = 0xff80;

/// Takes a value off the front: its tag, and what is in it.
pub fn take<'a>(bytes: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    let (&[tag, first], mut rest) = bytes.split_first_chunk()?;
    let length = match first {
        0..=0x7f => usize::from(first),
        0x81..=0x84 => {
            let (length, after) = rest.split_at_checked(usize::from(first & 0x7f))?;
            rest = after;
            (length.iter()).fold(0, |all, byte| all << 8 | usize::from(*byte))
        }
        _ => return None,
    };
    let (held, rest) = rest.split_at_checked(length)?;
    *bytes = rest;
    Some((tag, held))
}

/// Takes a value that has to have this tag.
pub fn expect<'a>(bytes: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    take(bytes)
        .filter(|(found, _)| *found == tag)
        .map(|it| it.1)
}

/// Takes a value if it has this tag.
pub fn maybe<'a>(bytes: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let mut rest = *bytes;
    let held = expect(&mut rest, tag)?;
    *bytes = rest;
    Some(held)
}

/// Takes yes or no if it is there. There is one way to write each.
fn flag(bytes: &mut &[u8]) -> Option<bool> {
    match maybe(bytes, BOOLEAN) {
        None | Some([0]) => Some(false),
        Some([0xff]) => Some(true),
        Some(_) => None,
    }
}

/// Takes a moment as `20060102150405`.
fn moment(bytes: &mut &[u8]) -> Option<String> {
    let (tag, held) = take(bytes)?;
    let digits = std::str::from_utf8(held).ok()?.strip_suffix('Z')?;
    let (century, length) = match tag {
        SHORT_TIME if *digits.as_bytes().first()? >= b'5' => ("19", 12),
        SHORT_TIME => ("20", 12),
        LONG_TIME => ("", 14),
        _ => return None,
    };
    let is_good = digits.len() == length && digits.bytes().all(|byte| byte.is_ascii_digit());
    is_good.then(|| format!("{century}{digits}"))
}

struct Issuer {
    from: String,
    until: String,
    may_sign: bool,
    /// Whether there is something in it that has to be understood, and is not.
    is_odd: bool,
    /// How many others may stand between it and the last one.
    between: Option<usize>,
}

fn read(certificate: &[u8]) -> Option<Issuer> {
    let mut whole = expect(&mut &*certificate, SEQUENCE)?;
    let mut fields = expect(&mut whole, SEQUENCE)?;
    let version = maybe(&mut fields, VERSION).unwrap_or(&[INTEGER, 1, 0]);
    let is_third = version == [INTEGER, 1, 2];
    expect(&mut fields, INTEGER)?; // Its number.
    expect(&mut fields, SEQUENCE)?; // How it is signed.
    expect(&mut fields, SEQUENCE)?; // By whom.
    let mut validity = expect(&mut fields, SEQUENCE)?;
    let (from, until) = (moment(&mut validity)?, moment(&mut validity)?);

    let (mut is_authority, mut between, mut usage) = (None, None, 0);
    let (mut is_for_servers, mut is_odd) = (true, false);
    while let Some((tag, mut held)) = take(&mut fields) {
        if tag != EXTENSIONS {
            continue;
        }
        let mut all = expect(&mut held, SEQUENCE)?;
        while !all.is_empty() {
            let mut one = expect(&mut all, SEQUENCE)?;
            let name = expect(&mut one, NAME)?;
            let is_critical = flag(&mut one)?;
            let is_known = matches!(name, [0x55, 0x1d, last] if KNOWN.contains(last));
            is_odd |= is_critical && !is_known;
            let mut value = expect(&mut one, OCTETS)?;
            if name == NAMES {
                // Go has to find one that it can read.
                let mut names = maybe(&mut value, SEQUENCE).unwrap_or_default();
                let mut is_read = false;
                while let Some((kind, _)) = take(&mut names) {
                    is_read |= KINDS.contains(&kind);
                }
                is_odd |= is_critical && !is_read;
            } else if name == LIMITS {
                // Here it has to be able to read all. What is allowed comes first, then what is not.
                let mut value = expect(&mut value, SEQUENCE)?;
                while let Some((_, mut limits)) = take(&mut value) {
                    while !limits.is_empty() {
                        let (kind, _) = take(&mut expect(&mut limits, SEQUENCE)?)?;
                        is_odd |= is_critical && !KINDS.contains(&kind);
                    }
                }
            } else if name == BASIC_CONSTRAINTS {
                let mut value = expect(&mut value, SEQUENCE)?;
                is_authority = Some(flag(&mut value)?);
                between = maybe(&mut value, INTEGER).map(|count| {
                    (count.iter()).fold(0_usize, |all, byte| {
                        all.saturating_mul(256).saturating_add(usize::from(*byte))
                    })
                });
            } else if name == PURPOSES {
                let mut value = expect(&mut value, SEQUENCE)?;
                is_for_servers = false;
                while !value.is_empty() {
                    is_for_servers |= SERVERS.contains(&expect(&mut value, NAME)?);
                }
            } else if name == KEY_USAGE {
                // The first byte says how many bits at the end are none.
                let bits = expect(&mut value, BITS)?.get(1..)?;
                let byte = |at| bits.get(at).copied().unwrap_or(0);
                usage = u16::from_be_bytes([byte(0), byte(1)]) & USES;
            }
        }
    }
    Some(Issuer {
        from,
        until,
        // Older ones had no way to say it.
        may_sign: is_authority.unwrap_or(!is_third)
            && (usage == 0 || usage & SIGNS != 0)
            && is_for_servers,
        is_odd,
        between,
    })
}

/// Finds the key of a certificate, whatever else is in it.
pub fn key(certificate: &[u8]) -> Option<SubjectPublicKeyInfoDer<'_>> {
    let mut whole = expect(&mut &*certificate, SEQUENCE)?;
    let mut fields = expect(&mut whole, SEQUENCE)?;
    maybe(&mut fields, VERSION);
    expect(&mut fields, INTEGER)?; // Its number.
    // How it is signed, by whom, when it is good, and whose it is.
    for _ in 0..4 {
        expect(&mut fields, SEQUENCE)?;
    }
    let before = fields;
    expect(&mut fields, SEQUENCE)?;
    Some(before[..before.len() - fields.len()].into())
}

/// Whether nothing of a certificate is missing or damaged, as far as Go looks at it before a server does: what is in it, how it
/// is signed, said twice, and the signature. Go reads the names, the times and each extension as well. Here they only have to
/// be there, as a server is who uses them.
pub fn is_whole(certificate: &[u8]) -> bool {
    fn read(mut certificate: &[u8]) -> Option<bool> {
        let mut whole = expect(&mut certificate, SEQUENCE)?;
        let mut fields = expect(&mut whole, SEQUENCE)?;
        let version = match maybe(&mut fields, VERSION) {
            None => 0,
            Some(&[INTEGER, 1, version @ 0..=2]) => version,
            Some(_) => return None,
        };
        let number = expect(&mut fields, INTEGER)?;
        let signed = expect(&mut fields, SEQUENCE)?;
        // By whom, when it is good, whose it is, and the key.
        for _ in 0..4 {
            expect(&mut fields, SEQUENCE)?;
        }
        // Numbers of both, which nobody uses.
        maybe(&mut fields, 0x81);
        maybe(&mut fields, 0x82);
        let mut names = Vec::new();
        if version == 2
            && let Some(mut held) = maybe(&mut fields, EXTENSIONS)
        {
            let mut all = expect(&mut held, SEQUENCE)?;
            while !all.is_empty() {
                let mut one = expect(&mut all, SEQUENCE)?;
                let name = expect(&mut one, NAME)?;
                flag(&mut one)?;
                expect(&mut one, OCTETS)?;
                if name.is_empty() || names.contains(&name) {
                    return None;
                }
                names.push(name);
            }
        }
        let is_signed_so = expect(&mut whole, SEQUENCE)? == signed;
        // The first byte says how many bits at the end are none.
        let (none, signature) = expect(&mut whole, BITS)?.split_first()?;
        let are_none = match signature.last() {
            Some(last) => *none < 8 && last.trailing_zeros() >= u32::from(*none),
            None => *none == 0,
        };
        let is_number = number.first().is_some_and(|first| *first < 0x80);
        Some(certificate.is_empty() && is_number && is_signed_so && are_none)
    }
    read(certificate) == Some(true)
}

/// What a certificate is for: every name, with its kind. Gives none if it cannot be read.
pub fn names(certificate: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut whole = expect(&mut &*certificate, SEQUENCE)?;
    let mut fields = expect(&mut whole, SEQUENCE)?;
    let mut all = Vec::new();
    while let Some((tag, mut held)) = take(&mut fields) {
        if tag != EXTENSIONS {
            continue;
        }
        let mut extensions = expect(&mut held, SEQUENCE)?;
        while !extensions.is_empty() {
            let mut one = expect(&mut extensions, SEQUENCE)?;
            if expect(&mut one, NAME)? == NAMES {
                flag(&mut one)?;
                let mut names = expect(&mut expect(&mut one, OCTETS)?, SEQUENCE)?;
                while !names.is_empty() {
                    all.push(take(&mut names)?);
                }
            }
        }
    }
    Some(all)
}

/// Refuses one that may not sign others now. Gives how many may stand between it and that of a server, if it says so.
///
/// # Errors
/// Returns why it may not.
pub fn check(certificate: &[u8], now: UnixTime) -> Result<Option<usize>, Error> {
    let issuer = read(certificate).ok_or(CertificateError::BadEncoding)?;
    let mut now = written(UNIX_EPOCH + Duration::from_secs(now.as_secs()));
    now.retain(|letter| letter.is_ascii_digit());
    let now = &now[..14];
    if now < &*issuer.from {
        return Err(CertificateError::NotValidYet.into());
    }
    if now > &*issuer.until {
        return Err(CertificateError::Expired.into());
    }
    if issuer.is_odd {
        return Err(CertificateError::UnhandledCriticalExtension.into());
    }
    if !issuer.may_sign {
        let why = "the certificate of the fingerprint may not sign others";
        return Err(Error::General(why.to_owned()));
    }
    Ok(issuer.between)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rcgen::{
        BasicConstraints, CertificateParams, CustomExtension, IsCa, KeyPair, KeyUsagePurpose,
    };
    use rustls::pki_types::UnixTime;

    use super::check;

    fn made(change: impl FnOnce(&mut CertificateParams)) -> Vec<u8> {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2060, 1, 1);
        change(&mut params);
        let made = params.self_signed(&KeyPair::generate().unwrap());
        made.unwrap().der().to_vec()
    }

    fn at(seconds: u64) -> UnixTime {
        UnixTime::since_unix_epoch(Duration::from_secs(seconds))
    }

    /// The first moment of 2020, and of 2060.
    const FROM: u64 = 1_577_836_800;
    const UNTIL: u64 = 2_840_140_800;

    #[test]
    fn it_is_good_from_its_first_second_to_its_last() {
        let made = made(|_| ());
        for (now, is_good) in [
            (FROM - 1, false),
            (FROM, true),
            (UNTIL, true),
            (UNTIL + 1, false),
        ] {
            assert_eq!(check(&made, at(now)).is_ok(), is_good, "{now}");
        }
    }

    #[test]
    fn it_has_to_be_there_for_servers() {
        use rcgen::ExtendedKeyUsagePurpose::{Any, ClientAuth, ServerAuth};
        for (purposes, is_good) in [
            (vec![], true),
            (vec![ServerAuth], true),
            (vec![ClientAuth, ServerAuth], true),
            (vec![Any], true),
            (vec![ClientAuth], false),
        ] {
            let case = format!("{purposes:?}");
            let made = made(|it| it.extended_key_usages = purposes);
            assert_eq!(check(&made, at(FROM)).is_ok(), is_good, "{case}");
        }
    }

    /// What has to be understood, and is not.
    #[test]
    fn nothing_critical_in_it_may_be_unknown() {
        for (is_critical, is_good) in [(false, true), (true, false)] {
            // Whatever comes behind it.
            for others in 0..2 {
                let made = made(|it| {
                    let mut unknown = CustomExtension::from_oid_content(&[1, 2, 3, 4], vec![5, 0]);
                    unknown.set_criticality(is_critical);
                    let other = CustomExtension::from_oid_content(&[1, 2, 3, 5], vec![5, 0]);
                    it.custom_extensions = vec![unknown];
                    it.custom_extensions.extend(vec![other; others]);
                });
                let is_taken = check(&made, at(FROM)).is_ok();
                assert_eq!(is_taken, is_good, "{is_critical} {others}");
            }
        }
    }

    #[test]
    fn it_has_to_be_there_for_signing() {
        let now = at(FROM);
        let only = |usage| made(|params| params.key_usages = vec![usage]);
        assert_eq!(check(&only(KeyUsagePurpose::KeyCertSign), now), Ok(None));
        for other in [
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::ContentCommitment,
            KeyUsagePurpose::KeyEncipherment,
            KeyUsagePurpose::DataEncipherment,
            KeyUsagePurpose::KeyAgreement,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::EncipherOnly,
            KeyUsagePurpose::DecipherOnly,
        ] {
            assert!(check(&only(other), now).is_err(), "{other:?}");
            let both = vec![KeyUsagePurpose::KeyCertSign, other];
            assert!(check(&made(|it| it.key_usages = both), now).is_ok());
        }
        assert!(check(&made(|params| params.is_ca = IsCa::NoCa), now).is_err());
        assert!(check(&made(|params| params.is_ca = IsCa::ExplicitNoCa), now).is_err());
        // Some write out that it is none.
        for (is, is_good) in [(0, false), (1, false), (0xff, true)] {
            let made = made(|it| {
                it.is_ca = IsCa::NoCa;
                let limits = vec![0x30, 3, 1, 1, is];
                let limits = CustomExtension::from_oid_content(&[2, 5, 29, 19], limits);
                it.custom_extensions = vec![limits];
            });
            assert_eq!(check(&made, now).is_ok(), is_good, "{is}");
        }
        let few = IsCa::Ca(BasicConstraints::Constrained(1));
        assert_eq!(check(&made(|params| params.is_ca = few), now), Ok(Some(1)));
    }

    /// Go reads these of `2.5.29`, and no others. It refuses 14 and 35, as they may not be critical.
    #[test]
    fn what_is_critical_is_known_by_all_of_its_name() {
        let is_good = |name: &[u64], value: &[u8]| {
            let made = made(|it| {
                let mut one = CustomExtension::from_oid_content(name, value.to_vec());
                one.set_criticality(true);
                it.custom_extensions = vec![one];
            });
            check(&made, at(FROM)).is_ok()
        };
        for last in 0..=60 {
            let value: &[u8] = match last {
                15 => &[3, 2, 2, 4],
                17 => &[0x30, 3, 0x82, 1, b'a'],
                19 => &[0x30, 3, 1, 1, 0xff],
                30 => &[0x30, 7, 0xa0, 5, 0x30, 3, 0x82, 1, b'a'],
                37 => &[0x30, 6, 6, 4, 0x55, 0x1d, 0x25, 0],
                _ => &[5, 0],
            };
            let is_known = [15, 17, 19, 30, 31, 32, 33, 36, 37, 54].contains(&last);
            assert_eq!(is_good(&[2, 5, 29, last], value), is_known, "{last}");
            for name in [
                &[2, 5, 28, last][..],
                &[1, 3, 29, last],
                &[2, 5, 29, last, 1],
            ] {
                assert!(!is_good(name, value), "{name:?}");
            }
        }
    }

    /// Go reads names of hosts, addresses and links. It wants one of them if the names have to be understood.
    #[test]
    fn critical_names_have_to_be_readable() {
        for (value, is_good) in [
            (&[0x30, 3, 0x81, 1, b'a'][..], true),
            (&[0x30, 3, 0x82, 1, b'a'], true),
            (&[0x30, 3, 0x86, 1, b'a'], true),
            (&[0x30, 6, 0x87, 4, 192, 0, 2, 1], true),
            (&[0x30, 4, 0x88, 2, 0x2a, 3], false),
            (&[0x30, 7, 0x88, 2, 0x2a, 3, 0x82, 1, b'a'], true),
            (&[0x30, 0], false),
            (&[5, 0], false),
        ] {
            for is_critical in [true, false] {
                let made = made(|it| {
                    let mut names =
                        CustomExtension::from_oid_content(&[2, 5, 29, 17], value.into());
                    names.set_criticality(is_critical);
                    it.custom_extensions = vec![names];
                });
                let is_taken = check(&made, at(FROM)).is_ok();
                assert_eq!(is_taken, is_good || !is_critical, "{value:?}");
            }
        }
    }

    /// Whoever signs may be good for some names only. Go reads limits for the same four kinds, and does not trust one that
    /// has others if they have to be understood.
    #[test]
    fn critical_limits_have_to_be_readable() {
        const HOST: &[u8] = &[0x30, 3, 0x82, 1, b'a'];
        const MAILBOX: &[u8] = &[0x30, 3, 0x81, 1, b'a'];
        const LINK: &[u8] = &[0x30, 3, 0x86, 1, b'a'];
        const ADDRESS: &[u8] = &[0x30, 10, 0x87, 8, 192, 0, 2, 0, 255, 255, 255, 0];
        const DIRECTORY: &[u8] = &[0x30, 4, 0xa4, 2, 0x30, 0];
        const NUMBER: &[u8] = &[0x30, 4, 0x88, 2, 0x2a, 3];
        const OTHER: &[u8] = &[0x30, 8, 0xa0, 6, 6, 1, 0x2a, 0xa0, 1, 5];
        for (limits, is_good) in [
            (&[HOST][..], true),
            (&[MAILBOX], true),
            (&[LINK], true),
            (&[ADDRESS], true),
            (&[HOST, ADDRESS], true),
            (&[DIRECTORY], false),
            (&[NUMBER], false),
            (&[OTHER], false),
            (&[HOST, NUMBER], false),
            (&[NUMBER, HOST], false),
        ] {
            let limits = limits.concat();
            let list = |tag: u8| [&[tag, limits.len() as u8], &*limits].concat();
            let host = [&[0xa0, 5], HOST].concat();
            for (held, is_critical) in [
                (list(0xa0), true),
                (list(0xa1), true),
                ([host, list(0xa1)].concat(), true),
                (list(0xa0), false),
            ] {
                let value = [&[0x30, held.len() as u8], &*held].concat();
                let made = made(|it| {
                    let mut limits =
                        CustomExtension::from_oid_content(&[2, 5, 29, 30], value.clone());
                    limits.set_criticality(is_critical);
                    it.custom_extensions = vec![limits];
                });
                let is_taken = check(&made, at(FROM)).is_ok();
                assert_eq!(is_taken, is_good || !is_critical, "{value:x?}");
            }
        }
    }

    /// There are nine bits, and the last is in a byte of its own. Without any nothing is said.
    #[test]
    fn every_bit_of_what_a_key_is_for_counts() {
        for (usage, is_good) in [
            (&[3, 1, 0][..], true),
            (&[3, 2, 7, 0], true),
            (&[3, 2, 2, 4], true),
            (&[3, 2, 0, 0xfb], false),
            (&[3, 3, 7, 0, 0x80], false),
            (&[3, 3, 7, 4, 0x80], true),
            (&[3, 3, 0, 0, 0x7f], true),
        ] {
            let made = made(|it| {
                let usage = CustomExtension::from_oid_content(&[2, 5, 29, 15], usage.to_vec());
                it.custom_extensions = vec![usage];
            });
            assert_eq!(check(&made, at(FROM)).is_ok(), is_good, "{usage:?}");
        }
    }

    #[test]
    fn what_is_cut_is_refused_and_no_panic() {
        let made = made(|_| ());
        for end in 0..made.len() {
            assert!(check(&made[..end], at(FROM)).is_err(), "{end}");
        }
    }
}
