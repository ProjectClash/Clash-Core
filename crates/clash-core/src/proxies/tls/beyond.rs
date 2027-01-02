//! What a server shows that the reference takes, and what TLS is built on here does not. The server may well work then, so that
//! this has to be told apart from one that nobody should trust.

use std::fmt;
use std::io;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, Error, OtherError};

use super::super::issuer::{self, BITS, HOST, NAME, SEQUENCE, expect, maybe, take};
use super::super::limits::Limits;

/// RSA, and its signatures that Go takes: with SHA-2, by themselves or as PSS.
const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const BY_RSA: [&[u8]; 4] = [
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a],
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b],
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c],
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d],
];
/// Elliptic curves, and ECDSA with SHA-2.
const CURVES: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const BY_CURVES: [&[u8]; 3] = [
    &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
    &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03],
    &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04],
];
/// The curves that Go knows: P-224, P-256, P-384 and P-521.
const KNOWN_CURVES: [&[u8]; 4] = [
    &[0x2b, 0x81, 0x04, 0x00, 0x21],
    &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
    &[0x2b, 0x81, 0x04, 0x00, 0x22],
    &[0x2b, 0x81, 0x04, 0x00, 0x23],
];

/// An error about something that this core cannot do yet, with what it says.
#[derive(Debug)]
struct Undone(String);

impl fmt::Display for Undone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Undone {}

/// Makes an error that says so, which goes through what TLS is built on.
pub fn undone(why: impl ToString) -> Error {
    let why = Arc::new(Undone(why.to_string()));
    CertificateError::Other(OtherError(why)).into()
}

/// What such an error says, if it is one.
fn said(why: &Error) -> Option<&str> {
    match why {
        Error::InvalidCertificate(CertificateError::Other(OtherError(why))) => {
            why.downcast_ref::<Undone>().map(|why| &*why.0)
        }
        _ => None,
    }
}

/// Lets the kind of an error say whether it is such a one, as it does everywhere else.
pub fn told(why: io::Error) -> io::Error {
    let inner = (why.get_ref()).and_then(|why| why.downcast_ref::<Error>());
    match inner.and_then(said) {
        Some(said) => io::Error::new(io::ErrorKind::Unsupported, said.to_owned()),
        None => why,
    }
}

/// How many bits there are in the key of a certificate, if that is one of RSA.
fn bits_of_rsa(certificate: &[u8]) -> Option<usize> {
    let key = issuer::key(certificate)?;
    let mut parts = expect(&mut &*key, SEQUENCE)?;
    let mut kind = expect(&mut parts, SEQUENCE)?;
    if expect(&mut kind, NAME)? != RSA {
        return None;
    }
    let (_, mut numbers) = expect(&mut parts, BITS)?.split_first()?;
    let (_, modulus) = take(&mut expect(&mut numbers, SEQUENCE)?)?;
    let start = modulus.iter().position(|byte| *byte != 0)?;
    Some((modulus.len() - start) * 8 - modulus[start].leading_zeros() as usize)
}

/// Whether the key of a certificate is one of RSA that is too short here, and not for Go.
fn is_short(certificate: &[u8]) -> bool {
    bits_of_rsa(certificate).is_some_and(|bits| (1024..2048).contains(&bits))
}

/// Whether Go can check such a signature. What is given is how a certificate says it.
fn is_known_signature(id: &[u8]) -> bool {
    const ED25519: &[u8] = &[0x2b, 0x65, 0x70];
    let name = expect(&mut &*id, NAME);
    name.is_some_and(|name| name == ED25519 || BY_RSA.contains(&name) || BY_CURVES.contains(&name))
}

/// Whether Go can check such a signature by such a key: ECDSA goes with any curve and any length of SHA-2.
fn is_known_pair(signature: &[u8], mut key: &[u8]) -> bool {
    let signature = expect(&mut &*signature, NAME);
    let is_by_curve = signature.is_some_and(|name| BY_CURVES.contains(&name));
    let is_curve = expect(&mut key, NAME) == Some(CURVES);
    let curve = expect(&mut key, NAME);
    is_by_curve && is_curve && curve.is_some_and(|curve| KNOWN_CURVES.contains(&curve))
}

/// Whether a certificate has something that has to be understood, and that Go does not understand, either.
fn is_odd(certificate: &[u8], now: UnixTime) -> bool {
    let why = Error::from(CertificateError::UnhandledCriticalExtension);
    issuer::check(certificate, now).is_err_and(|own| own == why)
}

/// Whether every issuer in a chain may sign all that are in front of it, in the eyes of Go.
fn are_allowed(chain: &[&CertificateDer<'_>], now: UnixTime) -> bool {
    (1..chain.len()).all(|at| {
        let Ok(issuer) = webpki::anchor_from_trusted_cert(chain[at]) else {
            return false;
        };
        let Some(limits) = issuer.name_constraints.as_deref() else {
            return true;
        };
        let limits = Limits::read(limits).filter(|_| !is_odd(chain[at], now));
        limits.is_some_and(|limits| chain[..at].iter().all(|one| limits.allow(one)))
    })
}

/// Whether Go may take a chain that is refused here for this reason: the certificate of a server, and those that signed it.
pub fn of_chain(why: &webpki::Error, chain: &[&CertificateDer<'_>], now: UnixTime) -> bool {
    use webpki::Error as E;
    match why {
        E::UnsupportedCertVersion
        | E::CaUsedAsEndEntity
        | E::MaximumPathDepthExceeded
        | E::MaximumPathBuildCallsExceeded
        | E::MaximumSignatureChecksExceeded
        | E::MaximumNameConstraintComparisonsExceeded => true,
        E::UnsupportedCriticalExtension => !chain.iter().any(|one| is_odd(one, now)),
        E::NameConstraintViolation => are_allowed(chain, now),
        E::UnsupportedSignatureAlgorithmContext(about) => {
            is_known_signature(&about.signature_algorithm_id)
        }
        E::UnsupportedSignatureAlgorithmForPublicKeyContext(about) => is_known_pair(
            &about.signature_algorithm_id,
            &about.public_key_algorithm_id,
        ),
        E::InvalidSignatureForPublicKey => chain.iter().any(|one| is_short(one)),
        _ => false,
    }
}

/// Says so if Go may take what is refused here for this reason.
pub fn of_server(
    why: Error,
    chain: &[&CertificateDer<'_>],
    name: &ServerName<'_>,
    now: UnixTime,
) -> Error {
    use CertificateError as E;
    let is_beyond = match &why {
        Error::InvalidCertificate(why) => match why {
            E::NotValidForName | E::NotValidForNameContext { .. } => {
                chain.first().is_some_and(|own| is_starred(own, name))
            }
            E::UnsupportedSignatureAlgorithmContext {
                signature_algorithm_id,
                ..
            } => is_known_signature(signature_algorithm_id),
            E::UnsupportedSignatureAlgorithmForPublicKeyContext {
                signature_algorithm_id,
                public_key_algorithm_id,
            } => is_known_pair(signature_algorithm_id, public_key_algorithm_id),
            E::BadSignature => chain.iter().any(|one| is_short(one)),
            E::Other(OtherError(why)) => {
                (why.downcast_ref::<webpki::Error>()).is_some_and(|why| of_chain(why, chain, now))
            }
            _ => false,
        },
        _ => false,
    };
    if is_beyond { undone(why) } else { why }
}

/// The same for what a server signs to show that it has the key of its certificate.
pub fn of_signature(why: Error, own: &[u8]) -> Error {
    if is_short(own) { undone(why) } else { why }
}

/// Whether a certificate is for a name by a star in front of a single part, as in `*.test`.
fn is_starred(own: &[u8], name: &ServerName<'_>) -> bool {
    let ServerName::DnsName(name) = name else {
        return false;
    };
    let Some((first, last)) = name.as_ref().trim_end_matches('.').split_once('.') else {
        return false;
    };
    if first.is_empty() || last.contains('.') {
        return false;
    }
    let starred = format!("*.{last}");
    let names = issuer::names(own).unwrap_or_default();
    (names.iter())
        .any(|(kind, name)| *kind == HOST && name.eq_ignore_ascii_case(starred.as_bytes()))
}

/// Whether a key that cannot be read here is that of a certificate, as far as it says so itself, and Go can read it. `of` is the
/// key of the certificate: the name of its kind, all that says what it is, and the key.
pub fn is_key_of(key: &[u8], of: [&[u8]; 3]) -> bool {
    const INTEGER: u8 = 0x02;
    const OCTETS: u8 = 0x04;
    const CURVE: u8 = 0xa0;
    const PUBLIC: u8 = 0xa1;

    fn read(mut key: &[u8], [kind, whole, public]: [&[u8]; 3]) -> Option<bool> {
        let mut fields = expect(&mut key, SEQUENCE)?;
        expect(&mut fields, INTEGER)?; // Its version.
        let inner;
        let is_said = match maybe(&mut fields, SEQUENCE) {
            // It may be in a frame that says what it is.
            Some(said) if said != whole => return Some(false),
            Some(_) => {
                inner = expect(&mut fields, OCTETS)?;
                fields = expect(&mut &*inner, SEQUENCE)?;
                expect(&mut fields, INTEGER)?;
                true
            }
            None => false,
        };
        if kind == RSA {
            let (_, mut of_chain) = public.split_first()?;
            let mut of_chain = expect(&mut of_chain, SEQUENCE)?;
            let own = [take(&mut fields)?, take(&mut fields)?];
            let is_same = own == [take(&mut of_chain)?, take(&mut of_chain)?];
            let (_, modulus) = own[0];
            return Some(is_same && modulus.len() >= 1024 / 8);
        }
        let mut whole = whole;
        expect(&mut whole, NAME)?;
        let curve = expect(&mut whole, NAME)?;
        // Go reads those on P-224, and has no use for them, either.
        if kind != CURVES || !KNOWN_CURVES[1..].contains(&curve) {
            return Some(false);
        }
        expect(&mut fields, OCTETS)?;
        let of_key = maybe(&mut fields, CURVE).and_then(|mut it| expect(&mut it, NAME));
        if of_key.map_or(!is_said, |of_key| of_key != curve) {
            return Some(false);
        }
        // Without its public half, nobody can tell before it was worked out.
        let of_key = maybe(&mut fields, PUBLIC).and_then(|mut it| expect(&mut it, BITS));
        Some(of_key.is_none_or(|of_key| of_key == public))
    }
    read(key, of).unwrap_or(false)
}
