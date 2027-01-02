//! TLS between us and the server of a proxy.
//!
//! Some servers that mihomo speaks to are refused here, as what this is built on does not know them. Nothing is sent
//! to them but the greeting.
//!
//! - One whose own certificate is of version 1, if not that is pinned but the one that signed it. That one may be.
//! - One with a key of RSA of fewer than 2048 bits, or on the curve P-521, pinned or not. Our own may not be such a one,
//!   either.
//! - One whose certificate was signed with ECDSA and SHA-512, if the one that signed it is pinned.
//! - One that says it may sign others, if the one that signed it is pinned. So is one that has policies that are critical,
//!   itself or in one between the two.
//! - One that knows nothing newer than AES with CBC.
//! - One that shows seven others or more between its own certificate and the one that is pinned, or one among them that
//!   limits the names of directories, or mailboxes or links if the server has such.
//! - One with a name like `*.test`, with a single part behind the star, if the one that signed it is pinned.
//! - A name that is none, like `-a.test` or one with letters that are not of ASCII, even with `skip-cert-verify`.
//!
//! Of our own keys, one of a curve that leaves out its public half is refused as well, and one of RSA of more than 4096 bits.
//!
//! None of these is a server that does not work. Errors about them are of the kind [`io::ErrorKind::Unsupported`], and no others
//! are.

pub mod beyond;
mod offer;

use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{Resumption, verify_server_name};
use rustls::crypto::verify_tls13_signature_with_raw_key;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{
    AlertDescription, CertificateError, ClientConfig, DigitallySignedStruct, SignatureScheme,
};
use sha2::{Digest, Sha256};
use tokio_rustls::TlsConnector;
use webpki::{ExtendedKeyUsageValidator, KeyPurposeId, KeyPurposeIdIter, RawPublicKeyEntity};

use super::Way;
use super::issuer;
use super::limits::Limits;
use super::pem::blocks;
use super::records::{Greeted, Records};
use super::wire::broken;
use crate::Error;
use crate::error::error;
use crate::stream::BoxStream;
use crate::tls::{CRYPTO, check};

/// How long all protocols that are offered may be. A greeting has 64 KiB for them and for all else that is in it.
const PROTOCOLS: usize = 60_000;
/// How long Go lets them be.
const PROTOCOLS_OF_GO: usize = 65_535;

/// Finds a file that a profile names.
pub type Find<'a> = &'a (dyn Fn(&str) -> Result<PathBuf, Error> + Sync);

/// What a profile says about TLS to a server.
#[derive(Clone, Copy, Default)]
pub struct Options<'a> {
    /// The name that is asked for. It is the address of the server if the profile has no other.
    pub name: &'a str,
    /// The protocols that are offered, the best first.
    pub protocols: &'a [&'a str],
    /// The one that the server has to choose, if nothing can be said to it in another.
    pub needed: &'a str,
    pub skip_cert_verify: bool,
    pub name_cert_verify: &'a str,
    pub fingerprint: &'a str,
    pub certificate: &'a str,
    pub private_key: &'a str,
}

/// How the certificate of a server is looked at.
#[derive(Debug)]
enum Trust {
    /// It is not.
    Anyone,
    /// It has to be known to the system, and for this name if there is one. Else for that of the server.
    System(Option<ServerName<'static>>),
    /// One in the chain has to be this one. If that is not the first it has to have signed it.
    One([u8; 32], Option<ServerName<'static>>),
}

/// Reads the SHA-256 of a certificate.
fn pin(text: &str) -> Result<[u8; 32], Error> {
    const BROWSERS: [&str; 10] = [
        "chrome",
        "firefox",
        "safari",
        "ios",
        "android",
        "edge",
        "360",
        "qq",
        "random",
        "randomized",
    ];
    if BROWSERS.contains(&text) {
        return error(
            "`fingerprint` is used for TLS certificate pinning. If you need to specify the browser fingerprint, use `client-fingerprint`",
        );
    }
    let text = text.replace(':', "");
    let text = text.trim().as_bytes();
    let digit = |byte: u8| {
        let digit = char::from(byte).to_digit(16);
        digit.ok_or_else(|| {
            let shown = match byte {
                b' '..=b'~' | 0xa1..=0xac | 0xae.. => {
                    format!("U+{byte:04X} '{}'", char::from(byte))
                }
                _ => format!("U+{byte:04X}"),
            };
            Error(format!(
                "fingerprint string decode error: encoding/hex: invalid byte: {shown}"
            ))
        })
    };
    let digits = text.iter().map(|byte| digit(*byte));
    let digits = digits.collect::<Result<Vec<_>, _>>()?;
    if digits.len() % 2 == 1 {
        return error("fingerprint string decode error: encoding/hex: odd length hex string");
    }
    let bytes: Vec<_> = digits
        .chunks(2)
        .map(|pair| (pair[0] * 16 + pair[1]) as u8)
        .collect();
    bytes
        .try_into()
        .map_err(|_| Error("fingerprint string length error,need sha256 fingerprint".to_owned()))
}

/// An error about something that Go can do and this cannot.
fn undone(why: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, why.to_string())
}

/// A name or an address as rustls wants it. Go takes any text but none at all.
fn server_name(text: &str) -> io::Result<ServerName<'static>> {
    let text = text.trim_start_matches('[').trim_end_matches(']');
    ServerName::try_from(text.to_owned()).map_err(|_| {
        let why = format!("tls: {text} is not the name of a server");
        if text.is_empty() {
            io::Error::other(why)
        } else {
            undone(why)
        }
    })
}

/// The name of a server by its address, which may say where it is good, like `fe80::1%en0`. That is no part of the name.
fn name_of(address: &str) -> io::Result<ServerName<'static>> {
    let bare = address.trim_start_matches('[').trim_end_matches(']');
    match bare.rsplit_once('%') {
        Some((bare, _)) if bare.parse::<IpAddr>().is_ok() => server_name(bare),
        _ => server_name(address),
    }
}

/// Takes a certificate that is for servers, or for anything, or does not say what it is for.
struct ForServers;

impl ExtendedKeyUsageValidator for ForServers {
    fn validate(&self, purposes: KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        let mut is_said = false;
        for purpose in purposes {
            let purpose = purpose?;
            if (issuer::SERVERS.iter()).any(|one| KeyPurposeId::new(one) == purpose) {
                return Ok(());
            }
            is_said = true;
        }
        let why = webpki::Error::EndEntityUsedAsCa;
        if is_said { Err(why) } else { Ok(()) }
    }
}

/// Asks the system whether a certificate is good for a name.
type Ask =
    fn(&[&CertificateDer<'_>], &ServerName<'_>, &[u8], UnixTime) -> Result<(), rustls::Error>;

#[derive(Debug)]
struct Verifier {
    trust: Trust,
    ask: Ask,
    /// Whether the server showed a certificate. What comes before that is about the greeting.
    is_shown: Arc<AtomicBool>,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        own: &CertificateDer<'_>,
        between: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.is_shown.store(true, Ordering::Relaxed);
        let chain: Vec<_> = std::iter::once(own).chain(between).collect();
        match &self.trust {
            Trust::Anyone => {}
            Trust::System(other) => {
                let name = other.as_ref().unwrap_or(name);
                let asked = (self.ask)(&chain, name, ocsp, now);
                asked.map_err(|why| beyond::of_server(why, &chain, name, now))?;
            }
            Trust::One(digest, other) => {
                let found = chain
                    .iter()
                    .position(|one| Sha256::digest(one)[..] == digest[..]);
                let Some(at) = found else {
                    return Err(rustls::Error::General(
                        "certificate fingerprints do not match".to_owned(),
                    ));
                };
                if at > 0 {
                    let most = issuer::check(chain[at], now)?.unwrap_or(usize::MAX);
                    let bad = |why: webpki::Error| {
                        let said = format!("bad certificate: {why}");
                        if beyond::of_chain(&why, &chain[..=at], now) {
                            beyond::undone(said)
                        } else {
                            rustls::Error::General(said)
                        }
                    };
                    let mut root = webpki::anchor_from_trusted_cert(chain[at]).map_err(bad)?;
                    let limits = (root.name_constraints.as_deref())
                        .map(|it| Limits::read(it).ok_or(CertificateError::BadEncoding))
                        .transpose()?;
                    // It would not know all of them. They are looked at below.
                    root.name_constraints = None;
                    let is_allowed =
                        |one: &[u8]| limits.as_ref().is_none_or(|limits| limits.allow(one));
                    // Of what the server sends, only what leads to the root counts.
                    let is_good = |path: &webpki::VerifiedPath<'_>| {
                        if path.intermediate_certificates().count() > most {
                            return Err(webpki::Error::PathLenConstraintViolated);
                        }
                        // What checked them does not look at whether their keys are there for signing.
                        for one in path.intermediate_certificates() {
                            let checked = issuer::check(&one.der(), now);
                            checked.map_err(|_| webpki::Error::EndEntityUsedAsCa)?;
                            if !is_allowed(&one.der()) {
                                return Err(webpki::Error::NameConstraintViolation);
                            }
                        }
                        if is_allowed(own) {
                            Ok(())
                        } else {
                            Err(webpki::Error::NameConstraintViolation)
                        }
                    };
                    let parsed = webpki::EndEntityCert::try_from(own).map_err(bad)?;
                    parsed
                        .verify_for_usage(
                            CRYPTO.signature_verification_algorithms.all,
                            &[root],
                            &between[..at - 1],
                            now,
                            ForServers,
                            None,
                            Some(&is_good),
                        )
                        .map_err(bad)?;
                    let parsed = ParsedCertificate::try_from(own)?;
                    let name = other.as_ref().unwrap_or(name);
                    // An address is not sent to the server, so that the reference has no name to compare.
                    if other.is_some() || matches!(name, ServerName::DnsName(_)) {
                        let is_for = verify_server_name(&parsed, name);
                        is_for.map_err(|why| beyond::of_server(why, &chain, name, now))?;
                    }
                }
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        own: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let known = &CRYPTO.signature_verification_algorithms;
        // `rustls` would read all of the certificate once more. That it is good was said above, or nobody asked for it.
        let key = issuer::key(own).ok_or(CertificateError::BadEncoding)?;
        let key = RawPublicKeyEntity::try_from(&key).map_err(|_| CertificateError::BadEncoding)?;
        let mut of_scheme = known.mapping.iter().filter(|it| it.0 == signature.scheme);
        let is_good = of_scheme.any(|(_, all)| {
            all.iter()
                .any(|one| (key.verify_signature(*one, message, signature.signature())).is_ok())
        });
        if is_good {
            Ok(HandshakeSignatureValid::assertion())
        } else {
            let why = CertificateError::BadSignature.into();
            Err(beyond::of_signature(why, own))
        }
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        own: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let known = &CRYPTO.signature_verification_algorithms;
        let key = issuer::key(own).ok_or(CertificateError::BadEncoding)?;
        let verified = verify_tls13_signature_with_raw_key(message, &key, signature, known);
        verified.map_err(|why| beyond::of_signature(why, own))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        CRYPTO.signature_verification_algorithms.supported_schemes()
    }
}

/// Why our own certificate is of no use.
#[derive(Debug, PartialEq, Eq)]
struct Useless {
    why: String,
    /// Whether that is so only here. The reference can show it to a server.
    is_undone: bool,
}

impl From<&str> for Useless {
    fn from(why: &str) -> Self {
        Self {
            why: why.to_owned(),
            is_undone: false,
        }
    }
}

impl Useless {
    fn into_error(self) -> io::Error {
        if self.is_undone {
            undone(self.why)
        } else {
            io::Error::other(self.why)
        }
    }
}

/// Our own certificate and its key: both the text itself, or both a path. Errors are shown and logged, so they say nothing of
/// either, not even what was taken for a path.
fn own(options: &Options<'_>, find: Find<'_>) -> Result<CertifiedKey, Useless> {
    fn parse(certificate: &str, key: &str) -> Result<CertifiedKey, Useless> {
        let (mut chain, mut others) = (Vec::new(), Vec::new());
        for (label, der) in blocks(certificate) {
            match label {
                "CERTIFICATE" => chain.push(CertificateDer::from(der)),
                _ => others.push(label),
            }
        }
        if chain.is_empty() {
            let why = match others[..] {
                [] => "tls: failed to find any PEM data in certificate input",
                [one] if one.ends_with("PRIVATE KEY") => {
                    "tls: failed to find certificate PEM data in certificate input, but did find a private key; PEM inputs may have been switched"
                }
                _ => "tls: failed to find \"CERTIFICATE\" PEM block in certificate input",
            };
            return Err(why.into());
        }
        let mut found = blocks(key);
        let is_key = |(label, _): &(&str, _)| format!(" {label}").ends_with(" PRIVATE KEY");
        let Some(at) = found.iter().position(is_key) else {
            let why = match found[..] {
                [] => "tls: failed to find any PEM data in key input",
                [("CERTIFICATE", _)] => {
                    "tls: found a certificate rather than a key in the PEM for the private key"
                }
                _ => {
                    "tls: failed to find PEM block with type ending in \"PRIVATE KEY\" in key input"
                }
            };
            return Err(why.into());
        };
        let (_, key) = found.swap_remove(at);
        fitting(chain, key)
    }
    let (certificate, key) = (options.certificate, options.private_key);
    parse(certificate, key).or_else(|as_text| {
        let read = |path| {
            let path = find(path).map_err(|_| "no file that may be read")?;
            let text = fs::read(path).map_err(|why| Useless::from(&*why.to_string()))?;
            Ok::<_, Useless>(String::from_utf8_lossy(&text).into_owned())
        };
        let as_path = || parse(&read(certificate)?, &read(key)?);
        as_path().map_err(|as_path| Useless {
            why: format!(
                "parse certificate failed, maybe format error:{}, or path error: {}",
                as_text.why, as_path.why
            ),
            is_undone: as_text.is_undone || as_path.is_undone,
        })
    })
}

/// Takes off that an error was not expected, which `rustls` puts in front of what is said here about a server, and lets its kind
/// say whether this core lacks something.
fn plain(why: io::Error) -> io::Error {
    let why = beyond::told(why);
    let inner = why
        .get_ref()
        .and_then(|why| why.downcast_ref::<rustls::Error>());
    match inner {
        Some(rustls::Error::General(said)) => io::Error::new(why.kind(), said.clone()),
        _ => why,
    }
}

const NO_KEY: &str = "tls: failed to parse private key";

/// Puts our certificate and its key together. `rustls` would read more of the certificate, and refuse one of version 1.
fn fitting(chain: Vec<CertificateDer<'static>>, key: Vec<u8>) -> Result<CertifiedKey, Useless> {
    // What kind it is of, all that says so, and the key itself. Go does not look at what comes behind them.
    fn parts(key: &[u8]) -> Option<[&[u8]; 3]> {
        let mut fields = issuer::expect(&mut &*key, issuer::SEQUENCE)?;
        let whole = issuer::expect(&mut fields, issuer::SEQUENCE)?;
        let kind = issuer::expect(&mut &*whole, issuer::NAME)?;
        Some([kind, whole, issuer::expect(&mut fields, issuer::BITS)?])
    }
    let own = chain.first().filter(|own| issuer::is_whole(own));
    let of_chain = own.and_then(|own| issuer::key(own));
    let of_chain = of_chain.as_deref().and_then(parts);
    let of_chain = of_chain.ok_or("x509: malformed certificate")?;
    let useless = Useless {
        why: NO_KEY.to_owned(),
        is_undone: beyond::is_key_of(&key, of_chain),
    };
    // There are three ways to write one. The label does not say which, and one that is none of them says nothing.
    let key = match PrivateKeyDer::try_from(key) {
        Ok(key) => CRYPTO.key_provider.load_private_key(key).ok(),
        Err(_) => None,
    };
    let key = key.ok_or(useless)?;
    if let Some(public) = key.public_key() {
        let public = parts(&public).ok_or(NO_KEY)?;
        if public[0] != of_chain[0] {
            return Err("tls: private key type does not match public key type".into());
        }
        if public != of_chain {
            return Err("tls: private key does not match public key".into());
        }
    }
    Ok(CertifiedKey::new(chain, key))
}

impl Options<'_> {
    /// Refuses what mihomo refuses before there is a connection: a fingerprint that is none, and a certificate of our own
    /// that cannot be read or has another key.
    pub fn check(&self, find: Find<'_>) -> Result<(), Error> {
        if !self.fingerprint.is_empty() {
            pin(self.fingerprint)?;
        }
        if self.certificate.is_empty() && self.private_key.is_empty() {
            return Ok(());
        }
        match own(self, find) {
            Err(useless) if !useless.is_undone => Err(Error(useless.why)),
            _ => Ok(()),
        }
    }

    fn trust(&self) -> io::Result<Trust> {
        let other = match self.name_cert_verify {
            "" => None,
            other => Some(server_name(other)?),
        };
        Ok(if !self.fingerprint.is_empty() {
            let pinned = pin(self.fingerprint).map_err(|why| io::Error::other(why.0))?;
            Trust::One(pinned, other)
        } else if self.skip_cert_verify && other.is_none() {
            Trust::Anyone
        } else {
            Trust::System(other)
        })
    }

    /// Greets a server. What goes over the stream that comes out is for it alone. Notes whether the server showed a certificate.
    ///
    /// # Errors
    /// Returns what is wrong with the options, the certificate or the greeting.
    async fn connect(
        &self,
        stream: BoxStream,
        find: Find<'_>,
        is_shown: &Arc<AtomicBool>,
    ) -> io::Result<BoxStream> {
        let name = name_of(self.name)?;
        let connector = TlsConnector::from(Arc::new(self.config(find, is_shown).map_err(plain)?));
        let greeted = connector.connect(name, Records::new(stream)).await;
        let greeted = greeted.map_err(plain)?;
        let chosen = greeted.get_ref().1.alpn_protocol().unwrap_or_default();
        if !self.needed.is_empty() && chosen != self.needed.as_bytes() {
            // In the words of the reference, which has none for a server that chose nothing.
            let (chosen, needed) = (String::from_utf8_lossy(chosen), self.needed);
            let why = format!("http2: unexpected ALPN protocol {chosen}, want {needed}");
            return Err(io::Error::other(why));
        }
        Ok(Box::new(Greeted(greeted)))
    }

    /// Whether a server that refused our greeting takes that of the reference. It does not say why, so that it has to be asked.
    async fn is_beyond(&self, way: &dyn Way) -> bool {
        let asked = async {
            let name = name_of(self.name)?;
            offer::is_taken(way.stream().await?, &name, self.protocols).await
        };
        asked.await.unwrap_or(false)
    }

    fn config(&self, find: Find<'_>, is_shown: &Arc<AtomicBool>) -> io::Result<ClientConfig> {
        // As Go says it. What this is built on would send nonsense, or panic.
        if !(self.protocols.iter()).all(|one| (1..=255).contains(&one.len())) {
            return Err(io::Error::other("tls: invalid NextProtos value"));
        }
        let length: usize = self.protocols.iter().map(|one| 1 + one.len()).sum();
        if length > PROTOCOLS {
            const LONG: &str = "tls: NextProtos values too large";
            return Err(if length > PROTOCOLS_OF_GO {
                io::Error::other(LONG)
            } else {
                undone(LONG)
            });
        }
        let verifier = Verifier {
            trust: self.trust()?,
            ask: check,
            is_shown: Arc::clone(is_shown),
        };
        let builder = ClientConfig::builder_with_provider(Arc::clone(&CRYPTO))
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier));
        let mut config = if self.certificate.is_empty() && self.private_key.is_empty() {
            builder.with_no_client_auth()
        } else {
            let own = own(self, find).map_err(Useless::into_error)?;
            builder.with_client_cert_resolver(Arc::new(SingleCertAndKey::from(own)))
        };
        // A session that goes on shows a server, and whoever looks on, who came before. The reference keeps none, either.
        config.resumption = Resumption::disabled();
        config.alpn_protocols = (self.protocols.iter())
            .map(|name| name.as_bytes().to_vec())
            .collect();
        Ok(config)
    }
}

/// Opens a connection to a server, and greets it if there is something to greet it with.
///
/// # Errors
/// Returns why there is none, or why the server is not trusted.
pub async fn open(way: &dyn Way, options: Option<Options<'_>>) -> io::Result<BoxStream> {
    let start = format!("{} connect error: ", way.name());
    let stream = way.stream().await.map_err(|why| {
        // The way may have named the server already.
        let said = why.to_string();
        let bare = said.strip_prefix("Clash Core: ").unwrap_or(&said);
        let said = bare.strip_prefix(&start).unwrap_or(&said);
        io::Error::new(why.kind(), Error(format!("{start}{said}")))
    })?;
    let Some(options) = options else {
        return Ok(stream);
    };
    let is_shown = Arc::default();
    let find = |path: &str| way.file(path);
    let why = match options.connect(stream, &find, &is_shown).await {
        Ok(stream) => return Ok(stream),
        Err(why) => why,
    };
    if why.kind() == io::ErrorKind::Unsupported {
        return Err(undone(Error(format!("{start}{why}"))));
    }
    if is_refusal(&why) && !is_shown.load(Ordering::Relaxed) && options.is_beyond(way).await {
        let why = format!("{start}{why}, and the cipher or key that it wants is not supported yet");
        return Err(undone(Error(why)));
    }
    Err(broken(format!("{start}{why}")))
}

/// Whether a server found nothing that it takes in what it was offered.
fn is_refusal(why: &io::Error) -> bool {
    use AlertDescription as A;
    let inner = (why.get_ref()).and_then(|why| why.downcast_ref::<rustls::Error>());
    matches!(
        inner,
        Some(rustls::Error::AlertReceived(
            A::HandshakeFailure | A::InsufficientSecurity
        ))
    )
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter, duplex};
    use tokio::time::timeout;

    use std::io::{self, ErrorKind};
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, CustomExtension,
        ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PKCS_ED25519,
    };
    use rustls::internal::msgs::codec::Codec;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use rustls::server::{Acceptor, WebPkiClientVerifier};
    use rustls::sign::{CertifiedKey, SingleCertAndKey};
    use rustls::version::{TLS12, TLS13};
    use rustls::{
        DigitallySignedStruct, HandshakeKind, RootCertStore, ServerConfig, SignatureScheme,
        SupportedProtocolVersion,
    };
    use sha2::{Digest, Sha256};
    use tokio_rustls::{LazyConfigAcceptor, TlsAcceptor, TlsConnector};

    use super::{
        Options, Resumption, ServerCertVerifier, Trust, UnixTime, Verifier, issuer as reader, open,
        own, pin, server_name,
    };
    use crate::Error;
    use crate::config::IpVersion;
    use crate::packets::BoxPackets;
    use crate::proxies::testing::Near;
    use crate::proxies::{Opening, Way};
    use crate::stream::BoxStream;
    use crate::tls::CRYPTO;

    type Issuer = CertifiedIssuer<'static, KeyPair>;

    /// One that may sign others, unless `change` says something else.
    fn issuer(by: Option<&Issuer>, change: impl FnOnce(&mut CertificateParams)) -> Issuer {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        let name = if by.is_some() { "between" } else { "root" };
        (params.distinguished_name).push(rcgen::DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        change(&mut params);
        let key = KeyPair::generate().unwrap();
        match by {
            Some(by) => Issuer::signed_by(params, key, by).unwrap(),
            None => Issuer::self_signed(params, key).unwrap(),
        }
    }

    /// What a server for a.test and 192.0.2.1 shows: its own certificate, and those that signed it, the nearest first.
    fn shown(by: &[&Issuer]) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        shown_with(by, |_| ())
    }

    fn shown_with(
        by: &[&Issuer],
        change: impl FnOnce(&mut CertificateParams),
    ) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let names = vec!["a.test".to_owned(), "192.0.2.1".to_owned()];
        let key = KeyPair::generate().unwrap();
        let mut own = CertificateParams::new(names).unwrap();
        change(&mut own);
        let own = own.signed_by(&key, by[0]).unwrap();
        let others = by.iter().map(|one| one.der().clone());
        let chain = std::iter::once(own.der().clone()).chain(others).collect();
        (chain, PrivateKeyDer::Pkcs8(key.serialize_der().into()))
    }

    fn digest(one: &[u8]) -> String {
        let digest: [u8; 32] = Sha256::digest(one).into();
        digest.map(|byte| format!("{byte:02x}")).concat()
    }

    /// Greets a server that shows this. Gives why one of the two did not want the other.
    async fn greet(
        shown: &(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>),
        clients: Option<&Issuer>,
        options: Options<'_>,
    ) -> Result<(), String> {
        let setup = ServerConfig::builder_with_provider(Arc::clone(&CRYPTO))
            .with_safe_default_protocol_versions()
            .unwrap();
        let setup = if let Some(issuer) = clients {
            let mut roots = RootCertStore::empty();
            roots.add(issuer.der().clone()).unwrap();
            let known =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&CRYPTO));
            setup.with_client_cert_verifier(known.build().unwrap())
        } else {
            setup.with_no_client_auth()
        };
        let setup = setup.with_single_cert(shown.0.clone(), shown.1.clone_key());
        let greeter = TlsAcceptor::from(Arc::new(setup.unwrap()));
        let (near, server) = Near::new().await;
        let (ours, theirs) = tokio::join!(
            async {
                let mut stream = open(&near, Some(options)).await?;
                stream.write_all(b"hello").await?;
                stream.flush().await?;
                Ok::<_, std::io::Error>(stream)
            },
            async {
                let mut stream = greeter.accept(server.stream).await?;
                let mut heard = [0; 5];
                stream.read_exact(&mut heard).await?;
                assert_eq!(&heard, b"hello");
                Ok::<_, std::io::Error>(stream)
            }
        );
        ours.map_err(|why| why.to_string())?;
        theirs.map_err(|why| why.to_string())?;
        Ok(())
    }

    #[tokio::test]
    async fn a_server_is_trusted_as_the_profile_says() {
        let root = issuer(None, |_| ());
        let other = issuer(None, |_| ());
        let shown = shown(&[&root]);
        let (own, root, other) = (digest(&shown.0[0]), digest(root.der()), digest(other.der()));
        for (name, pinned, verify, skip, is_trusted) in [
            // The system does not know it.
            ("a.test", "", "", false, false),
            ("a.test", "", "", true, true),
            ("b.test", "", "", true, true),
            ("a.test", "", "a.test", true, false),
            // Its own, whatever it is for.
            ("a.test", &*own, "", false, true),
            ("b.test", &own, "b.test", false, true),
            // The one that signed it.
            ("a.test", &root, "", false, true),
            ("b.test", &root, "", false, false),
            ("b.test", &root, "", true, false),
            ("b.test", &root, "a.test", false, true),
            ("a.test", &root, "b.test", false, false),
            ("b.test", &root, "192.0.2.1", false, true),
            ("a.test", &root, "192.0.2.2", false, false),
            // An address is not sent, so that there is no name to compare.
            ("192.0.2.2", &root, "", false, true),
            // Where an address is good is not for the server, and is no part of a name.
            ("fe80::1%en0", &root, "", false, true),
            ("[fe80::1%en0]", &own, "", false, true),
            ("fe80::1%en0", "", "", true, true),
            ("fe80::1%en0", "", "", false, false),
            ("fe80::1%a%b", "", "", true, false),
            ("a.test%en0", "", "", true, false),
            ("a.test", &other, "", true, false),
        ] {
            let options = Options {
                name,
                fingerprint: pinned,
                name_cert_verify: verify,
                skip_cert_verify: skip,
                ..Options::default()
            };
            let greeted = greet(&shown, None, options).await;
            let case = format!("{name} {pinned} {verify} {skip}: {greeted:?}");
            assert_eq!(greeted.is_ok(), is_trusted, "{case}");
        }
    }

    /// The system knows none of the certificates here, so that something else has to answer for it.
    #[test]
    fn the_system_is_asked_for_the_name_to_verify() {
        let (chain, _) = shown(&[&issuer(None, |_| ())]);
        for (verify, asked) in [("", "a.test"), ("b.test", "b.test")] {
            for skip_cert_verify in [false, true] {
                let options = Options {
                    name: "a.test",
                    name_cert_verify: verify,
                    skip_cert_verify,
                    ..Options::default()
                };
                let trust = options.trust().unwrap();
                if skip_cert_verify && verify.is_empty() {
                    assert!(matches!(trust, Trust::Anyone));
                    continue;
                }
                let told = |ask| {
                    let trust = options.trust().unwrap();
                    let name = server_name(options.name).unwrap();
                    let now = UnixTime::since_unix_epoch(Duration::from_secs(12));
                    let is_shown = Arc::default();
                    Verifier {
                        trust,
                        ask,
                        is_shown,
                    }
                    .verify_server_cert(&chain[0], &chain[1..], &name, b"ocsp", now)
                    .map(|_| ())
                    .map_err(|why| why.to_string())
                };
                let why = told(|chain, name, ocsp, now| {
                    let (count, now) = (chain.len(), now.as_secs());
                    let ocsp = str::from_utf8(ocsp).unwrap();
                    let said = format!("{count} for {} with {ocsp} at {now}", name.to_str());
                    Err(rustls::Error::General(said))
                });
                assert_eq!(
                    why,
                    Err(format!("unexpected error: 2 for {asked} with ocsp at 12"))
                );
                assert_eq!(told(|_, _, _, _| Ok(())), Ok(()));
            }
        }
    }

    #[tokio::test]
    async fn a_pinned_issuer_has_to_be_good_itself() {
        let few = |count| IsCa::Ca(BasicConstraints::Constrained(count));
        let good = issuer(None, |_| ());
        let between = issuer(Some(&good), |_| ());
        let old = issuer(None, |it| it.not_after = rcgen::date_time_ymd(2002, 1, 1));
        let early = issuer(None, |it| it.not_before = rcgen::date_time_ymd(2999, 1, 1));
        let none = issuer(None, |it| it.is_ca = IsCa::ExplicitNoCa);
        let one = issuer(None, |it| it.is_ca = few(1));
        let behind_one = issuer(Some(&one), |_| ());
        let last = issuer(None, |it| it.is_ca = few(0));
        let behind_last = issuer(Some(&last), |_| ());
        let of_clients = issuer(None, |it| {
            it.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        });
        let no_signer = issuer(Some(&good), |it| {
            it.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        });
        let old_between = issuer(Some(&good), |it| {
            it.not_after = rcgen::date_time_ymd(2002, 1, 1);
        });
        let of_anyone = issuer(Some(&good), |it| {
            it.extended_key_usages = vec![ExtendedKeyUsagePurpose::Any];
        });
        for (case, chain, is_trusted) in [
            ("may not sign", vec![&no_signer, &good], false),
            ("for anyone", vec![&of_anyone, &good], true),
            ("expired between", vec![&old_between, &good], false),
            ("good", vec![&good], true),
            ("one between", vec![&between, &good], true),
            ("expired", vec![&old], false),
            ("not yet", vec![&early], false),
            ("no authority", vec![&none], false),
            ("one may be between", vec![&behind_one, &one], true),
            ("none may be between", vec![&behind_last, &last], false),
            ("none is between", vec![&last], true),
            ("for clients", vec![&of_clients], false),
        ] {
            let pinned = digest(chain[chain.len() - 1].der());
            let options = Options {
                name: "a.test",
                fingerprint: &pinned,
                ..Options::default()
            };
            let greeted = greet(&shown(&chain), None, options).await;
            assert_eq!(greeted.is_ok(), is_trusted, "{case}: {greeted:?}");
        }
    }

    /// Go does not mind limits for directories that need not be understood, and compares mailboxes and links.
    #[tokio::test]
    async fn a_pinned_issuer_may_limit_any_names() {
        use rcgen::{GeneralSubtree, NameConstraints, SanType, string::Ia5String};
        const DIRECTORY: &[u8] = &[
            0x30, 0x13, 0xa1, 0x11, 0x30, 0x0f, 0xa4, 0x0d, 0x30, 0x0b, 0x31, 0x09, 0x30, 0x07,
            0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x00,
        ];
        let text = |text: &str| Ia5String::try_from(text).unwrap();
        let mailbox = SanType::Rfc822Name(text("me@a.test"));
        let link = SanType::URI(text("https://a.test/me"));
        let allowed = |permitted_subtrees| NameConstraints {
            permitted_subtrees,
            excluded_subtrees: Vec::new(),
        };
        let mailboxes = |domain: &str| vec![GeneralSubtree::Rfc822Name(domain.to_owned())];
        let hosts = |domain: &str| vec![GeneralSubtree::DnsName(domain.to_owned())];
        for (limits, names, is_trusted) in [
            (None, vec![], true),
            (None, vec![mailbox.clone()], true),
            (Some(mailboxes("a.test")), vec![], true),
            (Some(mailboxes("a.test")), vec![mailbox.clone()], true),
            (Some(mailboxes("a.test")), vec![link.clone()], true),
            (Some(mailboxes("b.test")), vec![mailbox.clone()], false),
            // What it says about hosts counts as before.
            (Some(hosts("a.test")), vec![mailbox.clone()], true),
            (Some(hosts("b.test")), vec![], false),
            // Nobody can read it.
            (Some(mailboxes(".")), vec![], false),
        ] {
            let case = format!("{limits:?} {names:?}");
            let root = issuer(None, |it| match limits {
                Some(limits) => it.name_constraints = Some(allowed(limits)),
                None => {
                    let limits =
                        CustomExtension::from_oid_content(&[2, 5, 29, 30], DIRECTORY.into());
                    it.custom_extensions = vec![limits];
                }
            });
            // Those of one between the two count as well.
            let between = issuer(Some(&root), |it| it.subject_alt_names.clone_from(&names));
            let with = |it: &mut CertificateParams| it.subject_alt_names.extend(names.clone());
            let pinned = digest(root.der());
            let options = Options {
                name: "a.test",
                fingerprint: &pinned,
                ..Options::default()
            };
            for shown in [shown_with(&[&root], with), shown(&[&between, &root])] {
                let greeted = greet(&shown, None, options).await;
                assert_eq!(greeted.is_ok(), is_trusted, "{case}: {greeted:?}");
            }
        }
    }

    /// Runs a test in a process of its own, for which the system has just the roots in one file.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_server_that_the_system_knows_is_trusted() {
        let folder = std::env::temp_dir().join(format!("clash-known-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact"])
            .arg(
                concat!(module_path!(), "::with_a_root_of_our_own")
                    .split_once("::")
                    .unwrap()
                    .1,
            )
            .env("SSL_CERT_FILE", folder.join("roots.pem"))
            .env("CLASH_TEST_ROOTS", folder.join("roots.pem"))
            .env_remove("SSL_CERT_DIR")
            .output();
        std::fs::remove_dir_all(&folder).unwrap();
        let output = output.unwrap();
        let said = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && said.contains("1 passed"),
            "{said}"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "another test starts it, with a file for the roots"]
    async fn with_a_root_of_our_own() {
        let (root, other) = (issuer(None, |_| ()), issuer(None, |_| ()));
        // Someone may have a file of this system there.
        let file = std::env::var_os("CLASH_TEST_ROOTS").expect("another test starts this");
        std::fs::write(file, root.pem()).unwrap();
        for (by, name, verify, is_trusted) in [
            (&root, "a.test", "", true),
            (&root, "b.test", "", false),
            (&root, "b.test", "a.test", true),
            (&other, "a.test", "", false),
        ] {
            let options = Options {
                name,
                name_cert_verify: verify,
                ..Options::default()
            };
            let greeted = greet(&shown(&[by]), None, options).await;
            assert_eq!(greeted.is_ok(), is_trusted, "{name} {verify}: {greeted:?}");
        }
    }

    #[tokio::test]
    async fn what_a_server_shows_has_to_be_good_now() {
        let root = issuer(None, |_| ());
        let pinned = digest(root.der());
        for (from, until, is_trusted) in
            [(2001, 2999, true), (2001, 2002, false), (2998, 2999, false)]
        {
            let shown = shown_with(&[&root], |it| {
                it.not_before = rcgen::date_time_ymd(from, 1, 1);
                it.not_after = rcgen::date_time_ymd(until, 1, 1);
            });
            let options = Options {
                name: "a.test",
                fingerprint: &pinned,
                ..Options::default()
            };
            let greeted = greet(&shown, None, options).await;
            assert_eq!(greeted.is_ok(), is_trusted, "{from} {until}: {greeted:?}");
        }
    }

    #[tokio::test]
    async fn a_server_shows_what_is_for_servers() {
        use ExtendedKeyUsagePurpose::{Any, ClientAuth, ServerAuth};
        let root = issuer(None, |_| ());
        for (purposes, is_trusted) in [
            (vec![], true),
            (vec![ServerAuth], true),
            (vec![ClientAuth, Any], true),
            (vec![ClientAuth], false),
        ] {
            let case = format!("{purposes:?}");
            let shown = shown_with(&[&root], |it| it.extended_key_usages = purposes);
            let pinned = digest(root.der());
            let options = Options {
                name: "a.test",
                fingerprint: &pinned,
                ..Options::default()
            };
            let greeted = greet(&shown, None, options).await;
            assert_eq!(greeted.is_ok(), is_trusted, "{case}: {greeted:?}");
        }
    }

    fn tagged(tag: u8, held: &[u8]) -> Vec<u8> {
        let length = held.len() as u16;
        let [high, low] = length.to_be_bytes();
        match length {
            0..=0x7f => [&[tag, low], held].concat(),
            0x80..=0xff => [&[tag, 0x81, low], held].concat(),
            _ => [&[tag, 0x82, high, low], held].concat(),
        }
    }

    /// Makes a certificate of version 1 of another: without the version, and without extensions. Its signature is wrong then.
    fn first_version(of: &[u8]) -> CertificateDer<'static> {
        let mut whole = reader::expect(&mut &*of, reader::SEQUENCE).unwrap();
        let mut fields = reader::expect(&mut whole, reader::SEQUENCE).unwrap();
        let mut kept = Vec::new();
        while let Some((tag, held)) = reader::take(&mut fields) {
            if ![reader::VERSION, reader::EXTENSIONS].contains(&tag) {
                kept.extend(tagged(tag, held));
            }
        }
        let fields = tagged(reader::SEQUENCE, &kept);
        tagged(reader::SEQUENCE, &[&fields, whole].concat()).into()
    }

    /// Nobody looks at more than the key if everyone is trusted, or this very certificate.
    #[tokio::test]
    async fn a_certificate_that_is_not_read_may_be_odd() {
        let root = issuer(None, |_| ());
        let unknown = shown_with(&[&root], |it| {
            let mut unknown = CustomExtension::from_oid_content(&[1, 2, 3, 4], vec![5, 0]);
            unknown.set_criticality(true);
            it.custom_extensions = vec![unknown];
        });
        let mut old = shown(&[&root]);
        old.0[0] = first_version(&old.0[0]);
        for shown in [unknown, old] {
            let (own, root) = (digest(&shown.0[0]), digest(root.der()));
            for (pinned, skip_cert_verify, is_trusted) in
                [("", true, true), (&own, false, true), (&root, false, false)]
            {
                for version in [&TLS12, &TLS13] {
                    let options = Options {
                        name: "a.test",
                        fingerprint: pinned,
                        skip_cert_verify,
                        ..Options::default()
                    };
                    let why = met(&shown.0, &shown.1, version, options).await;
                    assert_eq!(why.is_none(), is_trusted, "{pinned} {version:?}: {why:?}");
                }
            }
        }
    }

    /// It had no way to say whether it may sign, so that it may, as in Go.
    #[tokio::test]
    async fn an_issuer_of_version_1_can_be_pinned() {
        let root = issuer(None, |_| ());
        let mut shown = shown(&[&root]);
        shown.0[1] = first_version(root.der());
        for (name, is_trusted) in [("a.test", true), ("b.test", false)] {
            let pinned = digest(&shown.0[1]);
            let options = Options {
                name,
                fingerprint: &pinned,
                ..Options::default()
            };
            let greeted = greet(&shown, None, options).await;
            assert_eq!(greeted.is_ok(), is_trusted, "{name}: {greeted:?}");
        }
    }

    /// Some servers just leave, as they do without TLS. That is no error unless they do it in the middle of something.
    #[tokio::test]
    async fn a_server_may_leave_without_a_word() {
        let root = issuer(None, |_| ());
        let shown = shown(&[&root]);
        for (rest, is_end) in [
            (&[][..], true),
            (&[23, 3], false),
            (&[23, 3, 3, 0, 50], false),
            (&[23, 3, 3, 0, 50, 1, 2], false),
            // All of one, but not from the server.
            (&[&[23, 3, 3, 0, 32][..], &[7; 32]].concat(), false),
        ] {
            let setup = ServerConfig::builder_with_provider(Arc::clone(&CRYPTO))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(shown.0.clone(), shown.1.clone_key());
            let greeter = TlsAcceptor::from(Arc::new(setup.unwrap()));
            let (near, server) = Near::new().await;
            let options = Options {
                name: "a.test",
                skip_cert_verify: true,
                ..Options::default()
            };
            let (hears, was_heard) = tokio::sync::oneshot::channel();
            let served = async {
                let mut stream = greeter.accept(server.stream).await.unwrap();
                stream.write_all(b"bye").await.unwrap();
                stream.flush().await.unwrap();
                let (mut stream, _) = stream.into_inner();
                // What is no good can take with it what came before.
                was_heard.await.unwrap();
                stream.write_all(rest).await.unwrap();
            };
            let client = async {
                let mut stream = open(&near, Some(options)).await.unwrap();
                let mut heard = [0; 3];
                stream.read_exact(&mut heard).await.unwrap();
                assert_eq!(&heard, b"bye");
                hears.send(()).unwrap();
                stream
            };
            let (mut stream, ()) = tokio::join!(client, served);
            let end = stream.read_to_end(&mut Vec::new()).await;
            assert_eq!(end.as_ref().ok(), is_end.then_some(&0), "{rest:?}: {end:?}");
            assert_eq!(stream.read(&mut [0; 1]).await.is_ok(), is_end);
        }
    }

    /// Servers send more than what is needed in front of the one that is pinned. What is behind it is not looked at.
    #[tokio::test]
    async fn only_what_leads_to_a_pinned_issuer_counts() {
        let few = |count| IsCa::Ca(BasicConstraints::Constrained(count));
        let root = issuer(None, |it| it.is_ca = few(1));
        let between = issuer(Some(&root), |_| ());
        let pinned = digest(root.der());
        let options = Options {
            name: "a.test",
            fingerprint: &pinned,
            ..Options::default()
        };
        let other = issuer(None, |_| ());
        let good = shown(&[&between, &root]);
        for more in [good.0[0].clone(), other.der().clone()] {
            let mut shown = (good.0.clone(), good.1.clone_key());
            shown.0.insert(1, more);
            assert_eq!(greet(&shown, None, options).await, Ok(()));
        }
        // What is behind it is not looked at.
        let (chain, key) = good;
        let chain = vec![chain[0].clone(), chain[2].clone(), chain[1].clone()];
        let why = greet(&(chain, key), None, options).await.unwrap_err();
        assert!(why.contains("UnknownIssuer"), "{why}");
    }

    #[tokio::test]
    async fn a_server_gets_the_certificate_of_the_profile() {
        let root = issuer(None, |_| ());
        let shown = shown(&[&root]);
        let key = KeyPair::generate().unwrap();
        let own = CertificateParams::new(Vec::new()).unwrap();
        let own = own.signed_by(&key, &root).unwrap();
        let (own, key) = (own.pem(), key.serialize_pem());
        assert!(CertificateDer::from_pem_slice(own.as_bytes()).is_ok());
        let options = Options {
            name: "a.test",
            skip_cert_verify: true,
            ..Options::default()
        };
        assert!(greet(&shown, Some(&root), options).await.is_err());
        let with = Options {
            certificate: &own,
            private_key: &key,
            ..options
        };
        assert_eq!(greet(&shown, Some(&root), with).await, Ok(()));
        // Half of it is not none.
        for (certificate, private_key) in [(&*own, "none"), (&own, ""), ("", &key)] {
            let wrong = Options {
                certificate,
                private_key,
                ..options
            };
            let why = greet(&shown, None, wrong).await.unwrap_err();
            assert!(why.contains("parse certificate failed"), "{why}");
            // A profile may be refused for it as well.
            let why = wrong
                .check(&|_| Err(Error("no file".to_owned())))
                .err()
                .map(|why| why.0);
            let why = why.expect("an error");
            assert!(why.starts_with("parse certificate failed"), "{why}");
        }
        assert_eq!(with.check(&|_| unreachable!("no file")), Ok(()));
        assert_eq!(options.check(&|_| unreachable!("no file")), Ok(()));
    }

    /// Go tries all three ways to write a key, whatever the label says.
    #[tokio::test]
    async fn the_label_of_a_key_is_not_looked_at() {
        let root = issuer(None, |_| ());
        let shown = shown(&[&root]);
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let own = CertificateParams::new(Vec::new()).unwrap();
        let own = own.signed_by(&key, &root).unwrap().pem();
        let whole = key.serialize_der();
        // The version, the curve, and the key itself with its public half.
        let mut fields = reader::expect(&mut &*whole, reader::SEQUENCE).unwrap();
        reader::take(&mut fields).unwrap();
        reader::take(&mut fields).unwrap();
        let (_, inner) = reader::take(&mut fields).unwrap();
        let mut inner = reader::expect(&mut &*inner, reader::SEQUENCE).unwrap();
        reader::take(&mut inner).unwrap();
        let (_, secret) = reader::take(&mut inner).unwrap();
        const CURVE: &[u8] = &[0xa0, 10, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];
        let public = [&[0][..], key.public_key_raw()].concat();
        let public = tagged(0xa1, &tagged(3, &public));
        let plain = [&[2, 1, 1], &*tagged(4, secret), CURVE, &public].concat();
        let plain = tagged(0x30, &plain);
        for (label, der) in [
            ("PRIVATE KEY", &whole),
            ("EC PRIVATE KEY", &plain),
            ("PRIVATE KEY", &plain),
            ("ECDSA PRIVATE KEY", &plain),
            ("ANY PRIVATE KEY", &whole),
            ("EC PRIVATE KEY", &whole),
            ("RSA PRIVATE KEY", &plain),
        ] {
            let text = crate::base64::encode(der);
            let key = format!("-----BEGIN {label}-----\n{text}\n-----END {label}-----\n");
            let options = Options {
                name: "a.test",
                skip_cert_verify: true,
                certificate: &own,
                private_key: &key,
                ..Options::default()
            };
            let greeted = greet(&shown, Some(&root), options).await;
            assert_eq!(greeted, Ok(()), "{label} {}", der.len());
        }
    }

    /// In the words of Go, but without the labels of other blocks, as nobody knows what was taken for one.
    #[test]
    fn what_is_wrong_with_our_certificate_is_said() {
        let key = KeyPair::generate().unwrap();
        let own = CertificateParams::new(Vec::new()).unwrap();
        let (own, key) = (own.self_signed(&key).unwrap().pem(), key.serialize_pem());
        let other = own.replace("CERTIFICATE", "OTHER");
        let (twice, two) = (format!("{other}{other}"), format!("{own}{other}"));
        let empty = key.lines().enumerate().filter(|(at, _)| *at != 1);
        let empty: Vec<_> = empty.map(|(_, line)| line).collect();
        let others = KeyPair::generate().unwrap().serialize_pem();
        let another_kind = KeyPair::generate_for(&PKCS_ED25519)
            .unwrap()
            .serialize_pem();
        for (certificate, private_key, why) in [
            (
                "",
                &*key,
                "failed to find any PEM data in certificate input",
            ),
            (
                &key,
                &own,
                "but did find a private key; PEM inputs may have been switched",
            ),
            (
                &other,
                &key,
                "failed to find \"CERTIFICATE\" PEM block in certificate input",
            ),
            (
                &twice,
                &key,
                "failed to find \"CERTIFICATE\" PEM block in certificate input",
            ),
            (&own, "", "failed to find any PEM data in key input"),
            (
                &own,
                &own,
                "found a certificate rather than a key in the PEM for the private key",
            ),
            (
                &own,
                &two,
                "failed to find PEM block with type ending in \"PRIVATE KEY\" in key input",
            ),
            (
                &own,
                &key.replace("PRIVATE", "XPRIVATE"),
                "failed to find PEM block with type ending in \"PRIVATE KEY\" in key input",
            ),
            (&own, &empty.join("\n"), "tls: failed to parse private key"),
            (&own, &others, "tls: private key does not match public key"),
            (
                &own,
                &another_kind,
                "tls: private key type does not match public key type",
            ),
        ] {
            let options = Options {
                certificate,
                private_key,
                ..Options::default()
            };
            let said = options.check(&|_| Err(Error(String::new())));
            let said = said.unwrap_err().0;
            let said = said.split_once(", or path error: ").unwrap().0;
            assert!(said.ends_with(why), "{said}");
        }
    }

    /// A server would refuse it, and nobody would know why.
    #[test]
    fn a_damaged_certificate_of_our_own_is_refused() {
        let key = KeyPair::generate().unwrap();
        let mut own = CertificateParams::new(vec!["a.test".to_owned()]).unwrap();
        own.is_ca = IsCa::ExplicitNoCa;
        let own = own.self_signed(&key).unwrap();
        let key = key.serialize_pem();
        let check = |der: &[u8]| {
            let text = crate::base64::encode(der);
            let text = format!("-----BEGIN CERTIFICATE-----\n{text}\n-----END CERTIFICATE-----\n");
            let options = Options {
                certificate: &text,
                private_key: &key,
                ..Options::default()
            };
            let refused = options.check(&|_| Err(Error(String::new()))).err()?;
            let said = refused.0.split_once(", or path error: ").unwrap().0;
            Some(said.rsplit_once("format error:").unwrap().1.to_owned())
        };
        let malformed = || Some("x509: malformed certificate".to_owned());
        let der = &**own.der();
        assert_eq!(check(der), None);
        let more = [der, &[0]].concat();
        assert_eq!(check(&more), malformed());
        // What is in it, how it is signed, and the signature.
        let inside = reader::expect(&mut &*der, reader::SEQUENCE).unwrap();
        let mut rest = inside;
        let fields = reader::expect(&mut rest, reader::SEQUENCE).unwrap();
        let (fields, algorithm) = (tagged(0x30, fields), rest);
        let signature_at = 2 + usize::from(algorithm[1]);
        let (algorithm, signature) = algorithm.split_at(signature_at);
        assert_eq!(check(&tagged(0x30, inside)), None);
        let damaged = [
            fields.clone(),
            [&fields, algorithm].concat(),
            [&fields, signature].concat(),
            [&fields, algorithm, algorithm].concat(),
            [&*fields, &[0x30, 0], signature].concat(),
            // So many bits are not in a byte, and there are none without one.
            [&fields, algorithm, &[3, 2, 8, 0]].concat(),
            [&fields, algorithm, &[3, 1, 1]].concat(),
            [&fields, algorithm, &[3, 0]].concat(),
        ];
        for (at, damaged) in damaged.iter().enumerate() {
            assert_eq!(check(&tagged(0x30, damaged)), malformed(), "{at}");
        }
        // Behind the key there are only the extensions, each of them once.
        let inner = reader::expect(&mut &*fields, reader::SEQUENCE).unwrap();
        let at = (0..inner.len()).rfind(|at| {
            let held = reader::expect(&mut &inner[*at..], reader::EXTENSIONS);
            held.is_some_and(|held| at + held.len() + 4 >= inner.len())
        });
        let (before, extensions) = inner.split_at(at.unwrap());
        let extensions = reader::expect(&mut &*extensions, reader::EXTENSIONS).unwrap();
        let extensions = reader::expect(&mut &*extensions, reader::SEQUENCE).unwrap();
        let with = |extensions: &[u8]| {
            let all = tagged(reader::EXTENSIONS, &tagged(0x30, extensions));
            let fields = tagged(0x30, &[before, &all].concat());
            check(&tagged(0x30, &[&fields, algorithm, signature].concat()))
        };
        assert_eq!(with(extensions), None);
        assert_eq!(with(&[]), None);
        // There are three versions, and no number is below zero. Nobody uses two more numbers, but they may be there.
        let change = |from: usize, much: usize, to: &[u8]| {
            let fields = [&inner[..from], to, &inner[from + much..]].concat();
            check(&tagged(
                0x30,
                &[&tagged(0x30, &fields), algorithm, signature].concat(),
            ))
        };
        assert_eq!(inner[..5], [0xa0, 3, 2, 1, 2]);
        assert_eq!(change(0, 5, &[0xa0, 3, 2, 1, 1]), None);
        assert_eq!(change(0, 5, &[0xa0, 3, 2, 1, 3]), malformed());
        let number = 2 + usize::from(inner[6]);
        assert_eq!(change(5, number, &[2, 1, 0x7f]), None);
        assert_eq!(change(5, number, &[2, 1, 0x80]), malformed());
        assert_eq!(change(5, number, &[2, 0]), malformed());
        let numbers = [0x81, 2, 0, 1, 0x82, 2, 0, 1];
        assert_eq!(change(before.len(), 0, &numbers), None);
        let numbers = [&numbers[..], &[0xa3, 0]].concat();
        assert_eq!(change(before.len(), 0, &numbers), malformed());
        assert_eq!(with(&[extensions, extensions].concat()), malformed());
        assert_eq!(with(&extensions[..extensions.len() - 1]), malformed());
        assert_eq!(with(&[0x30, 0]), malformed());
        // The name of one, and then no octets.
        assert_eq!(with(&[0x30, 5, 6, 1, 42, 5, 0]), malformed());
        assert_eq!(with(&[0x30, 5, 6, 1, 42, 4, 0]), None);
    }

    /// What is damaged beside a good one does not count, as in Go.
    #[tokio::test]
    async fn our_certificate_may_have_more_around_it() {
        let root = issuer(None, |_| ());
        let shown = shown(&[&root]);
        let key = KeyPair::generate().unwrap();
        let own = CertificateParams::new(Vec::new()).unwrap();
        let own = own.signed_by(&key, &root).unwrap().pem();
        let key = key.serialize_pem();
        let other = KeyPair::generate().unwrap();
        let noted = |text: &str| text.replacen("-----\n", "-----\nComment: x\n\n", 1);
        let broken = own.replacen("MII", "M!I", 1);
        for (certificate, private_key) in [
            (format!("{own}{broken}"), key.clone()),
            (format!("{broken}{own}"), key.clone()),
            (format!("{own}{}", &own[..90]), key.clone()),
            (format!("{key}{own}"), format!("{own}{key}")),
            (noted(&own), noted(&key)),
            // The first of two keys counts.
            (own.clone(), format!("{key}{}", other.serialize_pem())),
        ] {
            let options = Options {
                name: "a.test",
                skip_cert_verify: true,
                certificate: &certificate,
                private_key: &private_key,
                ..Options::default()
            };
            let greeted = greet(&shown, Some(&root), options).await;
            assert_eq!(greeted, Ok(()), "{certificate}");
        }
    }

    /// `rustls` calls what is said here an unexpected error, which sounds as if something was wrong with the program.
    #[tokio::test]
    async fn why_a_server_is_not_trusted_is_said_as_in_mihomo() {
        let root = issuer(None, |_| ());
        let other = issuer(None, |_| ());
        let (shown, other) = (shown(&[&root]), digest(other.der()));
        let options = Options {
            name: "a.test",
            fingerprint: &other,
            ..Options::default()
        };
        let why = greet(&shown, None, options).await.unwrap_err();
        let expected = "Clash Core: near:1 connect error: certificate fingerprints do not match";
        assert_eq!(why, expected);
    }

    /// Only its key has to fit. Whether it is good is for the server to say.
    #[tokio::test]
    async fn our_certificate_may_be_odd_but_not_that_of_another() {
        let shown = shown(&[&issuer(None, |_| ())]);
        let key = KeyPair::generate().unwrap();
        let own = CertificateParams::new(Vec::new()).unwrap();
        let own = own.self_signed(&key).unwrap();
        let pem = |der: &[u8]| {
            let text = crate::base64::encode(der);
            format!("-----BEGIN CERTIFICATE-----\n{text}\n-----END CERTIFICATE-----\n")
        };
        let (own, old) = (pem(own.der()), pem(&first_version(own.der())));
        let (key, other) = (key.serialize_pem(), KeyPair::generate().unwrap());
        for certificate in [&own, &old] {
            for (private_key, is_good) in [(&key, true), (&other.serialize_pem(), false)] {
                let options = Options {
                    name: "a.test",
                    skip_cert_verify: true,
                    certificate,
                    private_key,
                    ..Options::default()
                };
                let greeted = greet(&shown, None, options).await;
                assert_eq!(greeted.is_ok(), is_good, "{greeted:?}");
                let why = greeted.err().unwrap_or_default();
                assert!(
                    is_good || why.contains("key does not match public key"),
                    "{why}"
                );
            }
        }
    }

    /// Greets a server that shows this and has this key, whether it is the right one or not. Gives why it is not trusted.
    async fn met(
        chain: &[CertificateDer<'static>],
        key: &PrivateKeyDer<'_>,
        version: &'static SupportedProtocolVersion,
        options: Options<'_>,
    ) -> Option<io::Error> {
        let key = CRYPTO.key_provider.load_private_key(key.clone_key());
        let shown = CertifiedKey::new(chain.to_vec(), key.unwrap());
        let setup = ServerConfig::builder_with_provider(Arc::clone(&CRYPTO))
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(shown)));
        let (near, server) = Near::new().await;
        let greeter = TlsAcceptor::from(Arc::new(setup));
        let (opened, _) = tokio::join!(open(&near, Some(options)), greeter.accept(server.stream));
        opened.err()
    }

    /// The same, with the newest version, for a server that is not trusted.
    async fn refused(
        chain: &[CertificateDer<'static>],
        key: &PrivateKeyDer<'_>,
        options: Options<'_>,
    ) -> io::Error {
        let met = met(chain, key, &TLS13, options).await;
        met.expect("an error")
    }

    /// Changes one of the fields of a certificate, by its place behind the version. Its signature is wrong then.
    fn with_field(of: &[u8], at: usize, field: &[u8]) -> CertificateDer<'static> {
        let mut whole = reader::expect(&mut &*of, reader::SEQUENCE).unwrap();
        let mut fields = reader::expect(&mut whole, reader::SEQUENCE).unwrap();
        let mut all = Vec::new();
        while let Some((tag, held)) = reader::take(&mut fields) {
            all.push(tagged(tag, held));
        }
        field.clone_into(&mut all[1 + at]);
        let fields = tagged(reader::SEQUENCE, &all.concat());
        tagged(reader::SEQUENCE, &[&fields, whole].concat()).into()
    }

    /// The place of the key among the fields of a certificate.
    const KEY: usize = 5;

    /// Says of a certificate that it is signed in another way, by the last byte of the name of that.
    fn signed_as(of: &[u8], last: u8) -> CertificateDer<'static> {
        const BY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 3];
        let mut changed = of.to_vec();
        let places: Vec<_> = (0..of.len() - BY.len())
            .filter(|at| &of[*at..at + BY.len()] == BY)
            .collect();
        assert_eq!(places.len(), 2);
        for at in places {
            changed[at + BY.len() - 1] = last;
        }
        changed.into()
    }

    /// A public key as a certificate has it: on a curve, by the end of its name, or one of RSA with so many bits.
    fn key_on(curve: &[u8]) -> Vec<u8> {
        let name = [
            &[6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1][..],
            &tagged(6, curve),
        ]
        .concat();
        let point = [&[0, 4][..], &[7; 132]].concat();
        tagged(0x30, &[tagged(0x30, &name), tagged(3, &point)].concat())
    }

    const P384: &[u8] = &[0x2b, 0x81, 4, 0, 0x22];
    const P521: &[u8] = &[0x2b, 0x81, 4, 0, 0x23];
    const RSA: &[u8] = &[6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1, 5, 0];

    fn key_of_rsa(bits: usize) -> Vec<u8> {
        let numbers = [
            tagged(2, &[&[0][..], &vec![0xff; bits / 8]].concat()),
            tagged(2, &[1, 0, 1]),
        ];
        let numbers = [&[0][..], &tagged(0x30, &numbers.concat())].concat();
        tagged(0x30, &[tagged(0x30, RSA), tagged(3, &numbers)].concat())
    }

    /// The reference takes some certificates that are refused here. Whoever meets one does not know that the server is no good, as
    /// with one that both refuse.
    #[tokio::test]
    async fn what_only_this_core_refuses_is_told_apart() {
        use rcgen::{GeneralSubtree, NameConstraints, SanType, string::Ia5String};
        let root = issuer(None, |_| ());
        let mailbox = SanType::Rfc822Name(Ia5String::try_from("me@a.test").unwrap());
        let limited = |domain: &str| {
            let limits = NameConstraints {
                permitted_subtrees: vec![GeneralSubtree::Rfc822Name(domain.to_owned())],
                excluded_subtrees: Vec::new(),
            };
            issuer(Some(&root), |it| it.name_constraints = Some(limits))
        };
        let (fitting, unfitting) = (limited("a.test"), limited("b.test"));
        let with_mailbox = |between: &Issuer| {
            shown_with(&[between, &root], |it| {
                it.subject_alt_names.push(mailbox.clone())
            })
        };
        let critical = |name: &[u64], value: &[u8]| {
            let mut one = CustomExtension::from_oid_content(name, value.to_vec());
            one.set_criticality(true);
            shown_with(&[&root], |it| it.custom_extensions = vec![one])
        };
        // One policy, which is any.
        let policies = critical(
            &[2, 5, 29, 32],
            &[0x30, 8, 0x30, 6, 6, 4, 0x55, 0x1d, 0x20, 0],
        );
        let unknown = critical(&[1, 2, 3, 4], &[5, 0]);
        let named = |name: &str| {
            let name = SanType::DnsName(name.try_into().unwrap());
            shown_with(&[&root], |it| it.subject_alt_names = vec![name])
        };
        let authority = shown_with(&[&root], |it| {
            it.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        });
        let old = shown_with(&[&root], |it| {
            it.not_after = rcgen::date_time_ymd(2002, 1, 1)
        });
        let good = shown(&[&root]);
        let changed = |at: usize, one: CertificateDer<'static>| {
            let mut changed = (good.0.clone(), good.1.clone_key());
            changed.0[at] = one;
            changed
        };
        let first = changed(0, first_version(&good.0[0]));
        let (long, unknown_way) = (signed_as(&good.0[0], 4), signed_as(&good.0[0], 1));
        let (long, unknown_way) = (changed(0, long), changed(0, unknown_way));
        let by_p521 = changed(1, with_field(root.der(), KEY, &key_on(P521)));
        let by_short = changed(1, with_field(root.der(), KEY, &key_of_rsa(1024)));
        let mut all: Vec<Issuer> = Vec::new();
        for _ in 0..8 {
            all.push(issuer(all.last(), |_| ()));
        }
        let many = shown(&all.iter().rev().collect::<Vec<_>>());
        let few = shown(&all[..6].iter().rev().collect::<Vec<_>>());

        for (what, shown, is_beyond) in [
            ("its own of version 1", first, true),
            ("signed with SHA-512", long, true),
            ("signed with SHA-224", unknown_way, false),
            ("signed on P-521", by_p521, true),
            ("signed by RSA, as it does not say", by_short, false),
            ("may sign others", authority, true),
            ("policies that are critical", policies, true),
            ("something critical that nobody knows", unknown, false),
            ("seven between", many, true),
            ("a star in front of one part", named("*.test"), true),
            ("a star for others", named("*.b.test"), false),
            ("another name", named("b.test"), false),
            (
                "limits for mailboxes that fit",
                with_mailbox(&fitting),
                true,
            ),
            (
                "limits for mailboxes that do not",
                with_mailbox(&unfitting),
                false,
            ),
            ("too old", old, false),
        ] {
            let pinned = digest(shown.0.last().unwrap());
            let options = Options {
                name: "a.test",
                fingerprint: &pinned,
                ..Options::default()
            };
            let why = refused(&shown.0, &shown.1, options).await;
            let is_undone = why.kind() == ErrorKind::Unsupported;
            assert_eq!(is_undone, is_beyond, "{what}: {why}");
            assert!(
                why.to_string()
                    .starts_with("Clash Core: near:1 connect error: "),
                "{why}"
            );
        }
        let pinned = digest(few.0.last().unwrap());
        let options = Options {
            name: "a.test",
            fingerprint: &pinned,
            ..Options::default()
        };
        assert_eq!(greet(&few, None, options).await, Ok(()));
        // Nobody has to know who signed it to see that its own key is of no use here.
        let anyone = Options {
            name: "a.test",
            skip_cert_verify: true,
            ..Options::default()
        };
        for (bits, is_beyond) in [(512, false), (1024, true), (2040, true), (2048, false)] {
            let shown = changed(0, with_field(&good.0[0], KEY, &key_of_rsa(bits)));
            // TLS 1.2 is checked in another way.
            let old = met(&shown.0, &shown.1, &TLS12, anyone).await.unwrap();
            assert_eq!(
                old.kind() == ErrorKind::Unsupported,
                is_beyond,
                "{bits}: {old}"
            );
            let why = refused(&shown.0, &shown.1, anyone).await;
            assert_eq!(
                why.kind() == ErrorKind::Unsupported,
                is_beyond,
                "{bits}: {why}"
            );
        }
        for (name, is_beyond) in [
            ("-a.test", true),
            ("b\u{fc}cher.example", true),
            ("", false),
        ] {
            let options = Options { name, ..anyone };
            let why = refused(&good.0, &good.1, options).await;
            assert_eq!(
                why.kind() == ErrorKind::Unsupported,
                is_beyond,
                "{name}: {why}"
            );
        }
    }

    /// Servers of DNS are greeted in another way, and there it is the same.
    #[tokio::test]
    async fn what_only_this_core_refuses_of_others_is_told_apart_as_well() {
        let (own, key) = shown(&[&issuer(None, |_| ())]);
        let short = with_field(&own[0], KEY, &key_of_rsa(1024));
        for (name, own, anyone, is_beyond) in [
            ("a.test", &short, true, true),
            ("-a.test", &own[0], true, true),
            ("", &own[0], true, false),
            // The system does not know it, whatever it is.
            ("a.test", &own[0], false, false),
        ] {
            let key = CRYPTO.key_provider.load_private_key(key.clone_key());
            let shown = CertifiedKey::new(vec![own.clone()], key.unwrap());
            let setup = ServerConfig::builder_with_provider(Arc::clone(&CRYPTO))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(SingleCertAndKey::from(shown)));
            let greeter = TlsAcceptor::from(Arc::new(setup));
            let trust = crate::tls::Trust {
                anyone,
                ..Default::default()
            };
            let client = crate::tls::Client::new(trust, &[]).unwrap();
            let (near, far) = duplex(1 << 16);
            let (opened, _) = tokio::join!(client.connect(name, near), greeter.accept(far));
            let why = opened.err().unwrap();
            assert_eq!(
                why.kind() == ErrorKind::Unsupported,
                is_beyond,
                "{name}: {why}"
            );
        }
    }

    /// A way to a server that can be gone more than once.
    struct Often(Box<dyn Fn() -> Option<BoxStream> + Send + Sync>);

    impl Way for Often {
        fn name(&self) -> String {
            "often:1".to_owned()
        }

        fn stream(&self) -> Opening<'_, BoxStream> {
            let stream = self.0().ok_or(ErrorKind::ConnectionRefused.into());
            Box::pin(async { stream })
        }

        fn address(&self, _: Option<IpVersion>) -> Opening<'_, SocketAddr> {
            unreachable!("nobody asks")
        }

        fn packets(&self, _: SocketAddr) -> Opening<'_, BoxPackets> {
            unreachable!("nobody asks")
        }

        fn file(&self, _: &str) -> Result<PathBuf, Error> {
            unreachable!("nobody asks")
        }
    }

    /// The bytes of a greeting.
    async fn greeting_on(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> Vec<u8> {
        let mut heard = vec![0; 5];
        stream.read_exact(&mut heard).await.unwrap();
        let length = u16::from_be_bytes([heard[3], heard[4]]);
        heard.resize(5 + usize::from(length), 0);
        stream.read_exact(&mut heard[5..]).await.unwrap();
        heard
    }

    /// Whether a cipher is among those of a greeting. They come behind what is random and a number of as many bytes.
    fn offers(greeting: &[u8], cipher: [u8; 2]) -> bool {
        let length = usize::from(u16::from_be_bytes([greeting[76], greeting[77]]));
        greeting[78..78 + length].chunks(2).any(|one| one == cipher)
    }

    /// A server that takes nothing of what it is offered says no more than that. Whether it takes what the reference offers is
    /// seen by offering that.
    #[tokio::test]
    async fn a_server_that_refuses_a_greeting_is_offered_what_the_reference_offers() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        // Only with CBC, never, only once, and for another reason.
        let refused = [21, 3, 3, 0, 2, 2, 40];
        let old = [21, 3, 3, 0, 2, 2, 70];
        let cbc = [0xc0, 0x13];
        for (what, alert, takes_cbc, is_there, tried) in [
            ("it only takes CBC", refused, true, 2, 2),
            ("it takes nobody", refused, false, 2, 2),
            ("it is gone", refused, true, 1, 2),
            ("it is too old", old, true, 2, 1),
        ] {
            let count = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&count);
            let way = Often(Box::new(move || {
                if counter.fetch_add(1, Ordering::SeqCst) >= is_there {
                    return None;
                }
                let (near, mut far) = duplex(1 << 16);
                tokio::spawn(async move {
                    let greeting = greeting_on(&mut far).await;
                    let answer = if takes_cbc && offers(&greeting, cbc) {
                        [22, 3, 3, 0, 2, 2, 0]
                    } else {
                        alert
                    };
                    far.write_all(&answer).await.unwrap();
                });
                Some(Box::new(near))
            }));
            let options = Options {
                name: "a.test",
                protocols: &["h2", "http/1.1"],
                skip_cert_verify: true,
                ..Options::default()
            };
            let why = open(&way, Some(options)).await.err().unwrap();
            let is_beyond = why.kind() == ErrorKind::Unsupported;
            assert_eq!(
                is_beyond,
                takes_cbc && is_there == 2 && tried == 2,
                "{what}: {why}"
            );
            assert!(
                why.to_string().contains("received fatal alert: "),
                "{what}: {why}"
            );
            assert_eq!(count.load(Ordering::SeqCst), tried, "{what}");
        }
    }

    /// Who got as far as the certificate was not refused for what it offered, but for what came then, such as no certificate of its
    /// own. Nothing is tried again for that.
    #[tokio::test]
    async fn a_server_that_refuses_what_comes_behind_its_certificate_is_no_good() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (own, key) = shown(&[&issuer(None, |_| ())]);
        let count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&count);
        let way = Often(Box::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            let setup = ServerConfig::builder_with_provider(Arc::clone(&CRYPTO))
                .with_protocol_versions(&[&TLS12])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(own.clone(), key.clone_key());
            let (near, mut far) = duplex(1 << 16);
            tokio::spawn(async move {
                let mut server = rustls::ServerConnection::new(Arc::new(setup.unwrap())).unwrap();
                let greeting = greeting_on(&mut far).await;
                server.read_tls(&mut &*greeting).unwrap();
                server.process_new_packets().unwrap();
                // Its greeting and its certificate. What the client says then does not matter.
                let mut answer = Vec::new();
                while server.wants_write() {
                    server.write_tls(&mut answer).unwrap();
                }
                far.write_all(&answer).await.unwrap();
                greeting_on(&mut far).await;
                far.write_all(&[21, 3, 3, 0, 2, 2, 40]).await.unwrap();
                // Else the client may hear of the end first.
                let _ = far.read_to_end(&mut Vec::new()).await;
            });
            Some(Box::new(near))
        }));
        let options = Options {
            name: "a.test",
            skip_cert_verify: true,
            ..Options::default()
        };
        let why = open(&way, Some(options)).await.err().unwrap();
        assert!(why.to_string().contains("HandshakeFailure"), "{why}");
        assert_ne!(why.kind(), ErrorKind::Unsupported, "{why}");
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    /// The reference can show a server some keys that are of no use here.
    #[test]
    fn a_key_of_our_own_that_only_this_core_cannot_use_is_told_apart() {
        let usual = KeyPair::generate().unwrap();
        let params = CertificateParams::new(Vec::new()).unwrap();
        let usual_own = params.self_signed(&usual).unwrap();
        let of_usual = usual_own.der().to_vec();
        let public = usual.public_key_raw().to_vec();
        let label = "PRIVATE ".to_owned() + "KEY";
        let pem = |label: &str, der: &[u8]| {
            let text = crate::base64::encode(der);
            format!("-----BEGIN {label}-----\n{text}\n-----END {label}-----\n")
        };
        let curve = |curve: &[u8]| {
            let name = [
                &[6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1][..],
                &tagged(6, curve),
            ]
            .concat();
            tagged(0x30, &name)
        };
        let framed = |kind: Vec<u8>, inner: &[u8]| {
            tagged(0x30, &[vec![2, 1, 0], kind, tagged(4, inner)].concat())
        };
        // A key on a curve, with its public half or without.
        let secret = |length: usize, more: &[u8]| {
            let secret = tagged(4, &vec![1; length]);
            tagged(0x30, &[&[2, 1, 1][..], &secret, more].concat())
        };
        let half = |public: &[u8]| tagged(0xa1, &tagged(3, &[&[0][..], public].concat()));
        let point = [&[4][..], &[7; 132]].concat();
        let on_p521 = with_field(&of_usual, KEY, &key_on(P521)).to_vec();
        // One of RSA, with its two public numbers and whatever else.
        let numbers = |bits: usize| {
            let modulus = tagged(2, &[&[0][..], &vec![0xff; bits / 8]].concat());
            tagged(
                0x30,
                &[&[2, 1, 0][..], &modulus, &[2, 3, 1, 0, 1, 2, 1, 5]].concat(),
            )
        };
        let rsa = || tagged(0x30, RSA);
        let of_rsa = |bits| with_field(&of_usual, KEY, &key_of_rsa(bits)).to_vec();
        for (what, certificate, key, is_undone) in [
            (
                "P-521",
                &on_p521,
                framed(curve(P521), &secret(66, &[])),
                true,
            ),
            (
                "P-521 with its half",
                &on_p521,
                framed(curve(P521), &secret(66, &half(&point))),
                true,
            ),
            (
                "P-521 with another half",
                &on_p521,
                framed(curve(P521), &secret(66, &half(&public))),
                false,
            ),
            (
                "P-521 for another certificate",
                &of_usual,
                framed(curve(P521), &secret(66, &[])),
                false,
            ),
            (
                "without its public half",
                &of_usual,
                framed(curve(P384), &secret(48, &[])),
                true,
            ),
            (
                "RSA with many bits",
                &of_rsa(8192),
                framed(rsa(), &numbers(8192)),
                true,
            ),
            (
                "RSA with few bits",
                &of_rsa(1024),
                framed(rsa(), &numbers(1024)),
                true,
            ),
            (
                "RSA with fewer bits",
                &of_rsa(512),
                framed(rsa(), &numbers(512)),
                false,
            ),
            (
                "RSA with other numbers",
                &of_rsa(8192),
                framed(rsa(), &numbers(4096)),
                false,
            ),
            ("RSA without a frame", &of_rsa(8192), numbers(8192), true),
            ("no key", &of_usual, b"none".to_vec(), false),
            (
                "a part of one",
                &on_p521,
                framed(curve(P521), &[0x30, 3, 2, 1, 1]),
                false,
            ),
        ] {
            let (certificate, key) = (pem("CERTIFICATE", certificate), pem(&label, &key));
            let options = Options {
                name: "a.test",
                certificate: &certificate,
                private_key: &key,
                skip_cert_verify: true,
                ..Options::default()
            };
            // Who reads a profile refuses what the reference refuses.
            let checked = options.check(&|_| Err(Error(String::new())));
            assert_eq!(checked.is_ok(), is_undone, "{what}: {checked:?}");
            let find = |_: &str| Err(Error(String::new()));
            let (near, _far) = duplex(1 << 16);
            let is_shown = Arc::default();
            let mut opening = Box::pin(options.connect(Box::new(near), &find, &is_shown));
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            let std::task::Poll::Ready(Err(why)) = opening.as_mut().poll(&mut context) else {
                panic!("{what}: it goes on");
            };
            assert_eq!(
                why.kind() == ErrorKind::Unsupported,
                is_undone,
                "{what}: {why}"
            );
        }
    }

    /// Made by hand, so that someone else has to read it.
    #[tokio::test]
    async fn what_the_reference_offers_is_a_greeting() {
        for name in ["a.test", "192.0.2.1"] {
            let name = rustls::pki_types::ServerName::try_from(name).unwrap();
            let (near, far) = duplex(1 << 16);
            let reading = LazyConfigAcceptor::new(Acceptor::default(), far);
            let asked = super::offer::is_taken(Box::new(near), &name, &["h2", "x"]);
            let heard = async {
                let started = reading.await.unwrap();
                let hello = started.client_hello();
                let expected = matches!(name, rustls::pki_types::ServerName::DnsName(_));
                assert_eq!(hello.server_name(), expected.then_some("a.test"));
                let protocols: Vec<_> = hello.alpn().unwrap().collect();
                assert_eq!(protocols, [&b"h2"[..], b"x"]);
                let ciphers: Vec<_> = hello
                    .cipher_suites()
                    .iter()
                    .copied()
                    .map(u16::from)
                    .collect();
                assert!(
                    ciphers.contains(&0xc013) && ciphers.contains(&0x1301),
                    "{ciphers:?}"
                );
                let schemes = hello.signature_schemes();
                assert!(schemes.contains(&SignatureScheme::ECDSA_NISTP521_SHA512));
            };
            let (asked, ()) = tokio::join!(asked, heard);
            assert!(asked.is_err());
        }
        // A server of today answers it with its own.
        let shown = shown(&[&issuer(None, |_| ())]);
        let setup = ServerConfig::builder_with_provider(Arc::clone(&CRYPTO))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(shown.0, shown.1);
        let (near, far) = duplex(1 << 16);
        let greeter = TlsAcceptor::from(Arc::new(setup.unwrap()));
        let name = rustls::pki_types::ServerName::try_from("a.test").unwrap();
        tokio::spawn(async move { greeter.accept(far).await.map(drop) });
        let asked = super::offer::is_taken(Box::new(near), &name, &[]).await;
        assert!(asked.unwrap());
    }

    /// Anyone can show the certificate of a server. Only the server has its key.
    #[tokio::test]
    async fn a_server_has_to_have_the_key_of_what_it_shows() {
        let root = issuer(None, |_| ());
        let shown = shown(&[&root]);
        let other = PrivateKeyDer::Pkcs8(KeyPair::generate().unwrap().serialize_der().into());
        let (own, root) = (digest(&shown.0[0]), digest(root.der()));
        for version in [&TLS12, &TLS13] {
            for (key, is_trusted) in [(&shown.1, true), (&other, false)] {
                for (pinned, skip_cert_verify) in [(&*own, false), (&*root, false), ("", true)] {
                    let options = Options {
                        name: "a.test",
                        fingerprint: pinned,
                        skip_cert_verify,
                        ..Options::default()
                    };
                    let why = met(&shown.0, key, version, options).await;
                    let case = format!("{version:?} {pinned} {why:?}");
                    assert_eq!(why.is_none(), is_trusted, "{case}");
                    let said = why.map(|why| why.to_string());
                    let is_signature = said.is_none_or(|said| said.contains("BadSignature"));
                    assert!(is_signature, "{case}");
                }
            }
        }
    }

    /// The check of TLS 1.2 is our own.
    #[tokio::test]
    async fn servers_may_have_keys_of_any_kind() {
        for kind in [
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ED25519,
        ] {
            let key = KeyPair::generate_for(kind).unwrap();
            let own = CertificateParams::new(Vec::new()).unwrap();
            let own = own.self_signed(&key).unwrap();
            let key = PrivateKeyDer::Pkcs8(key.serialize_der().into());
            for version in [&TLS12, &TLS13] {
                let options = Options {
                    name: "a.test",
                    skip_cert_verify: true,
                    ..Options::default()
                };
                let why = met(&[own.der().clone()], &key, version, options).await;
                assert!(why.is_none(), "{kind:?} {version:?}: {why:?}");
            }
        }
    }

    /// The server says how it signed. A signature that is good in another way is none.
    #[test]
    fn a_signature_is_of_the_kind_that_the_server_named() {
        use rustls::SignatureScheme::{self, ECDSA_NISTP256_SHA256, ECDSA_NISTP384_SHA384};
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let own = CertificateParams::new(Vec::new()).unwrap();
        let own = own.self_signed(&key).unwrap();
        let key = PrivateKeyDer::Pkcs8(key.serialize_der().into());
        let key = CRYPTO.key_provider.load_private_key(key).unwrap();
        let signer = key.choose_scheme(&[ECDSA_NISTP256_SHA256]).unwrap();
        let signature = signer.sign(b"message").unwrap();
        let length = (signature.len() as u16).to_be_bytes();
        let verifier = Verifier {
            trust: Trust::Anyone,
            ask: |_, _, _, _| unreachable!("not asked"),
            is_shown: Arc::default(),
        };
        let is_good = |scheme: SignatureScheme| {
            let scheme = u16::from(scheme).to_be_bytes();
            let signed = [&scheme, &length, &*signature].concat();
            let signed = DigitallySignedStruct::read_bytes(&signed).unwrap();
            (verifier.verify_tls12_signature(b"message", own.der(), &signed)).is_ok()
        };
        assert!(is_good(ECDSA_NISTP256_SHA256));
        assert!(!is_good(ECDSA_NISTP384_SHA384));
    }

    /// One setup may be used again. A server is not told that it was there before.
    #[tokio::test]
    async fn no_session_goes_on() {
        let shown = shown(&[&issuer(None, |_| ())]);
        let setup = ServerConfig::builder_with_provider(Arc::clone(&CRYPTO))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(shown.0, shown.1);
        let greeter = TlsAcceptor::from(Arc::new(setup.unwrap()));
        let options = Options {
            skip_cert_verify: true,
            ..Options::default()
        };
        let ours = options
            .config(&|_| unreachable!("no file"), &Arc::default())
            .unwrap();
        let mut keeps = ours.clone();
        keeps.resumption = Resumption::default();
        for (config, second) in [(ours, HandshakeKind::Full), (keeps, HandshakeKind::Resumed)] {
            let connector = TlsConnector::from(Arc::new(config));
            for expected in [HandshakeKind::Full, second] {
                let (near, far) = duplex(1 << 16);
                let client = async {
                    let name = server_name("a.test").unwrap();
                    let mut stream = connector.connect(name, near).await.unwrap();
                    // What lets a session go on comes in front of it.
                    assert_eq!(stream.read_u8().await.unwrap(), 1);
                };
                let server = async {
                    let mut stream = greeter.accept(far).await.unwrap();
                    stream.write_u8(1).await.unwrap();
                    stream.flush().await.unwrap();
                    stream.get_ref().1.handshake_kind()
                };
                let ((), kind) = tokio::join!(client, server);
                assert_eq!(kind, Some(expected));
            }
        }
    }

    /// What is below may keep what it gets until it is told to send it.
    #[tokio::test]
    async fn what_is_flushed_and_the_end_get_to_the_server() {
        let shown = shown(&[&issuer(None, |_| ())]);
        let setup = ServerConfig::builder_with_provider(Arc::clone(&CRYPTO))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(shown.0, shown.1);
        let greeter = TlsAcceptor::from(Arc::new(setup.unwrap()));
        let (near, far) = duplex(1 << 16);
        let near = Box::new(BufWriter::with_capacity(1 << 16, near));
        let options = Options {
            name: "a.test",
            skip_cert_verify: true,
            ..Options::default()
        };
        let all = async {
            let find = |_: &str| unreachable!("no file");
            let shown = Arc::default();
            let (ours, theirs) =
                tokio::join!(options.connect(near, &find, &shown), greeter.accept(far));
            let (mut ours, mut theirs) = (ours.unwrap(), theirs.unwrap());
            ours.write_all(b"ping").await.unwrap();
            ours.flush().await.unwrap();
            let mut heard = [0; 4];
            theirs.read_exact(&mut heard).await.unwrap();
            assert_eq!(&heard, b"ping");
            ours.shutdown().await.unwrap();
            // It is said, and then the stream below ends as well.
            assert_eq!(theirs.read(&mut heard).await.unwrap(), 0);
            assert_eq!(theirs.get_mut().0.read(&mut heard).await.unwrap(), 0);
            // The other way is still open.
            theirs.write_all(b"pong").await.unwrap();
            theirs.flush().await.unwrap();
            ours.read_exact(&mut heard).await.unwrap();
            assert_eq!(&heard, b"pong");
        };
        timeout(Duration::from_secs(20), all).await.expect("sent");
    }

    #[tokio::test]
    async fn protocols_are_offered_the_best_first() {
        for protocols in [&["h2", "http/1.1"][..], &["http/1.1", "h2"], &[]] {
            let (near, server) = Near::new().await;
            let options = Options {
                name: "a.test",
                protocols,
                ..Options::default()
            };
            let heard = async {
                let greeting = LazyConfigAcceptor::new(Acceptor::default(), server.stream);
                let greeting = greeting.await.unwrap();
                let hello = greeting.client_hello();
                let offered = hello.alpn().into_iter().flatten();
                offered.map(<[u8]>::to_vec).collect::<Vec<_>>()
            };
            let (_, offered) = tokio::join!(open(&near, Some(options)), heard);
            let expected: Vec<_> = protocols.iter().map(|one| one.as_bytes()).collect();
            assert_eq!(offered, expected);
        }
    }

    #[tokio::test]
    async fn a_server_has_to_choose_what_is_needed() {
        let shown = shown(&[&issuer(None, |_| ())]);
        for (needed, chosen, is_good) in [
            ("h2", "h2", true),
            ("h2", "http/1.1", false),
            ("h2", "", false),
            ("", "h2", true),
            ("", "", true),
        ] {
            let mut setup = ServerConfig::builder_with_provider(Arc::clone(&CRYPTO))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(shown.0.clone(), shown.1.clone_key())
                .unwrap();
            if !chosen.is_empty() {
                setup.alpn_protocols = vec![chosen.into()];
            }
            let (near, server) = Near::new().await;
            let options = Options {
                name: "a.test",
                protocols: &["http/1.1", "h2"],
                needed,
                skip_cert_verify: true,
                ..Options::default()
            };
            let greeter = TlsAcceptor::from(Arc::new(setup));
            let (opened, _) =
                tokio::join!(open(&near, Some(options)), greeter.accept(server.stream));
            let why = opened.err().map(|why| why.to_string());
            let expected = format!(
                "Clash Core: near:1 connect error: http2: unexpected ALPN protocol {chosen}, want h2"
            );
            assert_eq!(why, (!is_good).then_some(expected), "{needed} {chosen}");
        }
    }

    /// There is a byte for the length of each, and two for that of all.
    #[tokio::test]
    async fn protocols_that_do_not_fit_are_refused() {
        let (long, longer) = ("a".repeat(255), "a".repeat(256));
        let (many, more) = (vec![&*long; 234], vec![&*long; 256]);
        for (protocols, why) in [
            (&[&*long][..], ""),
            (&many, ""),
            (&[""], "tls: invalid NextProtos value"),
            (&["h2", ""], "tls: invalid NextProtos value"),
            (&[&*longer], "tls: invalid NextProtos value"),
            (&more, "tls: NextProtos values too large"),
        ] {
            let (near, server) = Near::new().await;
            let options = Options {
                name: "a.test",
                protocols,
                ..Options::default()
            };
            let heard = async {
                let greeting = LazyConfigAcceptor::new(Acceptor::default(), server.stream);
                let greeting = timeout(Duration::from_secs(20), greeting).await.unwrap();
                let greeting = greeting.ok()?;
                Some(greeting.client_hello().alpn().into_iter().flatten().count())
            };
            let said = async {
                let opened = open(&near, Some(options)).await;
                drop(near);
                opened.err().unwrap().to_string()
            };
            let (said, heard) = tokio::join!(said, heard);
            assert!(said.ends_with(why), "{said}");
            let all = why.is_empty().then_some(protocols.len());
            assert_eq!(heard, all, "{said}");
        }
    }

    #[test]
    fn files_are_read_only_where_the_profile_may() {
        let key = KeyPair::generate().unwrap();
        let params = CertificateParams::new(Vec::new()).unwrap();
        let certificate = params.self_signed(&key).unwrap();
        let folder = std::env::temp_dir().join(format!("clash-own-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let (one, other) = (folder.join("certificate"), folder.join("key"));
        // Words in front of it may be in any letters.
        let words = [b"caf\xe9\n", certificate.pem().as_bytes()].concat();
        std::fs::write(&one, words).unwrap();
        std::fs::write(&other, key.serialize_pem()).unwrap();

        let find = |path: &str| match path {
            "certificate" | "key" | "wrong" => Ok(folder.join(path)),
            _ => Err(Error("not there".to_owned())),
        };
        let read = |certificate: &str, private_key: &str| {
            let options = Options {
                certificate,
                private_key,
                ..Options::default()
            };
            own(&options, &find).map(|own| own.cert)
        };
        let found = read("certificate", "key");
        // A profile is refused for it, and not only a connection.
        let wrong = CertificateParams::new(Vec::new()).unwrap();
        let wrong = (wrong.self_signed(&KeyPair::generate().unwrap()).unwrap()).pem();
        std::fs::write(folder.join("wrong"), wrong).unwrap();
        let checked = [
            ("certificate", "key"),
            ("certificate", "other"),
            ("", "key"),
            ("wrong", "key"),
        ]
        .map(|(certificate, private_key)| {
            let options = Options {
                certificate,
                private_key,
                ..Options::default()
            };
            let refused = options.check(&find).err();
            refused.map(|why| why.0.split_once("or path error: ").unwrap().1.to_owned())
        });
        // They are there, but are not to be read.
        let (one, other) = (one.to_str().unwrap(), other.to_str().unwrap());
        let refused = [read(one, "key"), read("certificate", other)];
        std::fs::remove_dir_all(&folder).unwrap();
        assert_eq!(found, Ok(vec![certificate.der().clone()]));
        let whys = [
            None,
            Some("no file that may be read"),
            Some("no file that may be read"),
            Some("tls: private key does not match public key"),
        ];
        assert_eq!(checked.each_ref().map(Option::as_deref), whys);
        for refused in refused {
            let why = refused.unwrap_err().why;
            assert!(
                why.ends_with("or path error: no file that may be read"),
                "{why}"
            );
        }
    }

    /// A server whose profile may read no file, or that cannot be reached for this reason.
    struct Strict(Near, Option<&'static str>);

    impl Way for Strict {
        fn name(&self) -> String {
            self.0.name()
        }

        fn stream(&self) -> Opening<'_, BoxStream> {
            let Some(why) = self.1 else {
                return self.0.stream();
            };
            let why = io::Error::new(ErrorKind::ConnectionRefused, why);
            Box::pin(async { Err(why) })
        }

        fn address(&self, version: Option<IpVersion>) -> Opening<'_, SocketAddr> {
            self.0.address(version)
        }

        fn packets(&self, at: SocketAddr) -> Opening<'_, BoxPackets> {
            self.0.packets(at)
        }

        fn file(&self, path: &str) -> Result<PathBuf, Error> {
            Err(Error(format!("path is not allowed: {path}")))
        }
    }

    /// What is no key is taken for a path, and both are told about when they fail. Whoever reads that must not get the key.
    #[tokio::test]
    async fn no_error_says_what_is_in_a_key() {
        let key = KeyPair::generate().unwrap();
        let own = CertificateParams::new(Vec::new()).unwrap();
        let own = own.self_signed(&key).unwrap().pem();
        let key = key.serialize_pem();
        let secret = key.lines().nth(1).unwrap();
        let broken = [
            // As YAML folds it.
            key.replace('\n', " "),
            key.replace("-----\n", "----- "),
            key.replace("-----END", "----END"),
            key.replace("-----BEGIN", "----BEGIN"),
            key.replace("-----BEGIN PRIVATE", "-----BEGIN PUBLIC"),
            key.replacen(secret, &format!("{secret}!"), 1),
            secret.to_owned(),
        ];
        for broken in &broken {
            // Someone may take one for the other.
            for (certificate, private_key) in [(&own, broken), (broken, &key), (broken, broken)] {
                let options = Options {
                    name: "a.test",
                    certificate,
                    private_key,
                    ..Options::default()
                };
                // One way lets no file be read, the other one any.
                let ways: [Box<dyn Way>; 2] = [
                    Box::new(Strict(Near::new().await.0, None)),
                    Box::new(Near::new().await.0),
                ];
                for way in ways {
                    let why = open(&*way, Some(options)).await.err().unwrap().to_string();
                    assert!(why.contains("parse certificate failed"), "{why}");
                    // Not as text, and not as numbers either.
                    let digits: Vec<_> = secret.bytes().take(8).map(|it| it.to_string()).collect();
                    for part in [
                        &secret[..8],
                        &digits.join(", "),
                        "BEGIN",
                        "66, 69, 71, 73, 78",
                    ] {
                        assert!(!why.contains(part), "{part} is in {why}");
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn the_way_says_which_files_may_be_read() {
        let key = KeyPair::generate().unwrap();
        let own = CertificateParams::new(Vec::new()).unwrap();
        let own = own.self_signed(&key).unwrap();
        let folder = std::env::temp_dir().join(format!("clash-way-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let (one, other) = (folder.join("certificate"), folder.join("key"));
        std::fs::write(&one, own.pem()).unwrap();
        std::fs::write(&other, key.serialize_pem()).unwrap();
        let options = Options {
            name: "a.test",
            certificate: one.to_str().unwrap(),
            private_key: other.to_str().unwrap(),
            ..Options::default()
        };
        let way = Strict(Near::new().await.0, None);
        let why = open(&way, Some(options)).await.err().unwrap().to_string();
        std::fs::remove_dir_all(&folder).unwrap();
        assert!(
            why.ends_with("or path error: no file that may be read"),
            "{why}"
        );
    }

    #[tokio::test]
    async fn a_server_that_cannot_be_reached_is_named() {
        let expected = "Clash Core: near:1 connect error: refused";
        // The way may have said that already, and may have gone over another server.
        for (said, expected) in [
            ("refused", expected),
            (expected, expected),
            ("near:1 connect error: refused", expected),
            (
                "Clash Core: far:1 connect error: refused",
                "Clash Core: near:1 connect error: Clash Core: far:1 connect error: refused",
            ),
        ] {
            let way = Strict(Near::new().await.0, Some(said));
            for options in [None, Some(Options::default())] {
                let why = open(&way, options).await.err().unwrap();
                assert_eq!(why.kind(), ErrorKind::ConnectionRefused);
                assert_eq!(why.to_string(), expected);
            }
        }
    }

    #[tokio::test]
    async fn a_server_is_greeted_only_if_it_wants_that() {
        let (near, mut server) = Near::new().await;
        let mut stream = open(&near, None).await.unwrap();
        stream.write_all(b"plain").await.unwrap();
        let mut heard = [0; 5];
        server.stream.read_exact(&mut heard).await.unwrap();
        assert_eq!(&heard, b"plain");

        let (near, mut server) = Near::new().await;
        let options = Options {
            name: "a.test",
            ..Options::default()
        };
        let other = async {
            // A greeting of TLS, which this is no answer to.
            let mut first = [0; 3];
            server.stream.read_exact(&mut first).await.unwrap();
            assert_eq!(first[..2], [22, 3]);
            server.stream.write_all(b"HTTP/1.1 400\r\n").await.unwrap();
        };
        let (opened, ()) = tokio::join!(open(&near, Some(options)), other);
        let why = opened.err().expect("an error").to_string();
        assert!(
            why.starts_with("Clash Core: near:1 connect error: "),
            "{why}"
        );
    }

    #[test]
    fn fingerprints_are_read_as_in_mihomo() {
        // A profile is refused for it, and not only a connection.
        let checked = |fingerprint: &str| {
            let options = Options {
                fingerprint,
                ..Options::default()
            };
            options.check(&|_| unreachable!("no file"))
        };
        assert_eq!(checked(""), Ok(()));
        let why = |text: &str| {
            let why = pin(text).unwrap_err();
            assert_eq!(checked(text), Err(Error(why.0.clone())));
            why.0
        };
        assert_eq!(
            why("00:zz"),
            "fingerprint string decode error: encoding/hex: invalid byte: U+007A 'z'"
        );
        assert_eq!(
            why("\u{e9}"),
            "fingerprint string decode error: encoding/hex: invalid byte: U+00C3 '\u{c3}'"
        );
        // A hyphen that is not shown.
        assert!(why("0\u{ad}").ends_with("invalid byte: U+00C2 '\u{c2}'"));
        assert_eq!(
            why("000"),
            "fingerprint string decode error: encoding/hex: odd length hex string"
        );
        assert_eq!(
            why("0011"),
            "fingerprint string length error,need sha256 fingerprint"
        );
        assert!(why("chrome").starts_with("`fingerprint` is used for"));
        let (plain, parted) = ("Ab".repeat(32), ["aB"; 32].join(":"));
        assert_eq!(pin(&plain), Ok([0xab; 32]));
        assert_eq!(checked(&plain), Ok(()));
        assert_eq!(pin(&format!(" {parted} ")), Ok([0xab; 32]));
    }
}
