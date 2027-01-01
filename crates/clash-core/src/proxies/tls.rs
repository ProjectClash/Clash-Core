//! TLS between us and the server of a proxy.

use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{Resumption, verify_server_cert_signed_by_trust_anchor, verify_server_name};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio_rustls::TlsConnector;

use super::Way;
use super::wire::broken;
use crate::Error;
use crate::error::error;
use crate::stream::BoxStream;
use crate::tls::{CRYPTO, check};

/// Finds a file that a profile names.
pub type Find<'a> = &'a (dyn Fn(&str) -> Result<PathBuf, Error> + Sync);

/// What a profile says about TLS to a server.
#[derive(Clone, Copy, Default)]
pub struct Options<'a> {
    /// The name that is asked for. It is the address of the server if the profile has no other.
    pub name: &'a str,
    /// The protocols that are offered, the best first.
    pub protocols: &'a [&'a str],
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
                b' '..=b'~' => format!("U+{byte:04X} '{}'", char::from(byte)),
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

/// A name or an address as rustls wants it.
fn server_name(text: &str) -> Result<ServerName<'static>, Error> {
    let text = text.trim_start_matches('[').trim_end_matches(']');
    ServerName::try_from(text.to_owned())
        .map_err(|_| Error(format!("tls: {text} is not the name of a server")))
}

#[derive(Debug)]
struct Verifier(Trust);

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        own: &CertificateDer<'_>,
        between: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let chain: Vec<_> = std::iter::once(own).chain(between).collect();
        match &self.0 {
            Trust::Anyone => {}
            Trust::System(other) => check(&chain, other.as_ref().unwrap_or(name), ocsp, now)?,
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
                    let mut roots = RootCertStore::empty();
                    roots.add(CertificateDer::clone(chain[at]))?;
                    let own = ParsedCertificate::try_from(own)?;
                    verify_server_cert_signed_by_trust_anchor(
                        &own,
                        &roots,
                        &between[..at - 1],
                        now,
                        CRYPTO.signature_verification_algorithms.all,
                    )?;
                    let name = other.as_ref().unwrap_or(name);
                    // An address is not sent to the server, so that the reference has no name to compare.
                    if other.is_some() || matches!(name, ServerName::DnsName(_)) {
                        verify_server_name(&own, name)?;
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
        verify_tls12_signature(message, own, signature, known)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        own: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let known = &CRYPTO.signature_verification_algorithms;
        verify_tls13_signature(message, own, signature, known)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        CRYPTO.signature_verification_algorithms.supported_schemes()
    }
}

/// Our own certificate and its key: each the text itself, or a path.
fn own(
    options: &Options<'_>,
    find: Find<'_>,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    fn parse(
        certificate: &[u8],
        key: &[u8],
    ) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
        let chain = CertificateDer::pem_slice_iter(certificate).collect::<Result<Vec<_>, _>>();
        let chain = chain.map_err(|why| why.to_string())?;
        if chain.is_empty() {
            return Err("tls: failed to find any PEM data in certificate input".to_owned());
        }
        let key = PrivateKeyDer::from_pem_slice(key).map_err(|why| why.to_string())?;
        Ok((chain, key))
    }
    let (certificate, key) = (options.certificate, options.private_key);
    parse(certificate.as_bytes(), key.as_bytes()).or_else(|as_text| {
        let read = |path| {
            let path = find(path).map_err(|why| why.0)?;
            fs::read(path).map_err(|why| why.to_string())
        };
        let as_path = || parse(&read(certificate)?, &read(key)?);
        as_path().map_err(|as_path| {
            format!(
                "parse certificate failed, maybe format error:{as_text}, or path error: {as_path}"
            )
        })
    })
}

impl Options<'_> {
    /// Refuses what is wrong in every case.
    pub fn check(&self) -> Result<(), Error> {
        if !self.fingerprint.is_empty() {
            pin(self.fingerprint)?;
        }
        Ok(())
    }

    /// Greets a server. What goes over the stream that comes out is for it alone.
    ///
    /// # Errors
    /// Returns what is wrong with the options, the certificate or the greeting.
    pub async fn connect(&self, stream: BoxStream, find: Find<'_>) -> io::Result<BoxStream> {
        let wrong = |why: Error| io::Error::other(why.0);
        let name = server_name(self.name).map_err(wrong)?;
        let other = match self.name_cert_verify {
            "" => None,
            other => Some(server_name(other).map_err(wrong)?),
        };
        let trust = if !self.fingerprint.is_empty() {
            Trust::One(pin(self.fingerprint).map_err(wrong)?, other)
        } else if self.skip_cert_verify && other.is_none() {
            Trust::Anyone
        } else {
            Trust::System(other)
        };
        let builder = ClientConfig::builder_with_provider(Arc::clone(&CRYPTO))
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Verifier(trust)));
        let mut config = if self.certificate.is_empty() && self.private_key.is_empty() {
            builder.with_no_client_auth()
        } else {
            let (chain, key) = own(self, find).map_err(io::Error::other)?;
            let config = builder.with_client_auth_cert(chain, key);
            config.map_err(io::Error::other)?
        };
        // A session that goes on shows a server, and whoever looks on, who came before. The reference keeps none, either.
        config.resumption = Resumption::disabled();
        config.alpn_protocols = (self.protocols.iter())
            .map(|name| name.as_bytes().to_vec())
            .collect();
        let connector = TlsConnector::from(Arc::new(config));
        Ok(Box::new(connector.connect(name, stream).await?))
    }
}

/// Opens a connection to a server, and greets it if there is something to greet it with.
///
/// # Errors
/// Returns why there is none, or why the server is not trusted.
pub async fn open(way: &dyn Way, options: Option<Options<'_>>) -> io::Result<BoxStream> {
    let stream = way.stream().await?;
    let Some(options) = options else {
        return Ok(stream);
    };
    let greeted = options.connect(stream, &|path| way.file(path)).await;
    greeted.map_err(|why| broken(format!("{} connect error: {why}", way.name())))
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::{Options, open, pin};
    use crate::proxies::testing::Near;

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
        let why = |text: &str| pin(text).unwrap_err().0;
        assert_eq!(
            why("00:zz"),
            "fingerprint string decode error: encoding/hex: invalid byte: U+007A 'z'"
        );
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
        assert_eq!(pin(&format!(" {parted} ")), Ok([0xab; 32]));
    }
}
