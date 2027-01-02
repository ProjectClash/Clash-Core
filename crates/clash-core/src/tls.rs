//! TLS, to servers and as one.

use std::path::PathBuf;
use std::sync::{Arc, LazyLock};
use std::{fs, io};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::{self, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use tokio_rustls::client::TlsStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::proxies::tls::damaged;
use crate::stream::Stream;

/// How the certificate of a server is looked at.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Trust {
    /// Takes any.
    pub anyone: bool,
    /// The name it has to be for, if that is not the name of the server.
    pub name: String,
}

#[allow(
    deprecated,
    reason = "it is the one that builds for every Apple system"
)]
pub(crate) static CRYPTO: LazyLock<Arc<CryptoProvider>> =
    LazyLock::new(|| Arc::new(rustls::crypto::ring::default_provider()));

/// Fills a place with bytes that nobody can guess.
///
/// # Panics
/// Panics if the system has none, as nothing that is secret could be made then.
pub fn random(out: &mut [u8]) {
    CRYPTO
        .secure_random
        .fill(out)
        .expect("the system has random bytes");
}

/// Asks the system whether a certificate is good. It knows what its owner added or took away, and its roots take no
/// memory here.
#[cfg(target_vendor = "apple")]
pub(crate) fn check(
    chain: &[&CertificateDer<'_>],
    name: &ServerName<'_>,
    _: &[u8],
    _: UnixTime,
) -> Result<(), rustls::Error> {
    check_with(chain, name, &[])
}

/// The same, with `roots` that count besides those of the system.
#[cfg(target_vendor = "apple")]
fn check_with(
    chain: &[&CertificateDer<'_>],
    name: &ServerName<'_>,
    roots: &[security_framework::certificate::SecCertificate],
) -> Result<(), rustls::Error> {
    use security_framework::certificate::SecCertificate;
    use security_framework::policy::SecPolicy;
    use security_framework::secure_transport::SslProtocolSide;
    use security_framework::trust::SecTrust;

    let refused = |why: &dyn ToString| rustls::Error::General(why.to_string());
    let chain: Result<Vec<_>, _> = chain
        .iter()
        .map(|one| SecCertificate::from_der(one))
        .collect();
    let chain = chain.map_err(|_| rustls::CertificateError::BadEncoding)?;
    let policy = SecPolicy::create_ssl(SslProtocolSide::SERVER, Some(&name.to_str()));
    let mut trust =
        SecTrust::create_with_certificates(&chain, &[policy]).map_err(|why| refused(&why))?;
    if !roots.is_empty() {
        trust
            .set_anchor_certificates(roots)
            .map_err(|why| refused(&why))?;
    }
    // It would go out by itself, around the rules of the profile.
    trust
        .set_network_fetch_allowed(false)
        .map_err(|why| refused(&why))?;
    trust.evaluate_with_error().map_err(|why| refused(&why))
}

/// Looks for one of the roots of the system behind a certificate.
#[cfg(not(target_vendor = "apple"))]
pub(crate) fn check(
    chain: &[&CertificateDer<'_>],
    name: &ServerName<'_>,
    ocsp: &[u8],
    now: UnixTime,
) -> Result<(), rustls::Error> {
    use rustls::client::WebPkiServerVerifier;

    static KNOWN: LazyLock<Option<Arc<WebPkiServerVerifier>>> = LazyLock::new(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        let known =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&CRYPTO));
        // It fails if the system has no root at all.
        known.build().ok()
    });
    let known = KNOWN
        .as_ref()
        .ok_or(rustls::CertificateError::UnknownIssuer)?;
    let Some((own, between)) = chain.split_first() else {
        return Err(rustls::Error::NoCertificatesPresented);
    };
    let between: Vec<_> = between
        .iter()
        .map(|one| CertificateDer::clone(one))
        .collect();
    known
        .verify_server_cert(own, &between, name, ocsp, now)
        .map(drop)
}

impl Trust {
    /// The name that the certificate of a server has to be for.
    fn name_for(&self, server: &ServerName<'_>) -> Result<ServerName<'static>, rustls::Error> {
        if self.name.is_empty() {
            return Ok(server.to_owned());
        }
        ServerName::try_from(self.name.clone())
            .map_err(|_| rustls::Error::General("the name to verify is no name".to_owned()))
    }
}

/// Looks at certificates as [`Trust`] says.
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
        if self.0.anyone {
            return Ok(ServerCertVerified::assertion());
        }
        let chain: Vec<_> = std::iter::once(own).chain(between).collect();
        check(&chain, &self.0.name_for(name)?, ocsp, now)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        own: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            own,
            signature,
            &CRYPTO.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        own: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            own,
            signature,
            &CRYPTO.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        CRYPTO.signature_verification_algorithms.supported_schemes()
    }
}

/// What connections to a server have in common.
#[derive(Clone)]
pub struct Client(TlsConnector);

impl Client {
    /// Prepares connections that offer `protocols`, the best first.
    pub fn new(trust: Trust, protocols: &[&[u8]]) -> Result<Self, String> {
        let mut config = ClientConfig::builder_with_provider(Arc::clone(&CRYPTO))
            .with_safe_default_protocol_versions()
            .map_err(|why| why.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Verifier(trust)))
            .with_no_client_auth();
        config.alpn_protocols = protocols.iter().map(|name| name.to_vec()).collect();
        Ok(Self(TlsConnector::from(Arc::new(config))))
    }

    /// Greets a server.
    pub async fn connect<S: Stream>(&self, name: &str, stream: S) -> io::Result<TlsStream<S>> {
        let name = name
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let name = ServerName::try_from(name).map_err(io::Error::other)?;
        self.0.connect(name, stream).await
    }
}

/// The certificate and the key of a server: each a path, or the text itself. And which clients it takes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Files {
    pub certificate: String,
    pub private_key: String,
    /// Whether clients have to show a certificate.
    pub clients: String,
    /// Who has to have signed it.
    pub clients_by: String,
    pub ech_key: String,
}

/// What the connections of clients have in common.
#[derive(Clone)]
pub struct Server(TlsAcceptor);

/// Reads what the profile has as text, or in a file. Errors are shown and logged, and what it has may be a key, so they say
/// nothing of it, not even what was taken for a path.
fn read<T>(
    (name, text): (&str, &str),
    safe: &impl Fn(&str) -> Result<PathBuf, crate::Error>,
    parse: impl Fn(&[u8]) -> Result<T, pem::Error>,
) -> Result<T, String> {
    parse(text.as_bytes()).or_else(|as_text| {
        let as_path = || {
            let path = safe(text).map_err(|_| "no file that may be read")?;
            let text = fs::read(path).map_err(|why| why.to_string())?;
            parse(&text).map_err(damaged)
        };
        let as_text = damaged(as_text);
        as_path().map_err(|as_path| {
            format!(
                "parse certificate failed: {name}: maybe format error: {as_text}, or path error: {as_path}"
            )
        })
    })
}

/// Reads certificates. There is at least one.
fn certificates(text: &[u8]) -> Result<Vec<CertificateDer<'static>>, pem::Error> {
    let all = CertificateDer::pem_slice_iter(text).collect::<Result<Vec<_>, _>>()?;
    if all.is_empty() {
        return Err(pem::Error::NoItemsFound);
    }
    Ok(all)
}

impl Server {
    /// Prepares connections. `safe` finds the files that the profile names.
    pub fn new(
        files: &Files,
        safe: impl Fn(&str) -> Result<PathBuf, crate::Error>,
    ) -> Result<Self, String> {
        let wrong = |why: String| format!("parse certificate failed: {why}");
        if files.certificate.is_empty() && files.private_key.is_empty() {
            return Err("there is no certificate in the profile".to_owned());
        }
        if !files.ech_key.is_empty() {
            return Err("ech-key is not supported yet".to_owned());
        }
        let own = read(("certificate", &files.certificate), &safe, certificates)?;
        let key = read(
            ("private-key", &files.private_key),
            &safe,
            PrivateKeyDer::from_pem_slice,
        )?;
        let builder = ServerConfig::builder_with_provider(Arc::clone(&CRYPTO))
            .with_safe_default_protocol_versions()
            .map_err(|why| why.to_string())?;
        let is_optional = files.clients == "verify-if-given";
        let is_asked = match &*files.clients {
            "verify-if-given" | "require-and-verify" => true,
            "require-any" => return Err("require-any is not supported yet".to_owned()),
            // Asking for one that nobody looks at is as good as not asking.
            "request" => false,
            _ => !files.clients_by.is_empty(),
        };
        let builder = if is_asked {
            let mut roots = RootCertStore::empty();
            for root in read(("client-auth-cert", &files.clients_by), &safe, certificates)? {
                roots.add(root).map_err(|why| wrong(why.to_string()))?;
            }
            let provider = Arc::clone(&CRYPTO);
            let mut verifier =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
            if is_optional {
                verifier = verifier.allow_unauthenticated();
            }
            let verifier = verifier.build().map_err(|why| wrong(why.to_string()))?;
            builder.with_client_cert_verifier(verifier)
        } else {
            builder.with_no_client_auth()
        };
        let config = builder.with_single_cert(own, key);
        let mut config = config.map_err(|why| wrong(why.to_string()))?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self(TlsAcceptor::from(Arc::new(config))))
    }

    /// Greets a client.
    pub async fn accept<S: Stream>(
        &self,
        stream: S,
    ) -> io::Result<tokio_rustls::server::TlsStream<S>> {
        self.0.accept(stream).await
    }
}

#[cfg(all(test, target_vendor = "apple"))]
mod tests {
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
        date_time_ymd,
    };
    use rustls::pki_types::ServerName;
    use security_framework::certificate::SecCertificate;

    use super::check_with;

    /// Only on Linux can the roots of the whole program be others for a test.
    #[test]
    fn a_certificate_is_for_one_name() {
        let since = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
        let year = 1970 + i32::try_from(since / 31_556_952).unwrap();
        let signed = |name: &str, root: Option<&Issuer<'_, KeyPair>>| {
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new([name.to_owned()]).unwrap();
            // The system refuses one that is good for longer.
            params.not_before = date_time_ymd(year, 1, 1);
            params.not_after = date_time_ymd(year + 2, 1, 1);
            let own = if let Some(root) = root {
                params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
                params.signed_by(&key, root).unwrap()
            } else {
                params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
                params.self_signed(&key).unwrap()
            };
            (own, Issuer::new(params, key))
        };
        let (root, issuer) = signed("root.example", None);
        let (own, _) = signed("server.example", Some(&issuer));
        let roots = [SecCertificate::from_der(root.der()).unwrap()];
        let is_good = |name: &'static str, roots: &[SecCertificate]| {
            let name = ServerName::try_from(name).unwrap();
            check_with(&[own.der()], &name, roots).is_ok()
        };
        assert!(is_good("server.example", &roots));
        assert!(!is_good("other.example", &roots));
        assert!(!is_good("server.example", &[]));
    }
}

#[cfg(test)]
mod server_tests {
    use super::{Files, Server};
    use crate::error::error;

    /// An error may quote what it is about, and here that may be a key.
    #[test]
    fn what_is_taken_for_a_path_is_not_shown() {
        let own = rcgen::generate_simple_self_signed(["a.example".to_owned()]).unwrap();
        let (certificate, key) = (own.cert.pem(), own.signing_key.serialize_pem());
        let refuse = |path: &str| error(format!("{path} is not here"));
        let part = &key[key.len() / 2..];
        for (certificate, private_key, clients_by) in [
            (&*certificate, part, ""),
            (part, &key, ""),
            (&certificate, &key, part),
        ] {
            let files = Files {
                certificate: certificate.to_owned(),
                private_key: private_key.to_owned(),
                clients_by: clients_by.to_owned(),
                ..Files::default()
            };
            let why = Server::new(&files, refuse).err().unwrap();
            assert!(!why.contains(&part[..8]), "{why}");
        }
    }
}
