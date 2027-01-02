//! TLS to servers.

use std::io;
use std::sync::{Arc, LazyLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::proxies::tls::beyond;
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
        let name = self.0.name_for(name)?;
        let checked = check(&chain, &name, ocsp, now);
        checked.map_err(|why| beyond::of_server(why, &chain, &name, now))?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        own: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let verified = verify_tls12_signature(
            message,
            own,
            signature,
            &CRYPTO.signature_verification_algorithms,
        );
        verified.map_err(|why| beyond::of_signature(why, own))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        own: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let verified = verify_tls13_signature(
            message,
            own,
            signature,
            &CRYPTO.signature_verification_algorithms,
        );
        verified.map_err(|why| beyond::of_signature(why, own))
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

    /// Greets a server. An error is of the kind `Unsupported` if only what this is built on does not take what the server shows.
    pub async fn connect<S: Stream>(&self, name: &str, stream: S) -> io::Result<TlsStream<S>> {
        let name = name
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        // Go takes any text but none at all.
        let kind = if name.is_empty() {
            io::ErrorKind::Other
        } else {
            io::ErrorKind::Unsupported
        };
        let name = ServerName::try_from(&*name).map_err(|_| {
            let why = format!("tls: {name} is not the name of a server");
            io::Error::new(kind, why)
        });
        let name = name?.to_owned();
        self.0.connect(name, stream).await.map_err(beyond::told)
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
