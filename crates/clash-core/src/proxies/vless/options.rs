//! What the options of a proxy come to.

use std::io;

use ml_kem::ml_kem_768::EncapsulationKey;

use super::packets::Encoding;
use crate::Error;
use crate::base64::{self, Letters};
use crate::config::proxy_options::{Grpc, H2, HttpTransport, Vless, Ws};
use crate::error::error;
use crate::proxies::address::shown;
use crate::proxies::tls;

/// The browsers whose greeting mihomo can send. With any other word it sends its own.
const BROWSERS: [&str; 18] = [
    "360",
    "android",
    "chrome",
    "chrome120",
    "chrome_padding_psk_shuffle",
    "chrome_pq",
    "chrome_pq_psk",
    "chrome_psk",
    "chrome_psk_shuffle",
    "edge",
    "firefox",
    "firefox120",
    "ios",
    "qq",
    "random",
    "randomized",
    "safari",
    "safari16",
];

/// The only flow there is. What is behind it in a profile does not count.
const VISION: &[u8] = b"xtls-rprx-vision";
/// How long a key of X25519 is in `encryption`. All others are of ML-KEM-768.
const X25519: usize = 32;

/// A transport, with who the server is to it and what the profile says about it.
#[derive(Debug, PartialEq)]
pub(super) enum Wrapping<'a> {
    None,
    Ws(&'a str, Ws),
    Http(&'a str, HttpTransport),
    H2(H2),
    Grpc(String, Grpc),
}

impl Vless {
    /// The flow, if there is one. Mihomo takes what is shorter for none.
    fn used_flow(&self) -> Option<&[u8]> {
        self.flow.as_bytes().get(..VISION.len())
    }

    fn uses_encryption(&self) -> bool {
        !matches!(&*self.encryption, "" | "none")
    }

    fn uses_shadow_tls(&self) -> bool {
        let options = self.shadow_tls_opts.as_ref();
        options.is_some_and(|options| !options.password.is_empty() || options.version != 0)
    }

    fn uses_restls(&self) -> bool {
        self.restls_opts.as_ref().is_some_and(|options| {
            let all = [
                &options.password,
                &options.version_hint,
                &options.restls_script,
            ];
            all.iter().any(|one| !one.is_empty())
        })
    }

    fn uses_jls(&self) -> bool {
        let options = self.jls_opts.as_ref();
        options.is_some_and(|options| !options.username.is_empty() || !options.password.is_empty())
    }

    fn uses_reality(&self) -> bool {
        let options = self.reality_opts.as_ref();
        options.is_some_and(|options| !options.public_key.is_empty())
    }

    /// Refuses what mihomo refuses when it reads a profile, in its order. What is inside of options that are not done here
    /// is left to whoever does them: the script of `restls-opts`, the padding of `encryption`, and `xhttp-opts`.
    pub(super) fn refuse_wrong(&self) -> Result<(), Error> {
        if let Some(flow) = self.used_flow()
            && flow != VISION
        {
            let flow = String::from_utf8_lossy(flow);
            return error(format!("unsupported xtls flow type: {flow}"));
        }
        if self.uses_encryption() {
            check_encryption(&self.encryption)?;
        }
        if let Some(options) = &self.ech_opts
            && options.enable
            && let Err(broken) = base64::decode(options.config.as_bytes(), Letters::Standard, true)
        {
            return error(format!(
                "base64 decode ech config string failed: illegal base64 data at input byte {}",
                broken.at
            ));
        }
        if let Some(options) = &self.shadow_tls_opts
            && !(0..=3).contains(&options.version)
        {
            return error(format!(
                "shadow-tls: unknown protocol version: {}",
                options.version
            ));
        }
        if self.uses_restls()
            && let Some(options) = &self.restls_opts
            && !["tls12", "tls13"].contains(&&*options.version_hint.to_lowercase())
        {
            return error("invalid version hint: should be either tls12 or tls13");
        }
        if self.uses_jls()
            && let Some(options) = &self.jls_opts
        {
            if options.username.is_empty() {
                return error("jls: username is required");
            }
            if options.password.is_empty() {
                return error("jls: password is required");
            }
        }
        if self.uses_reality()
            && let Some(options) = &self.reality_opts
        {
            check_reality(&options.public_key, &options.short_id)?;
        }
        let modes = [
            ("ShadowTLS", self.uses_shadow_tls()),
            ("Restls", self.uses_restls()),
            ("JLS", self.uses_jls()),
            ("REALITY", self.uses_reality()),
        ];
        let modes: Vec<_> = (modes.iter())
            .filter_map(|(name, is_used)| is_used.then_some(*name))
            .collect();
        match *modes {
            [one] if !self.tls => error(format!("{one} requires TLS")),
            [] | [_] => Ok(()),
            _ => error(format!(
                "security modes are mutually exclusive: {}",
                modes.join(", ")
            )),
        }
    }

    /// Refuses what would make a difference on the way and is not done yet.
    pub(super) fn refuse_undone(&self) -> io::Result<()> {
        let ech = self.ech_opts.as_ref().is_some_and(|options| options.enable);
        let browser = BROWSERS.contains(&&*self.client_fingerprint);
        let undone = [
            ("flow", self.used_flow().is_some()),
            ("encryption", self.uses_encryption()),
            ("network: xhttp", self.network == "xhttp"),
            ("shadow-tls-opts", self.uses_shadow_tls()),
            ("restls-opts", self.uses_restls()),
            ("jls-opts", self.uses_jls()),
            ("reality-opts", self.uses_reality()),
            // These two are about a greeting that is not there without TLS.
            ("ech-opts", self.tls && ech),
            ("client-fingerprint", self.tls && browser),
        ];
        match undone.iter().find(|(_, is_used)| *is_used) {
            None => Ok(()),
            Some((what, _)) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("{what}: not supported yet"),
            )),
        }
    }

    /// How packets are told apart. Any word but these two stands for XUDP, unless `packet-addr` is there alone.
    pub(super) fn encoding(&self) -> Encoding {
        match &*self.packet_encoding {
            "packetaddr" | "packet" => Encoding::PacketAddr,
            _ if self.packet_addr && !self.xudp => Encoding::PacketAddr,
            _ => Encoding::Xudp,
        }
    }

    /// How the server is greeted, if it is. `alpn` is what the profile has.
    pub(super) fn tls<'a>(&'a self, alpn: &'a [&'a str]) -> Option<tls::Options<'a>> {
        let (protocols, host): (&[&str], _) = match &*self.network {
            "ws" => (&["http/1.1"], self.ws_host()),
            "h2" | "grpc" => (&["h2"], None),
            _ => (alpn, None),
        };
        let name = match &*self.servername {
            "" => host.unwrap_or(&self.server),
            name => name,
        };
        let needed = if self.network == "grpc" { "h2" } else { "" };
        self.tls.then_some(tls::Options {
            name,
            protocols,
            needed,
            skip_cert_verify: self.skip_cert_verify,
            name_cert_verify: &self.name_cert_verify,
            fingerprint: &self.fingerprint,
            certificate: &self.certificate,
            private_key: &self.private_key,
        })
    }

    /// The field `Host` that the profile has for web sockets.
    fn ws_host(&self) -> Option<&str> {
        let headers = &self.ws_opts.as_ref()?.headers;
        let mut hosts = headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("host"));
        hosts
            .next()
            .map(|(_, host)| &**host)
            .filter(|host| !host.is_empty())
    }

    /// What the stream to the server is wrapped in.
    pub(super) fn wrapping(&self) -> Wrapping<'_> {
        fn given<T: Clone + Default>(options: Option<&T>) -> T {
            options.cloned().unwrap_or_default()
        }
        match &*self.network {
            // Mihomo makes up a host and a browser if there is no TLS and the profile has no host. Here the server gets its
            // own name, as it does with TLS.
            "ws" => Wrapping::Ws(&self.server, given(self.ws_opts.as_deref())),
            "http" => Wrapping::Http(&self.server, given(self.http_opts.as_deref())),
            "h2" => Wrapping::H2(self.h2()),
            "grpc" => Wrapping::Grpc(self.grpc_host(), given(self.grpc_opts.as_deref())),
            _ => Wrapping::None,
        }
    }

    /// Who the server is to gRPC.
    fn grpc_host(&self) -> String {
        if self.servername.is_empty() {
            shown(&self.server, self.port)
        } else {
            self.servername.clone()
        }
    }

    /// The options of HTTP/2. There is a host even if the profile has none.
    fn h2(&self) -> H2 {
        let mut options = self.h2_opts.as_deref().cloned().unwrap_or_default();
        if options.host.is_empty() {
            options.host.push("www.example.com".to_owned());
        }
        options
    }
}

fn check_encryption(text: &str) -> Result<(), Error> {
    let wrong = || error(format!("invaild vless encryption value: {text}"));
    let parts: Vec<_> = text.split('.').collect();
    let ["mlkem768x25519plus", mode, trips, rest @ ..] = &*parts else {
        return wrong();
    };
    let is_known =
        ["native", "xorpub", "random"].contains(mode) && ["1rtt", "0rtt"].contains(trips);
    if rest.is_empty() || !is_known {
        return wrong();
    }
    // What is shorter is padding.
    let mut keys = rest.iter().filter(|part| part.len() >= 20).peekable();
    if keys.peek().is_none() {
        return error("failed to use encryption: empty nfsPKeysBytes");
    }
    let mut is_broken = false;
    for key in keys {
        match base64::decode(key.as_bytes(), Letters::Url, false) {
            Ok(key) if key.len() == X25519 => {}
            Ok(key) => match key.as_slice().try_into() {
                Ok(key) => is_broken |= EncapsulationKey::new(key).is_err(),
                Err(_) => return wrong(),
            },
            Err(_) => return wrong(),
        }
    }
    if is_broken {
        return error("failed to use encryption: mlkem: invalid polynomial encoding");
    }
    Ok(())
}

fn check_reality(key: &str, id: &str) -> Result<(), Error> {
    let key = base64::decode(key.as_bytes(), Letters::Url, false);
    if !key.is_ok_and(|key| key.len() == 32) {
        return error("invalid REALITY public key");
    }
    if id.len() / 2 > 8 {
        return error("invalid REALITY short id");
    }
    if id.len() % 2 == 1 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return error("invalid REALITY short ID");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Wrapping;
    use crate::config::proxy_options::{Grpc, H2, HttpTransport, Vless, Ws};

    /// The name and the protocols that the server is greeted with.
    fn greeting(network: &str, change: impl FnOnce(&mut Vless)) -> (String, Vec<String>) {
        let mut options = Vless {
            server: "a.test".to_owned(),
            port: 443,
            network: network.to_owned(),
            tls: true,
            alpn: vec!["x".to_owned(), "y".to_owned()],
            ..Vless::default()
        };
        change(&mut options);
        let alpn: Vec<_> = options.alpn.iter().map(String::as_str).collect();
        let greeting = options.tls(&alpn).expect("there is one");
        let protocols = greeting.protocols.iter().map(ToString::to_string);
        (greeting.name.to_owned(), protocols.collect())
    }

    fn ws(name: &str, host: &str) -> Option<Box<Ws>> {
        let mut options = Ws::default();
        options.headers.set(name, host);
        Some(Box::new(options))
    }

    #[test]
    fn a_server_is_greeted_as_its_network_wants() {
        for (network, protocols) in [
            ("", ["x", "y"].as_slice()),
            ("tcp", &["x", "y"]),
            ("http", &["x", "y"]),
            ("other", &["x", "y"]),
            ("ws", &["http/1.1"]),
            ("h2", &["h2"]),
            ("grpc", &["h2"]),
        ] {
            let (name, found) = greeting(network, |_| ());
            assert_eq!(name, "a.test", "{network}");
            assert_eq!(found, protocols, "{network}");
            let (name, _) = greeting(network, |options| options.servername = "b.test".to_owned());
            assert_eq!(name, "b.test", "{network}");
            // Only web sockets look at it, and only if there is no better name.
            let (name, _) = greeting(network, |options| options.ws_opts = ws("hOST", "c.test"));
            let wanted = if network == "ws" { "c.test" } else { "a.test" };
            assert_eq!(name, wanted, "{network}");
            let (name, _) = greeting(network, |options| {
                options.servername = "b.test".to_owned();
                options.ws_opts = ws("Host", "c.test");
            });
            assert_eq!(name, "b.test", "{network}");
        }
        let (name, _) = greeting("ws", |options| options.ws_opts = ws("Host", ""));
        assert_eq!(name, "a.test");
        assert!(Vless::default().tls(&[]).is_none());
    }

    #[test]
    fn a_transport_gets_what_the_profile_says_about_it() {
        let mut options = Vless {
            server: "a.test".to_owned(),
            port: 443,
            ..Vless::default()
        };
        let ws = Ws {
            path: "/ws".to_owned(),
            ..Ws::default()
        };
        let http = HttpTransport {
            path: vec!["/http".to_owned()],
            ..HttpTransport::default()
        };
        let h2 = H2 {
            host: vec!["h2.test".to_owned()],
            path: "/h2".to_owned(),
        };
        let grpc = Grpc {
            grpc_service_name: "grpc".to_owned(),
            ..Grpc::default()
        };
        let wraps = |options: &mut Vless, network: &str, wanted: Wrapping<'_>| {
            options.network = network.to_owned();
            assert_eq!(options.wrapping(), wanted);
        };
        wraps(&mut options, "ws", Wrapping::Ws("a.test", Ws::default()));
        let none = Wrapping::Http("a.test", HttpTransport::default());
        wraps(&mut options, "http", none);
        let none = Wrapping::Grpc("a.test:443".to_owned(), Grpc::default());
        wraps(&mut options, "grpc", none);

        options.ws_opts = Some(Box::new(ws.clone()));
        options.http_opts = Some(Box::new(http.clone()));
        options.h2_opts = Some(Box::new(h2.clone()));
        options.grpc_opts = Some(Box::new(grpc.clone()));
        options.servername = "b.test".to_owned();
        wraps(&mut options, "ws", Wrapping::Ws("a.test", ws));
        wraps(&mut options, "http", Wrapping::Http("a.test", http));
        wraps(&mut options, "h2", Wrapping::H2(h2));
        wraps(
            &mut options,
            "grpc",
            Wrapping::Grpc("b.test".to_owned(), grpc),
        );
        wraps(&mut options, "tcp", Wrapping::None);
        wraps(&mut options, "", Wrapping::None);
    }

    #[test]
    fn all_that_makes_a_server_trusted_is_handed_on() {
        let mut options = Vless {
            tls: true,
            fingerprint: "a".to_owned(),
            name_cert_verify: "b".to_owned(),
            certificate: "c".to_owned(),
            private_key: "d".to_owned(),
            ..Vless::default()
        };
        for skip_cert_verify in [false, true] {
            options.skip_cert_verify = skip_cert_verify;
            let tls = options.tls(&[]).unwrap();
            assert_eq!(tls.skip_cert_verify, skip_cert_verify);
            let told = [
                tls.fingerprint,
                tls.name_cert_verify,
                tls.certificate,
                tls.private_key,
            ];
            assert_eq!(told, ["a", "b", "c", "d"]);
        }
    }

    #[test]
    fn transports_know_the_host() {
        let mut options = Vless {
            server: "2001:db8::1".to_owned(),
            port: 443,
            ..Vless::default()
        };
        assert_eq!(options.grpc_host(), "[2001:db8::1]:443");
        options.servername = "b.test".to_owned();
        assert_eq!(options.grpc_host(), "b.test");

        assert_eq!(options.h2().host, ["www.example.com"]);
        options.h2_opts = Some(Box::new(H2 {
            host: vec!["c.test".to_owned()],
            path: "/a".to_owned(),
        }));
        let h2 = options.h2();
        assert_eq!((&*h2.host, &*h2.path), (&["c.test".to_owned()][..], "/a"));
    }
}
