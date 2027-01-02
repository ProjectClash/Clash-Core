//! What some protocols are wrapped in, so that it looks like something else on the way: the `network` of a proxy.
//!
//! Each wraps a stream that leads to the server already, and that was greeted with TLS if the profile asks for it. What of its
//! options cannot be done here comes out then. That is too late for groups, which would go around such a proxy, so that
//! [`ProxyOptions::undone_by_transport`] asks all of them before, when a profile is read.

pub mod grpc;
pub mod h2;
pub mod http;
pub mod ws;

use std::io;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use rustls::pki_types::ServerName;
use tokio::io::duplex;

use super::address::shown;
use crate::config::ProxyOptions;
use crate::config::proxy_options::{Grpc, H2, HttpTransport, Ws};
use crate::stream::BoxStream;
use crate::url::Url;

/// What a profile says about the transport of a proxy, whatever protocol is inside.
struct Wrapped<'a> {
    network: &'a str,
    /// Who the server is to `ws` and `http`, and to `grpc`.
    host: &'a str,
    grpc_host: String,
    ws: Option<&'a Ws>,
    http: Option<&'a HttpTransport>,
    h2: Option<&'a H2>,
    grpc: Option<&'a Grpc>,
}

impl<'a> Wrapped<'a> {
    /// Finds it, if the protocol has transports at all.
    fn of(options: &'a ProxyOptions) -> Option<Self> {
        macro_rules! all {
            ($options:ident) => {
                Self {
                    network: &$options.network,
                    host: &$options.server,
                    grpc_host: match &*$options.servername {
                        "" => shown(&$options.server, $options.port),
                        name => name.to_owned(),
                    },
                    ws: $options.ws_opts.as_deref(),
                    http: $options.http_opts.as_deref(),
                    h2: $options.h2_opts.as_deref(),
                    grpc: $options.grpc_opts.as_deref(),
                }
            };
        }
        Some(match options {
            ProxyOptions::Vless(options) => all!(options),
            ProxyOptions::Vmess(options) => all!(options),
            ProxyOptions::Trojan(options) => {
                let host = match &*options.sni {
                    "" => &options.server,
                    name => name,
                };
                Self {
                    // It knows no others, and passes over their names.
                    network: match &*options.network {
                        network @ ("ws" | "grpc") => network,
                        _ => "",
                    },
                    host,
                    grpc_host: host.to_owned(),
                    ws: options.ws_opts.as_deref(),
                    http: None,
                    h2: None,
                    grpc: options.grpc_opts.as_deref(),
                }
            }
            _ => return None,
        })
    }

    /// Opens it on nothing, which is enough to hear what it refuses by itself.
    fn undone(&self) -> Option<io::Error> {
        match self.network {
            "ws" => {
                let usual = Ws::default();
                let options = self.ws.unwrap_or(&usual);
                let why = refused(|stream| ws::open(stream, self.host, options))?;
                // The reference cannot read such a path, either.
                Url::parse(&options.path).is_ok().then_some(why)
            }
            "http" => {
                let mut options = self.http.cloned().unwrap_or_default();
                // One is picked for each connection.
                let hosts = match options.headers.get("Host") {
                    Some(all) if !all.is_empty() => all.clone(),
                    _ => vec![self.host.to_owned()],
                };
                hosts.into_iter().find_map(|host| {
                    options.headers.set("Host", vec![host]);
                    refused(|stream| http::open(stream, self.host, &options))
                })
            }
            "h2" => {
                let options = self.h2.cloned().unwrap_or_default();
                let path = http::escaped(&options.path);
                let is_path = path == "*" || path.starts_with('/');
                let known = |host: &String| is_path && !is_refused_by_all(host);
                let mut hosts = options.host.into_iter().filter(known);
                hosts.find_map(|host| {
                    let one = H2 {
                        host: vec![host],
                        path: options.path.clone(),
                    };
                    refused(|stream| h2::open(stream, &one))
                })
            }
            "grpc" => {
                let usual = Grpc::default();
                let options = self.grpc.unwrap_or(&usual);
                let why = refused(|stream| grpc::open(stream, &self.grpc_host, options))?;
                let agent = options.grpc_user_agent.as_bytes();
                let is_agent = ::http::HeaderValue::from_bytes(agent).is_ok();
                (is_agent && !is_refused_by_all(&self.grpc_host)).then_some(why)
            }
            _ => None,
        }
    }
}

/// Whether the reference sends no request for such a host, either. It writes one with letters beyond ASCII in others.
fn is_refused_by_all(host: &str) -> bool {
    host.is_empty() || host.is_ascii() && !http::is_host(host)
}

/// Why a transport cannot be opened, if that is known before the server says anything. Here it never does.
fn refused<F>(open: impl FnOnce(BoxStream) -> F) -> Option<io::Error>
where
    F: Future<Output = io::Result<BoxStream>>,
{
    let (near, _silent) = duplex(1);
    let opening = pin!(open(Box::new(near)));
    match opening.poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(opened) => opened.err(),
        Poll::Pending => None,
    }
}

impl ProxyOptions {
    /// What the transport of a proxy cannot do here of what the profile asks for, though the reference can. Each transport
    /// answers that itself: whatever it refuses by itself when it is opened is found here, for each host that it may pick.
    pub(crate) fn undone_by_transport(&self) -> Option<io::Error> {
        Wrapped::of(self)?.undone()
    }

    /// Whether nothing is said about TLS that it could refuse: there is no key of our own, and every name that could be meant is
    /// one. Of a protocol that is not listed here nobody knows that.
    pub(crate) fn is_greeting_plain(&self) -> bool {
        macro_rules! is_plain {
            ($options:ident, $name:ident) => {{
                let ws = $options.ws_opts.iter();
                let mut names = (ws.flat_map(|ws| ws.headers.iter()))
                    .filter(|(name, _)| name.eq_ignore_ascii_case("host"))
                    .map(|(_, host)| host)
                    .chain([&$options.server, &$options.$name]);
                let own = [
                    &$options.certificate,
                    &$options.private_key,
                    &$options.name_cert_verify,
                ];
                let is_name = |name: &String| ServerName::try_from(name.as_str()).is_ok();
                own.iter().all(|one| one.is_empty())
                    && names.all(|name| name.is_empty() || is_name(name))
            }};
        }
        match self {
            Self::Trojan(options) => is_plain!(options, sni),
            Self::Vless(options) => is_plain!(options, servername),
            Self::Vmess(options) => is_plain!(options, servername),
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio::time::timeout;

    use super::{grpc, h2, http, ws};
    use crate::config::Proxy;
    use crate::config::raw::Profile;
    use crate::stream::BoxStream;

    /// A protocol says who the user is at once. Without what it should be wrapped in nobody is to hear that.
    #[tokio::test(start_paused = true)]
    async fn nothing_goes_out_bare() {
        for which in ["grpc", "h2", "http", "ws"] {
            let (near, mut far) = duplex(1 << 16);
            let near: BoxStream = Box::new(near);
            let said = async {
                let mut stream = match which {
                    "grpc" => grpc::open(near, "a.test", &Default::default()).await,
                    "h2" => h2::open(near, &Default::default()).await,
                    "http" => http::open(near, "a.test", &Default::default()).await,
                    _ => ws::open(near, "a.test", &Default::default()).await,
                }?;
                stream.write_all(b"login").await?;
                stream.flush().await
            };
            // Some wait for an answer first, which never comes.
            let said = timeout(Duration::from_secs(1), said).await;
            let mut heard = [0; 5];
            let heard = match timeout(Duration::from_secs(1), far.read(&mut heard)).await {
                Ok(count) => &heard[..count.unwrap()],
                Err(_) => &[],
            };
            assert!(!heard.starts_with(b"l"), "{which}: {heard:?}");
            if let Ok(Err(why)) = said {
                assert!(heard.is_empty(), "{which}: {why}, but {heard:?}");
            }
        }
    }

    /// What of `options` is found to be undone, when the profile is read.
    fn undone(options: &str) -> Option<String> {
        let text = format!("proxies: [{{name: a, server: a.test, port: 1, {options}}}]");
        let profile = Profile::read(text.as_bytes()).expect(&text);
        let proxy = Proxy::read(&profile.proxies[0]).unwrap();
        let why = proxy.options.undone_by_transport()?;
        Some(why.to_string())
    }

    #[test]
    fn what_a_transport_cannot_do_is_known_before_it_is_opened() {
        const HOST: &str = "a host with letters beyond ASCII is not supported yet";
        let all = ["vless, uuid: a", "vmess, uuid: a, alterId: 0, cipher: auto"];
        let with_trojan = [all[0], all[1], "trojan, password: a"];
        for (options, why) in [
            ("network: ws", None),
            (
                "network: ws, ws-opts: {headers: {Host: b.test}, path: \"/a?ed=1\"}",
                None,
            ),
            (
                "network: ws, ws-opts: {headers: {hOST: \"b\u{fc}cher.example\"}}",
                Some(HOST),
            ),
            (
                "network: ws, ws-opts: {max-early-data: 1, early-data-header-name: \"a b\"}",
                Some("early-data-header-name \"a b\" is no header for data"),
            ),
            // The reference cannot do that, either: such a proxy is one that does not work.
            (
                "network: ws, ws-opts: {path: \"%zz\", headers: {Host: \"\u{fc}\"}}",
                None,
            ),
            ("network: grpc", None),
            (
                "network: grpc, grpc-opts: {max-connections: 4}",
                Some("max-connections is not"),
            ),
            (
                "network: grpc, grpc-opts: {min-streams: 4}",
                Some("min-streams is not"),
            ),
            (
                "network: grpc, grpc-opts: {max-streams: 4}",
                Some("max-streams is not"),
            ),
            (
                "network: grpc, grpc-opts: {grpc-service-name: \"a b\"}",
                Some("grpc-service-name"),
            ),
            (
                "network: grpc, grpc-opts: {grpc-user-agent: \"a\\nb\"}",
                None,
            ),
            // Nobody asks for it.
            ("network: tcp, grpc-opts: {max-streams: 4}", None),
        ] {
            for protocol in with_trojan {
                let found = undone(&format!("type: {protocol}, {options}"));
                let (found, why) = (found.unwrap_or_default(), why.unwrap_or_default());
                assert!(found.contains(why), "{protocol}, {options}: {found}");
                assert_eq!(
                    found.is_empty(),
                    why.is_empty(),
                    "{protocol}, {options}: {found}"
                );
            }
        }
        for (options, why) in [
            ("network: http", None),
            (
                "network: http, http-opts: {headers: {Host: [b.test, \"b\u{fc}cher.example\"]}}",
                Some(HOST),
            ),
            (
                "network: http, http-opts: {method: \"a b\"}",
                Some("invalid method"),
            ),
            ("network: h2", None),
            // One is picked for each connection, so that the others would not show it.
            (
                "network: h2, h2-opts: {host: [b.test, c.test, \"b\u{fc}cher.example\"]}",
                Some(HOST),
            ),
            (
                "network: h2, h2-opts: {host: [\"2001:db8::1\"]}",
                Some("invalid Host header"),
            ),
            ("network: h2, h2-opts: {host: [\"a b\", \"\"]}", None),
            (
                "network: grpc, servername: \"b\u{fc}cher.example\"",
                Some("is not the name"),
            ),
            ("network: grpc, servername: \"a b\"", None),
        ] {
            for protocol in all {
                let found = undone(&format!("type: {protocol}, {options}"));
                let (found, why) = (found.unwrap_or_default(), why.unwrap_or_default());
                assert!(found.contains(why), "{protocol}, {options}: {found}");
                assert_eq!(
                    found.is_empty(),
                    why.is_empty(),
                    "{protocol}, {options}: {found}"
                );
            }
        }
        let trojan = "type: trojan, password: a, sni: \"b\u{fc}cher.example\"";
        assert!(undone(&format!("{trojan}, network: grpc")).is_some());
        // It does not know this one, and neither does the reference.
        let other = "network: http, http-opts: {method: \"a b\"}";
        assert_eq!(undone(&format!("type: trojan, password: a, {other}")), None);
        assert_eq!(undone("type: http"), None);
    }

    #[test]
    fn a_greeting_is_plain_if_nothing_in_it_could_be_refused() {
        for protocol in [
            "vless, uuid: a, tls: true",
            "vmess, uuid: a, alterId: 0, cipher: auto, tls: true",
            "trojan, password: a",
        ] {
            let is_trojan = protocol.starts_with("trojan");
            let name = if is_trojan { "sni" } else { "servername" };
            let is_plain = |server: &str, more: &str| {
                let text = format!(
                    "proxies: [{{name: a, server: {server}, port: 1, type: {protocol}{more}}}]"
                );
                let profile = Profile::read(text.as_bytes()).expect(&text);
                let proxy = Proxy::read(&profile.proxies[0]).unwrap();
                proxy.options.is_greeting_plain()
            };
            assert!(is_plain("a.test", ""));
            assert!(is_plain("192.0.2.1", &format!(", {name}: b.test")));
            assert!(is_plain(
                "a.test",
                ", ws-opts: {headers: {Host: b.test, x: -}}"
            ));
            assert!(!is_plain("-a.test", ""));
            for more in [
                &format!("{name}: -b.test"),
                "ws-opts: {headers: {hOST: -b.test}}",
                "certificate: a",
                "private-key: a",
                "name-cert-verify: a",
            ] {
                assert!(
                    !is_plain("a.test", &format!(", {more}")),
                    "{protocol}: {more}"
                );
            }
        }
    }
}
