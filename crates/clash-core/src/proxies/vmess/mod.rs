//! VMess: a header that only the server can read, and behind it chunks that are sealed or not, each way.
//!
//! What differs from the reference, on purpose:
//!
//! - Without `packet-encoding` a connection has one target for all packets. The reference sends those for another target to
//!   the first one as well. Here they are dropped, and so is a packet that holds nothing, as that would end the connection.
//! - With a target in front, a packet goes as one chunk. The reference cuts it after 15,000 bytes, and some servers take each
//!   part for a packet of its own. One that has no room beside padding is dropped.
//! - Packets that come from a name are dropped. The reference hands the name on, for which there is no place here.
//! - The first part of an answer has to have the sign of the request. The reference does not look at it.
//! - The first part of a frame may be 512 bytes long, which is more than any address needs.
//! - Padding behind a request is zeros. The reference has there whatever was in the memory before.
//!
//! What is not done yet:
//!
//! - `alterId` other than 0, `cipher: aes-128-cfb`, `mkcp`, `mekya`, `ech-opts`, `shadow-tls-opts`, `restls-opts`,
//!   `jls-opts`, `reality-opts`, `tlsmirror-opts` and a `client-fingerprint` are refused when a connection wants them, before
//!   anything is sent. What mihomo finds wrong inside of them when it reads a profile, such as a key that is none, is not
//!   looked at until then.

mod chunks;
mod header;
mod packets;
mod stream;
#[cfg(test)]
mod tests;

use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::Error;
use crate::config::proxy_options::{Grpc, HttpTransport, Vmess, Ws};
use crate::error::error;
use crate::packets::BoxPackets;
use crate::proxies::address::{Address, shown};
use crate::proxies::transport::{grpc, h2, http, ws};
use crate::proxies::wire::broken;
use crate::proxies::{Opening, Protocol, Way, tls, user};
use crate::stream::BoxStream;
use crate::tls::random;
use chunks::{Security, Shape};
use header::{Chance, Command, Request};
use packets::Packed;
use stream::{Connection, Core};

const CHANCE: Chance = Chance {
    fill: random,
    padding: || {
        let mut byte = [0];
        random(&mut byte);
        byte[0] % 16
    },
    clock: now,
};

fn now() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |since| since.as_secs())
}

/// How packets go over a connection.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Encoding {
    /// All to one target.
    Plain,
    /// With the target in front of each.
    Addressed,
    /// Each in a frame.
    Framed,
}

fn encoding(options: &Vmess) -> Encoding {
    let (mut is_framed, mut is_addressed) = (options.xudp, options.packet_addr);
    match &*options.packet_encoding {
        "packetaddr" | "packet" => is_addressed = true,
        "xudp" => is_framed = true,
        _ => {}
    }
    if is_framed {
        Encoding::Framed
    } else if is_addressed {
        Encoding::Addressed
    } else {
        Encoding::Plain
    }
}

/// Reads how chunks are made. `None` is what the reference has, and this core has not.
fn security(name: &str) -> Result<Option<Security>, Error> {
    let name = name.to_lowercase();
    Ok(Some(match &*name {
        // The one that the machine is quicker with. The reference has one more machine in its list, which nothing here is
        // built for.
        "auto" if cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) => Security::Aes,
        "auto" => Security::ChaCha,
        "aes-128-gcm" => Security::Aes,
        "chacha20-poly1305" => Security::ChaCha,
        "none" | "zero" => Security::None,
        "aes-128-cfb" => return Ok(None),
        _ => return error(format!("vmess: unsupported security type: {name}")),
    }))
}

/// Whether the greeting of TLS has to look like that of a browser. mihomo goes on as usual with a name it does not know.
fn is_browser(name: &str) -> bool {
    matches!(
        name,
        "chrome"
            | "firefox"
            | "safari"
            | "ios"
            | "android"
            | "edge"
            | "360"
            | "qq"
            | "random"
            | "chrome120"
            | "firefox120"
            | "safari16"
            | "chrome_psk"
            | "chrome_psk_shuffle"
            | "chrome_padding_psk_shuffle"
            | "chrome_pq"
            | "chrome_pq_psk"
            | "randomized"
    )
}

/// What takes the place of TLS, each with its name in errors and whether the profile asks for it.
fn modes(options: &Vmess) -> [(&'static str, &'static str, bool); 5] {
    let shadow_tls = options.shadow_tls_opts.as_ref();
    let restls = options.restls_opts.as_ref();
    let jls = options.jls_opts.as_ref();
    let reality = options.reality_opts.as_ref();
    let mirror = options.tlsmirror_opts.as_ref();
    [
        (
            "shadow-tls-opts",
            "ShadowTLS",
            shadow_tls.is_some_and(|one| !one.password.is_empty() || one.version != 0),
        ),
        (
            "restls-opts",
            "Restls",
            restls.is_some_and(|one| {
                let all = [&one.password, &one.version_hint, &one.restls_script];
                all.iter().any(|text| !text.is_empty())
            }),
        ),
        (
            "jls-opts",
            "JLS",
            jls.is_some_and(|one| !one.username.is_empty() || !one.password.is_empty()),
        ),
        (
            "reality-opts",
            "REALITY",
            reality.is_some_and(|one| !one.public_key.is_empty()),
        ),
        (
            "tlsmirror-opts",
            "TLSMirror",
            mirror.is_some_and(|one| !one.primary_key.is_empty()),
        ),
    ]
}

/// Reads how chunks are made, and refuses what cannot be done yet. To go on without it could show what is there, or what
/// is said.
fn refuse(options: &Vmess) -> io::Result<Security> {
    let not_yet = |what: &str| {
        let why = Error(format!("{what} is not supported yet"));
        io::Error::new(io::ErrorKind::Unsupported, why)
    };
    let found = security(&options.cipher).map_err(|why| broken(why.0))?;
    let found = found.ok_or_else(|| not_yet(&format!("cipher {}", options.cipher)))?;
    if options.alterid != 0 {
        return Err(not_yet("alterId other than 0"));
    }
    if matches!(&*options.network, "mkcp" | "kcp" | "mekya") {
        return Err(not_yet(&format!("network {}", options.network)));
    }
    let ech = options.ech_opts.as_ref().is_some_and(|ech| ech.enable);
    let others = [
        ("ech-opts", ech),
        (
            "client-fingerprint",
            is_browser(&options.client_fingerprint),
        ),
    ];
    let modes = modes(options).map(|(option, _, is_used)| (option, is_used));
    let used = modes
        .into_iter()
        .chain(others)
        .find(|(_, is_used)| *is_used);
    match used {
        // Without TLS they say nothing, in the reference as well.
        Some((option, _)) if options.tls => Err(not_yet(option)),
        _ => Ok(found),
    }
}

/// The host that is asked for by a field of a web socket.
fn host_field(options: &Ws) -> Option<&str> {
    let fields = options.headers.iter();
    let mut hosts = fields.filter(|(name, _)| name.eq_ignore_ascii_case("host"));
    hosts
        .next()
        .map(|(_, host)| &**host)
        .filter(|host| !host.is_empty())
}

/// What the rest of a greeting may need of the 65,535 bytes that its parts have together.
const ROOM: usize = 4096;

/// Refuses protocols that there is no room for in a greeting, in the words of Go.
fn offer(protocols: &[&str]) -> io::Result<()> {
    if !(protocols.iter()).all(|one| (1..=255).contains(&one.len())) {
        return Err(broken("tls: invalid NextProtos value"));
    }
    if protocols.iter().map(|one| 1 + one.len()).sum::<usize>() > usize::from(u16::MAX) - ROOM {
        return Err(broken("tls: NextProtos values too large"));
    }
    Ok(())
}

/// Names the server that something went wrong with, unless that was done.
fn failed(way: &dyn Way, why: io::Error) -> io::Error {
    if why.kind() == io::ErrorKind::Unsupported {
        return why;
    }
    let (kind, why) = (why.kind(), why.to_string());
    let why = why.strip_prefix("Clash Core: ").unwrap_or(&why);
    let start = format!("{} connect error: ", way.name());
    let why = why.strip_prefix(&start).unwrap_or(why);
    io::Error::new(kind, Error(format!("{start}{why}")))
}

/// Opens a stream that leads to the server, and that it takes a request on.
async fn open(options: &Vmess, way: &dyn Way) -> io::Result<BoxStream> {
    let ws_options = options.ws_opts.as_deref();
    let name = match (&*options.servername, &*options.network) {
        ("", "ws") => ws_options.and_then(host_field).unwrap_or(&options.server),
        ("", _) => &options.server,
        (name, _) => name,
    };
    let own: Vec<_> = options.alpn.iter().map(String::as_str).collect();
    let protocols: &[&str] = match &*options.network {
        "grpc" | "h2" => &["h2"],
        "ws" => &["http/1.1"],
        _ => &own,
    };
    // The reference does not look at it for `h2`.
    let needed = if options.network == "grpc" { "h2" } else { "" };
    if options.tls {
        offer(protocols).map_err(|why| failed(way, why))?;
    }
    let greeting = options.tls.then_some(tls::Options {
        name,
        protocols,
        needed,
        skip_cert_verify: options.skip_cert_verify,
        name_cert_verify: &options.name_cert_verify,
        fingerprint: &options.fingerprint,
        certificate: &options.certificate,
        private_key: &options.private_key,
    });
    let stream = tls::open(way, greeting).await;
    let stream = stream.map_err(|why| failed(way, why))?;
    let server = &options.server;
    let wrapped = match &*options.network {
        "ws" => ws::open(stream, server, ws_options.unwrap_or(&Ws::default())).await,
        "http" => {
            let usual = HttpTransport::default();
            let more = options.http_opts.as_deref().unwrap_or(&usual);
            http::open(stream, server, more).await
        }
        "h2" => {
            let mut more = options.h2_opts.as_deref().cloned().unwrap_or_default();
            if more.host.is_empty() {
                more.host.push("www.example.com".to_owned());
            }
            h2::open(stream, &more).await
        }
        "grpc" => {
            let usual = Grpc::default();
            let more = options.grpc_opts.as_deref().unwrap_or(&usual);
            let host = match &*options.servername {
                "" => &shown(server, options.port),
                name => name,
            };
            grpc::open(stream, host, more).await
        }
        _ => Ok(stream),
    };
    wrapped.map_err(|why| failed(way, why))
}

/// Reads an address that is text, as the reference does: it may stand in brackets, and one of IPv6 may say where it is good,
/// which tells nothing to a server.
fn read_ip(text: &str) -> Option<IpAddr> {
    let inside = text
        .strip_prefix('[')
        .and_then(|text| text.strip_suffix(']'));
    let text = inside.unwrap_or(text);
    match text.split_once('%') {
        Some((ip, zone)) if !zone.is_empty() => ip.parse().ok().map(IpAddr::V6),
        _ => text.parse().ok(),
    }
}

/// A target as it is told to a server. An address that is written as a name is one.
fn target(to: Address<'_>) -> Address<'_> {
    match to {
        Address::Name(name, port) => match read_ip(name) {
            Some(ip) => Address::Ip(SocketAddr::new(ip, port)),
            None => to,
        },
        Address::Ip(_) => to,
    }
}

/// What to ask for, and how.
#[derive(Clone, Copy)]
struct Setup {
    user: [u8; 16],
    shape: Shape,
    chance: Chance,
}

impl Setup {
    fn new(options: &Vmess, security: Security) -> Self {
        Self {
            user: header::key(&user::id(&options.uuid)),
            shape: Shape {
                security,
                has_chunks: security != Security::None,
                pads: options.global_padding,
                seals_lengths: options.authenticated_length,
            },
            chance: CHANCE,
        }
    }

    fn request<'a>(&self, command: Command, to: Option<Address<'a>>) -> Request<'a> {
        let (security, option) = self.shape.numbers();
        Request {
            command,
            to,
            security,
            option,
        }
    }

    /// Asks for a stream, and sends that at once: the server may have to speak first.
    async fn connect(
        &self,
        stream: BoxStream,
        command: Command,
        to: Option<Address<'_>>,
    ) -> io::Result<Connection> {
        let mut core = Core::new(stream, self.shape, self.chance);
        core.begin(&self.user, self.request(command, to))?;
        poll_fn(|cx| core.wire.poll_flush(cx)).await?;
        Ok(Connection::new(core))
    }

    async fn packets(
        mut self,
        stream: BoxStream,
        encoding: Encoding,
        client: Option<user::Client>,
    ) -> io::Result<BoxPackets> {
        if encoding == Encoding::Framed {
            let connection = self.connect(stream, Command::Frames, None).await?;
            return Ok(Box::new(Packed::frames(connection, client)));
        }
        // A packet is a chunk, whatever it is sealed with.
        self.shape.has_chunks = true;
        Ok(Box::new(Packed::chunks(
            Core::new(stream, self.shape, self.chance),
            self.user,
            self.request(Command::Packets, None),
            self.shape.security,
            encoding == Encoding::Addressed,
        )))
    }
}

impl Protocol for Vmess {
    fn is_spoken(&self) -> bool {
        true
    }

    fn takes_udp(&self) -> bool {
        self.udp
    }

    /// Our own certificate is looked at only when a connection needs it, as in the reference.
    fn check(&self, _: tls::Find<'_>) -> Result<(), Error> {
        security(&self.cipher)?;
        let modes = modes(self);
        let used: Vec<_> = (modes.iter().filter(|(_, _, is_used)| *is_used))
            .map(|(_, name, _)| *name)
            .collect();
        let [mode] = used[..] else {
            if used.is_empty() {
                return Ok(());
            }
            let used = used.join(", ");
            return error(format!("security modes are mutually exclusive: {used}"));
        };
        if !self.tls {
            return error(format!("{mode} requires TLS"));
        }
        let is_kcp = matches!(&*self.network, "mkcp" | "kcp");
        if is_kcp && matches!(mode, "ShadowTLS" | "Restls" | "JLS") {
            return error(format!("{mode} only supports TCP transports"));
        }
        Ok(())
    }

    fn connect<'a>(&'a self, way: &'a dyn Way, to: Address<'a>) -> Opening<'a, BoxStream> {
        Box::pin(async move {
            let to = target(to);
            // Before anything is sent.
            header::put_target(&to, &mut Vec::new())?;
            let setup = Setup::new(self, refuse(self)?);
            let stream = open(self, way).await?;
            let connection = setup.connect(stream, Command::Connect, Some(to)).await;
            let connection = connection.map_err(|why| failed(way, why))?;
            Ok(Box::new(connection) as BoxStream)
        })
    }

    fn packets<'a>(
        &'a self,
        way: &'a dyn Way,
        client: Option<SocketAddr>,
    ) -> Opening<'a, BoxPackets> {
        Box::pin(async move {
            let setup = Setup::new(self, refuse(self)?);
            let stream = open(self, way).await?;
            let packets = setup.packets(stream, encoding(self), user::client(client));
            let packets = packets.await;
            packets.map_err(|why| failed(way, why))
        })
    }
}
