//! Trojan: inside of TLS, a key and the target in front of a connection, and nothing around what follows.
//!
//! Packets go over a connection of their own, each with its target in front.
//!
//! What is not done yet, and where that shows:
//!
//! - `ss-opts`, `ech-opts`, `shadow-tls-opts`, `restls-opts`, `jls-opts`, `reality-opts` and a `client-fingerprint` are
//!   refused when a connection wants them, before anything is sent. What mihomo finds wrong inside of them when it reads a
//!   profile, such as a key that is none, is not looked at until then.
//! - `alpn: []` offers the usual protocols, where mihomo offers none. The options do not tell it from no `alpn` at all.

mod packets;
#[cfg(test)]
mod tests;

use std::fmt::Write;
use std::io;
use std::net::SocketAddr;

use sha2::{Digest, Sha224};
use tokio::io::AsyncWriteExt;

use crate::Error;
use crate::config::proxy_options::{Grpc, Trojan, Ws};
use crate::error::error;
use crate::packets::BoxPackets;
use crate::proxies::address::{Address, Broken};
use crate::proxies::transport::{grpc, ws};
use crate::proxies::wire::broken;
use crate::proxies::{Opening, Protocol, Way, tls};
use crate::stream::BoxStream;

const END: &[u8] = b"\r\n";

/// What a server is asked for.
#[derive(Clone, Copy)]
enum Command {
    Connect = 1,
    Packets = 3,
}

/// Writes what comes first on a connection.
fn greet(
    password: &str,
    command: Command,
    to: Address<'_>,
    out: &mut Vec<u8>,
) -> Result<(), Broken> {
    let key = Sha224::digest(password).iter().fold(
        String::with_capacity(2 * Sha224::output_size()),
        |mut key, byte| {
            // Writing to a text does not fail.
            let _ = write!(key, "{byte:02x}");
            key
        },
    );
    out.extend(key.as_bytes());
    out.extend(END);
    out.push(command as u8);
    to.write_any(out)?;
    out.extend(END);
    Ok(())
}

/// The ciphers that `ss-opts` may have.
fn is_cipher(name: &str) -> bool {
    matches!(
        &*name.to_ascii_uppercase(),
        "AEAD_AES_128_GCM"
            | "AEAD_AES_192_GCM"
            | "AEAD_AES_256_GCM"
            | "AEAD_AES_128_CCM"
            | "AEAD_AES_192_CCM"
            | "AEAD_AES_256_CCM"
            | "AEAD_CHACHA20_POLY1305"
            | "AEAD_XCHACHA20_POLY1305"
            | "AEAD_CHACHA8_POLY1305"
            | "AEAD_XCHACHA8_POLY1305"
            | "AES-128-GCM"
            | "AES-192-GCM"
            | "AES-256-GCM"
            | "AES-128-CCM"
            | "AES-192-CCM"
            | "AES-256-CCM"
            | "CHACHA20-IETF-POLY1305"
            | "XCHACHA20-IETF-POLY1305"
            | "CHACHA8-IETF-POLY1305"
            | "XCHACHA8-IETF-POLY1305"
            | "AES-128-CTR"
            | "AES-192-CTR"
            | "AES-256-CTR"
            | "AES-128-CFB"
            | "AES-192-CFB"
            | "AES-256-CFB"
            | "RC4-MD5"
            | "CHACHA20"
            | "CHACHA20-IETF"
            | "XCHACHA20"
            | "DUMMY"
    )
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
fn modes(options: &Trojan) -> [(&'static str, &'static str, bool); 4] {
    let shadow_tls = options.shadow_tls_opts.as_ref();
    let restls = options.restls_opts.as_ref();
    let jls = options.jls_opts.as_ref();
    let reality = options.reality_opts.as_ref();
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
    ]
}

/// Refuses what cannot be done yet. To go on without it could show what is there, or what is said.
fn refuse(options: &Trojan) -> io::Result<()> {
    let ech = options.ech_opts.as_ref().is_some_and(|ech| ech.enable);
    let ss = options.ss_opts.as_ref().is_some_and(|ss| ss.enabled);
    let others = [
        ("ss-opts", ss),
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
    used.map_or(Ok(()), |(option, _)| {
        let why = Error(format!("{option} is not supported yet"));
        Err(io::Error::new(io::ErrorKind::Unsupported, why))
    })
}

/// Refuses protocols that there is no room for in a greeting, in the words of Go.
fn offer(protocols: &[&str]) -> io::Result<()> {
    if !(protocols.iter()).all(|one| (1..=255).contains(&one.len())) {
        return Err(broken("tls: invalid NextProtos value"));
    }
    if protocols.iter().map(|one| 1 + one.len()).sum::<usize>() > usize::from(u16::MAX) {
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

/// Opens a stream that leads to the server, and that it takes a greeting on.
async fn open(options: &Trojan, way: &dyn Way) -> io::Result<BoxStream> {
    refuse(options)?;
    let name = match &*options.sni {
        "" => &options.server,
        name => name,
    };
    let own: Vec<_> = options.alpn.iter().map(String::as_str).collect();
    let protocols: &[&str] = match &*options.network {
        "grpc" => &["h2"],
        _ if !own.is_empty() => &own,
        "ws" => &["http/1.1"],
        _ => &["h2", "http/1.1"],
    };
    offer(protocols).map_err(|why| failed(way, why))?;
    let needed = if options.network == "grpc" { "h2" } else { "" };
    let greeting = tls::Options {
        name,
        protocols,
        needed,
        skip_cert_verify: options.skip_cert_verify,
        name_cert_verify: &options.name_cert_verify,
        fingerprint: &options.fingerprint,
        certificate: &options.certificate,
        private_key: &options.private_key,
    };
    let stream = tls::open(way, Some(greeting)).await;
    let stream = stream.map_err(|why| failed(way, why))?;
    let wrapped = match &*options.network {
        "ws" => match &options.ws_opts {
            Some(more) => ws::open(stream, name, more).await,
            None => ws::open(stream, name, &Ws::default()).await,
        },
        "grpc" => match &options.grpc_opts {
            Some(more) => grpc::open(stream, name, more).await,
            None => grpc::open(stream, name, &Grpc::default()).await,
        },
        _ => Ok(stream),
    };
    wrapped.map_err(|why| failed(way, why))
}

/// Sends something at once.
async fn say(way: &dyn Way, stream: &mut BoxStream, bytes: &[u8]) -> io::Result<()> {
    let sent = async {
        stream.write_all(bytes).await?;
        stream.flush().await
    };
    sent.await.map_err(|why| failed(way, why))
}

impl Protocol for Trojan {
    fn is_spoken(&self) -> bool {
        true
    }

    fn takes_udp(&self) -> bool {
        self.udp
    }

    /// Our own certificate is looked at only when a connection needs it, as in the reference.
    fn check(&self, _: tls::Find<'_>) -> Result<(), Error> {
        let modes = modes(self);
        let used: Vec<_> = (modes.iter().filter(|(_, _, is_used)| *is_used))
            .map(|(_, name, _)| *name)
            .collect();
        if used.len() > 1 {
            let used = used.join(", ");
            return error(format!("security modes are mutually exclusive: {used}"));
        }
        match &self.ss_opts {
            Some(ss) if ss.enabled && ss.password.is_empty() => error("empty password"),
            Some(ss) if ss.enabled && !ss.method.is_empty() && !is_cipher(&ss.method) => {
                error("cipher not supported")
            }
            _ => Ok(()),
        }
    }

    fn connect<'a>(&'a self, way: &'a dyn Way, to: Address<'a>) -> Opening<'a, BoxStream> {
        Box::pin(async move {
            let mut first = Vec::new();
            greet(&self.password, Command::Connect, to, &mut first).map_err(broken)?;
            let mut stream = open(self, way).await?;
            // The server may have to speak first, so that this does not wait for what the client says.
            say(way, &mut stream, &first).await?;
            Ok(stream)
        })
    }

    fn packets<'a>(&'a self, way: &'a dyn Way, _: Option<SocketAddr>) -> Opening<'a, BoxPackets> {
        Box::pin(async move {
            let stream = open(self, way).await?;
            Ok(Box::new(packets::Packed::new(stream, &self.password)) as BoxPackets)
        })
    }
}
