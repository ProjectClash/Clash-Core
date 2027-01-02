//! Shadowsocks: a salt, and behind it everything encrypted with a key that is made from the salt and a password. Packets go
//! by themselves, each with its target in front.
//!
//! What is not done is refused when the profile is read, and once more before anything is sent:
//!
//! - `plugin`, whichever it is. mihomo goes on without one that it does not know; here nothing goes out that is not hidden
//!   as the profile says. `plugin-opts` and `client-fingerprint` say nothing without a plugin.
//! - `udp-over-tcp`.
//! - The ciphers in [`method`] that are not spoken. Each would need a dependency that nothing else here does, and hardly
//!   anybody uses them: those with CCM, GCM-SIV, AEGIS and Deoxys. For AEZ, LEA, Rabbit and the Ascon from before its
//!   standard nobody looks after a crate with a license that fits.
//!
//! What differs from the reference, on purpose:
//!
//! - What we sent ourselves is refused if somebody in between sends it back, though it would open: an answer that begins with
//!   the salt of our own request, and a packet with a salt that we made.
//! - With `none` and the ciphers that check nothing, packets that do not come from the address of the server are dropped.
//! - A packet of the edition of 2022 that is meant for another session of ours does not count as one of its server.
//! - A connection ends once the keystream of its cipher is used up, and does not begin with it again.
//! - Packets that come from a name are dropped. The reference hands the name on, for which there is no place here.
//!
//! What no client can mend: before the edition of 2022 nothing says when something was sent or what it answers. Whoever is in
//! between can send an old answer or packet of the server again. The ciphers that are older still, and `none`, do not notice
//! either if something was changed, or if a packet of ours comes back.

mod cipher;
mod header;
mod keys;
mod method;
mod packets;
mod replay;
mod stream;
#[cfg(test)]
mod tests;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::io::AsyncWriteExt;

use crate::Error;
use crate::config::proxy_options::Shadowsocks;
use crate::error::error;
use crate::packets::BoxPackets;
use crate::proxies::address::{Address, shown};
use crate::proxies::{Opening, Protocol, Way, tls};
use crate::stream::BoxStream;
use method::Method;
use packets::Through;
use stream::Chance;

/// The seconds since 1970.
fn now() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |since| since.as_secs())
}

/// Reads the cipher and its keys, and refuses what is wrong, in the words of mihomo, and what cannot be done.
fn read(options: &Shadowsocks) -> Result<Method, Error> {
    let at = shown(&options.server, options.port);
    let cipher = &options.cipher;
    let method = method::find(cipher, &options.password)
        .or_else(|why| error(format!("ss {at} cipher: {cipher} initialize error: {why}")))?;
    let version = options.udp_over_tcp_version;
    if !(0..=2).contains(&version) {
        return error(format!(
            "ss {at} unknown udp over tcp protocol version: {version}"
        ));
    }
    let not_yet = |what: &str| error(format!("ss {at} {what} is not supported yet"));
    if !options.plugin.is_empty() {
        return not_yet(&format!("plugin {}", options.plugin));
    }
    if options.udp_over_tcp {
        return not_yet("udp-over-tcp");
    }
    method.map_or_else(|| not_yet(&format!("cipher {cipher}")), Ok)
}

/// The same when a connection asks for it.
fn refuse(options: &Shadowsocks) -> io::Result<Method> {
    read(options).map_err(|why| io::Error::new(io::ErrorKind::Unsupported, why))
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

/// A target as it is told to a server. An address that is written as a name is one: it may stand in brackets, and one of
/// IPv6 may say where it is good, which tells nothing to a server.
fn target(to: Address<'_>) -> Address<'_> {
    let Address::Name(name, port) = to else {
        return to;
    };
    let inside = name
        .strip_prefix('[')
        .and_then(|name| name.strip_suffix(']'));
    let text = inside.unwrap_or(name);
    let ip: Option<IpAddr> = match text.split_once('%') {
        Some((ip, zone)) if !zone.is_empty() => ip.parse().ok().map(IpAddr::V6),
        _ => text.parse().ok(),
    };
    ip.map_or(to, |ip| Address::Ip(SocketAddr::new(ip, port)))
}

impl Protocol for Shadowsocks {
    fn is_spoken(&self) -> bool {
        true
    }

    fn takes_udp(&self) -> bool {
        self.udp
    }

    fn check(&self, _: tls::Find<'_>) -> Result<(), Error> {
        read(self).map(drop)
    }

    fn connect<'a>(&'a self, way: &'a dyn Way, to: Address<'a>) -> Opening<'a, BoxStream> {
        Box::pin(async move {
            let method = refuse(self)?;
            // Before anything is opened.
            let mut address = Vec::new();
            target(to)
                .write(&mut address)
                .map_err(crate::proxies::wire::broken)?;
            let stream = way.stream().await.map_err(|why| failed(way, why))?;
            let chance = Chance::new(&method);
            let connection = begin(&method, stream, address, chance, now).await;
            connection.map_err(|why| failed(way, why))
        })
    }

    fn packets<'a>(&'a self, way: &'a dyn Way, _: Option<SocketAddr>) -> Opening<'a, BoxPackets> {
        Box::pin(async move {
            let method = refuse(self)?;
            let at = way.address(None).await?;
            let inner = way.packets(at).await?;
            Ok(Box::new(Through::new(method, inner, at)) as BoxPackets)
        })
    }
}

/// Asks the server for a connection to an address. That is sent at once, as the target may have to speak first.
async fn begin(
    method: &Method,
    mut stream: BoxStream,
    address: Vec<u8>,
    chance: Chance,
    clock: fn() -> u64,
) -> io::Result<BoxStream> {
    let (request, connection) = stream::request(method, address, chance, clock)?;
    stream.write_all(&request).await?;
    stream.flush().await?;
    Ok(match connection {
        Some(made) => Box::new(made.over(stream)),
        None => stream,
    })
}
