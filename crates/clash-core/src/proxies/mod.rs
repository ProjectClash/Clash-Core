//! What proxies speak to their servers.
//!
//! Each protocol has a folder of its own and is a [`Protocol`] there. All of them are listed here already, so that a new
//! one changes nothing outside of its folder but what it adds to `parity/`. None opens a connection by itself, looks up a
//! name or knows of a tunnel: it asks the [`Way`] to its server.
//!
//! What several of them need is here, too: [`address`], [`tls`], [`transport`], [`user`] and [`wire`].

pub mod address;
mod anytls;
mod http;
mod hysteria2;
mod issuer;
mod limits;
mod pem;
mod records;
mod shadowsocks;
mod snell;
mod socks5;
#[cfg(test)]
mod testing;
pub mod tls;
mod transport;
mod trojan;
mod tuic;
mod user;
mod vless;
mod vmess;
mod wire;

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;

use crate::Error;
use crate::config::{IpVersion, ProxyOptions};
use crate::packets::BoxPackets;
use crate::stream::BoxStream;
use address::Address;

/// Something that is being opened.
pub type Opening<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

/// The way to the server of a proxy. Whoever makes one looks up names, and follows `dialer-proxy` and what else a profile
/// says about getting there.
pub trait Way: Send + Sync {
    /// The server and its port, as errors show them.
    fn name(&self) -> String;

    /// Opens a connection to the server.
    fn stream(&self) -> Opening<'_, BoxStream>;

    /// Finds the address of the server: as its `ip-version` says, unless the protocol has to have another.
    fn address(&self, version: Option<IpVersion>) -> Opening<'_, SocketAddr>;

    /// Opens a way for packets to an address, which is that of the server or one that it named.
    fn packets(&self, at: SocketAddr) -> Opening<'_, BoxPackets>;

    /// Finds a file that the profile names.
    ///
    /// # Errors
    /// Returns why it may not be read.
    fn file(&self, path: &str) -> Result<PathBuf, Error>;
}

/// What a proxy speaks. Its options, as the profile has them, know how.
pub trait Protocol: Send + Sync {
    /// Whether it is spoken here at all.
    fn is_spoken(&self) -> bool {
        false
    }

    /// Whether this proxy takes packets.
    fn takes_udp(&self) -> bool {
        false
    }

    /// Refuses options that mihomo refuses when it reads a profile.
    ///
    /// # Errors
    /// Returns what is wrong with them.
    fn check(&self) -> Result<(), Error> {
        Ok(())
    }

    /// Opens a connection to a target.
    fn connect<'a>(&'a self, way: &'a dyn Way, to: Address<'a>) -> Opening<'a, BoxStream> {
        let _ = (way, to);
        Box::pin(async { Err(unspoken()) })
    }

    /// Opens a way out for packets, to any target.
    fn packets<'a>(&'a self, way: &'a dyn Way) -> Opening<'a, BoxPackets> {
        let _ = way;
        Box::pin(async { Err(unspoken()) })
    }
}

fn unspoken() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "not supported yet")
}

/// The protocol of a proxy, if it is spoken here.
pub fn of(options: &ProxyOptions) -> Option<&dyn Protocol> {
    listed(options).filter(|protocol| protocol.is_spoken())
}

/// The protocol of a proxy, if it has a folder here.
fn listed(options: &ProxyOptions) -> Option<&dyn Protocol> {
    let protocol: &dyn Protocol = match options {
        ProxyOptions::AnyTls(options) => &**options,
        ProxyOptions::Http(options) => &**options,
        ProxyOptions::Hysteria2(options) => &**options,
        ProxyOptions::Shadowsocks(options) => &**options,
        ProxyOptions::Snell(options) => &**options,
        ProxyOptions::Socks5(options) => &**options,
        ProxyOptions::Trojan(options) => &**options,
        ProxyOptions::Tuic(options) => &**options,
        ProxyOptions::Vless(options) => &**options,
        ProxyOptions::Vmess(options) => &**options,
        _ => return None,
    };
    Some(protocol)
}

#[cfg(test)]
mod tests {
    use super::testing::Near;
    use super::{Address, Opening, Protocol, Way, listed, of};
    use crate::config::ProxyOptions;
    use crate::packets::BoxPackets;
    use crate::stream::BoxStream;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;

    /// Says the target in front of everything, and sends packets as they are.
    struct Plain;

    impl Protocol for Plain {
        fn is_spoken(&self) -> bool {
            true
        }

        fn connect<'a>(&'a self, way: &'a dyn Way, to: Address<'a>) -> Opening<'a, BoxStream> {
            Box::pin(async move {
                let mut stream = way.stream().await?;
                stream.write_all(to.to_string().as_bytes()).await?;
                Ok(stream)
            })
        }

        fn packets<'a>(&'a self, way: &'a dyn Way) -> Opening<'a, BoxPackets> {
            Box::pin(async move { way.packets(way.address(None).await?).await })
        }
    }

    #[tokio::test]
    async fn a_protocol_gets_to_its_server_by_the_way_it_is_given() {
        let (near, mut server) = Near::new().await;
        let mut stream = (Plain.connect(&near, Address::Name("a.test", 80)).await).unwrap();
        stream.write_all(b"!").await.unwrap();
        drop(stream);
        let mut said = String::new();
        server.stream.read_to_string(&mut said).await.unwrap();
        assert_eq!(said, "a.test:80!");

        let packets = Plain.packets(&near).await.unwrap();
        let at = server.packets.local_addr().unwrap();
        packets.send(b"ping", at).await.unwrap();
        let mut room = [0; 8];
        let (count, from) = server.packets.recv_from(&mut room).await.unwrap();
        assert_eq!(&room[..count], b"ping");
        server.packets.send_to(b"pong", from).await.unwrap();
        assert_eq!(packets.receive(&mut room).await.unwrap(), (4, at));
    }

    #[tokio::test]
    async fn what_is_not_spoken_is_refused_and_sends_nothing() {
        struct Unspoken;
        impl Protocol for Unspoken {}

        // Nobody has to say that something is not done yet.
        assert!(!Unspoken.is_spoken());
        assert!(!Unspoken.takes_udp());
        assert_eq!(Unspoken.check(), Ok(()));
        let (near, mut server) = Near::new().await;
        let to = Address::Name("a.test", 80);
        let refused = Unspoken.connect(&near, to).await.err().unwrap();
        assert_eq!(refused.to_string(), "not supported yet");
        assert!(Unspoken.packets(&near).await.is_err());
        drop(near);
        assert_eq!(server.stream.read(&mut [0; 1]).await.unwrap(), 0);
        assert!(of(&ProxyOptions::None).is_none());
    }

    #[tokio::test]
    async fn a_protocol_is_handed_out_only_when_it_is_spoken() {
        for options in [
            ProxyOptions::AnyTls(Box::default()),
            ProxyOptions::Http(Box::default()),
            ProxyOptions::Hysteria2(Box::default()),
            ProxyOptions::Shadowsocks(Box::default()),
            ProxyOptions::Snell(Box::default()),
            ProxyOptions::Socks5(Box::default()),
            ProxyOptions::Trojan(Box::default()),
            ProxyOptions::Tuic(Box::default()),
            ProxyOptions::Vless(Box::default()),
            ProxyOptions::Vmess(Box::default()),
        ] {
            let protocol = listed(&options).expect("a folder");
            assert_eq!(of(&options).is_some(), protocol.is_spoken());
            // One that is spoken may fail, as nobody is there, or wait for an answer. What is no more than a stub says so.
            let (near, server) = Near::new().await;
            drop(server);
            let to = Address::Name("a.test", 80);
            let opened = timeout(Duration::from_secs(1), protocol.connect(&near, to)).await;
            let refused = opened.ok().and_then(Result::err);
            let is_stub = refused.is_some_and(|why| why.to_string() == "not supported yet");
            assert_eq!(protocol.is_spoken(), !is_stub);
            if is_stub {
                assert!(!protocol.takes_udp());
                assert_eq!(protocol.check(), Ok(()));
                assert!(protocol.packets(&near).await.is_err());
            }
        }
    }

    #[test]
    fn random_bytes_are_never_the_same() {
        // One byte may be the same twice. None is so sixteen times.
        let all: [[u8; 32]; 16] = std::array::from_fn(|_| {
            let mut bytes = [0; 32];
            crate::tls::random(&mut bytes);
            bytes
        });
        for at in 0..32 {
            assert!(all.iter().any(|one| one[at] != all[0][at]), "{at}");
        }
    }
}
