//! A server that is close by, for the tests of protocols.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};

use tokio::io::{DuplexStream, duplex};
use tokio::net::UdpSocket;

use super::{Opening, Way};
use crate::Error;
use crate::config::IpVersion;
use crate::packets::{BoxPackets, Direct};
use crate::stream::BoxStream;

/// The way to it. One connection can be opened, and any number of ways for packets.
pub struct Near {
    stream: Mutex<Option<DuplexStream>>,
    at: SocketAddr,
}

/// What the server has of it.
pub struct Server {
    /// The other end of the connection, whether it was opened or not.
    pub stream: DuplexStream,
    /// Where packets arrive.
    pub packets: UdpSocket,
}

async fn socket() -> io::Result<UdpSocket> {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await
}

impl Near {
    pub async fn new() -> (Self, Server) {
        let (stream, other) = duplex(1 << 16);
        let packets = socket().await.expect("a port of this machine");
        let near = Self {
            stream: Mutex::new(Some(stream)),
            at: packets.local_addr().expect("it has an address"),
        };
        let server = Server {
            stream: other,
            packets,
        };
        (near, server)
    }
}

impl Way for Near {
    fn name(&self) -> String {
        "near:1".to_owned()
    }

    fn stream(&self) -> Opening<'_, BoxStream> {
        let stream = (self.stream.lock())
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        Box::pin(async move {
            let stream = stream.ok_or(io::ErrorKind::ConnectionRefused)?;
            Ok(Box::new(stream) as BoxStream)
        })
    }

    fn address(&self, _: Option<IpVersion>) -> Opening<'_, SocketAddr> {
        Box::pin(async { Ok(self.at) })
    }

    fn packets(&self, _: SocketAddr) -> Opening<'_, BoxPackets> {
        Box::pin(async { Ok(Box::new(Direct(socket().await?, ())) as BoxPackets) })
    }

    fn file(&self, path: &str) -> Result<PathBuf, Error> {
        Ok(path.into())
    }
}
