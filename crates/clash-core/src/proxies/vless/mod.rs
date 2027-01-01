//! VLESS as mihomo v1.19.36 speaks it, without a flow.
//!
//! A server is told who asks and for what in front of the first bytes, and nothing is encrypted but by the TLS around it.
//! Packets have frames of their own in the same kind of stream.

mod options;
mod packets;
mod stream;
#[cfg(test)]
mod tests;

use std::io;

use crate::Error;
use crate::config::proxy_options::Vless;
use crate::packets::BoxPackets;
use crate::proxies::address::{Address, shown};
use crate::proxies::transport::{grpc, h2, http, ws};
use crate::proxies::wire::broken;
use crate::proxies::{Opening, Protocol, Way, tls, user};
use crate::stream::BoxStream;
use packets::{Encoding, Framed};
use stream::{Asked, Connection};

impl Vless {
    /// Opens a stream to the server, with TLS and the transport that the profile asks for.
    async fn reach(&self, way: &dyn Way) -> io::Result<BoxStream> {
        let alpn: Vec<_> = self.alpn.iter().map(String::as_str).collect();
        let stream = tls::open(way, self.tls(&alpn)).await?;
        let wrapped = match &*self.network {
            // Mihomo makes up a host and a browser if there is no TLS and the profile has no host. Here the server gets its
            // own name, as it does with TLS.
            "ws" => {
                let options = self.ws_opts.as_deref().cloned().unwrap_or_default();
                ws::open(stream, &self.server, &options).await
            }
            "http" => {
                let options = self.http_opts.as_deref().cloned().unwrap_or_default();
                http::open(stream, &self.server, &options).await
            }
            "h2" => h2::open(stream, &self.h2()).await,
            "grpc" => {
                let options = self.grpc_opts.as_deref().cloned().unwrap_or_default();
                grpc::open(stream, &self.grpc_host(), &options).await
            }
            _ => return Ok(stream),
        };
        wrapped.map_err(|why| broken(format!("{} connect error: {why}", way.name())))
    }

    /// Opens a stream to the server that asks for something.
    async fn ask(&self, way: &dyn Way, what: Asked<'_>) -> io::Result<BoxStream> {
        self.refuse_undone()?;
        let request = stream::request(&user::id(&self.uuid), what)?;
        let stream = self.reach(way).await?;
        Ok(Box::new(Connection::new(stream, request)))
    }

    /// Who the server is to gRPC.
    fn grpc_host(&self) -> String {
        if self.servername.is_empty() {
            shown(&self.server, self.port)
        } else {
            self.servername.clone()
        }
    }
}

impl Protocol for Vless {
    fn is_spoken(&self) -> bool {
        true
    }

    fn takes_udp(&self) -> bool {
        self.udp
    }

    fn check(&self) -> Result<(), Error> {
        self.refuse_wrong()
    }

    fn connect<'a>(&'a self, way: &'a dyn Way, to: Address<'a>) -> Opening<'a, BoxStream> {
        Box::pin(self.ask(way, Asked::Stream(to)))
    }

    fn packets<'a>(&'a self, way: &'a dyn Way) -> Opening<'a, BoxPackets> {
        Box::pin(async move {
            let encoding = self.encoding();
            let what = match encoding {
                Encoding::Xudp => Asked::Frames,
                Encoding::PacketAddr => Asked::Packets(packets::MAGIC),
            };
            let stream = self.ask(way, what).await?;
            Ok(Box::new(Framed::new(stream, encoding)) as BoxPackets)
        })
    }
}
