//! The ports of the core: which are open, and which should be.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, PoisonError};

use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinSet;

use crate::config::raw::Profile;
use crate::dns::serve;
use crate::inbound;
use crate::tunnel::Hub;

/// What a port speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Speaks {
    /// DNS.
    Dns,
    /// HTTP.
    Http,
    /// SOCKS4 and SOCKS5.
    Socks,
    /// HTTP and SOCKS.
    Mixed,
}

impl Speaks {
    /// What rules call the port.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Dns => "DEFAULT-DNS",
            Self::Http => "DEFAULT-HTTP",
            Self::Socks => "DEFAULT-SOCKS",
            Self::Mixed => "DEFAULT-MIXED",
        }
    }

    fn shown(self) -> &'static str {
        match self {
            Self::Dns => "DNS server",
            Self::Http => "HTTP proxy",
            Self::Socks => "SOCKS proxy",
            Self::Mixed => "Mixed(http+socks) proxy",
        }
    }
}

/// A port that is open.
#[derive(Debug)]
pub struct Port {
    speaks: Speaks,
    /// As the profile has it.
    address: String,
    /// As it is.
    local: SocketAddr,
    /// Those that serve it, and with them its clients. They end with it.
    tasks: JoinSet<()>,
}

/// The ports that a profile asks for.
fn wanted(profile: &Profile) -> Vec<(Speaks, String)> {
    let host = match (profile.allow_lan, &*profile.bind_address) {
        (false, _) => "127.0.0.1",
        (true, "*") => "[::]",
        (true, host) => host,
    };
    let mut wanted: Vec<_> = [
        (Speaks::Http, profile.port),
        (Speaks::Socks, profile.socks_port),
        (Speaks::Mixed, profile.mixed_port),
    ]
    .into_iter()
    .filter(|(_, port)| *port != 0)
    .map(|(speaks, port)| (speaks, format!("{host}:{port}")))
    .collect();
    let dns = &profile.dns;
    let has_port = |address: &str| {
        let parted = crate::net::split_host_port(address);
        parted.is_ok_and(|(_, port)| !matches!(port, "" | "0"))
    };
    if dns.enable && has_port(&dns.listen) {
        wanted.insert(0, (Speaks::Dns, dns.listen.clone()));
    }
    wanted
}

/// Opens an address. A system without IPv6 still has all addresses of IPv4.
pub(crate) async fn bind<T, F>(address: &str, open: impl Fn(String) -> F) -> io::Result<T>
where
    F: Future<Output = io::Result<T>>,
{
    let address = match address.strip_prefix(':') {
        Some(port) => format!("[::]:{port}"),
        None => address.to_owned(),
    };
    let opened = open(address.clone()).await;
    match (opened, address.strip_prefix("[::]")) {
        (Err(_), Some(port)) => open(format!("0.0.0.0{port}")).await,
        (opened, _) => opened,
    }
}

impl Hub {
    /// Closes the ports that the profile no longer asks for, and opens those that it asks for now. One that cannot be
    /// opened is told of and left out, as in mihomo.
    pub(crate) async fn open_ports(self: &Arc<Self>) {
        let tunnel = self.now();
        let wanted = wanted(&tunnel.settings());
        let mut gone = Vec::new();
        {
            let mut ports = self.ports.lock().unwrap_or_else(PoisonError::into_inner);
            let is_wanted = |port: &mut Port| {
                wanted
                    .iter()
                    .any(|(speaks, address)| port.speaks == *speaks && port.address == *address)
            };
            gone.extend(ports.extract_if(.., |port| !is_wanted(port)));
        }
        for mut port in gone {
            port.tasks.shutdown().await;
        }
        for (speaks, address) in wanted {
            let is_open = {
                let ports = self.ports.lock().unwrap_or_else(PoisonError::into_inner);
                ports
                    .iter()
                    .any(|port| port.speaks == speaks && port.address == address)
            };
            if is_open {
                continue;
            }
            let what = speaks.shown();
            match self.open_port(speaks, &address).await {
                Ok((local, tasks)) => {
                    tunnel.log.info(|| format!("{what} listening at: {local}"));
                    let mut ports = self.ports.lock().unwrap_or_else(PoisonError::into_inner);
                    ports.push(Port {
                        speaks,
                        address,
                        local,
                        tasks,
                    });
                }
                Err(why) => {
                    tunnel
                        .log
                        .error(|| format!("Start {what} error: listen {address}: {why}"));
                }
            }
        }
    }

    async fn open_port(
        self: &Arc<Self>,
        speaks: Speaks,
        address: &str,
    ) -> io::Result<(SocketAddr, JoinSet<()>)> {
        if speaks == Speaks::Dns {
            return self.open_dns(address).await;
        }
        let streams = bind(address, |address| async {
            TcpListener::bind(address).await
        })
        .await?;
        let local = streams.local_addr()?;
        let packets = match speaks {
            Speaks::Http => None,
            _ => Some(UdpSocket::bind(local).await?),
        };
        let mut tasks = JoinSet::new();
        if let Some(packets) = packets {
            tasks.spawn(inbound::serve_packets(Arc::clone(self), packets));
        }
        tasks.spawn(inbound::serve(Arc::clone(self), streams, speaks));
        Ok((local, tasks))
    }

    /// Opens the port for DNS. Each side of it is of use without the other.
    async fn open_dns(self: &Arc<Self>, address: &str) -> io::Result<(SocketAddr, JoinSet<()>)> {
        let packets = bind(address, |address| async { UdpSocket::bind(address).await });
        let streams = bind(address, |address| async {
            TcpListener::bind(address).await
        });
        let (packets, streams) = (packets.await, streams.await);
        let mut tasks = JoinSet::new();
        let tell = |what: &str, why: &io::Error| {
            let log = &self.now().log;
            log.error(|| format!("Start DNS server({what}) error: listen {address}: {why}"));
        };
        let mut local = None;
        match (packets, streams) {
            (Err(why), Err(_)) => return Err(why),
            (packets, streams) => {
                match packets {
                    Ok(packets) => {
                        local = packets.local_addr().ok();
                        tasks.spawn(serve::serve_packets(Arc::clone(self), packets));
                    }
                    Err(why) => tell("UDP", &why),
                }
                match streams {
                    Ok(streams) => {
                        local = local.or(streams.local_addr().ok());
                        tasks.spawn(serve::serve_streams(Arc::clone(self), streams));
                    }
                    Err(why) => tell("TCP", &why),
                }
            }
        }
        let local = local.ok_or(io::ErrorKind::AddrNotAvailable)?;
        Ok((local, tasks))
    }

    /// The ports that are open.
    #[must_use]
    pub fn ports(&self) -> Vec<(Speaks, SocketAddr)> {
        let ports = self.ports.lock().unwrap_or_else(PoisonError::into_inner);
        ports.iter().map(|port| (port.speaks, port.local)).collect()
    }

    /// Closes all ports, and ends what came in on them.
    pub(crate) async fn close_ports(&self) {
        for mut port in self.take_ports() {
            port.tasks.shutdown().await;
        }
    }

    /// Takes the ports away. They close soon after they are dropped.
    pub(crate) fn take_ports(&self) -> Vec<Port> {
        std::mem::take(&mut *self.ports.lock().unwrap_or_else(PoisonError::into_inner))
    }
}
