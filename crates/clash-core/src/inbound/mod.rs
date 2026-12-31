//! The ports that clients come in on.

mod http;
mod socks;

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncWriteExt, copy_bidirectional_with_sizes};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;

use crate::config::raw::Prefix;
use crate::rules::{Connection, Inbound};
use crate::stream::{Peekable, Stream};
use crate::tunnel::{Session, Tunnel};

/// How much of a connection is held on its way through, for each direction.
const BUFFER: usize = 16 * 1024;

/// What a port speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Speaks {
    /// HTTP.
    Http,
    /// SOCKS4 and SOCKS5.
    Socks,
    /// All of them.
    Mixed,
}

impl Speaks {
    fn name(self) -> &'static str {
        match self {
            Self::Http => "DEFAULT-HTTP",
            Self::Socks => "DEFAULT-SOCKS",
            Self::Mixed => "DEFAULT-MIXED",
        }
    }

    fn shown(self) -> &'static str {
        match self {
            Self::Http => "HTTP proxy",
            Self::Socks => "SOCKS proxy",
            Self::Mixed => "Mixed(http+socks) proxy",
        }
    }
}

/// The names and passwords that may log in. Nobody has to if there are none.
#[derive(Debug, Default)]
pub struct Users(HashMap<String, String>);

impl Users {
    pub fn new(users: &[(String, String)]) -> Self {
        Self(users.iter().cloned().collect())
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn knows(&self, name: &str, password: &str) -> bool {
        self.0.get(name).is_some_and(|known| known == password)
    }
}

/// A client that came in.
struct Client {
    tunnel: Arc<Tunnel>,
    users: Users,
    from: SocketAddr,
    to: SocketAddr,
    /// The name of the port.
    name: &'static str,
}

impl Client {
    /// A connection of this client to a target, which is a name or an address.
    fn session(&self, inbound: Inbound, host: &str, port: u16, user: &str) -> Session {
        Session {
            connection: Connection {
                inbound,
                // A name may end in a dot, which rules do not write.
                host: host.trim_end_matches('.').to_owned(),
                src_ip: Some(self.from.ip().to_canonical()),
                src_port: self.from.port(),
                dst_port: port,
                in_port: self.to.port(),
                in_name: self.name.to_owned(),
                in_user: user.to_owned(),
                ..Connection::default()
            },
            in_ip: Some(self.to.ip().to_canonical()),
            ..Session::default()
        }
    }
}

/// Opens the ports of a profile. One that cannot be opened is told of and left out, as in mihomo.
pub async fn open(tunnel: &Arc<Tunnel>, tasks: &mut JoinSet<()>) -> Vec<(Speaks, SocketAddr)> {
    let config = tunnel.config();
    let profile = &config.profile;
    let mut opened = Vec::new();
    for (speaks, port) in [
        (Speaks::Http, profile.port),
        (Speaks::Socks, profile.socks_port),
        (Speaks::Mixed, profile.mixed_port),
    ] {
        if port == 0 {
            continue;
        }
        let what = speaks.shown();
        let host = match (profile.allow_lan, &*profile.bind_address) {
            (false, _) => "127.0.0.1",
            (true, "*") => "[::]",
            (true, host) => host,
        };
        let address = format!("{host}:{port}");
        match listen(&address, speaks).await {
            Ok((tcp, udp)) => {
                if let Ok(local) = tcp.local_addr() {
                    tunnel.log.info(|| format!("{what} listening at: {local}"));
                    opened.push((speaks, local));
                }
                if let Some(udp) = udp {
                    tasks.spawn(socks::serve_packets(Arc::clone(tunnel), udp, speaks));
                }
                tasks.spawn(serve(Arc::clone(tunnel), tcp, speaks));
            }
            Err(why) => tunnel
                .log
                .error(|| format!("Start {what} server error: listen tcp {address}: {why}")),
        }
    }
    opened
}

async fn listen(address: &str, speaks: Speaks) -> io::Result<(TcpListener, Option<UdpSocket>)> {
    let tcp = match TcpListener::bind(address).await {
        // A system without IPv6 still has all addresses of IPv4.
        Err(why) => match address.strip_prefix("[::]") {
            Some(port) => TcpListener::bind(format!("0.0.0.0{port}")).await?,
            None => return Err(why),
        },
        Ok(tcp) => tcp,
    };
    let udp = match speaks {
        Speaks::Http => None,
        Speaks::Socks | Speaks::Mixed => Some(UdpSocket::bind(tcp.local_addr()?).await?),
    };
    Ok((tcp, udp))
}

async fn serve(tunnel: Arc<Tunnel>, listener: TcpListener, speaks: Speaks) {
    let mut clients = JoinSet::new();
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            Some(_) = clients.join_next() => continue,
        };
        match accepted {
            Ok((stream, from)) => {
                clients.spawn(welcome(Arc::clone(&tunnel), stream, from, speaks));
            }
            // No more files, for one. It passes, but not at once.
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
}

async fn welcome(tunnel: Arc<Tunnel>, stream: TcpStream, from: SocketAddr, speaks: Speaks) {
    let Ok(to) = stream.local_addr() else { return };
    // Without it small answers wait for each other. It does no harm where it fails.
    let _ = stream.set_nodelay(true);
    let config = tunnel.config();
    let profile = &config.profile;
    let is_in = |all: &[Prefix]| all.iter().any(|prefix| holds(prefix, from.ip()));
    if !is_in(&profile.lan_allowed_ips) || is_in(&profile.lan_disallowed_ips) {
        return;
    }
    let users = if is_in(&profile.skip_auth_prefixes) {
        Users::default()
    } else {
        Users::new(&config.users)
    };
    drop(config);
    let client = Client {
        tunnel,
        users,
        from,
        to,
        name: speaks.name(),
    };
    let mut stream = Peekable::new(stream);
    if speaks != Speaks::Http && !matches!(stream.more().await, Ok(count) if count > 0) {
        return;
    }
    // What goes wrong here is between the client and us. Its connection ends.
    let _ = match (speaks, stream.held().first()) {
        (Speaks::Socks | Speaks::Mixed, Some(4)) => socks::serve_v4(&client, stream).await,
        (Speaks::Socks | Speaks::Mixed, Some(5)) => socks::serve_v5(&client, stream).await,
        (Speaks::Socks, _) => Ok(()),
        _ => http::serve(&client, stream).await,
    };
}

fn holds(prefix: &Prefix, ip: IpAddr) -> bool {
    let Some((network, bits)) = prefix.0 else {
        return false;
    };
    match (network, ip.to_canonical()) {
        (IpAddr::V4(network), IpAddr::V4(ip)) => {
            let shift = 32 - u32::from(bits.min(32));
            u32::from(network).checked_shr(shift) == u32::from(ip).checked_shr(shift)
        }
        (IpAddr::V6(network), IpAddr::V6(ip)) => {
            let shift = 128 - u32::from(bits.min(128));
            u128::from(network).checked_shr(shift) == u128::from(ip).checked_shr(shift)
        }
        _ => false,
    }
}

/// Joins a client with its target until both are done, or someone ends the connection.
async fn relay(client: &Client, session: Session, mut stream: impl Stream) {
    let Some((guard, mut target)) = client.tunnel.open(session).await else {
        return;
    };
    tokio::select! {
        _ = copy_bidirectional_with_sizes(&mut stream, &mut target, BUFFER, BUFFER) => {}
        () = guard.open.closed() => {}
    }
    // Whoever is still there learns that it is over.
    let _ = stream.shutdown().await;
}
