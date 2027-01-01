//! The ports that clients come in on.

mod http;
mod socks;

pub use socks::serve_packets;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncWriteExt, copy_bidirectional_with_sizes};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

use crate::config::raw::{Prefix, Profile};
use crate::ports::Speaks;
use crate::rules::{Connection, Inbound};
use crate::socket::Setup;
use crate::stream::{Peekable, Stream};
use crate::tunnel::{Hub, Session};

/// How much of a connection is held on its way through, for each direction.
const BUFFER: usize = 16 * 1024;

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
    /// The profile may change while the client is there.
    hub: Arc<Hub>,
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

/// Takes connections on a port.
pub async fn serve(hub: Arc<Hub>, listener: TcpListener, speaks: Speaks) {
    let mut clients = JoinSet::new();
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            Some(_) = clients.join_next() => continue,
        };
        match accepted {
            Ok((stream, from)) => {
                clients.spawn(welcome(Arc::clone(&hub), stream, from, speaks));
            }
            // No more files, for one. It passes, but not at once.
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
}

async fn welcome(hub: Arc<Hub>, stream: TcpStream, from: SocketAddr, speaks: Speaks) {
    let Ok(to) = stream.local_addr() else { return };
    // The client may stay for longer than the profile.
    let users = {
        let tunnel = hub.now();
        let config = tunnel.config();
        let profile = &config.profile;
        Setup::new(profile, None).tend(&stream);
        if !is_welcome(profile, from.ip()) {
            return;
        }
        if is_in(&profile.skip_auth_prefixes, from.ip()) {
            Users::default()
        } else {
            Users::new(&config.users)
        }
    };
    let client = Client {
        hub,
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
        (Speaks::Socks | Speaks::Dns, _) => Ok(()),
        _ => http::serve(&client, stream).await,
    };
}

fn is_in(all: &[Prefix], ip: IpAddr) -> bool {
    all.iter().any(|prefix| holds(prefix, ip))
}

/// Whether the profile lets clients from an address in.
fn is_welcome(profile: &Profile, ip: IpAddr) -> bool {
    is_in(&profile.lan_allowed_ips, ip) && !is_in(&profile.lan_disallowed_ips, ip)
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
    let Some((guard, mut target)) = client.hub.now().open(session).await else {
        return;
    };
    tokio::select! {
        _ = copy_bidirectional_with_sizes(&mut stream, &mut target, BUFFER, BUFFER) => {}
        () = guard.open.closed() => {}
    }
    // Whoever is still there learns that it is over.
    let _ = stream.shutdown().await;
}
