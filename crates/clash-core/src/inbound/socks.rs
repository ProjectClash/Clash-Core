//! SOCKS4, SOCKS4a and SOCKS5.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinSet;

use super::{Client, Speaks, Users, is_welcome, relay};
use crate::rules::{Inbound, Network};
use crate::stream::Peekable;
use crate::tunnel::Hub;
use crate::udp;

const CONNECT: u8 = 1;
const ASSOCIATE: u8 = 3;
/// How long a name in SOCKS4 may be. The protocol sets no limit.
const MAX_NAME: usize = 256;

/// A target: a name or an address, and a port.
pub struct Target {
    pub host: String,
    pub port: u16,
}

pub async fn serve_v4(client: &Client, mut stream: Peekable<TcpStream>) -> io::Result<()> {
    let [_, command, p0, p1, a, b, c, d] = stream.exactly::<8>().await?;
    if command != CONNECT {
        return Ok(());
    }
    let user = read_name(&mut stream).await?;
    let ip = Ipv4Addr::new(a, b, c, d);
    // An address that no one has says that a name follows.
    let host = if (a, b, c) == (0, 0, 0) && d != 0 {
        read_name(&mut stream).await?
    } else {
        String::new()
    };
    let host = if host.is_empty() {
        ip.to_string()
    } else {
        host
    };
    let is_known = client.users.is_empty() || client.users.knows(&user, "");
    let code = if is_known { 90 } else { 93 };
    stream.write_all(&[0, code, p0, p1, a, b, c, d]).await?;
    if is_known {
        let session = client.session(Inbound::Socks4, &host, u16::from_be_bytes([p0, p1]), &user);
        relay(client, session, stream).await;
    }
    Ok(())
}

async fn read_name(stream: &mut Peekable<TcpStream>) -> io::Result<String> {
    let mut name = Vec::new();
    loop {
        match stream.read_u8().await? {
            0 => return Ok(crate::base64::to_text(name)),
            _ if name.len() >= MAX_NAME => return Err(io::ErrorKind::InvalidData.into()),
            byte => name.push(byte),
        }
    }
}

pub async fn serve_v5(client: &Client, mut stream: Peekable<TcpStream>) -> io::Result<()> {
    let [_, count] = stream.exactly::<2>().await?;
    let mut methods = vec![0; usize::from(count)];
    stream.read_exact(&mut methods).await?;
    let mut user = String::new();
    // A client that knows no other way may log in even if nobody has to.
    if !client.users.is_empty() || methods == [2] {
        stream.write_all(&[5, 2]).await?;
        let Some(name) = log_in(&client.users, &mut stream).await? else {
            return stream.write_all(&[1, 1]).await;
        };
        user = name;
        stream.write_all(&[1, 0]).await?;
    } else {
        stream.write_all(&[5, 0]).await?;
    }
    let [_, command, _] = stream.exactly::<3>().await?;
    let Some(target) = read_target(&mut stream).await? else {
        return Ok(());
    };
    if command != CONNECT && command != ASSOCIATE {
        return Ok(());
    }
    let mut answer = vec![5, 0, 0];
    write_address(&mut answer, client.to);
    stream.write_all(&answer).await?;
    if command == ASSOCIATE {
        // Packets come in on the port of the same number. This connection only says how long.
        let mut rest = [0; 512];
        while stream.read(&mut rest).await? > 0 {}
        return Ok(());
    }
    let session = client.session(Inbound::Socks5, &target.host, target.port, &user);
    relay(client, session, stream).await;
    Ok(())
}

/// Reads a name and a password. Gives the name if they are right.
async fn log_in(users: &Users, stream: &mut Peekable<TcpStream>) -> io::Result<Option<String>> {
    let [_, length] = stream.exactly::<2>().await?;
    if length == 0 {
        return Ok(None);
    }
    let mut name = vec![0; usize::from(length)];
    stream.read_exact(&mut name).await?;
    let length = stream.read_u8().await?;
    if length == 0 {
        return Ok(None);
    }
    let mut password = vec![0; usize::from(length)];
    stream.read_exact(&mut password).await?;
    let (name, password) = (
        crate::base64::to_text(name),
        crate::base64::to_text(password),
    );
    let is_known = users.is_empty() || users.knows(&name, &password);
    Ok(is_known.then_some(name))
}

/// Reads an address of SOCKS5. Gives nothing for a kind that does not exist.
async fn read_target(stream: &mut Peekable<TcpStream>) -> io::Result<Option<Target>> {
    let host = match stream.read_u8().await? {
        1 => IpAddr::from(stream.exactly::<4>().await?).to_string(),
        4 => IpAddr::from(stream.exactly::<16>().await?).to_string(),
        3 => {
            let mut name = vec![0; usize::from(stream.read_u8().await?)];
            stream.read_exact(&mut name).await?;
            crate::base64::to_text(name)
        }
        _ => return Ok(None),
    };
    let port = stream.read_u16().await?;
    Ok(Some(Target { host, port }))
}

/// Parts a packet into its target and what is meant for it.
fn split_packet(packet: &[u8]) -> Option<(Target, &[u8])> {
    let [0, 0, 0, kind, rest @ ..] = packet else {
        return None;
    };
    let (host, rest) = match kind {
        1 => {
            let (ip, rest) = rest.split_first_chunk::<4>()?;
            (IpAddr::from(*ip).to_string(), rest)
        }
        4 => {
            let (ip, rest) = rest.split_first_chunk::<16>()?;
            (IpAddr::from(*ip).to_string(), rest)
        }
        3 => {
            let (length, rest) = rest.split_first()?;
            let (name, rest) = rest.split_at_checked(usize::from(*length))?;
            (crate::base64::to_text(name.to_vec()), rest)
        }
        _ => return None,
    };
    let (port, payload) = rest.split_first_chunk::<2>()?;
    let port = u16::from_be_bytes(*port);
    Some((Target { host, port }, payload))
}

fn write_address(out: &mut Vec<u8>, address: SocketAddr) {
    match address.ip().to_canonical() {
        IpAddr::V4(ip) => {
            out.push(1);
            out.extend(ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(4);
            out.extend(ip.octets());
        }
    }
    out.extend(address.port().to_be_bytes());
}

/// Takes the packets of SOCKS5 clients, each of which names its target.
pub async fn serve_packets(hub: Arc<Hub>, socket: UdpSocket) {
    let socket = Arc::new(socket);
    let Ok(to) = socket.local_addr() else { return };
    let table = udp::Table::new(Arc::clone(&hub));
    let mut buffer = vec![0; usize::from(u16::MAX)];
    // These end with this one, and with them all that the packets went out through.
    let mut tasks = JoinSet::new();
    loop {
        let received = tokio::select! {
            received = socket.recv_from(&mut buffer) => received,
            Some(_) = tasks.join_next() => continue,
        };
        let tunnel = hub.now();
        let Ok((count, from)) = received else {
            // Windows and macOS tell here of a client that is gone.
            tokio::task::yield_now().await;
            continue;
        };
        // Nobody logs in to send packets. So the address is all there is to go by.
        if !is_welcome(&tunnel.config().profile, from.ip()) {
            continue;
        }
        let Some((target, payload)) = split_packet(&buffer[..count]) else {
            continue;
        };
        let client = Client {
            hub: Arc::clone(&hub),
            users: Users::default(),
            from,
            to,
            // Also on the port for all: it is the one of SOCKS that takes packets there.
            name: Speaks::Socks.name(),
        };
        let mut session = client.session(Inbound::Socks5, &target.host, target.port, "");
        session.connection.network = Network::Udp;
        let back = Arc::downgrade(&socket);
        table.send(
            &mut tasks,
            session,
            payload.to_vec(),
            move |payload, source| {
                let mut packet = vec![0, 0, 0];
                write_address(&mut packet, source);
                packet.extend(payload);
                // If there is no room the packet is lost, as packets are.
                if let Some(back) = back.upgrade() {
                    let _ = back.try_send_to(&packet, from);
                }
            },
        );
    }
}
