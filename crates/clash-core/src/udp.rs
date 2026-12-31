//! Packets. Those of one client share a way out, whatever their targets.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep_until, timeout};

use crate::config::{Outbound, ProxyKind};
use crate::outbound::resolve;
use crate::tunnel::{DIAL_TIMEOUT, Session, Tunnel, any_of_kind, chain};

/// How long nothing may happen before a way out is given up.
const IDLE: Duration = Duration::from_secs(60);
/// How many packets of a client may wait.
const WAITING: usize = 128;

struct Packet {
    session: Session,
    payload: Vec<u8>,
}

/// The clients that sent packets lately.
#[derive(Clone)]
pub struct Table {
    tunnel: Arc<Tunnel>,
    clients: Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<Packet>>>>,
}

/// Takes a client off the table, unless it came back in the meantime.
struct Entry {
    table: Table,
    from: SocketAddr,
    sender: mpsc::WeakSender<Packet>,
}

impl Drop for Entry {
    fn drop(&mut self) {
        let mut clients = self
            .table
            .clients
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let own = self.sender.upgrade();
        if clients
            .get(&self.from)
            .zip(own)
            .is_some_and(|(known, own)| known.same_channel(&own))
        {
            clients.remove(&self.from);
        }
    }
}

impl Table {
    pub fn new(tunnel: Arc<Tunnel>) -> Self {
        Self {
            tunnel,
            clients: Arc::default(),
        }
    }

    /// Sends a packet on. `back` gets the answers, with where they come from. Never waits: a packet that has no room is
    /// lost.
    pub fn send(
        &self,
        session: Session,
        payload: Vec<u8>,
        back: impl Fn(&[u8], SocketAddr) + Send + Sync + 'static,
    ) {
        let connection = &session.connection;
        let Some(ip) = connection.src_ip else { return };
        let from = SocketAddr::new(ip, connection.src_port);
        let packet = Packet { session, payload };
        let mut clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
        let packet = match clients.get(&from) {
            None => packet,
            Some(known) => match known.try_send(packet) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => return,
                // Its old way out just ended.
                Err(mpsc::error::TrySendError::Closed(packet)) => packet,
            },
        };
        let (sender, packets) = mpsc::channel(WAITING);
        let entry = Entry {
            table: self.clone(),
            from,
            sender: sender.downgrade(),
        };
        // There is room in a new channel.
        let _ = sender.try_send(packet);
        clients.insert(from, sender);
        drop(clients);
        tokio::spawn(async move {
            serve(&entry.table.tunnel, packets, back).await;
            drop(entry);
        });
    }
}

async fn serve(
    tunnel: &Tunnel,
    mut packets: mpsc::Receiver<Packet>,
    back: impl Fn(&[u8], SocketAddr),
) {
    let Some(first) = packets.recv().await else {
        return;
    };
    let config = tunnel.config();
    let mut session = first.session.clone();
    tunnel.prepare(&config, &mut session);
    if session.connection.host.is_empty() && session.connection.dst_ip.is_none() {
        return;
    }
    let route = match tunnel.route(&config, &mut session).await {
        Ok(route) => route,
        Err(why) => {
            return tunnel
                .log
                .warn(|| format!("[UDP] Parse metadata failed: {why}"));
        }
    };
    let chain = chain(&config, &route.outbound);
    let last = chain
        .first()
        .and_then(|name| config.outbounds.by_name.get(name));
    let is_direct = |outbound: &Outbound| match outbound {
        Outbound::Proxy(proxy) => matches!(proxy.kind, ProxyKind::Direct | ProxyKind::Compatible),
        Outbound::Group(_) => false,
    };
    if !last.is_some_and(is_direct) {
        // It is refused. The next packet asks again.
        return tunnel.tell(&session, &route, &chain);
    }
    // Which address stands for which name, for as long as this way out lasts.
    let mut known: HashMap<String, IpAddr> = HashMap::new();
    let find = async |known: &mut HashMap<String, IpAddr>, session: &Session| {
        let connection = &session.connection;
        if connection.host.is_empty() {
            return Ok(connection.dst_ip);
        }
        if let Some(ip) = known.get(&connection.host) {
            return Ok(Some(*ip));
        }
        let found = timeout(DIAL_TIMEOUT, resolve(&config, &connection.host)).await;
        let found = found.map_err(|_| "context deadline exceeded".to_owned())?;
        let ip = found.map_err(|why| why.why)?.first().copied();
        known.extend(ip.map(|ip| (connection.host.clone(), ip)));
        Ok::<_, String>(ip)
    };
    let ip = match find(&mut known, &session).await {
        Ok(Some(ip)) => ip,
        Ok(None) => return,
        Err(why) => {
            let (name, to) = (&route.outbound, session.target());
            return tunnel
                .log
                .warn(|| format!("[UDP] dial {name} --> {to} error: can't resolve ip: {why}"));
        }
    };
    let Ok(socket) = UdpSocket::bind(any_of_kind(ip)).await else {
        return;
    };
    tunnel.tell(&session, &route, &chain);
    let guard = tunnel.add(session, &route, chain);

    let mut next = Some(first);
    let mut buffer = vec![0; usize::from(u16::MAX)];
    let mut end = Instant::now() + IDLE;
    loop {
        if let Some(Packet {
            mut session,
            payload,
        }) = next.take()
        {
            tunnel.prepare(&config, &mut session);
            match find(&mut known, &session).await {
                Ok(Some(ip)) => {
                    let to = SocketAddr::new(ip, session.connection.dst_port);
                    if let Ok(count) = socket.send_to(&payload, to).await {
                        guard.count_up(count);
                        end = Instant::now() + IDLE;
                    }
                }
                Ok(None) => {}
                Err(why) => tunnel.log.warn(|| format!("[UDP] Resolve Ip error: {why}")),
            }
        }
        tokio::select! {
            packet = packets.recv() => match packet {
                Some(packet) => next = Some(packet),
                None => return,
            },
            received = socket.recv_from(&mut buffer) => {
                // An error here is about a packet sent before, which nobody took.
                if let Ok((count, from)) = received {
                    guard.count_down(count);
                    end = Instant::now() + IDLE;
                    back(&buffer[..count], SocketAddr::new(from.ip().to_canonical(), from.port()));
                }
            }
            () = sleep_until(end) => return,
            () = guard.open.closed() => return,
        }
    }
}
