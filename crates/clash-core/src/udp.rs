//! Packets. Those of one client share a way out, whatever their targets.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout};

use crate::config::{IpVersion, Outbound, ProxyKind};
use crate::dns::Whose;
use crate::outbound;
use crate::packets::BoxPackets;
use crate::tunnel::{DIAL_TIMEOUT, Guard, Hub, Session, Tunnel, chain};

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
    hub: Arc<Hub>,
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
    pub fn new(hub: Arc<Hub>) -> Self {
        Self {
            hub,
            clients: Arc::default(),
        }
    }

    /// Sends a packet on, by one of `tasks` if it is the first of its client. `back` gets the answers, with where they come from. Never waits: a packet that has no room is
    /// lost.
    pub fn send(
        &self,
        tasks: &mut JoinSet<()>,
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
        tasks.spawn(async move {
            serve(&entry.table.hub.now(), packets, back).await;
            drop(entry);
        });
    }
}

/// What a way out needs to know of a target.
#[derive(Clone, Copy)]
struct Lookup {
    /// Whether packets go out by themselves.
    is_direct: bool,
    /// What stands for the address of a name if packets end here, so that nobody is asked for it.
    stands_in: Option<Ipv4Addr>,
    version: IpVersion,
}

/// Finds where a packet goes. What was found once is `known` for as long as the way out lasts.
async fn find(
    tunnel: &Arc<Tunnel>,
    known: &mut HashMap<String, IpAddr>,
    how: Lookup,
    session: &Session,
) -> Result<Option<IpAddr>, String> {
    let connection = &session.connection;
    if let Some(ip) = how.stands_in {
        return Ok(connection.dst_ip.or(Some(ip.into())));
    }
    let is_direct = how.is_direct;
    let has_own = is_direct && tunnel.names.has_own_for_direct();
    if connection.host.is_empty() || connection.dst_ip.is_some() && !has_own {
        return Ok(connection.dst_ip);
    }
    if let Some(ip) = known.get(&connection.host) {
        return Ok(Some(*ip));
    }
    let whose = if is_direct { Whose::Direct } else { Whose::Any };
    let found = tunnel
        .names
        .find_one(tunnel, whose, &connection.host, how.version);
    let found = timeout(DIAL_TIMEOUT, found).await;
    let found = found.map_err(|_| "context deadline exceeded".to_owned())?;
    let ip = found.map_err(|why| format!("can't resolve ip: {}", why.why))?;
    known.insert(connection.host.clone(), ip);
    Ok(Some(ip))
}

async fn serve(
    tunnel: &Arc<Tunnel>,
    mut waiting: mpsc::Receiver<Packet>,
    back: impl Fn(&[u8], SocketAddr),
) {
    let Some(first) = waiting.recv().await else {
        return;
    };
    let mut session = first.session.clone();
    if let Err(why) = tunnel.prepare(&mut session) {
        return tunnel
            .log
            .debug(|| format!("[Metadata PreHandle] error: {why}"));
    }
    if session.connection.host.is_empty() && session.connection.dst_ip.is_none() {
        return tunnel.log.warn(|| "[Metadata] not valid".to_owned());
    }
    // The client has an address, and the name was only found for the rules.
    let is_told = session.is_told();
    let route = match tunnel.route(&mut session).await {
        Ok(route) => route,
        Err(why) => {
            return tunnel
                .log
                .warn(|| format!("[UDP] Parse metadata failed: {why}"));
        }
    };
    let config = tunnel.config();
    let chain = chain(config, &route.outbound);
    let Some(last) = chain
        .first()
        .and_then(|name| config.outbounds.by_name.get(name))
    else {
        return;
    };
    let Outbound::Proxy(proxy) = last else {
        return tunnel.tell_failure(&session, &route, &outbound::no_member(last));
    };
    let how = Lookup {
        is_direct: outbound::is_direct(proxy.kind),
        stands_in: match proxy.kind {
            // The answer comes from there.
            ProxyKind::Dns => Some(Ipv4Addr::new(127, 0, 0, 2)),
            kind => (!outbound::is_way(kind)).then_some(Ipv4Addr::UNSPECIFIED),
        },
        version: (proxy.options.common()).map_or(IpVersion::Dual, |(_, common)| common.ip_version),
    };
    // Which address stands for which name.
    let mut known = HashMap::new();
    let found = if is_told {
        Ok(session.connection.dst_ip)
    } else {
        find(tunnel, &mut known, how, &session).await
    };
    let ip = match found {
        Ok(Some(ip)) => ip,
        Ok(None) => return,
        Err(why) => return tunnel.tell_failure(&session, &route, &why.into()),
    };
    let opened = timeout(DIAL_TIMEOUT, outbound::packets(tunnel, last, &session, ip)).await;
    let packets = match opened.unwrap_or_else(|_| Err("context deadline exceeded".into())) {
        Ok(packets) => packets,
        Err(why) => return tunnel.tell_failure(&session, &route, &why),
    };
    tunnel.tell(&session, &route, &chain);
    let host = session.connection.host.clone();
    let guard = tunnel.add(session, &route, chain);

    let way = Open {
        packets,
        guard,
        told: Mutex::default(),
        end: Mutex::new(Instant::now() + IDLE),
    };
    // The rules looked at this address. The next time the servers may say another.
    if !is_told && !host.is_empty() {
        known.insert(host, ip);
    }
    // A name may take long to find. What comes back does not wait for that.
    tokio::select! {
        () = way.send_all(tunnel, known, how, first, &mut waiting) => {}
        () = way.receive_all(back) => {}
        () = way.idle() => {}
        () = way.guard.open.closed() => {}
    }
}

/// A way out that is open.
struct Open {
    packets: BoxPackets,
    guard: Guard,
    /// Which address the client has for a target. What comes back has to come from that one.
    told: Mutex<HashMap<IpAddr, IpAddr>>,
    /// When it is given up if nothing happens.
    end: Mutex<Instant>,
}

impl Open {
    fn note_use(&self) {
        *self.end.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now() + IDLE;
    }

    /// Waits until nothing happened for long.
    async fn idle(&self) {
        loop {
            let end = *self.end.lock().unwrap_or_else(PoisonError::into_inner);
            if end <= Instant::now() {
                return;
            }
            sleep_until(end).await;
        }
    }

    /// Sends the packets of the client in their order.
    async fn send_all(
        &self,
        tunnel: &Arc<Tunnel>,
        mut known: HashMap<String, IpAddr>,
        how: Lookup,
        first: Packet,
        waiting: &mut mpsc::Receiver<Packet>,
    ) {
        let mut next = Some(first);
        while let Some(Packet {
            mut session,
            payload,
        }) = next
        {
            let given = session.address();
            if tunnel.prepare(&mut session).is_ok() {
                if session.is_told() {
                    session.connection.host.clear();
                }
                match find(tunnel, &mut known, how, &session).await {
                    Ok(Some(ip)) => {
                        if let Some(given) = given {
                            let mut told = self.told.lock().unwrap_or_else(PoisonError::into_inner);
                            told.entry(ip).or_insert(given);
                        }
                        let to = SocketAddr::new(ip, session.connection.dst_port);
                        if self.packets.send(&payload, to).await.is_ok() {
                            self.guard.count_up(payload.len());
                            self.note_use();
                        }
                    }
                    Ok(None) => {}
                    Err(why) => tunnel.log.warn(|| format!("[UDP] Resolve Ip error: {why}")),
                }
            }
            next = waiting.recv().await;
        }
    }

    /// Hands on what comes back, until nothing can come any more.
    async fn receive_all(&self, back: impl Fn(&[u8], SocketAddr)) {
        let mut buffer = vec![0; usize::from(u16::MAX)];
        loop {
            match self.packets.receive(&mut buffer).await {
                Ok((count, from)) => {
                    self.guard.count_down(count);
                    self.note_use();
                    let ip = {
                        let told = self.told.lock().unwrap_or_else(PoisonError::into_inner);
                        told.get(&from.ip()).copied().unwrap_or(from.ip())
                    };
                    back(&buffer[..count], SocketAddr::new(ip, from.port()));
                }
                // The next packet may have another way.
                Err(why) if why.kind() == ErrorKind::UnexpectedEof => return,
                // It is about a packet sent before, which nobody took.
                Err(_) => {}
            }
        }
    }
}
