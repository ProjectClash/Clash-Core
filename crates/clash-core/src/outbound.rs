//! The ways out.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use tokio::io::ReadBuf;
use tokio::sync::mpsc;

use crate::config::{Config, Group, Outbound, Proxy, ProxyKind, Source};
use crate::dns::{Whose, serve};
use crate::packets::{BoxPackets, Direct, Packets};
use crate::rules::Network;
use crate::socket::Setup;
use crate::stream::{BoxStream, Holding, Nothing, Silent};
use crate::tunnel::{Session, Tunnel};

/// How long `REJECT-DROP` keeps a client waiting.
const DROP_TIME: Duration = Duration::from_secs(60);

/// Why there is no way to a target.
#[derive(Debug)]
pub struct Failure {
    pub why: String,
    /// Whether trying again is of no use.
    pub is_final: bool,
}

impl<T: Into<String>> From<T> for Failure {
    fn from(why: T) -> Self {
        Self {
            why: why.into(),
            is_final: false,
        }
    }
}

impl Failure {
    /// Says what failed in front of why.
    pub fn of(self, what: &str) -> Self {
        Self {
            why: format!("{what}: {}", self.why),
            ..self
        }
    }
}

/// The member of a group that is in use. There is none if it would come from a provider whose file is not read yet: what
/// stands in for no member at all goes out directly.
pub fn selected<'a>(config: &'a Config, group: &'a Group) -> Option<&'a Outbound> {
    let first = config.outbounds.members(group).into_iter().next()?;
    let stands_in =
        first.name() == group.empty_fallback && !group.proxies.contains(&group.empty_fallback);
    let providers = &config.outbounds.providers;
    let mut own = group
        .providers
        .iter()
        .filter_map(|name| providers.get(name));
    let waits = own.any(|one| one.source != Source::Inline && one.proxies.is_empty());
    (!(stands_in && waits)).then_some(first)
}

/// Whether packets can go out this way. A group may forbid it, and else its member in use decides.
pub fn takes_udp(config: &Config, outbound: &Outbound) -> bool {
    use ProxyKind as K;
    match outbound {
        Outbound::Proxy(proxy) => {
            // Also those that this core cannot speak to yet. There it ends, as any other rule could lead around them.
            !matches!(proxy.kind, K::Pass | K::PassRule)
        }
        Outbound::Group(group) => {
            !group.disable_udp
                && selected(config, group).is_none_or(|member| takes_udp(config, member))
        }
    }
}

/// Whether what goes to such a proxy goes straight on to its target.
pub fn is_direct(kind: ProxyKind) -> bool {
    matches!(kind, ProxyKind::Direct | ProxyKind::Compatible)
}

/// Whether what goes to such a proxy goes on to its target, or ends here.
pub fn is_way(kind: ProxyKind) -> bool {
    use ProxyKind as K;
    !matches!(
        kind,
        K::Reject | K::RejectDrop | K::Pass | K::PassRule | K::Rematch | K::Dns
    )
}

/// The two ends of a connection that went out directly: ours, and the other. Packets have no other end.
type Ends = (SocketAddr, Option<SocketAddr>);

/// What went out directly. If it comes in again it would go round forever.
static OWN: LazyLock<Mutex<HashSet<Ends>>> = LazyLock::new(Mutex::default);

fn own() -> std::sync::MutexGuard<'static, HashSet<Ends>> {
    OWN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether an address is one of this machine. Others cannot be had for a socket.
fn is_of_this_machine(ip: IpAddr) -> bool {
    ip.is_loopback() || std::net::UdpSocket::bind((ip, 0)).is_ok()
}

/// Notes the ends of a connection for as long as it is there.
pub struct Own(Ends);

impl Own {
    fn new(local: SocketAddr, other: Option<SocketAddr>) -> Self {
        let plain = |end: SocketAddr| SocketAddr::new(end.ip().to_canonical(), end.port());
        let ends = (plain(local), other.map(plain));
        own().insert(ends);
        Self(ends)
    }

    /// Refuses a session that is one of them. A client may well have the same port as we have for another target, so
    /// that our end alone says nothing.
    fn check(session: &Session) -> Result<(), Failure> {
        let connection = &session.connection;
        let Some(ip) = connection.src_ip.map(|ip| ip.to_canonical()) else {
            return Ok(());
        };
        let from = SocketAddr::new(ip, connection.src_port);
        let is_own = if connection.network == Network::Udp {
            let any: IpAddr = match ip {
                IpAddr::V4(_) => std::net::Ipv4Addr::UNSPECIFIED.into(),
                IpAddr::V6(_) => std::net::Ipv6Addr::UNSPECIFIED.into(),
            };
            own().contains(&(SocketAddr::new(any, from.port()), None)) && is_of_this_machine(ip)
        } else {
            let came_in = session.in_ip.map(|ip| (ip, connection.in_port));
            let goes_to = connection.dst_ip.map(|ip| (ip, connection.dst_port));
            [came_in, goes_to].into_iter().flatten().any(|(ip, port)| {
                own().contains(&(from, Some(SocketAddr::new(ip.to_canonical(), port))))
            })
        };
        if is_own {
            return Err(Failure {
                why: format!("reject loopback connection to: {}", session.target()),
                is_final: true,
            });
        }
        Ok(())
    }
}

impl Drop for Own {
    fn drop(&mut self) {
        own().remove(&self.0);
    }
}

fn setup(tunnel: &Tunnel, proxy: &Proxy) -> Setup {
    let own = proxy.options.common().map(|(_, common)| common);
    Setup::new(&tunnel.config().profile, own)
}

/// What is wrong with a group that nothing can go through.
pub fn no_member(group: &Outbound) -> Failure {
    Failure {
        why: format!(
            "{} has no member, as its providers are not supported yet",
            group.name()
        ),
        is_final: true,
    }
}

fn not_yet(kind: ProxyKind) -> Failure {
    Failure {
        why: format!("{} is not supported yet", kind.name()),
        is_final: true,
    }
}

/// Opens a connection through an outbound.
pub async fn connect(
    tunnel: &Arc<Tunnel>,
    outbound: &Outbound,
    session: &Session,
) -> Result<BoxStream, Failure> {
    let Outbound::Proxy(proxy) = outbound else {
        return Err(no_member(outbound));
    };
    match proxy.kind {
        ProxyKind::Direct | ProxyKind::Compatible => {
            Own::check(session)?;
            direct(tunnel, session, &setup(tunnel, proxy)).await
        }
        ProxyKind::Reject | ProxyKind::PassRule | ProxyKind::Pass => Ok(Box::new(Nothing)),
        ProxyKind::RejectDrop => {
            // A client that is kept waiting does not ask again at once.
            Ok(Box::new(Silent(Box::pin(tokio::time::sleep(DROP_TIME)))))
        }
        ProxyKind::Dns => {
            let (near, far) = tokio::io::duplex(1 << 14);
            let tunnel = Arc::clone(tunnel);
            tokio::spawn(async move { serve::answer_stream(&tunnel, far, None).await });
            Ok(Box::new(near))
        }
        kind => Err(not_yet(kind)),
    }
}

async fn direct(
    tunnel: &Arc<Tunnel>,
    session: &Session,
    setup: &Setup,
) -> Result<BoxStream, Failure> {
    let connection = &session.connection;
    let host = match (&*connection.host, connection.dst_ip) {
        ("", Some(ip)) => ip.to_string(),
        (host, _) => host.to_owned(),
    };
    let all = tunnel
        .names
        .find(tunnel, Whose::Direct, &host, setup.version)
        .await;
    let all = all.map_err(|why| why.of("dns resolve failed"))?;
    let stream = setup.dial(&all, connection.dst_port).await?;
    let local = stream.local_addr().map_err(|why| why.to_string())?;
    let other = stream.peer_addr().map_err(|why| why.to_string())?;
    Ok(Box::new(Holding(stream, Own::new(local, Some(other)))))
}

/// Opens a way out for packets. The first of them goes to `to`.
pub async fn packets(
    tunnel: &Arc<Tunnel>,
    outbound: &Outbound,
    session: &Session,
    to: IpAddr,
) -> Result<BoxPackets, Failure> {
    let Outbound::Proxy(proxy) = outbound else {
        return Err(no_member(outbound));
    };
    match proxy.kind {
        ProxyKind::Direct | ProxyKind::Compatible => {
            Own::check(session)?;
            let free = Free {
                setup: setup(tunnel, proxy),
                port: session.connection.src_port,
                v4: OnceLock::new(),
                v6: OnceLock::new(),
                waiting: Mutex::default(),
            };
            free.socket(to).map_err(|why| why.to_string())?;
            Ok(Box::new(free))
        }
        ProxyKind::Reject | ProxyKind::RejectDrop | ProxyKind::PassRule | ProxyKind::Pass => {
            Ok(Box::new(Nowhere))
        }
        ProxyKind::Dns => Ok(Box::new(ToDns::new(tunnel))),
        kind => Err(not_yet(kind)),
    }
}

/// Packets that go out by themselves, over one socket for each kind of address.
struct Free {
    setup: Setup,
    /// The port of the client.
    port: u16,
    v4: OnceLock<Direct<Own>>,
    v6: OnceLock<Direct<Own>>,
    /// Who waits for packets. A socket that is opened later may have some, too.
    waiting: Mutex<Option<std::task::Waker>>,
}

impl Free {
    /// Finds the socket for a target, or opens it.
    fn socket(&self, to: IpAddr) -> std::io::Result<&Direct<Own>> {
        let place = if to.is_ipv4() { &self.v4 } else { &self.v6 };
        if let Some(socket) = place.get() {
            return Ok(socket);
        }
        let mut socket = self.setup.packets(to)?;
        if socket.local_addr()?.port() == self.port {
            // Its own answers would come back to it as those of the client. The old one is kept until there is a new one,
            // so that they differ.
            let other = self.setup.packets(to)?;
            socket = other;
        }
        let own = Own::new(socket.local_addr()?, None);
        let socket = place.get_or_init(|| Direct(socket, own));
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(waiting) = waiting.take() {
            waiting.wake();
        }
        Ok(socket)
    }
}

impl Packets for Free {
    fn poll_send(
        &self,
        cx: &mut std::task::Context<'_>,
        packet: &[u8],
        to: SocketAddr,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.socket(to.ip())?.poll_send(cx, packet, to)
    }

    fn poll_receive(
        &self,
        cx: &mut std::task::Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<SocketAddr>> {
        {
            let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
            *waiting = Some(cx.waker().clone());
        }
        for socket in [&self.v4, &self.v6].into_iter().filter_map(OnceLock::get) {
            let received = socket.poll_receive(cx, room);
            if received.is_ready() {
                return received;
            }
        }
        std::task::Poll::Pending
    }
}

/// Loses every packet, and never has one.
struct Nowhere;

impl Packets for Nowhere {
    fn poll_send(
        &self,
        _: &mut std::task::Context<'_>,
        _: &[u8],
        _: SocketAddr,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_receive(
        &self,
        _: &mut std::task::Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<SocketAddr>> {
        std::task::Poll::Ready(Err(std::io::ErrorKind::UnexpectedEof.into()))
    }
}

/// An answer, and who seems to give it.
type Answer = (Vec<u8>, SocketAddr);

/// Answers every packet as a question of DNS, whoever it is for.
struct ToDns {
    tunnel: Arc<Tunnel>,
    sender: mpsc::Sender<Answer>,
    answers: Mutex<mpsc::Receiver<Answer>>,
}

impl ToDns {
    /// How long an answer may be.
    const LONGEST: usize = 2048;

    fn new(tunnel: &Arc<Tunnel>) -> Self {
        let (sender, answers) = mpsc::channel(16);
        Self {
            tunnel: Arc::clone(tunnel),
            sender,
            answers: Mutex::new(answers),
        }
    }
}

impl Packets for ToDns {
    fn poll_send(
        &self,
        _: &mut std::task::Context<'_>,
        packet: &[u8],
        to: SocketAddr,
    ) -> std::task::Poll<std::io::Result<()>> {
        let (tunnel, sender, packet) = (
            Arc::clone(&self.tunnel),
            self.sender.clone(),
            packet.to_vec(),
        );
        tokio::spawn(async move {
            if let Some(answer) = serve::answer_packet(&tunnel, &packet, Self::LONGEST).await {
                // The client may be gone.
                let _ = sender.send((answer, to)).await;
            }
        });
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_receive(
        &self,
        cx: &mut std::task::Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<SocketAddr>> {
        let mut answers = self.answers.lock().unwrap_or_else(PoisonError::into_inner);
        let Some((answer, from)) = std::task::ready!(answers.poll_recv(cx)) else {
            return std::task::Poll::Pending;
        };
        let length = answer.len().min(room.remaining());
        room.put_slice(&answer[..length]);
        std::task::Poll::Ready(Ok(from))
    }
}
