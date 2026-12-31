//! The ways out.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use tokio::io::ReadBuf;
use tokio::sync::mpsc;

use crate::config::{IpVersion, Proxy, ProxyKind, ProxyOptions};
use crate::dns::{Whose, serve};
use crate::packets::{BoxPackets, Direct, Packets};
use crate::rules::Network;
use crate::shadowsocks::{self, Address};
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
    /// Whether the way out cannot do what it is asked for, which says nothing about whether it works.
    pub is_unsupported: bool,
}

impl<T: Into<String>> From<T> for Failure {
    fn from(why: T) -> Self {
        Self {
            why: why.into(),
            is_final: false,
            is_unsupported: false,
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

/// Whether packets can go out through a proxy.
pub fn takes_udp(proxy: &Proxy) -> bool {
    use ProxyKind as K;
    match &proxy.options {
        ProxyOptions::Shadowsocks(options) => options.udp,
        _ => matches!(
            proxy.kind,
            K::Direct | K::Compatible | K::Reject | K::RejectDrop | K::Dns | K::Rematch
        ),
    }
}

/// Whether this core can speak to the servers of such a proxy.
pub fn is_spoken(kind: ProxyKind) -> bool {
    kind == ProxyKind::Shadowsocks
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
            ip.is_loopback() && own().contains(&(SocketAddr::new(any, from.port()), None))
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
                is_unsupported: false,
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
    Setup::new(&tunnel.settings(), own)
}

fn not_yet(kind: ProxyKind) -> Failure {
    not_supported(kind.name())
}

fn not_supported(what: &str) -> Failure {
    Failure {
        why: format!("{what} is not supported yet"),
        is_final: true,
        is_unsupported: true,
    }
}

/// Changes a session as a `rematch` proxy says, before it goes through the rules again.
pub fn rematch(proxy: &Proxy, session: &mut Session) {
    if let ProxyOptions::Rematch(options) = &proxy.options {
        if let Some(name) = &options.target_rematch_name {
            name.clone_into(&mut session.connection.rematch_name);
        }
        if let Some(rules) = &options.target_sub_rule {
            rules.clone_into(&mut session.special_rules);
        }
    }
}

/// A connection that is open, and the address that we are connected to, if there is one.
pub type Connected = (BoxStream, Option<IpAddr>);

/// Opens a connection through an outbound.
pub async fn connect(
    tunnel: &Arc<Tunnel>,
    proxy: &Proxy,
    session: &Session,
) -> Result<Connected, Failure> {
    match proxy.kind {
        ProxyKind::Direct | ProxyKind::Compatible => {
            Own::check(session)?;
            direct(tunnel, session, &setup(tunnel, proxy)).await
        }
        ProxyKind::Reject | ProxyKind::PassRule | ProxyKind::Pass | ProxyKind::Rematch => {
            Ok((Box::new(Nothing), None))
        }
        ProxyKind::RejectDrop => {
            // A client that is kept waiting does not ask again at once.
            Ok((
                Box::new(Silent(Box::pin(tokio::time::sleep(DROP_TIME)))),
                None,
            ))
        }
        ProxyKind::Dns => {
            let (near, far) = tokio::io::duplex(1 << 14);
            let tunnel = Arc::clone(tunnel);
            tokio::spawn(async move { serve::answer_stream(&tunnel, far, None).await });
            Ok((Box::new(near), None))
        }
        kind => through(tunnel, proxy, session)
            .await
            .unwrap_or_else(|| Err(not_yet(kind))),
    }
}

/// What is wrong with a proxy says so in the name of this core. In the log all of it is of this core.
fn said(why: impl Into<std::io::Error>) -> Failure {
    let why: std::io::Error = why.into();
    let own = (why.get_ref()).and_then(|inner| inner.downcast_ref::<crate::Error>());
    match own {
        Some(own) => own.0.as_str().into(),
        None => why.to_string().into(),
    }
}

/// Opens a connection to a target through the server of a proxy. Gives nothing for protocols that are not spoken yet.
async fn through(
    tunnel: &Arc<Tunnel>,
    proxy: &Proxy,
    session: &Session,
) -> Option<Result<Connected, Failure>> {
    let ProxyOptions::Shadowsocks(options) = &proxy.options else {
        return None;
    };
    let opened = async {
        let server = shadowsocks(proxy, options)?;
        let place = format!("{}:{}", options.server, options.port);
        let connection = &session.connection;
        let to = match (&*connection.host, connection.dst_ip) {
            ("", Some(ip)) => Address::Ip(SocketAddr::new(ip, connection.dst_port)),
            (host, _) => Address::Name(host, connection.dst_port),
        };
        let reached = reach(tunnel, proxy, &options.server, port(options.port)?).await;
        let (stream, remote) = reached.map_err(|why| why.of(&format!("{place} connect error")))?;
        let stream = shadowsocks::connect(&server, stream, to).await;
        Ok((stream.map_err(said)?, remote))
    };
    Some(opened.await)
}

/// Reads what a proxy says about its server.
fn shadowsocks(
    proxy: &Proxy,
    options: &crate::config::proxy_options::Shadowsocks,
) -> Result<shadowsocks::Server, Failure> {
    if proxy.smux.as_ref().is_some_and(|smux| smux.enabled) {
        return Err(not_supported("smux"));
    }
    shadowsocks::Server::new(options).map_err(|why| Failure {
        is_final: true,
        ..why.0.into()
    })
}

fn port(port: isize) -> Result<u16, Failure> {
    u16::try_from(port).map_err(|_| "invalid port".into())
}

/// Finds the addresses of the server of a proxy.
async fn addresses(
    tunnel: &Arc<Tunnel>,
    host: &str,
    setup: &Setup,
) -> Result<Vec<IpAddr>, Failure> {
    let names = &tunnel.names;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    names.find(tunnel, Whose::Proxy, host, setup.version).await
}

/// Opens a connection to the server of a proxy, by way of another proxy if this one names it.
async fn reach(
    tunnel: &Arc<Tunnel>,
    proxy: &Proxy,
    host: &str,
    port: u16,
) -> Result<Connected, Failure> {
    if let Some(name) = proxy.dialer() {
        return tunnel.connect_by(name, host, port).await;
    }
    let setup = setup(tunnel, proxy);
    let all = addresses(tunnel, host, &setup).await;
    let all = all.map_err(|why| why.of("dns resolve failed"))?;
    let stream = setup.dial(&all, port).await?;
    let other = stream.peer_addr().map_err(|why| why.to_string())?;
    Ok((Box::new(stream), Some(other.ip().to_canonical())))
}

/// Opens a way for packets to the server of a proxy, by way of another proxy if this one names it. Gives the address of
/// the server, too.
async fn reach_by_packets(
    tunnel: &Arc<Tunnel>,
    proxy: &Proxy,
    host: &str,
    port: u16,
) -> Result<(BoxPackets, SocketAddr), Failure> {
    let setup = setup(tunnel, proxy);
    let all = addresses(tunnel, host, &setup).await?;
    let ip = crate::dns::pick(&all, setup.version == IpVersion::V6First);
    let ip = ip.ok_or("no ip address")?;
    let to = SocketAddr::new(ip, port);
    let packets = match proxy.dialer() {
        Some(name) => tunnel.packets_by(name, to).await?,
        None => {
            let socket = setup.packets(ip).map_err(|why| why.to_string())?;
            Box::new(Direct(socket, ()))
        }
    };
    Ok((packets, to))
}

async fn direct(
    tunnel: &Arc<Tunnel>,
    session: &Session,
    setup: &Setup,
) -> Result<Connected, Failure> {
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
    let stream = Holding(stream, Own::new(local, Some(other)));
    Ok((Box::new(stream), Some(other.ip().to_canonical())))
}

/// Opens a way out for packets. The first of them goes to `to`.
pub async fn packets(
    tunnel: &Arc<Tunnel>,
    proxy: &Proxy,
    session: &Session,
    to: IpAddr,
) -> Result<BoxPackets, Failure> {
    match proxy.kind {
        ProxyKind::Direct | ProxyKind::Compatible => {
            Own::check(session)?;
            let free = Free {
                setup: setup(tunnel, proxy),
                port: session.connection.src_port,
                v4: OnceLock::new(),
                v6: OnceLock::new(),
            };
            free.socket(to).map_err(|why| why.to_string())?;
            Ok(Box::new(free))
        }
        ProxyKind::Reject
        | ProxyKind::RejectDrop
        | ProxyKind::PassRule
        | ProxyKind::Pass
        | ProxyKind::Rematch => Ok(Box::new(Nowhere)),
        ProxyKind::Dns => Ok(Box::new(ToDns::new(tunnel))),
        kind => {
            let ProxyOptions::Shadowsocks(options) = &proxy.options else {
                return Err(not_yet(kind));
            };
            let server = shadowsocks(proxy, options)?;
            let port = port(options.port)?;
            let (packets, at) = reach_by_packets(tunnel, proxy, &options.server, port).await?;
            shadowsocks::packets(&server, packets, at).map_err(said)
        }
    }
}

/// Packets that go out by themselves, over one socket for each kind of address.
struct Free {
    setup: Setup,
    /// The port of the client.
    port: u16,
    v4: OnceLock<Direct<Own>>,
    v6: OnceLock<Direct<Own>>,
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
        Ok(place.get_or_init(|| Direct(socket, own)))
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
        for socket in [&self.v4, &self.v6].into_iter().filter_map(OnceLock::get) {
            let received = socket.poll_receive(cx, room);
            if received.is_ready() {
                return received;
            }
        }
        // Whoever opens the other socket asks again after that.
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
