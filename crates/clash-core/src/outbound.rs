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
use crate::proxies::address::{self, Address};
use crate::proxies::{self, http, shadowsocks, socks5, tls};
use crate::rules::Network;
use crate::socket::Setup;
use crate::stations::Station;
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
    matches!(
        proxy.kind,
        K::Direct | K::Compatible | K::Reject | K::RejectDrop | K::Dns | K::Rematch
    ) || proxies::takes_udp(&proxy.options)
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
    Failure {
        why: format!("{} is not supported yet", kind.name()),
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
        kind => match &proxy.options {
            ProxyOptions::Http(options) => {
                let (stream, ip) = to_server(tunnel, proxy, &options.server, options.port).await?;
                let stream = behind_tls(
                    tunnel,
                    (&options.server, options.port),
                    http::tls(options),
                    stream,
                )
                .await?;
                let stream = http::connect(options, stream, target(session)).await;
                Ok((stream.map_err(broken)?, ip))
            }
            ProxyOptions::Socks5(options) => {
                let (stream, ip) = to_server(tunnel, proxy, &options.server, options.port).await?;
                let stream = behind_tls(
                    tunnel,
                    (&options.server, options.port),
                    socks5::tls(options),
                    stream,
                )
                .await?;
                let stream = socks5::connect(options, stream, target(session)).await;
                Ok((stream.map_err(broken)?, ip))
            }
            ProxyOptions::Shadowsocks(options) => {
                let server = shadowsocks::Server::new(options).map_err(unsupported)?;
                let (stream, ip) = to_server(tunnel, proxy, &options.server, options.port).await?;
                let stream = shadowsocks::connect(&server, stream, target(session)).await;
                Ok((stream.map_err(broken)?, ip))
            }
            _ => Err(not_yet(kind)),
        },
    }
}

/// Where a connection goes, as it is told to the server of a proxy.
fn target(session: &Session) -> Address<'_> {
    let connection = &session.connection;
    match (&*connection.host, connection.dst_ip) {
        ("", Some(ip)) => Address::Ip(SocketAddr::new(ip.to_canonical(), connection.dst_port)),
        (host, _) => Address::Name(host, connection.dst_port),
    }
}

/// What a proxy is asked for that cannot be done.
fn unsupported(why: crate::Error) -> Failure {
    Failure {
        why: why.0,
        is_final: true,
        is_unsupported: true,
    }
}

/// What went wrong between us and the server of a proxy.
fn broken(why: std::io::Error) -> Failure {
    let text = why.to_string();
    text.strip_prefix("Clash Core: ").unwrap_or(&text).into()
}

/// The port of a server. Profiles may have any number there.
fn port_of(port: isize) -> Result<u16, Failure> {
    u16::try_from(port).map_err(|_| Failure {
        why: format!("address {port}: invalid port"),
        is_final: true,
        is_unsupported: false,
    })
}

/// The station that a proxy gets to its server through, if it names one.
fn dialer(tunnel: &Tunnel, proxy: &Proxy) -> Result<Option<Arc<Station>>, Failure> {
    // Each connection of its own would do as well, but the server expects them together.
    if proxy.smux.as_ref().is_some_and(|smux| smux.enabled) {
        return Err(unsupported(crate::Error(
            "smux is not supported yet".to_owned(),
        )));
    }
    let Some(name) = proxy.dialer() else {
        return Ok(None);
    };
    match tunnel.stations.get(name) {
        Some(station) => Ok(Some(Arc::clone(station))),
        None => Err(format!("proxyName[{name}] not found").into()),
    }
}

/// Connects to the server of a proxy: through the one that it names, or by ourselves.
async fn to_server(
    tunnel: &Arc<Tunnel>,
    proxy: &Proxy,
    host: &str,
    port: isize,
) -> Result<Connected, Failure> {
    let at = address::shown(host, port);
    let dial = async {
        let port = port_of(port)?;
        if let Some(station) = dialer(tunnel, proxy)? {
            let (stream, way) = tunnel
                .connect(&station, &Session::inner(host, port))
                .await?;
            return Ok((stream, way.remote));
        }
        let setup = setup(tunnel, proxy);
        let names = &tunnel.names;
        let all = names
            .find(tunnel, Whose::Proxy, host, setup.version)
            .await?;
        let stream = setup.dial(&all, port).await?;
        let other = stream.peer_addr().map_err(|why| why.to_string())?;
        Ok((
            Box::new(stream) as BoxStream,
            Some(other.ip().to_canonical()),
        ))
    };
    dial.await
        .map_err(|why: Failure| why.of(&format!("{at} connect error")))
}

/// Greets the server of a proxy with TLS, if it wants that.
async fn behind_tls(
    tunnel: &Tunnel,
    (host, port): (&str, isize),
    options: Option<tls::Options<'_>>,
    stream: BoxStream,
) -> Result<BoxStream, Failure> {
    let Some(options) = options else {
        return Ok(stream);
    };
    let find = |path: &str| tunnel.config().safe_path(path);
    let greeted = options.connect(stream, &find).await;
    greeted.map_err(|why| broken(why).of(&format!("{} connect error", address::shown(host, port))))
}

/// Opens a way for packets to an address, as [`to_server`] does.
async fn packets_by(
    tunnel: &Arc<Tunnel>,
    proxy: &Proxy,
    at: SocketAddr,
) -> Result<BoxPackets, Failure> {
    let ip = at.ip();
    if let Some(station) = dialer(tunnel, proxy)? {
        let mut session = Session::inner(&ip.to_string(), at.port());
        session.connection.network = Network::Udp;
        return Ok(tunnel.open_packets(&station, &session, ip).await?.0);
    }
    let socket = setup(tunnel, proxy).packets(ip);
    let socket = socket.map_err(|why| why.to_string())?;
    Ok(Box::new(Direct(socket, ())))
}

/// Opens a way for packets to the server of a proxy. Gives the address of the server, too.
async fn packets_to_server(
    tunnel: &Arc<Tunnel>,
    proxy: &Proxy,
    host: &str,
    port: isize,
) -> Result<(BoxPackets, SocketAddr), Failure> {
    let port = port_of(port)?;
    let version = setup(tunnel, proxy).version;
    let names = &tunnel.names;
    let ip = names.find_one(tunnel, Whose::Proxy, host, version).await?;
    let at = SocketAddr::new(ip, port);
    Ok((packets_by(tunnel, proxy, at).await?, at))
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
        kind => match &proxy.options {
            ProxyOptions::Socks5(options) => {
                let (stream, _) = to_server(tunnel, proxy, &options.server, options.port).await?;
                let stream = behind_tls(
                    tunnel,
                    (&options.server, options.port),
                    socks5::tls(options),
                    stream,
                )
                .await?;
                let (stream, mut at) = socks5::associate(options, stream).await.map_err(broken)?;
                if at.ip().is_unspecified() {
                    let names = &tunnel.names;
                    let version = IpVersion::V4First;
                    let found = names.find_one(tunnel, Whose::Proxy, &options.server, version);
                    at.set_ip(found.await?);
                }
                let packets = packets_by(tunnel, proxy, at).await?;
                Ok(socks5::packets(packets, at, stream))
            }
            ProxyOptions::Shadowsocks(options) => {
                let server = shadowsocks::Server::new(options).map_err(unsupported)?;
                let (packets, at) =
                    packets_to_server(tunnel, proxy, &options.server, options.port).await?;
                shadowsocks::packets(&server, packets, at).map_err(broken)
            }
            _ => Err(not_yet(kind)),
        },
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
