//! The ways out.

use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex, OnceLock, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::ReadBuf;
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::Error;
use crate::config::proxy_options::SingMux;
use crate::config::{IpVersion, Proxy, ProxyKind};
use crate::dns::{Whose, serve};
use crate::packets::{BoxPackets, Direct, Packets};
use crate::proxies::address::{self, Address};
use crate::proxies::{self, Opening, Protocol, Way};
use crate::rules::Network;
use crate::socket::Setup;
use crate::stations::Station;
use crate::stream::{BoxStream, Holding, Nothing, Silent};
use crate::tunnel::{Latest, Session, Tunnel};

/// How long `REJECT-DROP` keeps a client waiting.
const DROP_TIME: Duration = Duration::from_secs(60);

/// Why there is no way to a target.
#[derive(Clone, Debug)]
pub struct Failure {
    pub why: String,
    /// Whether trying again is of no use.
    pub is_final: bool,
    /// What this core cannot use yet, if that is why: a proxy, or a group with the file of a provider. Then this says nothing
    /// about whether the way works.
    pub lacks: Option<Arc<Station>>,
}

impl<T: Into<String>> From<T> for Failure {
    fn from(why: T) -> Self {
        Self {
            why: why.into(),
            is_final: false,
            lacks: None,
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
    if matches!(proxy.kind, K::Pass | K::PassRule) {
        return false;
    }
    // Packets share a connection then, unless that is only for streams.
    let shares = |smux: &SingMux| smux.enabled && !smux.only_tcp;
    // Also those that this core cannot speak to yet. There it ends, as any other rule could lead around them.
    proxies::of(&proxy.options).is_none_or(Protocol::takes_udp)
        || proxy.smux.as_deref().is_some_and(shares)
}

/// What this core does with what goes to a proxy.
enum Exit<'a> {
    /// It is for the server of the proxy.
    Server(&'a dyn Protocol),
    /// It goes straight on to its target.
    Direct,
    /// It ends here.
    Nothing,
    /// It ends here, and nobody is told.
    Drop,
    /// It is answered here, as questions of DNS.
    Dns,
}

/// Finds the way out of a proxy, or says why there is none. This is the one place that knows which proxies can be spoken:
/// whatever has no way here is refused, and no group goes around it.
fn exit(proxy: &Proxy) -> Result<Exit<'_>, String> {
    use ProxyKind as K;
    match proxy.kind {
        K::Direct | K::Compatible => Ok(Exit::Direct),
        K::Reject | K::PassRule | K::Pass => Ok(Exit::Nothing),
        K::RejectDrop => Ok(Exit::Drop),
        K::Dns => Ok(Exit::Dns),
        // A connection for each would get there as well, but the server may only take them together.
        _ if proxy.smux.as_ref().is_some_and(|smux| smux.enabled) => Err(format!("smux{NOT_YET}")),
        kind => match proxies::of(&proxy.options) {
            Some(protocol) => Ok(Exit::Server(protocol)),
            None => Err(format!("{}{NOT_YET}", kind.name())),
        },
    }
}

/// What is said of anything that this core cannot do yet.
const NOT_YET: &str = " is not supported yet";

/// Why this core cannot speak to a proxy, if it cannot. That takes a while, so that it is not for each connection.
pub fn unspoken(proxy: &Proxy) -> Option<String> {
    match exit(proxy) {
        Ok(Exit::Server(protocol)) => undone(protocol),
        Ok(_) => None,
        Err(why) => Some(why),
    }
}

/// Whether this core can speak to a proxy.
pub fn is_spoken(proxy: &Proxy) -> bool {
    unspoken(proxy).is_none()
}

/// What this core lacks for a proxy, if it lacks something: its type, or one of its options.
pub fn lacked(proxy: &Proxy) -> Option<String> {
    let proxies = format!("proxies of type {}", proxy.kind.name());
    let why = unspoken(proxy)?;
    if proxies::of(&proxy.options).is_none() {
        return Some(proxies);
    }
    let ends = [NOT_YET, ": not supported yet"];
    let option = ends.iter().find_map(|end| why.strip_suffix(end));
    Some(format!("{} of {proxies}", option.unwrap_or(&why)))
}

/// Leads nowhere.
struct NoWay;

impl Way for NoWay {
    fn name(&self) -> String {
        String::new()
    }

    fn stream(&self) -> Opening<'_, BoxStream> {
        Box::pin(std::future::pending())
    }

    fn address(&self, _: Option<IpVersion>) -> Opening<'_, SocketAddr> {
        Box::pin(std::future::pending())
    }

    fn packets(&self, _: SocketAddr) -> Opening<'_, BoxPackets> {
        Box::pin(std::future::pending())
    }

    fn file(&self, _: &str) -> Result<PathBuf, Error> {
        Err(Error("no file".to_owned()))
    }
}

/// What the options of a proxy ask for that its protocol cannot do yet. Each protocol refuses that before it asks for the
/// way to its server, so that it is known once it waits for that or says no.
fn undone(protocol: &dyn Protocol) -> Option<String> {
    let to = Address::Ip((Ipv4Addr::UNSPECIFIED, 0).into());
    let mut opening = protocol.connect(&NoWay, to);
    match opening
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(Err(why)) if why.kind() == io::ErrorKind::Unsupported => Some(said(&why)),
        _ => None,
    }
}

/// What an error says behind the name of this core.
fn said(why: &io::Error) -> String {
    let text = why.to_string();
    match text.strip_prefix("Clash Core: ") {
        Some(bare) => bare.to_owned(),
        None => text,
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
                lacks: None,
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

/// By when something has to be open, and the way that it is a part of, if it leads to the server of a proxy.
#[derive(Clone, Copy)]
pub struct Until<'a> {
    pub end: Instant,
    above: Option<&'a ToServer<'a>>,
}

impl From<Instant> for Until<'_> {
    fn from(end: Instant) -> Self {
        Self { end, above: None }
    }
}

/// The way to the server of a proxy: by ourselves, or through the proxy or group that `dialer-proxy` names. There is no other.
pub struct ToServer<'a> {
    tunnel: &'a Arc<Tunnel>,
    proxy: &'a Proxy,
    until: Until<'a>,
    /// What went wrong on it. A protocol only hands on what that says.
    failed: Mutex<Option<Failure>>,
}

impl<'a> ToServer<'a> {
    /// Finds no way for a proxy whose server would be reached through the proxy itself. Groups may lead to that at any time.
    fn new(tunnel: &'a Arc<Tunnel>, proxy: &'a Proxy, until: Until<'a>) -> Result<Self, Failure> {
        let mut above = until.above;
        while let Some(way) = above {
            if std::ptr::eq(way.proxy, proxy) {
                return Err(Failure {
                    why: format!("dialer-proxy of {} leads back to it", proxy.name),
                    is_final: true,
                    lacks: None,
                });
            }
            above = way.until.above;
        }
        Ok(Self {
            tunnel,
            proxy,
            until,
            failed: Mutex::default(),
        })
    }

    /// What goes to the server on it has to be there as soon as what it is for.
    fn until(&self) -> Until<'_> {
        Until {
            end: self.until.end,
            above: Some(self),
        }
    }

    fn setup(&self) -> Setup {
        let mut setup = setup(self.tunnel, self.proxy);
        let (host, _) = self.proxy.server();
        // An address that only counts behind one interface says which.
        if host.contains('%') {
            setup.scope = crate::socket::scope(host);
        }
        setup
    }

    async fn open(&self) -> Result<BoxStream, Failure> {
        let (tunnel, (host, number)) = (self.tunnel, self.proxy.server());
        let port = u16::try_from(number);
        if let Some(dialer) = self.proxy.dialer() {
            // As in the reference, a port that is none is 0. Nobody is there.
            let port = port.unwrap_or(0);
            return (tunnel.connect_by(dialer, host, port, self.until())).await;
        }
        let setup = self.setup();
        let all = (tunnel.names).find(tunnel, Whose::Proxy, host, setup.version);
        let all = all.await.map_err(|why| why.of("dns resolve failed"))?;
        let Ok(port) = port else {
            return Err(format!("dial tcp: address {number}: invalid port").into());
        };
        Ok(Box::new(setup.dial(&all, port).await?))
    }

    async fn find(&self, version: Option<IpVersion>) -> Result<SocketAddr, Failure> {
        let (tunnel, setup) = (self.tunnel, self.setup());
        let (host, number) = self.proxy.server();
        let version = version.unwrap_or(setup.version);
        let ip = (tunnel.names).find_one(tunnel, Whose::Proxy, host, version);
        let ip = ip.await?;
        match u16::try_from(number) {
            Ok(port) => Ok(setup.place(ip, port)),
            Err(_) => Err(format!("address {number}: invalid port").into()),
        }
    }

    async fn open_packets(&self, at: SocketAddr) -> Result<BoxPackets, Failure> {
        if let Some(dialer) = self.proxy.dialer() {
            return self.tunnel.packets_by(dialer, at, self.until()).await;
        }
        let socket = self.setup().packets(at.ip());
        Ok(Box::new(Direct(socket.map_err(|why| why.to_string())?, ())))
    }

    /// Keeps what a failure says beside its words.
    fn keep<T>(&self, opened: Result<T, Failure>) -> io::Result<T> {
        opened.map_err(|failure| {
            let why = io::Error::other(failure.why.clone());
            *self.failed.lock().unwrap_or_else(PoisonError::into_inner) = Some(failure);
            why
        })
    }

    /// Why a protocol found no way to its target.
    fn failure(self, why: &io::Error) -> Failure {
        let failed = self.failed.into_inner();
        let (is_final, lacks) = match failed.unwrap_or_else(PoisonError::into_inner) {
            Some(below) => (below.is_final, below.lacks),
            None => (why.kind() == io::ErrorKind::Unsupported, None),
        };
        Failure {
            why: said(why),
            is_final,
            lacks,
        }
    }
}

impl Way for ToServer<'_> {
    fn name(&self) -> String {
        let (host, port) = self.proxy.server();
        address::shown(host, port)
    }

    fn stream(&self) -> Opening<'_, BoxStream> {
        Box::pin(async { self.keep(self.open().await) })
    }

    fn address(&self, version: Option<IpVersion>) -> Opening<'_, SocketAddr> {
        Box::pin(async move { self.keep(self.find(version).await) })
    }

    fn packets(&self, at: SocketAddr) -> Opening<'_, BoxPackets> {
        Box::pin(async move { self.keep(self.open_packets(at).await) })
    }

    fn file(&self, path: &str) -> Result<PathBuf, Error> {
        self.tunnel.config().outbounds.files.find(path)
    }
}

/// Where a connection goes, as the server of a proxy is told.
fn target(session: &Session) -> Address<'_> {
    let connection = &session.connection;
    match (&*connection.host, connection.dst_ip) {
        ("", Some(ip)) => Address::Ip(SocketAddr::new(ip.to_canonical(), connection.dst_port)),
        (host, _) => Address::Name(host, connection.dst_port),
    }
}

/// Opens a connection through an outbound.
pub async fn connect(
    tunnel: &Arc<Tunnel>,
    proxy: &Proxy,
    session: &Session,
    until: Until<'_>,
) -> Result<BoxStream, Failure> {
    match exit(proxy)? {
        Exit::Server(protocol) => {
            let way = ToServer::new(tunnel, proxy, until)?;
            let opened = protocol.connect(&way, target(session)).await;
            opened.map_err(|why| way.failure(&why))
        }
        Exit::Direct => {
            Own::check(session)?;
            direct(tunnel, session, &setup(tunnel, proxy)).await
        }
        Exit::Nothing => Ok(Box::new(Nothing)),
        Exit::Drop => {
            // A client that is kept waiting does not ask again at once.
            Ok(Box::new(Silent(Box::pin(tokio::time::sleep(DROP_TIME)))))
        }
        Exit::Dns => {
            let (near, far) = tokio::io::duplex(1 << 14);
            tokio::spawn(serve::answer_stream(tunnel.latest.clone(), far, None));
            Ok(Box::new(near))
        }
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
    proxy: &Proxy,
    session: &Session,
    to: IpAddr,
    until: Until<'_>,
) -> Result<BoxPackets, Failure> {
    match exit(proxy)? {
        Exit::Server(protocol) => {
            let way = ToServer::new(tunnel, proxy, until)?;
            let connection = &session.connection;
            let client = connection
                .src_ip
                .map(|ip| SocketAddr::new(ip, connection.src_port));
            let opened = protocol.packets(&way, client).await;
            opened.map_err(|why| way.failure(&why))
        }
        Exit::Direct => {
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
        Exit::Nothing | Exit::Drop => Ok(Box::new(Nowhere)),
        Exit::Dns => Ok(Box::new(ToDns::new(tunnel))),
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
    latest: Latest,
    sender: mpsc::Sender<Answer>,
    answers: Mutex<mpsc::Receiver<Answer>>,
}

impl ToDns {
    /// How long an answer may be.
    const LONGEST: usize = 2048;

    fn new(tunnel: &Arc<Tunnel>) -> Self {
        let (sender, answers) = mpsc::channel(16);
        Self {
            latest: tunnel.latest.clone(),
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
        let Some(tunnel) = self.latest.get() else {
            return std::task::Poll::Ready(Ok(()));
        };
        let (sender, packet) = (self.sender.clone(), packet.to_vec());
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

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::net::UdpSocket;
    use tokio::time::Instant;

    use super::{Failure, ToServer, Until, connect, is_spoken, lacked, takes_udp};
    use crate::config::raw::Profile;
    use crate::config::{Config, IpVersion, Outbound, Proxy, Surroundings};
    use crate::proxies::Way;
    use crate::tunnel::{Hub, Session, Tunnel};

    fn at_work(text: &str) -> Arc<Tunnel> {
        let surroundings = Surroundings {
            home: "/made/up".into(),
            ..Surroundings::default()
        };
        let config = Config::new(Profile::read(text.as_bytes()).unwrap(), &surroundings);
        Hub::new(config.unwrap()).unwrap().now()
    }

    fn proxy<'a>(tunnel: &'a Tunnel, name: &str) -> &'a Proxy {
        match &*tunnel.config().outbounds.by_name[name] {
            Outbound::Proxy(proxy) => proxy,
            Outbound::Group(_) => panic!("{name} is a group"),
        }
    }

    fn soon() -> Until<'static> {
        Until::from(Instant::now() + Duration::from_secs(5))
    }

    const VLESS: &str = "type: vless, uuid: a";

    /// No protocol that is spoken needs these parts of the way yet.
    #[tokio::test]
    async fn packets_go_to_a_server_as_the_profile_says() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let tunnel = at_work(&format!(
            "ipv6: true
hosts: {{server.example: [127.0.0.1, '::1']}}
proxies:
- {{name: a, server: server.example, port: {port}, {VLESS}}}
- {{name: b, server: server.example, port: {port}, {VLESS}, dialer-proxy: DIRECT}}
- {{name: c, server: server.example, port: {port}, {VLESS}, dialer-proxy: REJECT}}
- {{name: d, server: server.example, port: -1, {VLESS}}}
- {{name: e, server: 'fe80::1%lo', port: 1, {VLESS}}}"
        ));
        let at = SocketAddr::from(([127, 0, 0, 1], port));
        for (name, listed) in [("a", 0), ("b", 1)] {
            let way = ToServer::new(&tunnel, proxy(&tunnel, name), soon()).unwrap();
            assert_eq!(way.name(), format!("server.example:{port}"));
            assert_eq!(way.address(None).await.unwrap(), at);
            let v6 = way.address(Some(IpVersion::V6Only)).await.unwrap();
            assert_eq!(v6, SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port)));
            let packets = way.packets(at).await.unwrap();
            packets.send(b"ping", at).await.unwrap();
            let mut room = [0; 8];
            let (count, from) = server.recv_from(&mut room).await.unwrap();
            assert_eq!(&room[..count], b"ping");
            server.send_to(b"pong!", from).await.unwrap();
            assert_eq!(packets.receive(&mut room).await.unwrap(), (5, at));
            // One that leads through another proxy is a connection of its own, and not in the totals.
            let all = tunnel.connections.all();
            assert_eq!(all.len(), listed);
            for one in all {
                let (chain, to) = (&one.chain, &one.session.connection);
                assert_eq!(
                    (&*chain[0], to.dst_ip, to.dst_port),
                    ("DIRECT", Some(at.ip()), port)
                );
                assert_eq!(one.traffic.up.load(std::sync::atomic::Ordering::Relaxed), 4);
                assert_eq!(
                    one.traffic.down.load(std::sync::atomic::Ordering::Relaxed),
                    5
                );
            }
            let total = &tunnel.connections.total;
            assert_eq!(total.up.load(std::sync::atomic::Ordering::Relaxed), 0);
            drop(packets);
            assert!(tunnel.connections.all().is_empty());
        }
        // What `dialer-proxy` names ends them, and nothing goes out by itself.
        let way = ToServer::new(&tunnel, proxy(&tunnel, "c"), soon()).unwrap();
        let packets = way.packets(at).await.unwrap();
        packets.send(b"lost", at).await.unwrap();
        let mut room = [0; 8];
        let heard = tokio::time::timeout(Duration::from_millis(100), server.recv_from(&mut room));
        assert!(heard.await.is_err());

        let way = ToServer::new(&tunnel, proxy(&tunnel, "d"), soon()).unwrap();
        let why = way.address(None).await.unwrap_err();
        assert_eq!(why.to_string(), "address -1: invalid port");
        // Behind which interface an address counts is not lost.
        #[cfg(target_os = "linux")]
        {
            let way = ToServer::new(&tunnel, proxy(&tunnel, "e"), soon()).unwrap();
            let at = way.address(None).await.unwrap();
            assert!(at.to_string().starts_with("[fe80::1%"), "{at}");
        }
    }

    /// The name of a server is for the servers of DNS that the profile has for it, and for no others.
    #[tokio::test]
    async fn the_address_of_a_server_is_asked_for_where_the_profile_says() {
        let socket = async || UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (usual, own) = (socket().await, socket().await);
        let tunnel = at_work(&format!(
            "dns: {{enable: true, nameserver: ['{0}'], default-nameserver: ['{0}'], proxy-server-nameserver: ['{1}']}}
proxies: [{{name: a, server: server.example, port: 1, {VLESS}}}]",
            usual.local_addr().unwrap(),
            own.local_addr().unwrap()
        ));
        let way = ToServer::new(&tunnel, proxy(&tunnel, "a"), soon()).unwrap();
        let (mut first, mut second) = ([0; 512], [0; 512]);
        tokio::select! {
            _ = way.address(None) => panic!("nobody answered"),
            _ = usual.recv_from(&mut first) => panic!("the wrong one was asked"),
            asked = own.recv_from(&mut second) => assert!(asked.is_ok()),
        }
        // Both would have been asked at once.
        let again = tokio::time::timeout(Duration::from_millis(50), usual.recv_from(&mut first));
        assert!(again.await.is_err());
    }

    /// Else it could go out through an interface that the profile wants it to keep away from.
    #[tokio::test]
    async fn sockets_to_a_server_are_as_the_proxy_says() {
        let tunnel = at_work(&format!(
            "proxies:
- {{name: a, server: 192.0.2.1, port: 1, {VLESS}}}
- {{name: b, server: 192.0.2.1, port: 1, {VLESS}, interface-name: nothere0}}"
        ));
        let at = SocketAddr::from(([192, 0, 2, 1], 1));
        let way = ToServer::new(&tunnel, proxy(&tunnel, "a"), soon()).unwrap();
        assert!(way.packets(at).await.is_ok());
        let way = ToServer::new(&tunnel, proxy(&tunnel, "b"), soon()).unwrap();
        assert!(way.packets(at).await.is_err());
        let opened = tokio::time::timeout(Duration::from_secs(1), way.stream()).await;
        assert!(opened.expect("at once").is_err());
    }

    #[test]
    fn files_are_found_where_the_profile_may_name_them() {
        let tunnel = at_work(&format!(
            "proxies: [{{name: a, server: a, port: 1, {VLESS}}}]"
        ));
        let way = ToServer::new(
            &tunnel,
            proxy(&tunnel, "a"),
            Until {
                end: tokio::time::Instant::now(),
                above: None,
            },
        );
        let way = way.unwrap();
        assert_eq!(way.file("own.pem").unwrap(), Path::new("/made/up/own.pem"));
        assert!(way.file("../own.pem").is_err());
    }

    /// What a protocol hands on is words alone.
    #[tokio::test]
    async fn a_failure_on_the_way_says_what_is_lacked_and_whether_to_try_again() {
        let tunnel = at_work(&format!(
            "proxies:
- {{name: a, server: a, port: 1, {VLESS}, dialer-proxy: b}}
- {{name: b, server: a, port: 1, type: ssh, username: a}}
- {{name: c, server: '::1', port: 1, {VLESS}, ip-version: ipv4}}
- {{name: d, server: 127.0.0.1, port: 70000, {VLESS}}}"
        ));
        let session = Session::inner("server.example", 80);
        for (name, lacks, is_final, said) in [
            (
                "a",
                Some("b"),
                true,
                "a:1 connect error: Ssh is not supported yet",
            ),
            (
                "c",
                None,
                true,
                "[::1]:1 connect error: dns resolve failed: ip version error",
            ),
            (
                "d",
                None,
                false,
                "127.0.0.1:70000 connect error: dial tcp: address 70000: invalid port",
            ),
        ] {
            let opened = connect(&tunnel, proxy(&tunnel, name), &session, soon()).await;
            let Err(why) = opened else {
                panic!("{name} works")
            };
            assert_eq!(why.lacks.as_ref().map(|one| one.name()), lacks);
            assert_eq!((&*why.why, why.is_final), (said, is_final));
        }
    }

    #[tokio::test]
    async fn a_way_does_not_lead_back() {
        let tunnel = at_work(&format!(
            "proxies: [{{name: a, server: a, port: 1, {VLESS}}}, {{name: b, server: a, port: 1, {VLESS}}}]"
        ));
        let (a, b) = (proxy(&tunnel, "a"), proxy(&tunnel, "b"));
        let first = ToServer::new(&tunnel, a, soon()).unwrap();
        let second = ToServer::new(&tunnel, b, first.until()).unwrap();
        for again in [a, b] {
            let Err(Failure { why, is_final, .. }) = ToServer::new(&tunnel, again, second.until())
            else {
                panic!("it goes round");
            };
            assert_eq!(
                why,
                format!("dialer-proxy of {} leads back to it", again.name)
            );
            assert!(is_final);
        }
    }

    #[test]
    fn a_proxy_is_known_by_its_protocol_and_options() {
        let own = |options: &str| {
            let text = format!("proxies: [{{name: a, server: a, port: 1, {options}}}]");
            let tunnel = at_work(&text);
            let one = proxy(&tunnel, "a");
            let what = lacked(one);
            assert_eq!(is_spoken(one), what.is_none(), "{options}");
            (what, takes_udp(one))
        };
        let lacks = |what: &str| Some(what.to_owned());
        for (options, what, packets) in [
            (VLESS.to_owned(), None, false),
            (format!("{VLESS}, udp: true"), None, true),
            (
                format!("{VLESS}, flow: xtls-rprx-vision"),
                lacks("flow of proxies of type Vless"),
                false,
            ),
            (
                format!("{VLESS}, smux: {{enabled: true}}"),
                lacks("smux of proxies of type Vless"),
                true,
            ),
            (
                format!("{VLESS}, smux: {{enabled: true, only-tcp: true}}"),
                lacks("smux of proxies of type Vless"),
                false,
            ),
            (format!("{VLESS}, smux: {{enabled: false}}"), None, false),
            (
                "type: trojan, password: a, ss-opts: {enabled: true, password: b}".to_owned(),
                lacks("ss-opts of proxies of type Trojan"),
                false,
            ),
            (
                "type: vmess, uuid: a, alterId: 1, cipher: auto".to_owned(),
                lacks("alterId other than 0 of proxies of type Vmess"),
                false,
            ),
            // Another rule could lead around it.
            (
                "type: ssh, username: a".to_owned(),
                lacks("proxies of type Ssh"),
                true,
            ),
            ("type: direct".to_owned(), None, true),
        ] {
            assert_eq!(own(&options), (what, packets), "{options}");
        }
    }
}
