//! The ways out.

use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex, OnceLock, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::{DuplexStream, ReadBuf};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::Error;
use crate::config::proxy_options::SingMux;
use crate::config::{IpVersion, Outbound, Outbounds, Proxy, ProxyKind};
use crate::dns::{Whose, serve};
use crate::failure::Doubt;
pub use crate::failure::Failure;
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
fn exit(proxy: &Proxy) -> Result<Exit<'_>, Failure> {
    use ProxyKind as K;
    match proxy.kind {
        K::Direct | K::Compatible => Ok(Exit::Direct),
        K::Reject | K::PassRule | K::Pass => Ok(Exit::Nothing),
        K::RejectDrop => Ok(Exit::Drop),
        K::Dns => Ok(Exit::Dns),
        // A connection for each would get there as well, but the server may only take them together.
        _ if proxy.smux.as_ref().is_some_and(|smux| smux.enabled) => {
            Err(Failure::undone(format!("smux{NOT_YET}")))
        }
        kind => match proxies::of(&proxy.options) {
            Some(protocol) => Ok(Exit::Server(protocol)),
            None => Err(Failure::undone(format!("{}{NOT_YET}", kind.name()))),
        },
    }
}

/// What is said of anything that this core cannot do yet.
pub const NOT_YET: &str = " is not supported yet";

/// Why this core cannot speak to a proxy, if it cannot. All that the profile alone decides is found here, when it is read: a
/// group would take what comes out later for a proxy that does not work, and go around it. That takes a while, so that it is
/// not for each connection.
pub fn unspoken(proxy: &Proxy, outbounds: &Outbounds) -> Option<String> {
    match exit(proxy) {
        Ok(Exit::Server(protocol)) => {
            let transport = proxy.options.undone_by_transport();
            let why = transport.map(|why| said(&why));
            why.or_else(|| undone(protocol, !proxy.options.is_greeting_plain(), outbounds))
        }
        Ok(_) => None,
        Err(why) => Some(why.why),
    }
}

/// What this core lacks for a proxy that is [`unspoken`]: its type, or one of its options.
pub fn lacked(proxy: &Proxy, why: &str) -> String {
    let proxies = format!("proxies of type {}", proxy.kind.name());
    if proxies::of(&proxy.options).is_none() {
        return proxies;
    }
    let ends = [NOT_YET, ": not supported yet"];
    let option = ends.iter().find_map(|end| why.strip_suffix(end));
    format!("{} of {proxies}", option.unwrap_or(why))
}

/// Leads to a server that never says anything.
struct NoWay<'a> {
    outbounds: &'a Outbounds,
    /// Whether a connection comes about. A greeting is then made, which takes a while.
    is_open: bool,
    /// The other ends. Without them the streams would be over.
    servers: Mutex<Vec<DuplexStream>>,
}

impl Way for NoWay<'_> {
    fn name(&self) -> String {
        String::new()
    }

    fn stream(&self) -> Opening<'_, BoxStream> {
        Box::pin(async {
            if !self.is_open {
                return std::future::pending().await;
            }
            let (near, far) = tokio::io::duplex(1);
            let mut servers = self.servers.lock().unwrap_or_else(PoisonError::into_inner);
            servers.push(far);
            Ok(Box::new(near) as BoxStream)
        })
    }

    fn address(&self, _: Option<IpVersion>) -> Opening<'_, SocketAddr> {
        Box::pin(std::future::pending())
    }

    fn packets(&self, _: SocketAddr) -> Opening<'_, BoxPackets> {
        Box::pin(std::future::pending())
    }

    fn file(&self, path: &str) -> Result<PathBuf, Error> {
        self.outbounds.files.find(path)
    }
}

/// What the options of a proxy ask for that its protocol, or the TLS around it, cannot do yet. Each refuses that before it waits
/// for its server, with an error of the kind `Unsupported`. What the reference refuses as well, such as a fingerprint that is none,
/// is of another kind: with that a proxy is one that does not work. TLS is only asked if the way there is open.
fn undone(protocol: &dyn Protocol, is_open: bool, outbounds: &Outbounds) -> Option<String> {
    fn refused<T>(mut opening: Opening<'_, T>) -> Option<String> {
        let mut context = Context::from_waker(Waker::noop());
        match opening.as_mut().poll(&mut context) {
            Poll::Ready(Err(why)) if why.kind() == io::ErrorKind::Unsupported => Some(said(&why)),
            _ => None,
        }
    }
    let way = NoWay {
        outbounds,
        is_open,
        servers: Mutex::default(),
    };
    let to = Address::Ip((Ipv4Addr::UNSPECIFIED, 0).into());
    let why = refused(protocol.connect(&way, to)).or_else(|| {
        let opening = (protocol.takes_udp()).then(|| protocol.packets(&way, None))?;
        refused(opening)
    })?;
    // Nobody is there who could be named.
    let bare = why.strip_prefix(" connect error: ");
    Some(bare.map_or_else(|| why.clone(), str::to_owned))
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
            let to = session.target();
            return Err(Failure::lasting(format!(
                "reject loopback connection to: {to}"
            )));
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

/// How many proxies, one behind the other, are opened and used on one stack. What is behind them has a task of its own, so that a
/// chain may be of any length. Whatever they speak, this many need less than 512 KiB even without optimizations, and a worker
/// has 2 MiB.
const LAYERS: usize = 4;

/// What a way leads to: the server of a proxy, and what that one is opened for in turn.
struct Above {
    /// Tells proxies apart. They all last as long as the profile, and so as long as the way.
    proxy: usize,
    above: Option<Arc<Above>>,
    /// How many there are, with this one.
    count: usize,
}

impl Drop for Above {
    /// A chain may be long, and a stack is not.
    fn drop(&mut self) {
        let mut next = self.above.take();
        while let Some(one) = next {
            next = Arc::into_inner(one).and_then(|mut one| one.above.take());
        }
    }
}

/// By when something has to be open, what is known of it before, and the way that it is a part of, if it leads to the server of a
/// proxy.
pub struct Until {
    pub end: Instant,
    /// Nothing if nobody waits for more than this.
    pub doubt: Option<Doubt>,
    above: Option<Arc<Above>>,
}

impl From<Instant> for Until {
    fn from(end: Instant) -> Self {
        Self {
            end,
            doubt: None,
            above: None,
        }
    }
}

impl Until {
    pub fn new(end: Instant, doubt: Doubt) -> Self {
        Self {
            doubt: Some(doubt),
            ..end.into()
        }
    }

    /// Whether what is opened now has to have a stack of its own.
    pub fn is_deep(&self) -> bool {
        (self.above.as_ref()).is_some_and(|above| above.count.is_multiple_of(LAYERS))
    }
}

/// Takes the host out of what a server or a target is called, as the reference does: it puts the port behind it and parts both
/// again, so that brackets go away or are refused. Nobody is asked for a name that is refused.
pub fn host_of(host: &str, port: isize) -> Result<&str, Failure> {
    if !host.contains(['[', ']']) {
        return Ok(host);
    }
    crate::net::split_host_port(&address::shown(host, port))?;
    let inside = host.strip_prefix('[').and_then(|it| it.strip_suffix(']'));
    Ok(inside.unwrap_or(host))
}

/// The way to the server of a proxy: by ourselves, or through the proxy or group that `dialer-proxy` names. There is no other.
pub struct ToServer<'a> {
    tunnel: &'a Arc<Tunnel>,
    proxy: &'a Proxy,
    end: Instant,
    doubt: Doubt,
    own: Arc<Above>,
    /// What went wrong on it. A protocol only hands on what that says.
    failed: Mutex<Option<Failure>>,
}

impl<'a> ToServer<'a> {
    /// Finds no way for a proxy whose server would be reached through the proxy itself. Groups may lead to that at any time.
    fn new(tunnel: &'a Arc<Tunnel>, proxy: &'a Proxy, until: Until) -> Result<Self, Failure> {
        let number = std::ptr::from_ref(proxy).addr();
        let mut above = until.above.as_deref();
        while let Some(way) = above {
            if way.proxy == number {
                let why = format!("dialer-proxy of {} leads back to it", proxy.name);
                return Err(Failure::lasting(why));
            }
            above = way.above.as_deref();
        }
        Ok(Self {
            tunnel,
            proxy,
            end: until.end,
            doubt: until.doubt.unwrap_or_default(),
            own: Arc::new(Above {
                proxy: number,
                count: 1 + until.above.as_ref().map_or(0, |above| above.count),
                above: until.above,
            }),
            failed: Mutex::default(),
        })
    }

    /// What goes to the server on it has to be there as soon as what it is for.
    fn until(&self) -> Until {
        Until {
            end: self.end,
            doubt: Some(self.doubt.clone()),
            above: Some(Arc::clone(&self.own)),
        }
    }

    fn setup(&self) -> Setup {
        let mut setup = setup(self.tunnel, self.proxy);
        let (host, number) = self.proxy.server();
        // An address that only counts behind one interface says which.
        if host.contains('%') {
            setup.scope = crate::socket::scope(host_of(host, number).unwrap_or(host));
        }
        setup
    }

    async fn open(&self) -> Result<BoxStream, Failure> {
        let (tunnel, (host, number)) = (self.tunnel, self.proxy.server());
        if let Some(dialer) = self.proxy.dialer() {
            return (tunnel.connect_by(dialer, host, number, self.until())).await;
        }
        let (setup, host) = (self.setup(), host_of(host, number)?);
        let all = (tunnel.names).find(tunnel, Whose::Proxy, host, setup.version, &self.doubt);
        let all = all.await.map_err(|why| why.of("dns resolve failed"))?;
        let Ok(port) = u16::try_from(number) else {
            return Err(format!("dial tcp: address {number}: invalid port").into());
        };
        let dialed = setup.dial(&all, port).await;
        Ok(Box::new(dialed.map_err(Failure::of_dialing)?))
    }

    async fn find(&self, version: Option<IpVersion>) -> Result<SocketAddr, Failure> {
        let (tunnel, setup) = (self.tunnel, self.setup());
        let (host, number) = self.proxy.server();
        let host = host_of(host, number)?;
        let version = version.unwrap_or(setup.version);
        let ip = (tunnel.names).find_one(tunnel, Whose::Proxy, host, version, &self.doubt);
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

    /// Why a protocol found no way to its target. What it cannot do yet is known when the profile is read, as far as that alone
    /// says it. What only comes out now says nothing about whether the proxy works, so that no group goes around it, either.
    fn failure(self, why: &io::Error) -> Failure {
        let own = Failure::of_kind(why.kind(), said(why));
        let below = self.failed.into_inner();
        match below.unwrap_or_else(PoisonError::into_inner) {
            Some(below) if !own.is_undone() => Failure {
                why: own.why,
                ..below
            },
            _ => own,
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

/// The proxy that a station is.
fn proxy_of(station: &Station) -> Result<&Proxy, Failure> {
    match &*station.outbound {
        Outbound::Proxy(proxy) => Ok(proxy),
        Outbound::Group(_) => Err("no way out".into()),
    }
}

/// Opens a connection through a proxy.
pub async fn connect(
    tunnel: &Arc<Tunnel>,
    station: &Arc<Station>,
    session: &Session,
    until: Until,
) -> Result<BoxStream, Failure> {
    let proxy = proxy_of(station)?;
    match exit(proxy)? {
        Exit::Server(protocol) => {
            let way = ToServer::new(tunnel, proxy, until)?;
            let opened = protocol.connect(&way, target(session)).await;
            opened.map_err(|why| way.failure(&why))
        }
        Exit::Direct => {
            Own::check(session)?;
            let doubt = until.doubt.unwrap_or_default();
            direct(tunnel, session, &setup(tunnel, proxy), &doubt).await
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
    doubt: &Doubt,
) -> Result<BoxStream, Failure> {
    let connection = &session.connection;
    let host = match (&*connection.host, connection.dst_ip) {
        ("", Some(ip)) => ip.to_string(),
        (host, _) => host.to_owned(),
    };
    let host = host_of(&host, i32::from(connection.dst_port) as isize)?;
    let all = tunnel
        .names
        .find(tunnel, Whose::Direct, host, setup.version, doubt)
        .await;
    let all = all.map_err(|why| why.of("dns resolve failed"))?;
    let dialed = setup.dial(&all, connection.dst_port).await;
    let stream = dialed.map_err(Failure::of_dialing)?;
    let local = stream.local_addr().map_err(|why| why.to_string())?;
    let other = stream.peer_addr().map_err(|why| why.to_string())?;
    Ok(Box::new(Holding(stream, Own::new(local, Some(other)))))
}

/// Opens a way out for packets. The first of them goes to `to`.
pub async fn packets(
    tunnel: &Arc<Tunnel>,
    station: &Arc<Station>,
    session: &Session,
    to: IpAddr,
    until: Until,
) -> Result<BoxPackets, Failure> {
    let proxy = proxy_of(station)?;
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

/// Ways that are opened and used by a task of their own. Whoever has one polls nothing but what lies between, so that what is
/// behind it takes nothing of their stack.
pub mod apart {
    use std::collections::VecDeque;
    use std::future::poll_fn;
    use std::io::{self, ErrorKind};
    use std::net::SocketAddr;
    use std::pin::{Pin, pin};
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
    use std::task::{Context, Poll, Waker, ready};
    use std::time::Duration;

    use bytes::{Buf, BytesMut};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
    use tokio::sync::oneshot;
    use tokio::time::timeout;

    use super::Failure;
    use crate::packets::{BoxPackets, Packets};
    use crate::stream::BoxStream;

    /// How much is read at once.
    const PART: usize = 16 << 10;
    /// How much may wait to be written.
    const ROOM: usize = 64 << 10;
    /// How many packets may wait, each way.
    const PACKETS: usize = 32;
    /// How long what was written may take to go out when nobody needs the stream any more.
    const LEAVING: Duration = Duration::from_secs(5);

    /// An error that can be told more than once.
    #[derive(Clone)]
    struct Said(ErrorKind, String);

    impl From<io::Error> for Said {
        fn from(why: io::Error) -> Self {
            Self(why.kind(), why.to_string())
        }
    }

    impl From<Said> for io::Error {
        fn from(Said(kind, why): Said) -> Self {
            Self::new(kind, why)
        }
    }

    /// Notes who waits for something.
    fn wait(place: &mut Option<Waker>, cx: &Context<'_>) {
        match place {
            Some(known) if known.will_wake(cx.waker()) => {}
            _ => *place = Some(cx.waker().clone()),
        }
    }

    fn wake(place: &mut Option<Waker>) {
        if let Some(waker) = place.take() {
            waker.wake();
        }
    }

    fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
        shared.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Opens something in a task of its own, and lets `carry` work on it there. Gives what `near` makes of what both share. The
    /// task ends when nobody waits for it any more.
    async fn open<T, S, N, C>(
        open: impl Future<Output = Result<T, Failure>> + Send + 'static,
        near: impl FnOnce(Arc<S>) -> N + Send + 'static,
        carry: impl FnOnce(T, Arc<S>) -> C + Send + 'static,
    ) -> Result<N, Failure>
    where
        T: Send + 'static,
        S: Default + Send + Sync + 'static,
        N: Send + 'static,
        C: Future<Output = ()> + Send + 'static,
    {
        let (mut sender, opened) = oneshot::channel();
        tokio::spawn(async move {
            let way = tokio::select! {
                biased;
                () = sender.closed() => return,
                way = open => way,
            };
            match way {
                Ok(way) => {
                    let shared = Arc::<S>::default();
                    if sender.send(Ok(near(Arc::clone(&shared)))).is_ok() {
                        carry(way, shared).await;
                    }
                }
                // It may have gone.
                Err(why) => drop(sender.send(Err(why))),
            }
        });
        let opened = opened.await;
        opened.unwrap_or_else(|_| Err("the core has stopped".into()))
    }

    /// Opens a stream.
    pub async fn stream(
        way: impl Future<Output = Result<BoxStream, Failure>> + Send + 'static,
    ) -> Result<BoxStream, Failure> {
        let near = open(way, Stream, carry_stream).await?;
        Ok(Box::new(near))
    }

    /// Opens a way for packets.
    pub async fn packets(
        way: impl Future<Output = Result<BoxPackets, Failure>> + Send + 'static,
    ) -> Result<BoxPackets, Failure> {
        let near = open(way, Letters, carry_packets).await?;
        Ok(Box::new(near))
    }

    /// What lies between the two ends of a stream.
    #[derive(Default)]
    struct Between {
        /// What was written and is not taken yet.
        up: BytesMut,
        /// Whether something that was written may not have gone out yet.
        is_unsent: bool,
        /// Whether someone waits for that.
        is_flush_wanted: bool,
        is_end_wanted: bool,
        /// Whether the end went out.
        is_ended: bool,
        /// Why nothing can be written any more.
        broken: Option<Said>,
        /// What was read and is not taken yet.
        down: BytesMut,
        /// What comes behind that.
        down_end: Option<Result<(), Said>>,
        is_gone: bool,
        reader: Option<Waker>,
        writer: Option<Waker>,
        carrier: Option<Waker>,
    }

    struct Stream(Arc<Mutex<Between>>);

    impl Drop for Stream {
        fn drop(&mut self) {
            let mut between = lock(&self.0);
            between.is_gone = true;
            wake(&mut between.carrier);
        }
    }

    impl AsyncRead for Stream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            room: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let mut between = lock(&self.0);
            if between.down.is_empty() {
                return match &between.down_end {
                    Some(end) => Poll::Ready(end.clone().map_err(Into::into)),
                    None => {
                        wait(&mut between.reader, cx);
                        Poll::Pending
                    }
                };
            }
            let count = between.down.len().min(room.remaining());
            room.put_slice(&between.down[..count]);
            between.down.advance(count);
            if between.down.is_empty() {
                between.down = BytesMut::new();
                wake(&mut between.carrier);
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Stream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut between = lock(&self.0);
            if let Some(why) = &between.broken {
                return Poll::Ready(Err(why.clone().into()));
            }
            if between.is_end_wanted {
                return Poll::Ready(Err(ErrorKind::BrokenPipe.into()));
            }
            let count = bytes.len().min(ROOM - between.up.len());
            if count == 0 && !bytes.is_empty() {
                wait(&mut between.writer, cx);
                return Poll::Pending;
            }
            between.up.extend_from_slice(&bytes[..count]);
            between.is_unsent = true;
            wake(&mut between.carrier);
            Poll::Ready(Ok(count))
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut between = lock(&self.0);
            if let Some(why) = &between.broken {
                return Poll::Ready(Err(why.clone().into()));
            }
            if !between.is_unsent {
                return Poll::Ready(Ok(()));
            }
            between.is_flush_wanted = true;
            wait(&mut between.writer, cx);
            wake(&mut between.carrier);
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut between = lock(&self.0);
            if let Some(why) = &between.broken {
                return Poll::Ready(Err(why.clone().into()));
            }
            if between.is_ended {
                return Poll::Ready(Ok(()));
            }
            between.is_end_wanted = true;
            wait(&mut between.writer, cx);
            wake(&mut between.carrier);
            Poll::Pending
        }
    }

    /// The end of a stream that has it.
    struct Carrier {
        stream: BoxStream,
        between: Arc<Mutex<Between>>,
        /// What is on its way out.
        out: BytesMut,
    }

    impl Carrier {
        /// Writes what there is, and then what is wanted behind it. Ready once nothing more can be written.
        fn poll_up(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            loop {
                if !self.out.has_remaining() {
                    let mut between = lock(&self.between);
                    // The room that is free now is given back.
                    self.out = std::mem::take(&mut between.up);
                    if !self.out.is_empty() {
                        wake(&mut between.writer);
                    } else if between.is_ended {
                        return Poll::Ready(Ok(()));
                    } else {
                        let is_end = between.is_end_wanted;
                        let is_wanted = between.is_flush_wanted || between.is_gone;
                        let has_any = is_end || is_wanted && between.is_unsent;
                        drop(between);
                        if !has_any {
                            return Poll::Pending;
                        }
                        let mut stream = Pin::new(&mut self.stream);
                        ready!(stream.as_mut().poll_flush(cx))?;
                        if is_end {
                            ready!(stream.poll_shutdown(cx))?;
                        }
                        let mut between = lock(&self.between);
                        // Something may have been written meanwhile.
                        if between.up.is_empty() {
                            between.is_unsent = false;
                            between.is_flush_wanted = false;
                        }
                        between.is_ended = is_end;
                        wake(&mut between.writer);
                        continue;
                    }
                }
                let count = ready!(Pin::new(&mut self.stream).poll_write(cx, &self.out))?;
                if count == 0 {
                    return Poll::Ready(Err(ErrorKind::WriteZero.into()));
                }
                self.out.advance(count);
            }
        }

        /// Reads as long as what was read is taken. Ready at the end.
        fn poll_down(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            loop {
                if !lock(&self.between).down.is_empty() {
                    return Poll::Pending;
                }
                // None is held while there is nothing to read.
                let mut part = BytesMut::with_capacity(PART);
                let count = ready!(pin!(self.stream.read_buf(&mut part)).poll(cx))?;
                if count == 0 {
                    return Poll::Ready(Ok(()));
                }
                let mut between = lock(&self.between);
                between.down = part;
                wake(&mut between.reader);
            }
        }
    }

    async fn carry_stream(stream: BoxStream, between: Arc<Mutex<Between>>) {
        let mut carrier = Carrier {
            stream,
            between,
            out: BytesMut::new(),
        };
        let (mut is_written, mut is_read) = (false, false);
        poll_fn(|cx| {
            {
                let mut between = lock(&carrier.between);
                if between.is_gone {
                    return Poll::Ready(());
                }
                wait(&mut between.carrier, cx);
            }
            if !is_written && let Poll::Ready(written) = carrier.poll_up(cx) {
                is_written = true;
                if let Err(why) = written {
                    let mut between = lock(&carrier.between);
                    between.broken = Some(why.into());
                    between.up = BytesMut::new();
                    wake(&mut between.writer);
                }
            }
            if !is_read && let Poll::Ready(read) = carrier.poll_down(cx) {
                is_read = true;
                let mut between = lock(&carrier.between);
                between.down_end = Some(read.map_err(Into::into));
                wake(&mut between.reader);
            }
            Poll::Pending
        })
        .await;
        if !is_written {
            // What was taken goes out, as it would if nothing lay between.
            let rest = poll_fn(|cx| match carrier.poll_up(cx) {
                Poll::Pending if !carrier.is_done() => Poll::Pending,
                _ => Poll::Ready(()),
            });
            let _ = timeout(LEAVING, rest).await;
        }
    }

    impl Carrier {
        /// Whether all that was written went out.
        fn is_done(&self) -> bool {
            !self.out.has_remaining() && !lock(&self.between).is_unsent
        }
    }

    type Letter = (Vec<u8>, SocketAddr);

    /// What lies between the two ends of a way for packets.
    #[derive(Default)]
    struct Mail {
        up: VecDeque<Letter>,
        down: VecDeque<Result<Letter, Said>>,
        /// Why nothing will come any more.
        end: Option<Said>,
        is_gone: bool,
        reader: Option<Waker>,
        writer: Option<Waker>,
        carrier: Option<Waker>,
    }

    struct Letters(Arc<Mutex<Mail>>);

    impl Drop for Letters {
        fn drop(&mut self) {
            let mut mail = lock(&self.0);
            mail.is_gone = true;
            wake(&mut mail.carrier);
        }
    }

    impl Packets for Letters {
        fn poll_send(
            &self,
            cx: &mut Context<'_>,
            packet: &[u8],
            to: SocketAddr,
        ) -> Poll<io::Result<()>> {
            let mut mail = lock(&self.0);
            if mail.up.len() >= PACKETS {
                wait(&mut mail.writer, cx);
                return Poll::Pending;
            }
            mail.up.push_back((packet.to_vec(), to));
            wake(&mut mail.carrier);
            Poll::Ready(Ok(()))
        }

        fn poll_receive(
            &self,
            cx: &mut Context<'_>,
            room: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<SocketAddr>> {
            let mut mail = lock(&self.0);
            let Some(next) = mail.down.pop_front() else {
                if let Some(end) = &mail.end {
                    return Poll::Ready(Err(end.clone().into()));
                }
                wait(&mut mail.reader, cx);
                return Poll::Pending;
            };
            wake(&mut mail.carrier);
            let (packet, from) = next?;
            let count = packet.len().min(room.remaining());
            room.put_slice(&packet[..count]);
            Poll::Ready(Ok(from))
        }
    }

    async fn carry_packets(way: BoxPackets, mail: Arc<Mutex<Mail>>) {
        let mut next: Option<Letter> = None;
        let mut room = vec![0; usize::from(u16::MAX)];
        poll_fn(|cx| {
            {
                let mut mail = lock(&mail);
                if mail.is_gone {
                    return Poll::Ready(());
                }
                wait(&mut mail.carrier, cx);
            }
            loop {
                if next.is_none() {
                    let mut mail = lock(&mail);
                    next = mail.up.pop_front();
                    wake(&mut mail.writer);
                }
                let Some((packet, to)) = &next else { break };
                match way.poll_send(cx, packet, *to) {
                    Poll::Pending => break,
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(why)) => {
                        // Errors about packets sent before come with those that are received.
                        let mut mail = lock(&mail);
                        if why.kind() != ErrorKind::UnexpectedEof && mail.down.len() < PACKETS {
                            mail.down.push_back(Err(why.into()));
                            wake(&mut mail.reader);
                        }
                    }
                }
                next = None;
            }
            loop {
                {
                    let mail = lock(&mail);
                    if mail.end.is_some() || mail.down.len() >= PACKETS {
                        return Poll::Pending;
                    }
                }
                let mut packet = ReadBuf::new(&mut room);
                let received = ready!(way.poll_receive(cx, &mut packet));
                let mut mail = lock(&mail);
                match received {
                    Ok(from) => mail.down.push_back(Ok((packet.filled().to_vec(), from))),
                    Err(why) if why.kind() == ErrorKind::UnexpectedEof => {
                        mail.end = Some(why.into());
                    }
                    Err(why) => mail.down.push_back(Err(why.into())),
                }
                wake(&mut mail.reader);
            }
        })
        .await;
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

    use super::{
        Above, Doubt, Failure, LAYERS, ToServer, Until, apart, connect, host_of, lacked, takes_udp,
        unspoken,
    };
    use crate::config::raw::Profile;
    use crate::config::{Config, IpVersion, Outbound, Proxy, Surroundings};
    use crate::proxies::Way;
    use crate::tunnel::{Hub, Session, Tunnel};

    fn at_work(text: &str) -> Arc<Tunnel> {
        let surroundings = Surroundings {
            home: "/made/up".into(),
            safe_paths: vec!["/also/made/up".into()],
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

    fn soon() -> Until {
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
        let way = ToServer::new(&tunnel, proxy(&tunnel, "a"), Until::from(Instant::now()));
        let way = way.unwrap();
        assert_eq!(way.file("own.pem").unwrap(), Path::new("/made/up/own.pem"));
        assert!(way.file("../own.pem").is_err());
        for allowed in ["/also/made/up/own.pem", "/also/made/up/further/own.pem"] {
            assert_eq!(way.file(allowed).unwrap(), Path::new(allowed));
        }
        assert!(way.file("/also/made/own.pem").is_err());
    }

    /// The words are those of the reference, which puts the port behind it and parts both again.
    #[test]
    fn what_is_no_host_is_refused_before_anyone_is_asked() {
        for (text, host) in [
            ("server.example", Ok("server.example")),
            ("192.0.2.1", Ok("192.0.2.1")),
            ("2001:db8::1", Ok("2001:db8::1")),
            ("fe80::1%en0", Ok("fe80::1%en0")),
            ("[server.example]", Ok("server.example")),
            ("[192.0.2.1]", Ok("192.0.2.1")),
            ("[]", Ok("")),
            (
                "[2001:db8::1]",
                Err("address [[2001:db8::1]]:80: missing port in address"),
            ),
            (
                "[server.example",
                Err("address [server.example:80: missing ']' in address"),
            ),
            (
                "server.example]",
                Err("address server.example]:80: unexpected ']' in address"),
            ),
            (
                "server[.example",
                Err("address server[.example:80: unexpected '[' in address"),
            ),
            (
                "[server.example]:1",
                Err("address [[server.example]:1]:80: too many colons in address"),
            ),
            (
                "[192.0.2.1]a",
                Err("address [192.0.2.1]a:80: missing port in address"),
            ),
        ] {
            let found = host_of(text, 80).map_err(|why| why.why);
            assert_eq!(found, host.map_err(str::to_owned), "{text}");
        }
    }

    #[tokio::test]
    async fn nobody_is_asked_for_the_address_of_what_is_no_host() {
        let names = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tunnel = at_work(&format!(
            "dns: {{enable: true, nameserver: ['{}'], default-nameserver: ['192.0.2.1']}}
proxies:
- {{name: a, server: '[2001:db8::1]', port: 1, {VLESS}}}
- {{name: b, server: '[2001:db8::1]', port: 1, {VLESS}, dialer-proxy: DIRECT}}",
            names.local_addr().unwrap()
        ));
        let why = "address [[2001:db8::1]]:1: missing port in address";
        for name in ["a", "b"] {
            let way = ToServer::new(&tunnel, proxy(&tunnel, name), soon()).unwrap();
            let refused = way.stream().await.err().unwrap();
            assert_eq!(refused.to_string(), why, "{name}");
            let refused = way.address(None).await.unwrap_err();
            assert_eq!(refused.to_string(), why, "{name}");
        }
        // The same goes for a target.
        let direct = tunnel.stations.get("DIRECT").unwrap();
        let session = Session::inner("[2001:db8::1]", 1);
        let refused = connect(&tunnel, direct, &session, soon()).await;
        assert_eq!(refused.err().unwrap().why, why);
        let mut room = [0; 512];
        let asked = tokio::time::timeout(Duration::from_millis(50), names.recv_from(&mut room));
        assert!(asked.await.is_err());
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
            let station = tunnel.stations.get(name).unwrap();
            let opened = connect(&tunnel, station, &session, soon()).await;
            let Err(why) = opened else {
                panic!("{name} works")
            };
            assert_eq!(why.lacks().map(|one| one.name()), lacks);
            assert_eq!((&*why.why, why.is_final), (said, is_final));
        }
    }

    /// What a failure is comes from where it arose, whatever a protocol makes of its words.
    #[tokio::test]
    async fn a_failure_is_what_it_was_where_it_arose() {
        use crate::failure::Cause;
        use std::io::{Error, ErrorKind};

        let any = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = any.local_addr().unwrap().port();
        drop(any);
        let tunnel = at_work(&format!(
            "dns: {{enable: true, nameserver: ['quic://192.0.2.1'], default-nameserver: [192.0.2.1]}}
proxies:
- {{name: a, server: 127.0.0.1, port: {port}, {VLESS}}}
- {{name: b, server: 127.0.0.1, port: 1, {VLESS}, dialer-proxy: a}}
- {{name: c, server: server.example, port: 1, {VLESS}}}
- {{name: d, server: 127.0.0.1, port: 1, {VLESS}, dialer-proxy: c}}"
        ));
        // Who is asked says at once that nobody is there, and the one behind it as well.
        for name in ["a", "b", "DIRECT"] {
            let station = tunnel.stations.get(name).unwrap();
            let session = Session::inner("127.0.0.1", port);
            let opened = tunnel.connect_until(station, &session, soon()).await;
            let why = opened.err().unwrap();
            assert!(matches!(why.cause, Cause::Refused), "{name}: {why:?}");
        }
        let doubt = Doubt::default();
        let opened = tunnel.open_for_dns("127.0.0.1", port, "", None, &doubt);
        let why = opened.await.err().unwrap();
        assert!(matches!(why.cause, Cause::Refused), "{why:?}");
        // Whoever has no address for its server lacks something, and nobody else does.
        let session = Session::inner("127.0.0.1", port);
        for name in ["c", "d"] {
            let station = tunnel.stations.get(name).unwrap();
            let opened = tunnel.connect_until(station, &session, soon()).await;
            let why = opened.err().unwrap();
            assert_eq!(
                why.lacks().map(|one| one.name()),
                Some("c"),
                "{name}: {why:?}"
            );
        }
        // Another way that failed before does not hide that a protocol cannot do something.
        for (kind, is_undone) in [
            (ErrorKind::Unsupported, true),
            (ErrorKind::InvalidData, false),
        ] {
            let way = ToServer::new(&tunnel, proxy(&tunnel, "a"), soon()).unwrap();
            assert!(way.keep(Err::<(), _>("down".into())).is_err());
            let why = way.failure(&Error::new(kind, "why"));
            assert_eq!((&*why.why, why.is_undone()), ("why", is_undone));
        }
        let way = ToServer::new(&tunnel, proxy(&tunnel, "a"), soon()).unwrap();
        assert!(way.keep(Err::<(), _>(Failure::undone("quic"))).is_err());
        assert!(way.failure(&Error::other("why")).is_undone());
        // A profile says already that this one is not spoken. Nobody gets here then, and it would be known here, too.
        let other = at_work(
            "proxies: [{name: a, server: a, port: 1, type: ssh, username: a}, {name: b, server: a, port: 1, type: trojan, password: a, smux: {enabled: true}}]",
        );
        for name in ["a", "b"] {
            let station = other.stations.get(name).unwrap();
            let opened = connect(&other, station, &session, soon()).await;
            assert!(opened.err().unwrap().is_undone(), "{name}");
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
            let what = unspoken(one, &tunnel.config().outbounds).map(|why| lacked(one, &why));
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
            // These would only come out once the stream to the server is open.
            (
                format!("{VLESS}, network: grpc, grpc-opts: {{max-streams: 4}}"),
                lacks("gRPC: max-streams of proxies of type Vless"),
                false,
            ),
            (
                format!(
                    "{VLESS}, network: ws, ws-opts: {{headers: {{Host: b\u{fc}cher.example}}}}"
                ),
                lacks("a host with letters beyond ASCII of proxies of type Vless"),
                false,
            ),
            (
                "type: trojan, password: a, sni: b\u{fc}cher.example, network: ws".to_owned(),
                lacks("a host with letters beyond ASCII of proxies of type Trojan"),
                false,
            ),
            (
                "type: trojan, password: a, sni: -a.example".to_owned(),
                lacks("tls: -a.example is not the name of a server of proxies of type Trojan"),
                false,
            ),
            // The reference cannot do this either, so that it is one that does not work.
            (
                "type: trojan, password: a, fingerprint: a".to_owned(),
                None,
                false,
            ),
            (
                "type: trojan, password: a, certificate: a, private-key: b".to_owned(),
                None,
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

    /// A way for packets that is a part of a long chain has a task of its own, as streams do.
    #[tokio::test]
    async fn packets_go_over_any_number_of_layers() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = server.local_addr().unwrap();
        let tunnel = at_work("{}");
        for count in [1, LAYERS, LAYERS + 1, 2 * LAYERS] {
            let until = Until {
                end: soon().end,
                doubt: None,
                above: Some(Arc::new(Above {
                    proxy: 0,
                    above: None,
                    count,
                })),
            };
            assert_eq!(until.is_deep(), count % LAYERS == 0);
            let packets = tunnel.packets_by("DIRECT", at, until).await.unwrap();
            let mut room = [0; 8];
            for _ in 0..100 {
                packets.send(b"ping", at).await.unwrap();
                let (heard, from) = server.recv_from(&mut room).await.unwrap();
                assert_eq!(&room[..heard], b"ping");
                server.send_to(b"pong!", from).await.unwrap();
                assert_eq!(packets.receive(&mut room).await.unwrap(), (5, at));
            }
            assert_eq!(tunnel.connections.all().len(), 1);
            drop(packets);
            // What has a task of its own ends there, a moment later.
            let is_apart = !tunnel.connections.all().is_empty();
            assert_eq!(is_apart, count % LAYERS == 0, "{count}");
            let gone = async {
                while !tunnel.connections.all().is_empty() {
                    tokio::task::yield_now().await;
                }
            };
            tokio::time::timeout(Duration::from_secs(5), gone)
                .await
                .expect("it stays");
        }
        // A failure comes back as it is.
        let until = Until {
            end: soon().end,
            doubt: None,
            above: Some(Arc::new(Above {
                proxy: 0,
                above: None,
                count: LAYERS,
            })),
        };
        let opened = tunnel.connect_by("DIRECT", "[a", 1, until).await;
        assert!(opened.is_err());
    }

    /// The same as if nothing lay between: bytes, the end of each way, errors, and that what does not go out holds who writes.
    #[tokio::test]
    async fn a_stream_with_a_task_of_its_own_is_the_same_stream() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

        async fn open() -> (crate::stream::BoxStream, tokio::io::DuplexStream) {
            let (near, far) = duplex(1000);
            let way = async move { Ok(Box::new(near) as crate::stream::BoxStream) };
            (apart::stream(way).await.ok().unwrap(), far)
        }
        let long: Vec<_> = (0..1_000_000_u32).map(|at| (at % 251) as u8).collect();

        let (mut near, mut far) = open().await;
        let mut heard = vec![0; long.len()];
        let (said, read) = tokio::join!(near.write_all(&long), far.read_exact(&mut heard));
        assert!(said.is_ok() && read.is_ok() && heard == long);
        let (said, read) = tokio::join!(far.write_all(&long), near.read_exact(&mut heard));
        assert!(said.is_ok() && read.is_ok() && heard == long);
        // One way ends, and the other goes on.
        near.write_all(b"last").await.unwrap();
        near.shutdown().await.unwrap();
        let mut rest = Vec::new();
        far.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"last");
        far.write_all(b"more").await.unwrap();
        drop(far);
        rest.clear();
        near.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"more");

        // Who waits for all to go out does not wait for less.
        let (mut near, mut far) = open().await;
        near.write_all(&long[..5000]).await.unwrap();
        let soon = Duration::from_millis(50);
        assert!(tokio::time::timeout(soon, near.flush()).await.is_err());
        far.read_exact(&mut heard[..5000]).await.unwrap();
        near.flush().await.unwrap();
        // Nobody holds more than it has to.
        let all = tokio::time::timeout(soon, near.write_all(&long)).await;
        assert!(all.is_err());

        // What was written goes out, also if nobody waits for that.
        let (mut near, mut far) = open().await;
        near.write_all(&long[..5000]).await.unwrap();
        drop(near);
        rest.clear();
        far.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, &long[..5000]);

        // An error is no end.
        struct Broken;
        impl tokio::io::AsyncRead for Broken {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                _: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()))
            }
        }
        impl tokio::io::AsyncWrite for Broken {
            fn poll_write(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                _: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                std::task::Poll::Ready(Err(std::io::Error::other("nowhere")))
            }
            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
        }
        let way = async { Ok(Box::new(Broken) as crate::stream::BoxStream) };
        let mut near = apart::stream(way).await.ok().unwrap();
        for _ in 0..2 {
            let why = near.read_u8().await.unwrap_err();
            assert_eq!(why.kind(), std::io::ErrorKind::ConnectionReset);
        }
        let _ = near.write_all(b"a").await;
        for _ in 0..2 {
            assert_eq!(near.flush().await.unwrap_err().to_string(), "nowhere");
        }
        assert!(near.shutdown().await.is_err());
        assert!(near.write_all(b"a").await.is_err());
    }

    /// A way for packets that does what the test says.
    struct Led {
        /// Whether there is room for packets, and who waits for that.
        has_room: std::sync::Mutex<(bool, Option<std::task::Waker>)>,
        sent: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
        /// What comes, and at last the end.
        comes: std::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<std::io::Result<Vec<u8>>>>,
    }

    impl Led {
        fn make_room(&self) {
            let mut has_room = self.has_room.lock().unwrap();
            has_room.0 = true;
            if let Some(waker) = has_room.1.take() {
                waker.wake();
            }
        }
    }

    const FROM: SocketAddr = SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
        1,
    );

    impl crate::packets::Packets for Arc<Led> {
        fn poll_send(
            &self,
            cx: &mut std::task::Context<'_>,
            packet: &[u8],
            _: SocketAddr,
        ) -> std::task::Poll<std::io::Result<()>> {
            let mut has_room = self.has_room.lock().unwrap();
            if !has_room.0 {
                has_room.1 = Some(cx.waker().clone());
                return std::task::Poll::Pending;
            }
            if packet == b"bad" {
                let why = std::io::ErrorKind::PermissionDenied.into();
                return std::task::Poll::Ready(Err(why));
            }
            self.sent.send(packet.to_vec()).unwrap();
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_receive(
            &self,
            cx: &mut std::task::Context<'_>,
            room: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<SocketAddr>> {
            let come = std::task::ready!(self.comes.lock().unwrap().poll_recv(cx));
            let packet = come.unwrap_or(Err(std::io::ErrorKind::UnexpectedEof.into()))?;
            room.put_slice(&packet);
            std::task::Poll::Ready(Ok(FROM))
        }
    }

    /// The same as if nothing lay between, also for someone who is only looked at when it is woken: packets, errors, the end, and
    /// that what does not go out holds who sends.
    #[tokio::test]
    async fn packets_with_a_task_of_their_own_are_the_same_packets() {
        use std::io::ErrorKind;
        use tokio::sync::mpsc::unbounded_channel;

        async fn ends<T>(what: &str, waits: tokio::task::JoinHandle<T>) -> T {
            let end = tokio::time::timeout(Duration::from_secs(5), waits).await;
            end.unwrap_or_else(|_| panic!("{what}: nobody is woken"))
                .unwrap()
        }
        async fn all_go_on() {
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
        }
        let (sent, mut arrives) = unbounded_channel();
        let (come, comes) = unbounded_channel();
        let led = Arc::new(Led {
            has_room: std::sync::Mutex::new((true, None)),
            sent,
            comes: std::sync::Mutex::new(comes),
        });
        let way = Box::new(Arc::clone(&led)) as crate::packets::BoxPackets;
        let near = apart::packets(async move { Ok(way) }).await.ok().unwrap();
        let near: Arc<dyn crate::packets::Packets> = near.into();
        let receive = |near: &Arc<dyn crate::packets::Packets>| {
            let near = Arc::clone(near);
            tokio::spawn(async move {
                let mut room = [0; 8];
                let (count, from) = near.receive(&mut room).await.map_err(|why| why.kind())?;
                assert_eq!(from, FROM);
                Ok(room[..count].to_vec())
            })
        };
        // A packet comes, and an error that is no end.
        for what in [
            Ok(b"one".to_vec()),
            Err(ErrorKind::ConnectionRefused),
            Ok(Vec::new()),
        ] {
            let waits = receive(&near);
            all_go_on().await;
            assert!(!waits.is_finished());
            come.send(what.clone().map_err(Into::into)).unwrap();
            assert_eq!(ends("a packet", waits).await, what);
        }
        // What went wrong with a packet is told to who waits for one. The next one goes out.
        let waits = receive(&near);
        all_go_on().await;
        near.send(b"bad", FROM).await.unwrap();
        let told = ends("an error of sending", waits).await;
        assert_eq!(told, Err(ErrorKind::PermissionDenied));
        near.send(b"good", FROM).await.unwrap();
        assert_eq!(arrives.recv().await.unwrap(), b"good");
        // Who sends more than there is room for waits, and goes on when there is some.
        led.has_room.lock().unwrap().0 = false;
        let sender = Arc::clone(&near);
        let sends = tokio::spawn(async move {
            for number in 0..100_u8 {
                sender.send(&[number], FROM).await.unwrap();
            }
        });
        all_go_on().await;
        assert!(!sends.is_finished(), "there is room for all");
        assert!(arrives.try_recv().is_err());
        led.make_room();
        ends("who sends", sends).await;
        for number in 0..100_u8 {
            assert_eq!(arrives.recv().await.unwrap(), [number]);
        }
        // The end is told to who waits, and to who asks again.
        let waits = receive(&near);
        all_go_on().await;
        drop(come);
        assert_eq!(ends("the end", waits).await, Err(ErrorKind::UnexpectedEof));
        assert_eq!(
            ends("the end", receive(&near)).await,
            Err(ErrorKind::UnexpectedEof)
        );
    }

    /// Nobody waits for it any more, so that nothing goes on.
    #[tokio::test]
    async fn what_is_opened_in_a_task_of_its_own_ends_with_who_asked() {
        let (held, gone) = tokio::sync::oneshot::channel::<()>();
        let way = async move {
            let _held = held;
            std::future::pending().await
        };
        let opening = tokio::time::timeout(Duration::from_millis(10), apart::stream(way));
        assert!(opening.await.is_err());
        let gone = tokio::time::timeout(Duration::from_secs(5), gone).await;
        assert!(gone.expect("it goes on").is_err());
    }

    /// The reference can show a server a key on P-521, and this core cannot. One that is none is of no use to either.
    #[test]
    fn a_key_of_our_own_that_is_of_no_use_here_is_known_early() {
        // The numbers of elliptic keys and of the curve, and a made-up secret of 66 bytes.
        let start = [
            0x30, 0x60, 2, 1, 0, 0x30, 0x10, 6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1, 6, 5, 0x2b,
            0x81, 4, 0, 0x23, 4, 0x49, 0x30, 0x47, 2, 1, 1, 4, 0x42,
        ];
        let secret = [&start[..], &[1; 66]].concat();
        let kind = "PRIVATE ".to_owned() + "KEY";
        let pem = |label: &str, bytes: &[u8]| {
            let text = crate::base64::encode(bytes);
            format!("-----BEGIN {label}-----\\n{text}\\n-----END {label}-----\\n")
        };
        // All that is looked at of a certificate here is its key, and that nothing is missing.
        let certificate = |key: &[u8]| {
            let long = |tag: u8, held: &[u8]| {
                let [high, low] = (held.len() as u16).to_be_bytes();
                [&[tag, 0x82, high, low], held].concat()
            };
            let signed = [0x30, 10, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2];
            let fields = [&[2, 1, 1][..], &signed, &[0x30, 0, 0x30, 0, 0x30, 0], key].concat();
            let whole = [&long(0x30, &fields)[..], &signed, &[3, 2, 0, 1]].concat();
            pem("CERTIFICATE", &long(0x30, &whole))
        };
        let of_secret = [&[0x30, 24][..], &start[5..23], &[3, 4, 0, 4, 1, 1]].concat();
        let usual = rcgen::KeyPair::generate().unwrap();
        let of_usual = rcgen::PublicKeyData::subject_public_key_info(&usual);
        for (certificate, key, is_lacked) in [
            (certificate(&of_secret), pem(&kind, &secret), true),
            (
                certificate(&of_usual),
                pem(&kind, &usual.serialize_der()),
                false,
            ),
            // The reference sees as well that these are no pair.
            (certificate(&of_usual), pem(&kind, &secret), false),
            (certificate(&of_usual), pem(&kind, b"none"), false),
        ] {
            let tunnel = at_work(&format!(
                "proxies: [{{name: a, type: trojan, server: a, port: 1, password: a, certificate: \"{certificate}\", private-key: \"{key}\"}}]"
            ));
            let why = unspoken(proxy(&tunnel, "a"), &tunnel.config().outbounds);
            assert_eq!(why.is_some(), is_lacked, "{why:?}");
        }
    }
}
