//! Sockets that go out, set up as the profile says.

use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV6, ToSocketAddrs};
use std::ops::Deref;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::time::{Instant, timeout_at};

use crate::config::IpVersion;
use crate::config::proxy_options::Common;
use crate::config::raw::Profile;
use crate::net::{Line, Outside, Side, Way, is_near, is_public};
use crate::outbound::Failure;

/// Whether this is one of Apple's systems.
const IS_APPLE: bool = cfg!(target_vendor = "apple");

/// How long the kind of address that is not preferred waits for the other.
const HEAD_START: Duration = Duration::from_millis(300);

/// How a socket is set up.
#[derive(Clone, Debug, Default)]
pub struct Setup {
    /// The interface it uses. Empty for the one that the system picks.
    pub interface: String,
    /// The mark that routes may look at. 0 for none.
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "only Linux has marks")
    )]
    pub mark: u32,
    /// How long nothing is sent before the other end is asked whether it is there, and how often then.
    keep_alive: Option<(Duration, Duration)>,
    /// The number of the interface behind which an address is that only counts there. 0 for none.
    pub scope: u32,
    /// Which addresses are used.
    pub version: IpVersion,
    /// Whether all addresses are tried at once.
    is_hasty: bool,
    /// The network that the sockets go out to, if the app tells of it.
    outside: Option<Arc<Outside>>,
}

/// How long nothing is sent before the other end of a connection is asked whether it is there, and how often then. Each time
/// wakes the radio of a phone, and a computer that sleeps, so that Apple's systems ask less often unless the profile says
/// otherwise.
fn keep_alive(profile: &Profile, is_apple: bool) -> Option<(Duration, Duration)> {
    let (idle, interval) = if is_apple { (600, 75) } else { (15, 15) };
    let seconds = |count: isize, usual| match u64::try_from(count) {
        Ok(count @ 1..) => Duration::from_secs(count),
        _ => Duration::from_secs(usual),
    };
    (!profile.disable_keep_alive).then(|| {
        (
            seconds(profile.keep_alive_idle, idle),
            seconds(profile.keep_alive_interval, interval),
        )
    })
}

/// Why nothing may go to an address as long as the network is this one, so that trying again is of no use.
#[derive(Debug)]
struct Refused(&'static str);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Refused {}

const INTO_TUNNEL: Refused = Refused("the way leads back into the own tunnel");
const NO_V6: Refused = Refused("there is no IPv6 in this network");

impl From<Refused> for io::Error {
    fn from(why: Refused) -> Self {
        Self::new(io::ErrorKind::NetworkUnreachable, why)
    }
}

fn is_final(why: &io::Error) -> bool {
    why.get_ref().is_some_and(|why| why.is::<Refused>())
}

/// What a socket failed with, and whether trying again is of use.
#[allow(
    dead_code,
    reason = "`outbound` and `tunnel` put it in place of the words alone"
)]
pub fn failure(why: &io::Error) -> Failure {
    Failure {
        why: why.to_string(),
        is_final: is_final(why),
        lacks: None,
    }
}

/// What the system is asked about the network.
pub trait System: std::fmt::Debug + Send + Sync {
    /// Finds the address of this machine that a connection to `to` would start at. Sends nothing.
    fn route(&self, setup: &Setup, to: SocketAddr) -> io::Result<IpAddr>;

    /// Finds the address for a server of IPv4 in a network with IPv6 only. May wait.
    fn translate(&self, ip: Ipv4Addr) -> io::Result<IpAddr>;
}

/// The system that the core runs on.
#[derive(Debug)]
pub struct Real;

impl System for Real {
    /// A socket for packets that is connected has an address and has sent nothing: `connect` only notes the target and picks
    /// the route, as POSIX and the manual of Apple's `connect(2)` have it.
    fn route(&self, setup: &Setup, to: SocketAddr) -> io::Result<IpAddr> {
        let socket = setup.socket(to.ip(), Type::DGRAM)?;
        socket.connect(&to.into())?;
        let from = socket.local_addr()?.as_socket();
        from.map(|from| from.ip().to_canonical())
            .ok_or_else(|| io::ErrorKind::AddrNotAvailable.into())
    }

    #[cfg(target_vendor = "apple")]
    fn translate(&self, ip: Ipv4Addr) -> io::Result<IpAddr> {
        apple::translate(ip)
    }

    #[cfg(not(target_vendor = "apple"))]
    fn translate(&self, ip: Ipv4Addr) -> io::Result<IpAddr> {
        Ok(ip.into())
    }
}

impl Setup {
    /// Reads what a profile says about all sockets, and what a proxy says about its own.
    pub fn new(profile: &Profile, own: Option<&Common>) -> Self {
        let mark = |mark: isize| u32::try_from(mark).unwrap_or(0);
        let (interface, own_mark) =
            own.map_or(("", 0), |own| (&own.interface_name, mark(own.routing_mark)));
        Self {
            interface: match interface {
                "" => profile.interface_name.clone(),
                own => own.to_owned(),
            },
            mark: match own_mark {
                0 => mark(profile.routing_mark),
                own => own,
            },
            keep_alive: keep_alive(profile, IS_APPLE),
            scope: 0,
            version: own.map_or(IpVersion::Dual, |own| own.ip_version),
            is_hasty: profile.tcp_concurrent,
            outside: None,
        }
    }

    /// The same for sockets that go out to a network that the app tells of. In an extension only the interface of a proxy
    /// counts: the one at the top of a profile is that of some computer, and a phone changes between several.
    #[allow(
        dead_code,
        reason = "`outbound` and `tunnel` call it in place of `new`"
    )]
    pub fn inside(profile: &Profile, own: Option<&Common>, outside: &Arc<Outside>) -> Self {
        let mut setup = Self::new(profile, own);
        if outside.is_extension {
            setup.interface = own.map_or_else(String::new, |own| own.interface_name.clone());
        }
        setup.outside = Some(Arc::clone(outside));
        setup
    }

    /// Where a connection goes.
    pub fn place(&self, ip: IpAddr, port: u16) -> SocketAddr {
        match ip {
            IpAddr::V4(_) => SocketAddr::new(ip, port),
            IpAddr::V6(ip) => SocketAddrV6::new(ip, port, 0, self.scope_of(ip)).into(),
        }
    }

    /// The number of the interface behind which an address is.
    #[cfg(target_vendor = "apple")]
    fn scope_of(&self, ip: std::net::Ipv6Addr) -> u32 {
        let is_named = !self.interface.is_empty() && ip.is_unicast_link_local();
        if self.scope == 0 && is_named {
            // A connection to it is not bound, so that the address has to say where it is.
            return index_of(&self.interface).map_or(0, std::num::NonZeroU32::get);
        }
        self.scope
    }

    #[cfg(not(target_vendor = "apple"))]
    fn scope_of(&self, _: std::net::Ipv6Addr) -> u32 {
        self.scope
    }

    /// Whether a socket is bound to the interface that the profile names. Nothing else is ever bound. Apple's systems keep
    /// those of an extension out of its own tunnel, and to bind them would lead around other tunnels beside this one.
    fn is_bound(&self, to: IpAddr, kind: Type, is_apple: bool) -> bool {
        if self.interface.is_empty() || to.is_loopback() {
            return false;
        }
        if !is_apple {
            return true;
        }
        // Apple's systems refuse what only counts behind one interface on another. A socket for packets may have a target far
        // away next, which must not go around the interface, unless it is for one address that names its own.
        let is_for_one = kind == Type::STREAM || self.scope != 0;
        !(to.to_canonical().is_loopback() || is_for_one && is_near(to))
    }

    /// Whether what the app says about the network in use counts for these sockets, and not that of another interface.
    fn uses(&self, way: &Way) -> bool {
        self.interface.is_empty() || self.interface == way.interface
    }

    /// Fails for an address of IPv6 if the system says that there is none, so that whoever asked takes IPv4 at once.
    /// Addresses of private networks are left to the system, as another tunnel may lead there.
    pub fn refuse(&self, to: IpAddr) -> io::Result<()> {
        let way = self.outside.as_ref().and_then(|outside| outside.way());
        self.refuse_by(way.as_ref(), to)
    }

    fn refuse_by(&self, way: Option<&Way>, to: IpAddr) -> io::Result<()> {
        let is_v6 = to.to_canonical().is_ipv6() && is_public(to);
        if is_v6 && way.is_some_and(|way| !way.has_v6 && self.uses(way)) {
            return Err(NO_V6.into());
        }
        Ok(())
    }

    /// Finds the address by which a server is reached. In a network with IPv6 only, the system makes one for a server of
    /// IPv4, as it alone knows by which prefix. [`dial`](Self::dial) does this by itself; whoever opens a socket for packets
    /// calls it before.
    #[allow(dead_code, reason = "`outbound` and `tunnel` call it before `packets`")]
    pub async fn reach(&self, to: IpAddr) -> io::Result<IpAddr> {
        let way = self.outside.as_ref().and_then(|outside| outside.way());
        self.reach_by(way.as_ref(), to).await
    }

    async fn reach_by(&self, way: Option<&Way>, to: IpAddr) -> io::Result<IpAddr> {
        let has_v6_only = way.is_some_and(|way| way.has_v6 && !way.has_v4 && self.uses(way));
        let (IpAddr::V4(ip), Some(outside), true) = (
            to.to_canonical(),
            &self.outside,
            has_v6_only && is_public(to),
        ) else {
            return Ok(to);
        };
        let system = Arc::clone(&outside.system);
        // It asks another program of the system, which may take a while.
        let made = tokio::task::spawn_blocking(move || system.translate(ip)).await;
        made.unwrap_or_else(|why| Err(io::Error::other(why)))
    }

    /// Fails if the way to a target starts at the own tunnel. With no other way out, the system may lead there, and what goes
    /// there comes back to this core for ever.
    fn guard(&self, to: SocketAddr, kind: Type, is_apple: bool) -> io::Result<()> {
        let Some(outside) = self.outside.as_ref().filter(|outside| outside.has_tunnel()) else {
            return Ok(());
        };
        if to.ip().to_canonical().is_loopback() {
            return Ok(());
        }
        let from = if kind == Type::DGRAM || self.is_bound(to.ip(), kind, is_apple) {
            outside.system.route(self, to)
        } else {
            // The route is asked for with a socket for packets, which would be bound where the connection is not.
            let unbound = Self {
                interface: String::new(),
                ..self.clone()
            };
            outside.system.route(&unbound, to)
        };
        if outside.is_own(from?) {
            return Err(INTO_TUNNEL.into());
        }
        Ok(())
    }

    /// Has to be asked before each packet on a socket of [`packets`](Self::packets), as the network may have changed since
    /// that was opened. Costs next to nothing while an interface is in use that leads to this kind of address: only without one
    /// the system may lead into the own tunnel.
    #[allow(dead_code, reason = "`outbound` asks it before it sends a packet")]
    pub fn check(&self, to: SocketAddr) -> io::Result<()> {
        match &self.outside {
            Some(outside) if !outside.leads_to(to.ip()) => {
                self.refuse(to.ip())?;
                self.guard(to, Type::DGRAM, IS_APPLE)
            }
            _ => Ok(()),
        }
    }

    /// Makes a socket for a kind of address.
    fn socket(&self, to: IpAddr, kind: Type) -> io::Result<Socket> {
        let domain = if to.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let protocol = if kind == Type::STREAM {
            Protocol::TCP
        } else {
            Protocol::UDP
        };
        let socket = Socket::new(domain, kind, Some(protocol))?;
        socket.set_nonblocking(true)?;
        if self.is_bound(to, kind, IS_APPLE) {
            bind(&socket, &self.interface, to.is_ipv4())?;
        }
        #[cfg(target_os = "linux")]
        if self.mark != 0 {
            socket.set_mark(self.mark)?;
        }
        Ok(socket)
    }

    /// Connects to one address.
    async fn connect(&self, to: SocketAddr) -> io::Result<Outgoing> {
        // This machine stays, whatever becomes of the network.
        let is_here = to.ip().to_canonical().is_loopback();
        let (stream, line) = match &self.outside {
            Some(outside) if !is_here => {
                let (stream, line) = self.connect_outside(outside, to).await?;
                (stream, Some(line))
            }
            _ => (self.connect_plainly(to).await?, None),
        };
        self.tend(&stream);
        Ok(Outgoing { stream, line })
    }

    async fn connect_plainly(&self, to: SocketAddr) -> io::Result<TcpStream> {
        let socket = self.socket(to.ip(), Type::STREAM)?;
        TcpSocket::from_std_stream(socket.into()).connect(to).await
    }

    async fn connect_outside(
        &self,
        outside: &Arc<Outside>,
        to: SocketAddr,
    ) -> io::Result<(TcpStream, Line)> {
        let (way, line) = outside.open(&self.interface);
        self.refuse_by(way.as_ref(), to.ip())?;
        let over = poll_fn(|cx| match line.wait(Side::Read, cx) {
            Ok(()) => Poll::Pending,
            Err(why) => Poll::Ready(why),
        });
        // All that may take a while ends with the network.
        let opening = async {
            let ip = self.reach_by(way.as_ref(), to.ip()).await?;
            let to = match ip == to.ip() {
                true => to,
                false => SocketAddr::new(ip, to.port()),
            };
            self.guard(to, Type::STREAM, IS_APPLE)?;
            io::Result::Ok((self.connect_plainly(to).await?, to))
        };
        let (stream, to) = tokio::select! {
            why = over => return Err(why),
            opened = opening => opened?,
        };
        let from = stream.local_addr()?.ip().to_canonical();
        // The route may have become another one right after the system was asked.
        if outside.is_own(from) {
            return Err(INTO_TUNNEL.into());
        }
        if way.is_none() && self.interface.is_empty() {
            let (setup, system) = (self.clone(), Arc::clone(&outside.system));
            line.ask_later(move || system.route(&setup, to).is_ok_and(|now| now == from));
        }
        Ok((stream, line))
    }

    /// Sets up a connection that is open. It works, if not as well, where this fails.
    pub fn tend(&self, stream: &TcpStream) {
        let _ = stream.set_nodelay(true);
        if let Some((idle, interval)) = self.keep_alive {
            let keep_alive = TcpKeepalive::new().with_time(idle).with_interval(interval);
            let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&keep_alive);
        }
    }

    /// Opens a socket for packets to one kind of address. `to` is the first target. It stays when the network changes, as the
    /// system finds the way of each packet by itself.
    pub fn packets(&self, to: IpAddr) -> io::Result<UdpSocket> {
        self.refuse(to)?;
        // Any port will do to find the route.
        self.guard(self.place(to, 9), Type::DGRAM, IS_APPLE)?;
        let socket = self.socket(to, Type::DGRAM)?;
        if IS_APPLE && to.is_ipv6() {
            // One for both kinds of address may get a port that a socket of IPv4 has, as Apple's systems look for a free one
            // among those of IPv6 only. Addresses of IPv4 have a socket of their own here.
            socket.set_only_v6(true)?;
        }
        let any: SocketAddr = match to {
            IpAddr::V4(_) => (std::net::Ipv4Addr::UNSPECIFIED, 0).into(),
            IpAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        socket.bind(&any.into())?;
        UdpSocket::from_std(socket.into())
    }

    /// Connects to one of several addresses. IPv4 and IPv6 are tried at once, and the addresses of each in their order.
    pub async fn dial(&self, all: &[IpAddr], port: u16) -> Result<Outgoing, Failure> {
        let (v4, v6): (Vec<IpAddr>, Vec<_>) = all.iter().partition(|ip| ip.is_ipv4());
        if v4.is_empty() || v6.is_empty() {
            return match (self.dial_kind(all, port).await, all) {
                (Ok(stream), _) => Ok(stream),
                (Err(_), []) => Err("no ip address".into()),
                (Err(why), _) => Err(Failure {
                    why: why.join(),
                    is_final: why.is_final,
                    lacks: None,
                }),
            };
        }
        let prefers_v4 = match self.version {
            IpVersion::V4First => Some(true),
            IpVersion::V6First => Some(false),
            _ => None,
        };
        let end = Instant::now() + HEAD_START;
        let (mut first, mut second) = (
            pin!(self.dial_kind(&v4, port)),
            pin!(self.dial_kind(&v6, port)),
        );
        let (tried, is_v4) = tokio::select! {
            tried = &mut first => (tried, true),
            tried = &mut second => (tried, false),
        };
        let other = async { if is_v4 { second.await } else { first.await } };
        match tried {
            Ok(stream) if prefers_v4.is_none_or(|prefers| prefers == is_v4) => Ok(stream),
            Ok(stream) => match timeout_at(end, other).await {
                Ok(Ok(better)) => Ok(better),
                _ => Ok(stream),
            },
            Err(why) => match other.await {
                Ok(stream) => Ok(stream),
                Err(more) => {
                    let is_final = why.is_final && more.is_final;
                    let mut errors = [why.join(), more.join()];
                    if prefers_v4.is_some_and(|prefers| prefers != is_v4) {
                        errors.reverse();
                    }
                    let [first, second] = errors;
                    Err(Failure {
                        why: format!("connect failed: {first}\nconnect failed: {second}"),
                        is_final,
                        lacks: None,
                    })
                }
            },
        }
    }

    /// Tries the addresses one after the other, or all at once if the profile says so.
    async fn dial_kind(&self, all: &[IpAddr], port: u16) -> Result<Outgoing, Errors> {
        let mut errors = Errors::default();
        if self.is_hasty && all.len() > 1 {
            let mut tries = tokio::task::JoinSet::new();
            for ip in all {
                let (setup, to) = (self.clone(), self.place(*ip, port));
                tries.spawn(async move { (to, setup.connect(to).await) });
            }
            while let Some(Ok((to, tried))) = tries.join_next().await {
                match tried {
                    Ok(stream) => return Ok(stream),
                    Err(why) => errors.add(to, &why),
                }
            }
            return Err(errors);
        }
        for ip in all {
            let to = self.place(*ip, port);
            match self.connect(to).await {
                Ok(stream) => return Ok(stream),
                Err(why) => errors.add(to, &why),
            }
        }
        Err(errors)
    }
}

/// Why none of several addresses could be reached.
#[derive(Default)]
struct Errors {
    all: Vec<String>,
    /// Whether trying again is of no use for any of them.
    is_final: bool,
}

impl Errors {
    fn add(&mut self, to: SocketAddr, why: &io::Error) {
        self.is_final = is_final(why) && (self.is_final || self.all.is_empty());
        self.all.push(format!("dial tcp {to}: {}", say(why)));
    }

    fn join(&self) -> String {
        self.all.join("\n")
    }
}

/// A connection that goes out. It fails once another interface took over from the one it goes over: the other end cannot be
/// reached by it any more, and would be waited for.
#[derive(Debug)]
pub struct Outgoing {
    stream: TcpStream,
    line: Option<Line>,
}

impl Deref for Outgoing {
    type Target = TcpStream;

    fn deref(&self) -> &TcpStream {
        &self.stream
    }
}

impl Outgoing {
    /// Does something with the stream, unless the connection is over.
    fn poll<T>(
        &mut self,
        side: Side,
        cx: &mut Context<'_>,
        act: impl FnOnce(Pin<&mut TcpStream>, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let Some(line) = &self.line else {
            return act(Pin::new(&mut self.stream), cx);
        };
        line.check()?;
        let done = act(Pin::new(&mut self.stream), cx);
        if done.is_pending() {
            line.wait(side, cx)?;
        }
        done
    }
}

impl AsyncRead for Outgoing {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll(Side::Read, cx, |stream, cx| stream.poll_read(cx, room))
    }
}

impl AsyncWrite for Outgoing {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll(Side::Write, cx, |stream, cx| stream.poll_write(cx, bytes))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        parts: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.poll(Side::Write, cx, |stream, cx| {
            stream.poll_write_vectored(cx, parts)
        })
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// The number of the interface that an address like `fe80::1%en0` names, or 0.
pub fn scope(address: &str) -> u32 {
    if !crate::net::address(address).is_ok_and(|address| address.zone.is_some()) {
        return 0;
    }
    // Nobody is asked for a number.
    let found = (address, 0).to_socket_addrs();
    match found.ok().and_then(|mut all| all.next()) {
        Some(SocketAddr::V6(address)) => address.scope_id(),
        _ => 0,
    }
}

/// Makes a socket use an interface.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn bind(socket: &Socket, interface: &str, _: bool) -> io::Result<()> {
    socket.bind_device(Some(interface.as_bytes()))
}

/// The number that Apple's systems have for an interface.
#[cfg(target_vendor = "apple")]
fn index_of(interface: &str) -> io::Result<std::num::NonZeroU32> {
    let all = if_addrs::get_if_addrs()?;
    let index = (all.iter()).find_map(|one| (one.name == interface).then_some(one.index?));
    let index = index.and_then(std::num::NonZeroU32::new);
    index.ok_or_else(|| io::Error::other("interface not found"))
}

/// What only Apple's systems do.
#[cfg(target_vendor = "apple")]
#[allow(unsafe_code, reason = "the system is asked by a function in C")]
mod apple {
    use std::ffi::{CString, c_char, c_int};
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ptr;

    /// `struct addrinfo` of `<netdb.h>`.
    #[repr(C)]
    struct AddrInfo {
        flags: c_int,
        family: c_int,
        kind: c_int,
        protocol: c_int,
        length: u32,
        name: *mut c_char,
        address: *mut u8,
        next: *mut AddrInfo,
    }

    unsafe extern "C" {
        fn getaddrinfo(
            host: *const c_char,
            service: *const c_char,
            hints: *const AddrInfo,
            all: *mut *mut AddrInfo,
        ) -> c_int;
        fn freeaddrinfo(all: *mut AddrInfo);
    }

    /// `AI_DEFAULT`, `SOCK_STREAM`, `AF_INET` and `AF_INET6` of Apple's headers.
    const DEFAULT: c_int = 0x0600;
    const STREAM: c_int = 1;
    const INET: u8 = 2;
    const INET6: u8 = 30;

    /// Lets the system make an address. Apple's "Supporting IPv6 DNS64/NAT64 Networks" promises for an address of IPv4 in
    /// digits: if the network has no IPv4, but IPv6, NAT64 and DNS64, `getaddrinfo` gives one of IPv6 that leads to the same
    /// server, and otherwise the address itself. The flags are those of the example there.
    pub fn translate(ip: Ipv4Addr) -> io::Result<IpAddr> {
        let host = CString::new(ip.to_string())?;
        let hints = AddrInfo {
            flags: DEFAULT,
            family: 0,
            kind: STREAM,
            protocol: 0,
            length: 0,
            name: ptr::null_mut(),
            address: ptr::null_mut(),
            next: ptr::null_mut(),
        };
        let mut all = ptr::null_mut();
        // SAFETY: the host ends with a zero, the hints are as the manual asks, both outlive the call, and `all` is a place for
        // the list. No service is asked for, which the manual allows if there is a host.
        let failed =
            unsafe { getaddrinfo(host.as_ptr(), ptr::null(), &raw const hints, &raw mut all) };
        if failed != 0 {
            return Err(io::Error::other(format!(
                "no address for {ip} in this network (getaddrinfo: {failed})"
            )));
        }
        let (mut found, mut next) = (None, all);
        while found.is_none() && !next.is_null() {
            // SAFETY: the call succeeded, so that each entry up to the null is valid until the list is freed below.
            let entry = unsafe { &*next };
            if !entry.address.is_null() {
                // SAFETY: `address` points to as many bytes as `length` says, which live as long as the entry.
                let bytes =
                    unsafe { std::slice::from_raw_parts(entry.address, entry.length as usize) };
                found = address(bytes);
            }
            next = entry.next;
        }
        // SAFETY: the list came from `getaddrinfo`, nothing points into it any more, and it is freed once.
        unsafe { freeaddrinfo(all) };
        found.ok_or_else(|| io::ErrorKind::AddrNotAvailable.into())
    }

    /// Reads `struct sockaddr_in` or `struct sockaddr_in6`, which begin with the length and the family.
    fn address(bytes: &[u8]) -> Option<IpAddr> {
        let part = |from: usize, to: usize| bytes.get(from..to);
        match *bytes.get(1)? {
            INET => Some(<[u8; 4]>::try_from(part(4, 8)?).ok()?.into()),
            INET6 => {
                let ip = Ipv6Addr::from(<[u8; 16]>::try_from(part(8, 24)?).ok()?);
                Some(ip.to_canonical())
            }
            _ => None,
        }
    }
}

#[cfg(target_vendor = "apple")]
fn bind(socket: &Socket, interface: &str, is_v4: bool) -> io::Result<()> {
    let index = index_of(interface)?;
    if is_v4 {
        socket.bind_device_by_index_v4(Some(index))
    } else {
        socket.bind_device_by_index_v6(Some(index))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn bind(_: &Socket, _: &str, _: bool) -> io::Result<()> {
    Err(io::Error::other(
        "binding to an interface is not supported here",
    ))
}

/// What the system says, in few words.
pub fn say(why: &io::Error) -> String {
    match why.kind() {
        _ if is_final(why) => why.to_string(),
        io::ErrorKind::ConnectionRefused => "connect: connection refused".to_owned(),
        io::ErrorKind::NetworkUnreachable => "connect: network is unreachable".to_owned(),
        io::ErrorKind::HostUnreachable => "connect: no route to host".to_owned(),
        _ => why.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::{Setup, scope};
    use crate::config::raw::Profile;

    mod outside;

    #[tokio::test]
    async fn an_interface_that_is_not_there_is_not_ignored() {
        let setup = Setup {
            interface: "nothere0".to_owned(),
            ..Setup::default()
        };
        let far = [192, 0, 2, 1].into();
        assert!(setup.packets(far).is_err());
        assert!(setup.dial(&[far], 80).await.is_err());
        // This machine is not behind any.
        assert!(setup.packets([127, 0, 0, 1].into()).is_ok());
    }

    /// Without these the core may send into its own tunnel.
    #[tokio::test]
    async fn sockets_are_as_the_profile_says() {
        let setup = |text: &str| Setup::new(&Profile::read(text.as_bytes()).unwrap(), None);
        let setup_of_all = setup(
            "{interface-name: one0, routing-mark: 7, keep-alive-idle: 30, keep-alive-interval: 8}",
        );
        assert_eq!(setup_of_all.interface, "one0");
        assert_eq!(setup_of_all.mark, 7);
        let far = [192, 0, 2, 1].into();
        #[cfg(target_os = "linux")]
        match setup("routing-mark: 7").packets(far) {
            Ok(socket) => assert_eq!(socket2::SockRef::from(&socket).mark().unwrap(), 7),
            // Not everyone may set it, but the system was asked to.
            Err(why) => assert_eq!(why.kind(), std::io::ErrorKind::PermissionDenied),
        }
        assert!(setup_of_all.packets(far).is_err());

        let server = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await;
        let server = server.unwrap();
        let (near, port) = (["127.0.0.1".parse().unwrap()], server.local_addr().unwrap());
        for (text, is_kept) in [
            ("keep-alive-idle: 30", true),
            ("disable-keep-alive: true", false),
        ] {
            let stream = setup(text).dial(&near, port.port()).await;
            let Ok(stream) = stream else {
                panic!("no connection")
            };
            let socket = socket2::SockRef::from(&*stream);
            assert_eq!(socket.keepalive().unwrap(), is_kept, "{text}");
            #[cfg(target_os = "linux")]
            if is_kept {
                let idle = socket.tcp_keepalive_time().unwrap();
                assert_eq!(idle, std::time::Duration::from_secs(30));
            }
        }
    }

    #[test]
    fn an_address_may_name_its_interface() {
        let own = if cfg!(target_vendor = "apple") {
            "lo0"
        } else {
            "lo"
        };
        let setup = Setup {
            scope: scope(&format!("fe80::1%{own}")),
            ..Setup::default()
        };
        assert_ne!(setup.scope, 0);
        let place = setup.place("fe80::1".parse().unwrap(), 53);
        assert_eq!(place.to_string(), format!("[fe80::1%{}]:53", setup.scope));
        assert_eq!(["fe80::1", "192.0.2.1", "one.example"].map(scope), [0; 3]);
    }
}
