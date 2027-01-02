//! Sockets that go out, set up as the profile says.

use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV6, ToSocketAddrs};
use std::pin::pin;
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::time::{Instant, timeout_at};

use crate::config::IpVersion;
use crate::config::proxy_options::Common;
use crate::config::raw::Profile;
use crate::outbound::Failure;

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
}

impl Setup {
    /// Reads what a profile says about all sockets, and what a proxy says about its own.
    pub fn new(profile: &Profile, own: Option<&Common>) -> Self {
        let seconds = |count: isize| match u64::try_from(count) {
            Ok(count @ 1..) => Duration::from_secs(count),
            _ => Duration::from_secs(15),
        };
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
            keep_alive: (!profile.disable_keep_alive).then(|| {
                let (idle, interval) = (profile.keep_alive_idle, profile.keep_alive_interval);
                (seconds(idle), seconds(interval))
            }),
            scope: 0,
            version: own.map_or(IpVersion::Dual, |own| own.ip_version),
            is_hasty: profile.tcp_concurrent,
        }
    }

    /// Where a connection goes.
    pub fn place(&self, ip: IpAddr, port: u16) -> SocketAddr {
        match ip {
            IpAddr::V4(_) => SocketAddr::new(ip, port),
            IpAddr::V6(ip) => SocketAddrV6::new(ip, port, 0, self.scope).into(),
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
        if !self.interface.is_empty() && !to.is_loopback() {
            bind(&socket, &self.interface, to.is_ipv4())?;
        }
        #[cfg(target_os = "linux")]
        if self.mark != 0 {
            socket.set_mark(self.mark)?;
        }
        Ok(socket)
    }

    /// Connects to one address.
    async fn connect(&self, to: SocketAddr) -> io::Result<TcpStream> {
        let socket = self.socket(to.ip(), Type::STREAM)?;
        let stream = TcpSocket::from_std_stream(socket.into())
            .connect(to)
            .await?;
        self.tend(&stream);
        Ok(stream)
    }

    /// Sets up a connection that is open. It works, if not as well, where this fails.
    pub fn tend(&self, stream: &TcpStream) {
        let _ = stream.set_nodelay(true);
        if let Some((idle, interval)) = self.keep_alive {
            let keep_alive = TcpKeepalive::new().with_time(idle).with_interval(interval);
            let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&keep_alive);
        }
    }

    /// Opens a socket for packets to one kind of address.
    pub fn packets(&self, to: IpAddr) -> io::Result<UdpSocket> {
        let socket = self.socket(to, Type::DGRAM)?;
        let any: SocketAddr = match to {
            IpAddr::V4(_) => (std::net::Ipv4Addr::UNSPECIFIED, 0).into(),
            IpAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        socket.bind(&any.into())?;
        UdpSocket::from_std(socket.into())
    }

    /// Connects to one of several addresses. IPv4 and IPv6 are tried at once, and the addresses of each in their order.
    pub async fn dial(&self, all: &[IpAddr], port: u16) -> Result<TcpStream, Failure> {
        let (v4, v6): (Vec<IpAddr>, Vec<_>) = all.iter().partition(|ip| ip.is_ipv4());
        if v4.is_empty() || v6.is_empty() {
            return match (self.dial_kind(all, port).await, all) {
                (Ok(stream), _) => Ok(stream),
                (Err(_), []) => Err("no ip address".into()),
                (Err(why), _) => Err(why.join("\n").into()),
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
                    let mut errors = [why.join("\n"), more.join("\n")];
                    if prefers_v4.is_some_and(|prefers| prefers != is_v4) {
                        errors.reverse();
                    }
                    let [first, second] = errors;
                    Err(format!("connect failed: {first}\nconnect failed: {second}").into())
                }
            },
        }
    }

    /// Tries the addresses one after the other, or all at once if the profile says so.
    async fn dial_kind(&self, all: &[IpAddr], port: u16) -> Result<TcpStream, Vec<String>> {
        let one = async |ip: IpAddr| {
            let to = self.place(ip, port);
            let connected = self.connect(to).await;
            connected.map_err(|why| format!("dial tcp {to}: {}", say(&why)))
        };
        let mut errors = Vec::new();
        if self.is_hasty && all.len() > 1 {
            let mut tries = tokio::task::JoinSet::new();
            for ip in all {
                let (setup, to) = (self.clone(), self.place(*ip, port));
                tries.spawn(async move {
                    let connected = setup.connect(to).await;
                    connected.map_err(|why| format!("dial tcp {to}: {}", say(&why)))
                });
            }
            while let Some(Ok(tried)) = tries.join_next().await {
                match tried {
                    Ok(stream) => return Ok(stream),
                    Err(why) => errors.push(why),
                }
            }
            return Err(errors);
        }
        for ip in all {
            match one(*ip).await {
                Ok(stream) => return Ok(stream),
                Err(why) => errors.push(why),
            }
        }
        Err(errors)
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

#[cfg(target_vendor = "apple")]
fn bind(socket: &Socket, interface: &str, is_v4: bool) -> io::Result<()> {
    let all = if_addrs::get_if_addrs()?;
    let index = (all.iter()).find_map(|one| (one.name == interface).then_some(one.index?));
    let index = index.and_then(std::num::NonZeroU32::new);
    let Some(index) = index else {
        return Err(io::Error::other("interface not found"));
    };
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
            let socket = socket2::SockRef::from(&stream);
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
