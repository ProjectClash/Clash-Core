//! Ways out with made-up interfaces and routes.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use socket2::{SockRef, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;

use crate::config::raw::Profile;
use crate::net::{Cost, Outside, Way};
use crate::socket::{Setup, System, failure, keep_alive};

const SOON: Duration = Duration::from_secs(2);

/// A system whose routes are made up.
#[derive(Debug)]
struct MadeUp {
    /// Where a connection starts.
    from: Mutex<Option<IpAddr>>,
    asked: AtomicUsize,
    /// What it makes of an address of IPv4.
    translated: IpAddr,
    /// How long that takes.
    takes: Duration,
    /// The interface that it was asked for last.
    interface: Mutex<String>,
}

impl System for MadeUp {
    fn route(&self, setup: &Setup, _: SocketAddr) -> io::Result<IpAddr> {
        setup
            .interface
            .clone_into(&mut self.interface.lock().unwrap());
        self.asked.fetch_add(1, Ordering::Relaxed);
        let from = *self.from.lock().unwrap();
        from.ok_or_else(|| io::ErrorKind::NetworkUnreachable.into())
    }

    fn translate(&self, _: Ipv4Addr) -> io::Result<IpAddr> {
        std::thread::sleep(self.takes);
        Ok(self.translated)
    }
}

fn made_up(from: Option<&str>, translated: IpAddr) -> Arc<MadeUp> {
    slow(from, translated, Duration::ZERO)
}

fn slow(from: Option<&str>, translated: IpAddr, takes: Duration) -> Arc<MadeUp> {
    Arc::new(MadeUp {
        from: Mutex::new(from.map(ip)),
        asked: AtomicUsize::new(0),
        translated,
        takes,
        interface: Mutex::default(),
    })
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

const OWN: [&str; 2] = ["198.18.0.1", "2001:db8:18::1"];

fn outside(system: &Arc<MadeUp>) -> Arc<Outside> {
    let own = OWN.map(ip);
    Arc::new(Outside::with(false, &own, Arc::clone(system) as _))
}

fn inside(outside: &Arc<Outside>) -> Setup {
    Setup::inside(&Profile::read(b"").unwrap(), None, outside)
}

fn way(interface: &str, has_v4: bool, has_v6: bool) -> Option<Way> {
    Some(Way {
        interface: interface.to_owned(),
        has_v4,
        has_v6,
        cost: Cost::default(),
    })
}

/// An address of this machine that others see, too. It needs a network, but nothing is sent.
fn own_address() -> IpAddr {
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    socket.connect("192.0.2.1:9").expect("a network");
    socket.local_addr().unwrap().ip()
}

#[tokio::test]
async fn no_connection_goes_back_into_the_own_tunnel() {
    for own in OWN {
        let far = ip(if own.contains(':') {
            "2001:db8::1"
        } else {
            "192.0.2.1"
        });
        for way in [None, way("one0", true, true)] {
            let system = made_up(Some(own), far);
            let outside = outside(&system);
            outside.change(way);
            let setup = inside(&outside);
            let tried = timeout(SOON, setup.dial(&[far], 80))
                .await
                .expect("at once");
            let Err(why) = tried else {
                panic!("a connection")
            };
            assert!(why.is_final, "{}", why.why);
            assert!(why.why.contains("own tunnel"), "{}", why.why);
            assert_eq!(system.asked.load(Ordering::Relaxed), 1);
            let why = setup.packets(far).map(drop).unwrap_err();
            assert!(failure(&why).is_final && why.to_string().contains("own tunnel"));
        }
    }
    // Trying again is of use if one address is only not there now.
    let system = made_up(None, ip("192.0.2.1"));
    let tried = inside(&outside(&system)).dial(&[ip("192.0.2.1")], 80).await;
    let Err(why) = tried else {
        panic!("a connection")
    };
    assert!(!why.is_final);
    assert!(why.why.contains("unreachable"), "{}", why.why);
}

/// A socket for packets has many targets, and the network may change while it is open.
#[test]
fn each_packet_is_held_back_while_there_is_no_interface() {
    let system = made_up(Some(OWN[0]), ip("192.0.2.1"));
    let (outside, far) = (outside(&system), SocketAddr::new(ip("192.0.2.1"), 53));
    let setup = inside(&outside);
    assert!(failure(&setup.check(far).unwrap_err()).is_final);
    assert!(setup.check("127.0.0.1:53".parse().unwrap()).is_ok());
    assert!(
        (setup.check("[::ffff:127.0.0.1]:53".parse().unwrap())).is_ok(),
        "the same, written in another way"
    );
    *system.from.lock().unwrap() = Some(ip("192.0.2.7"));
    assert!(setup.check(far).is_ok());
    *system.from.lock().unwrap() = Some(ip(OWN[0]));
    // Nobody is asked for each packet while the app knows the interface.
    outside.change(way("one0", true, true));
    let asked = system.asked.load(Ordering::Relaxed);
    assert!(setup.check(far).is_ok());
    assert_eq!(system.asked.load(Ordering::Relaxed), asked);
    outside.change(None);
    assert!(setup.check(far).is_err());
    assert!(Setup::default().check(far).is_ok());
}

/// The interface may stay and still lose one kind of address. Then the only way for that kind may be the own tunnel.
#[test]
fn packets_are_held_back_if_the_network_lost_their_kind() {
    for (own, far, private, has_v4) in [
        (OWN[1], "[2001:db8::1]:53", "[fd00::1]:53", true),
        (OWN[0], "192.0.2.1:53", "10.0.0.1:53", false),
    ] {
        let system = made_up(Some(own), ip("192.0.2.1"));
        let outside = outside(&system);
        let setup = inside(&outside);
        outside.change(way("one0", true, true));
        assert!(setup.check(far.parse().unwrap()).is_ok());
        outside.change(way("one0", has_v4, !has_v4));
        for to in [far, private] {
            let why = setup.check(to.parse().unwrap()).expect_err(to);
            assert!(failure(&why).is_final, "{to}");
        }
        // Another tunnel may lead there, and is not asked about what the network has.
        *system.from.lock().unwrap() = Some(ip("192.0.2.7"));
        assert!(setup.check(private.parse().unwrap()).is_ok());
    }
    // A core without a tunnel does not send what has no way, either.
    let outside = Arc::new(Outside::new(false, &[]));
    outside.change(way("one0", true, false));
    let why = inside(&outside).check("[2001:db8::1]:53".parse().unwrap());
    assert!(failure(&why.unwrap_err()).is_final);
}

/// The route is that of the connection, which is bound to an interface or not.
#[tokio::test]
async fn the_route_is_asked_for_as_the_connection_will_go() {
    for (to, kind, is_apple, asked) in [
        ("192.0.2.1:80", Type::STREAM, true, "one0"),
        ("169.254.0.1:80", Type::STREAM, true, ""),
        ("169.254.0.1:80", Type::STREAM, false, "one0"),
        ("169.254.0.1:80", Type::DGRAM, true, "one0"),
    ] {
        let system = made_up(Some("192.0.2.7"), ip("192.0.2.1"));
        let setup = Setup {
            interface: "one0".to_owned(),
            ..inside(&outside(&system))
        };
        let to = to.parse().unwrap();
        assert!(setup.guard(to, kind, is_apple).is_ok());
        assert_eq!(*system.interface.lock().unwrap(), asked, "{to}");
    }
}

/// The route may be another one by the time the connection is opened.
#[tokio::test]
async fn a_connection_that_starts_at_the_tunnel_is_let_go() {
    let near = own_address();
    let server = TcpListener::bind((near, 0)).await.unwrap();
    let port = server.local_addr().unwrap().port();
    let system = made_up(Some("192.0.2.7"), near);
    let outside = Arc::new(Outside::with(false, &[near], system as _));
    let tried = inside(&outside).dial(&[near], port).await;
    let Err(why) = tried else {
        panic!("a connection")
    };
    assert!(
        why.is_final && why.why.contains("own tunnel"),
        "{}",
        why.why
    );
    assert_eq!(outside.count(), 0);
}

/// The real routes of this system, as far as it has any.
#[tokio::test]
async fn the_system_is_asked_for_the_route() {
    let near = own_address();
    let outside = Arc::new(Outside::new(false, &[near]));
    let setup = inside(&outside);
    let far = SocketAddr::new(ip("192.0.2.1"), 80);
    assert!(failure(&setup.check(far).unwrap_err()).is_final);
    let tried = timeout(SOON, setup.dial(&[far.ip()], 80)).await;
    assert!(tried.expect("at once").is_err_and(|why| why.is_final));
    let outside = Arc::new(Outside::new(false, &OWN.map(ip)));
    assert!(inside(&outside).check(far).is_ok());
}

#[tokio::test]
async fn connections_end_with_their_interface() {
    let near = own_address();
    let server = TcpListener::bind((near, 0)).await.unwrap();
    let port = server.local_addr().unwrap().port();
    let outside = Arc::new(Outside::new(false, &[]));
    outside.change(way("one0", true, true));
    let setup = inside(&outside);
    let mut stream = setup.dial(&[near], port).await.expect("a connection");
    let (mut other, _) = server.accept().await.unwrap();
    let mut buffer = [0; 4];

    outside.change(None);
    outside.change(way("one0", true, false));
    stream.write_all(b"ping").await.unwrap();
    other.read_exact(&mut buffer).await.unwrap();
    other.write_all(b"pong").await.unwrap();
    stream.read_exact(&mut buffer).await.unwrap();
    assert_eq!(&buffer, b"pong");

    let (mut reader, mut writer) = tokio::io::split(stream);
    let waiting = tokio::spawn(async move { reader.read(&mut [0; 4]).await });
    tokio::task::yield_now().await;
    outside.change(way("two0", true, true));
    // It is no usual end: what came so far may not be all.
    let read = timeout(SOON, waiting).await.expect("an end").unwrap();
    assert_eq!(read.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
    assert!(writer.write(b"more").await.is_err());
    drop(writer);

    // The next one goes over the new interface, and nothing is left of the first.
    let stream = setup.dial(&[near], port).await.expect("a connection");
    assert_eq!(outside.count(), 1);
    drop(stream);
    assert_eq!(outside.count(), 0);
}

/// The system may take the next network before the app knows of it.
#[tokio::test]
async fn a_connection_from_between_two_networks_stays_if_it_is_over_the_next() {
    let near = own_address();
    let server = TcpListener::bind((near, 0)).await.unwrap();
    let port = server.local_addr().unwrap().port();
    // The same goes if it is the one from before that is back.
    for (route, stays, next) in [
        (near, true, "two0"),
        (ip("192.0.2.7"), false, "two0"),
        (near, true, "one0"),
        (ip("192.0.2.7"), false, "one0"),
    ] {
        let system = made_up(Some("192.0.2.7"), near);
        let outside = outside(&system);
        outside.change(way("one0", true, true));
        outside.change(None);
        let stream = inside(&outside).dial(&[near], port).await;
        let mut stream = stream.expect("a connection");
        *system.from.lock().unwrap() = Some(route);
        assert_eq!(outside.change(way(next, true, true)), next == "two0");
        let is_open = stream.write_all(b"more").await.is_ok();
        assert_eq!(is_open, stays, "{route} {next}");
    }
}

/// One address that is of no use says nothing about the next.
#[tokio::test]
async fn trying_again_is_of_use_if_it_is_for_one_address() {
    let port = {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        server.local_addr().unwrap().port()
    };
    let outside = Arc::new(Outside::new(false, &[]));
    outside.change(way("one0", true, false));
    let setup = inside(&outside);
    let (never, closed, other) = (ip("2001:db8::1"), ip("::1"), ip("127.0.0.1"));
    for (all, is_final) in [
        (vec![never, never], true),
        (vec![never, closed], false),
        (vec![closed, never], false),
        (vec![never, other], false),
        (vec![other, never], false),
    ] {
        for is_hasty in [false, true] {
            let setup = Setup {
                is_hasty,
                ..setup.clone()
            };
            let Err(why) = setup.dial(&all, port).await else {
                panic!("a connection")
            };
            assert_eq!(why.is_final, is_final, "{all:?} {}", why.why);
        }
    }
}

/// This machine does not change its network.
#[tokio::test]
async fn connections_within_this_machine_stay() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    let system = made_up(Some(OWN[0]), ip("192.0.2.1"));
    let outside = outside(&system);
    outside.change(way("one0", false, true));
    let stream = inside(&outside).dial(&[ip("127.0.0.1")], port).await;
    let mut stream = stream.expect("a connection");
    outside.change(way("two0", true, true));
    assert!(stream.write_all(b"more").await.is_ok());
    assert_eq!(system.asked.load(Ordering::Relaxed), 0);
}

/// An answer to the first packet may never come over an interface that is gone.
#[tokio::test]
async fn a_connection_that_is_being_opened_ends_as_well() {
    let near = own_address();
    // Nobody takes connections from this one, and only few may wait.
    let server = socket2::Socket::new(
        socket2::Domain::for_address((near, 0).into()),
        Type::STREAM,
        None,
    );
    let server = server.unwrap();
    server.bind(&SocketAddr::new(near, 0).into()).unwrap();
    server.listen(0).unwrap();
    let to = server.local_addr().unwrap().as_socket().unwrap();
    let mut waiting = Vec::new();
    loop {
        let connect = tokio::net::TcpStream::connect(to);
        match timeout(Duration::from_millis(300), connect).await {
            Ok(stream) => waiting.push(stream.unwrap()),
            Err(_) => break,
        }
    }
    let outside = Arc::new(Outside::new(false, &[]));
    outside.change(way("one0", true, true));
    let setup = inside(&outside);
    let opening = tokio::spawn(async move { setup.dial(&[near], to.port()).await.map(drop) });
    while outside.count() == 0 {
        tokio::task::yield_now().await;
    }
    outside.change(way("two0", true, true));
    let why = timeout(SOON, opening).await.expect("an end").unwrap();
    assert!(!why.expect_err("no connection").is_final);
}

/// The system may take long to make an address, and the network may be gone by then.
#[tokio::test]
async fn nobody_waits_for_an_address_of_a_network_that_is_gone() {
    let far = ip("192.0.2.1");
    let system = slow(Some("192.0.2.7"), far, SOON);
    let outside = outside(&system);
    outside.change(way("one0", false, true));
    let setup = inside(&outside);
    let opening = tokio::spawn(async move { setup.dial(&[far], 80).await.map(drop) });
    while outside.count() == 0 {
        tokio::task::yield_now().await;
    }
    outside.change(way("two0", true, true));
    let opened = timeout(SOON / 2, opening).await.expect("an end").unwrap();
    assert!(!opened.expect_err("no connection").is_final);
}

#[tokio::test]
async fn a_network_without_one_kind_of_address() {
    let (v4, v6) = (ip("192.0.2.1"), ip("2001:db8::1"));
    let near = own_address();
    let server = TcpListener::bind((near, 0)).await.unwrap();
    let port = server.local_addr().unwrap().port();
    let system = made_up(Some("192.0.2.7"), near);
    let outside = outside(&system);
    let setup = inside(&outside);

    // Without IPv6 such an address fails, and that of IPv4 is used.
    outside.change(way("one0", true, false));
    let why = timeout(SOON, setup.dial(&[v6], port))
        .await
        .expect("at once");
    let Err(why) = why else {
        panic!("a connection")
    };
    assert!(why.is_final && why.why.contains("IPv6"), "{}", why.why);
    assert!(failure(&setup.packets(v6).map(drop).unwrap_err()).is_final);
    assert!(setup.dial(&[v6, near], port).await.is_ok());
    // What only counts nearby needs no network with IPv6, nor does another tunnel beside this one.
    for near in ["::1", "fe80::1", "fd00::1"] {
        assert!(setup.refuse(ip(near)).is_ok(), "{near}");
    }
    // An interface of its own may well have it.
    let named = Setup {
        interface: "other0".to_owned(),
        ..setup.clone()
    };
    assert!(named.refuse(v6).is_ok());
    let same = Setup {
        interface: "one0".to_owned(),
        ..setup.clone()
    };
    assert!(same.refuse(v6).is_err());

    // With IPv6 only, the system makes the address.
    outside.change(way("one0", false, true));
    assert!(setup.refuse(v6).is_ok());
    assert!(setup.dial(&[v4], port).await.is_ok());
    assert_eq!(setup.reach(v4).await.unwrap(), near);
    for nearby in ["10.0.0.1", "100.64.0.1", "169.254.0.1", "127.0.0.1"] {
        assert_eq!(setup.reach(ip(nearby)).await.unwrap(), ip(nearby));
    }
    assert_eq!(named.reach(v4).await.unwrap(), v4);

    // Without either, there is nothing to make one of.
    outside.change(way("one0", false, false));
    assert_eq!(setup.reach(v4).await.unwrap(), v4);

    // While there is none, and before the app says something, the system decides.
    for none in [None, way("two0", true, true)] {
        outside.change(none);
        assert!(setup.refuse(v6).is_ok());
        assert_eq!(setup.reach(v4).await.unwrap(), v4);
    }
}

/// On a phone the one at the top stands for an interface of some computer.
#[test]
fn an_interface_at_the_top_does_not_count_in_an_extension() {
    let profile = Profile::read(b"interface-name: top0").unwrap();
    let mut own = crate::config::proxy_options::Common::default();
    for (is_extension, top) in [(true, ""), (false, "top0")] {
        let outside = Arc::new(Outside::new(is_extension, &[]));
        own.interface_name.clear();
        assert_eq!(Setup::inside(&profile, None, &outside).interface, top);
        assert_eq!(Setup::inside(&profile, Some(&own), &outside).interface, top);
        own.interface_name = "own0".to_owned();
        let setup = Setup::inside(&profile, Some(&own), &outside);
        assert_eq!(setup.interface, "own0");
    }
    // What the app says is in use is nothing to bind to.
    let outside = Arc::new(Outside::new(true, &[]));
    outside.change(way("one0", true, true));
    assert_eq!(Setup::inside(&profile, None, &outside).interface, "");
}

#[test]
fn only_addresses_far_away_are_bound_to_an_interface() {
    let setup = |interface: &str, scope| Setup {
        interface: interface.to_owned(),
        scope,
        ..Setup::default()
    };
    let (stream, packets) = (Type::STREAM, Type::DGRAM);
    for (to, on_apple, elsewhere) in [
        ("192.0.2.1", true, true),
        ("2001:db8::1", true, true),
        ("127.0.0.1", false, false),
        ("::1", false, false),
        ("::ffff:127.0.0.1", false, true),
        ("169.254.0.1", false, true),
        ("224.0.0.251", false, true),
        ("255.255.255.255", false, true),
        ("0.0.0.0", false, true),
        ("fe80::1", false, true),
        ("ff02::fb", false, true),
        ("::ffff:169.254.0.1", false, true),
    ] {
        let to = ip(to);
        let bound = |setup: &Setup, kind, is_apple| setup.is_bound(to, kind, is_apple);
        assert_eq!(bound(&setup("one0", 0), stream, true), on_apple, "{to}");
        assert_eq!(bound(&setup("one0", 0), stream, false), elsewhere, "{to}");
        assert!(!bound(&setup("", 0), stream, true), "{to}");
        assert!(!bound(&setup("", 0), packets, false), "{to}");
        // The next packet may go far away, unless the address names an interface of its own.
        let is_loopback = to.to_canonical().is_loopback();
        assert_eq!(
            bound(&setup("one0", 0), packets, true),
            !is_loopback,
            "{to}"
        );
        assert_eq!(bound(&setup("one0", 3), packets, true), on_apple, "{to}");
        assert_eq!(bound(&setup("one0", 3), packets, false), elsewhere, "{to}");
    }
}

#[test]
fn a_quiet_connection_is_rarely_asked_on_apple_systems() {
    let read = |text: &str| Profile::read(text.as_bytes()).unwrap();
    let seconds = |idle, interval| {
        let second = Duration::from_secs;
        Some((second(idle), second(interval)))
    };
    for (text, on_apple, elsewhere) in [
        ("", seconds(600, 75), seconds(15, 15)),
        ("keep-alive-idle: 30", seconds(30, 75), seconds(30, 15)),
        ("keep-alive-interval: 9", seconds(600, 9), seconds(15, 9)),
        ("keep-alive-idle: -1", seconds(600, 75), seconds(15, 15)),
        ("disable-keep-alive: true", None, None),
    ] {
        assert_eq!(keep_alive(&read(text), true), on_apple, "{text}");
        assert_eq!(keep_alive(&read(text), false), elsewhere, "{text}");
    }
}

/// Otherwise it may have the port of a socket of IPv4, as Apple's systems look for a free one among those of IPv6 alone.
#[tokio::test]
async fn a_socket_for_ipv6_does_not_take_what_is_for_ipv4() {
    match Setup::default().packets(ip("2001:db8::1")) {
        Ok(socket) => {
            let is_only_v6 = SockRef::from(&socket).only_v6().unwrap();
            assert_eq!(is_only_v6, cfg!(target_vendor = "apple"));
        }
        // Linux can do without IPv6 as a whole.
        Err(why) if cfg!(target_os = "linux") => assert_eq!(why.raw_os_error(), Some(97)),
        Err(why) => panic!("{why}"),
    }
}

/// Apple's systems answer for an address in digits by themselves. Here there is most likely IPv4, so that it stays as it is.
#[cfg(target_vendor = "apple")]
#[test]
fn the_system_is_asked_for_an_address_behind_ipv6() {
    let made = crate::socket::Real
        .translate(Ipv4Addr::new(192, 0, 2, 1))
        .unwrap();
    match made {
        IpAddr::V4(made) => assert_eq!(made, Ipv4Addr::new(192, 0, 2, 1)),
        IpAddr::V6(made) => assert!(made.to_ipv4_mapped().is_none() && !made.is_unspecified()),
    }
}

/// An address that only counts behind an interface is not bound to it, and so has to name it.
#[cfg(target_vendor = "apple")]
#[test]
fn a_link_local_address_gets_the_interface_that_the_profile_names() {
    let setup = Setup {
        interface: "lo0".to_owned(),
        ..Setup::default()
    };
    let scope = crate::socket::scope("fe80::1%lo0");
    let place = |to: &str| match setup.place(ip(to), 53) {
        SocketAddr::V6(place) => place.scope_id(),
        SocketAddr::V4(_) => 0,
    };
    assert_ne!(scope, 0);
    assert_eq!(place("fe80::1"), scope);
    assert_eq!(place("2001:db8::1"), 0);
}
