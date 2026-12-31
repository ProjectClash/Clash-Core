//! What this core does by itself, whatever the reference does.

mod common;

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use clash_core::config::raw::Profile;
use clash_core::config::{Config, Surroundings};
use clash_core::{Core, Speaks};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{Instant, sleep, timeout};

const LONG: Duration = Duration::from_secs(10);

fn config(profile: &str) -> Config {
    let profile = Profile::read(profile.as_bytes()).expect("a profile");
    Config::new(profile, &Surroundings::default()).expect("a config")
}

/// Starts a core with one port for all, and gives its address.
async fn start(more: &str) -> (Core, SocketAddr) {
    loop {
        let port = {
            let any = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("a port");
            any.local_addr().expect("an address").port()
        };
        let core = Core::new(config(&format!("mixed-port: {port}\n{more}"))).expect("a core");
        core.open().await;
        // Someone else may have been quicker.
        if let [(Speaks::Mixed, address)] = core.hub.ports()[..] {
            return (core, address);
        }
    }
}

/// Reads until the other end is done, or for so long.
async fn read_for(stream: &mut TcpStream, time: Duration) -> (Vec<u8>, bool) {
    let mut read = Vec::new();
    let is_over = timeout(time, stream.read_to_end(&mut read)).await.is_ok();
    (read, is_over)
}

async fn connect(core: SocketAddr, target: &str) -> TcpStream {
    let mut stream = TcpStream::connect(core).await.expect("the core");
    let asked = format!("CONNECT {target} HTTP/1.1\r\n\r\n");
    stream.write_all(asked.as_bytes()).await.expect("the core");
    let mut answer = [0; 39];
    stream.read_exact(&mut answer).await.expect("an answer");
    assert_eq!(&answer, b"HTTP/1.1 200 Connection established\r\n\r\n");
    stream
}

#[tokio::test]
async fn ports_are_free_after_the_core() {
    let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a socket");
    let target = echo.local_addr().expect("an address");
    let (core, address) = start("").await;
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a socket");
    let port = target.port().to_be_bytes();
    let packet = [&[0, 0, 0, 1, 127, 0, 0, 1][..], &port, b"hello"].concat();
    client.send_to(&packet, address).await.expect("the core");
    let mut buffer = [0; 100];
    let (count, way_out) = timeout(LONG, echo.recv_from(&mut buffer))
        .await
        .expect("soon")
        .expect("a packet");
    assert_eq!(&buffer[..count], b"hello");
    let mut stream = connect(address, &target.to_string()).await;

    core.close().await;
    TcpListener::bind(address).await.expect("a free port");
    UdpSocket::bind(address).await.expect("a free port");
    assert!(
        read_for(&mut stream, LONG).await.1,
        "the client is still there"
    );
    // The way out is closed, too.
    for _ in 0..100 {
        if UdpSocket::bind(way_out).await.is_ok() {
            return;
        }
        sleep(Duration::from_millis(20)).await;
    }
    panic!("packets are still taken");
}

#[tokio::test]
async fn a_dropped_core_is_gone() {
    let (core, address) = start("").await;
    drop(core);
    for _ in 0..100 {
        if TcpListener::bind(address).await.is_ok() && UdpSocket::bind(address).await.is_ok() {
            return;
        }
        sleep(Duration::from_millis(20)).await;
    }
    panic!("the port is still open");
}

#[tokio::test]
async fn ports_are_for_this_machine_alone() {
    let is_open_to_all = async |more: &str| start(more).await.1.ip().is_unspecified();
    assert!(!is_open_to_all("").await);
    assert!(!is_open_to_all("bind-address: 0.0.0.0").await);
    assert!(is_open_to_all("allow-lan: true").await);
    assert!(!is_open_to_all("allow-lan: true\nbind-address: 127.0.0.1").await);
}

#[tokio::test]
async fn another_profile_takes_over() {
    let (core, address) = start("rules: ['MATCH,REJECT']").await;
    let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let target = echo.local_addr().expect("an address").to_string();
    let mut stream = connect(address, &target).await;
    assert!(read_for(&mut stream, LONG).await.1);
    let profile = format!("mixed-port: {}\nrules: ['MATCH,DIRECT']", address.port());
    core.change(config(&profile)).await.expect("a change");
    assert_eq!(core.hub.ports(), [(Speaks::Mixed, address)]);
    let _stream = connect(address, &target).await;
    timeout(LONG, echo.accept())
        .await
        .expect("soon")
        .expect("a client");
    core.change(config("mode: direct")).await.expect("a change");
    assert_eq!(core.hub.ports(), []);
    assert!(TcpStream::connect(address).await.is_err());
}

#[tokio::test]
async fn packets_need_a_welcome_address() {
    let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a socket");
    let port = echo.local_addr().expect("an address").port().to_be_bytes();
    let packet = [&[0, 0, 0, 1, 127, 0, 0, 1][..], &port, b"hello"].concat();
    for (profile, comes) in [("", true), ("lan-disallowed-ips: [127.0.0.0/8]", false)] {
        let (_core, address) = start(profile).await;
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("a socket");
        client.send_to(&packet, address).await.expect("the core");
        let time = if comes {
            LONG
        } else {
            Duration::from_millis(300)
        };
        assert_eq!(
            timeout(time, echo.recv_from(&mut [0; 100])).await.is_ok(),
            comes
        );
    }
}

#[tokio::test]
async fn a_dropped_connection_waits() {
    let (_core, address) = start("rules: ['MATCH,REJECT-DROP']").await;
    let mut stream = connect(address, "192.0.2.1:80").await;
    stream.write_all(b"hello").await.expect("the core");
    let (read, is_over) = read_for(&mut stream, Duration::from_millis(500)).await;
    assert!(read.is_empty() && !is_over);
}

#[tokio::test]
async fn the_core_does_not_connect_to_itself() {
    let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let target = echo.local_addr().expect("an address");
    let (_core, address) = start("").await;
    let mut stream = connect(address, &address.to_string()).await;
    let asked = format!("CONNECT {target} HTTP/1.1\r\n\r\n");
    stream.write_all(asked.as_bytes()).await.expect("the core");
    let (read, is_over) = read_for(&mut stream, LONG).await;
    assert!(is_over && read.starts_with(b"HTTP/1.1 200"));
    assert!(
        timeout(Duration::from_millis(100), echo.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn a_client_may_have_a_port_that_the_core_has() {
    // Two servers, so that the system may use one port twice.
    let first = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let second = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let (_core, address) = start("").await;
    let _held = connect(
        address,
        &first.local_addr().expect("an address").to_string(),
    )
    .await;
    let (_, way_out) = first.accept().await.expect("a client");
    let socket = tokio::net::TcpSocket::new_v4().expect("a socket");
    socket.set_reuseaddr(true).expect("an option");
    if socket.bind(way_out).is_err() {
        // This system does not do it.
        return;
    }
    let mut stream = socket.connect(address).await.expect("the core");
    let asked = format!(
        "CONNECT {} HTTP/1.1\r\n\r\n",
        second.local_addr().expect("an address")
    );
    stream.write_all(asked.as_bytes()).await.expect("the core");
    timeout(LONG, second.accept())
        .await
        .expect("soon")
        .expect("a client");
}

#[tokio::test]
async fn a_head_has_an_end() {
    let (_core, address) = start("").await;
    let mut stream = TcpStream::connect(address).await.expect("the core");
    let start = b"GET / HTTP/1.1\r\n";
    stream.write_all(start).await.expect("the core");
    let line = [&b"X: "[..], &[b'x'; 1000], b"\r\n"].concat();
    let sent = async {
        for _ in 0..(4 << 20) / line.len() {
            stream.write_all(&line).await?;
        }
        io::Result::Ok(())
    };
    // Nobody holds so much for a client that may never stop.
    assert!(timeout(LONG, sent).await.expect("soon").is_err());
}

/// Sends a request that asks whether its body is wanted, and gives what came back.
async fn ask_first(server: impl AsyncFnOnce(TcpStream) + 'static) -> Vec<u8> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let target = listener.local_addr().expect("an address");
    let (_core, address) = start("").await;
    let client = async {
        let mut stream = TcpStream::connect(address).await.expect("the core");
        let head = format!(
            "POST http://{target}/ HTTP/1.1\r\nHost: {target}\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n"
        );
        stream.write_all(head.as_bytes()).await.expect("the core");
        let mut answer = vec![0; 25];
        stream.read_exact(&mut answer).await.expect("an answer");
        if answer == b"HTTP/1.1 100 Continue\r\n\r\n" {
            stream.write_all(b"body").await.expect("the core");
            answer.clear();
        }
        let (rest, is_over) = read_for(&mut stream, LONG).await;
        assert!(is_over);
        [answer, rest].concat()
    };
    let server = async {
        let (stream, _) = listener.accept().await.expect("a client");
        server(stream).await;
    };
    let both = async { tokio::join!(client, server) };
    timeout(LONG, both).await.expect("soon").0
}

const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

async fn read_to(stream: &mut TcpStream, end: &[u8]) {
    let mut read = Vec::new();
    while !read.ends_with(end) {
        read.push(stream.read_u8().await.expect("more"));
    }
}

#[tokio::test]
async fn a_server_that_says_nothing_gets_the_body() {
    let start = Instant::now();
    let answer = ask_first(async |mut stream| {
        read_to(&mut stream, b"\r\n\r\nbody").await;
        stream.write_all(OK).await.expect("the core");
    });
    assert!(answer.await.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(start.elapsed() >= Duration::from_secs(1));
}

#[tokio::test]
async fn a_server_that_wants_the_body_gets_it() {
    let start = Instant::now();
    let answer = ask_first(async |mut stream| {
        read_to(&mut stream, b"\r\n\r\n").await;
        stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .expect("the core");
        read_to(&mut stream, b"body").await;
        stream.write_all(OK).await.expect("the core");
    });
    assert!(answer.await.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn a_server_may_refuse_the_body() {
    let answer = ask_first(async |mut stream| {
        read_to(&mut stream, b"\r\n\r\n").await;
        let refused = b"HTTP/1.1 417 No\r\nContent-Length: 0\r\n\r\n";
        stream.write_all(refused).await.expect("the core");
        sleep(Duration::from_millis(100)).await;
    });
    assert!(answer.await.starts_with(b"HTTP/1.1 417 No\r\n"));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn rules_know_the_program() {
    let program = std::env::current_exe().expect("a program");
    let name = program
        .file_name()
        .expect("a name")
        .to_string_lossy()
        .into_owned();
    let rules = format!("rules: ['PROCESS-NAME,{name},REJECT', 'MATCH,DIRECT']");
    let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let target = echo.local_addr().expect("an address").to_string();
    let (_core, address) = start(&rules).await;
    let mut stream = connect(address, &target).await;
    assert!(read_for(&mut stream, LONG).await.1, "it was not refused");
    let (_core, address) = start(&format!("find-process-mode: off\n{rules}")).await;
    let _stream = connect(address, &target).await;
    timeout(LONG, echo.accept())
        .await
        .expect("soon")
        .expect("a client");
}

/// Sends a packet to a SOCKS port, and gives the answer if there is one in time.
async fn ask_by_packet(client: &UdpSocket, packet: &[u8], time: Duration) -> Option<Vec<u8>> {
    client.send(packet).await.expect("the core");
    let mut buffer = vec![0; 2000];
    let count = timeout(time, client.recv(&mut buffer)).await.ok()?;
    buffer.truncate(count.expect("the core"));
    Some(buffer)
}

async fn client_of(core: SocketAddr) -> UdpSocket {
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a socket");
    client.connect(core).await.expect("the core");
    client
}

/// The network may change under a connection to a server that takes many questions at a time, and nobody tells of it.
#[tokio::test]
async fn a_silent_name_server_is_connected_to_again() {
    let ports = common::names::serve(&common::names::Notes::default())
        .await
        .expect("name servers");
    let (_, behind) = ports
        .into_iter()
        .find(|(name, _)| *name == "https")
        .expect("one over HTTPS");
    let front = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let port = front.local_addr().expect("an address").port();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        let mut held: Vec<tokio::task::JoinHandle<()>> = Vec::new();
        loop {
            let is_first = held.is_empty();
            let (mut client, _) = front.accept().await.expect("the core");
            let mut server = TcpStream::connect((Ipv4Addr::LOCALHOST, behind))
                .await
                .expect("the server");
            let mut stopped = stopped.clone();
            held.push(tokio::spawn(async move {
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut client, &mut server) => {}
                    true = async { stopped.wait_for(|is_stopped| *is_stopped).await.is_ok() }, if is_first => {
                        std::future::pending().await
                    }
                }
            }));
        }
    });
    let profile = format!(
        "proxies: [{{name: dns, type: dns}}]\nrules: ['MATCH,dns']\ndns:\n  enable: true\n  ipv6: false\n  use-system-hosts: false\n  nameserver: ['https://127.0.0.1:{port}/dns-query#skip-cert-verify=true']"
    );
    let (_core, address) = start(&profile).await;
    let question = |name: &[u8; 5]| {
        let to = [0, 0, 0, 1, 192, 0, 2, 1, 0, 53];
        let head = [1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        [
            &to[..],
            &head,
            b"\x05",
            name,
            b"\x07example\x00\x00\x01\x00\x01",
        ]
        .concat()
    };
    let client = client_of(address).await;
    let first = ask_by_packet(&client, &question(b"which"), LONG).await;
    assert!(first.is_some(), "no answer at all");
    stop.send(true).expect("the relay");
    let lost = ask_by_packet(&client, &question(b"local"), Duration::from_secs(6)).await;
    // The core says that it failed, or says nothing.
    drop(lost);
    let next = ask_by_packet(&client, &question(b"alias"), LONG).await;
    let next = next.expect("an answer");
    assert_eq!(next[10 + 3] & 15, 0, "the lookup failed");
}

#[tokio::test]
async fn a_client_that_leaves_in_the_middle_of_an_upload_ends_it() {
    for head in ["Content-Length: 1000", "Transfer-Encoding: chunked"] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("a port");
        let target = listener.local_addr().expect("an address");
        let (_core, address) = start("").await;
        let mut client = TcpStream::connect(address).await.expect("the core");
        let request = format!(
            "POST http://{target}/ HTTP/1.1\r\nHost: {target}\r\n{head}\r\n\r\n3\r\nabc\r\n"
        );
        client
            .write_all(request.as_bytes())
            .await
            .expect("the core");
        let (mut server, _) = listener.accept().await.expect("a client");
        read_to(&mut server, b"abc\r\n").await;
        drop(client);
        assert!(
            read_for(&mut server, LONG).await.1,
            "{head}: it is still open"
        );
    }
}

/// Another program may have one side of the port.
#[tokio::test]
async fn each_side_of_the_dns_port_works_without_the_other() {
    for is_tcp_taken in [true, false] {
        let (taken, address) = loop {
            let streams = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("a port");
            let address = streams.local_addr().expect("an address");
            let Ok(packets) = UdpSocket::bind(address).await else {
                continue;
            };
            break if is_tcp_taken {
                ((Some(streams), None), address)
            } else {
                ((None, Some(packets)), address)
            };
        };
        let profile = format!(
            "hosts: {{a.example: 192.0.2.1}}\ndns: {{enable: true, listen: '{address}', nameserver: ['192.0.2.2']}}"
        );
        let core = Core::new(config(&profile)).expect("a core");
        core.open().await;
        assert_eq!(core.hub.ports(), [(Speaks::Dns, address)]);
        let question =
            b"\x01\x02\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x07example\x00\x00\x01\x00\x01";
        let answer = if is_tcp_taken {
            let client = client_of(address).await;
            ask_by_packet(&client, question, LONG)
                .await
                .expect("an answer")
        } else {
            let mut stream = TcpStream::connect(address).await.expect("the core");
            stream
                .write_all(&[&[0, question.len() as u8], &question[..]].concat())
                .await
                .expect("the core");
            let mut answer = vec![0; usize::from(stream.read_u16().await.expect("an answer"))];
            stream.read_exact(&mut answer).await.expect("an answer");
            answer
        };
        assert!(answer.ends_with(&[192, 0, 2, 1]), "{answer:?}");
        drop(taken);
    }
}

#[tokio::test]
async fn one_client_sends_to_both_kinds_of_addresses() {
    let four = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await;
    let four = four.expect("a socket");
    // Some systems have no IPv6 at all.
    let Ok(six) = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await else {
        return;
    };
    let port = |socket: &UdpSocket| {
        socket
            .local_addr()
            .expect("an address")
            .port()
            .to_be_bytes()
    };
    let to_four = [&[0, 0, 0, 1, 127, 0, 0, 1][..], &port(&four), b"4"].concat();
    let to_six = [
        &[0, 0, 0, 4][..],
        &Ipv6Addr::LOCALHOST.octets(),
        &port(&six),
        b"6",
    ]
    .concat();
    let (_core, address) = start("ipv6: true").await;
    let client = client_of(address).await;
    for (server, packet) in [(&four, &to_four), (&six, &to_six), (&four, &to_four)] {
        let echo = async {
            let mut buffer = [0; 10];
            let (count, from) = server.recv_from(&mut buffer).await.expect("a packet");
            server
                .send_to(&buffer[..count], from)
                .await
                .expect("the core");
        };
        let both = async { tokio::join!(ask_by_packet(&client, packet, LONG), echo) };
        let (answer, ()) = timeout(LONG, both).await.expect("soon");
        assert_eq!(answer.as_ref(), Some(packet));
    }
}
