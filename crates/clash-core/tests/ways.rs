//! What this core does by itself, whatever the reference does.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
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
