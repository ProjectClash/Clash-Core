//! What this core does by itself, whatever the reference does.

mod common;

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use clash_core::config::raw::{LogLevel, Profile};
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

/// Asks for `<name>.example` through a SOCKS port, at a server that the core answers for.
fn question(name: &[u8; 5]) -> Vec<u8> {
    let to = [0, 0, 0, 1, 192, 0, 2, 1, 0, 53];
    [&to[..], &plain_question(name)].concat()
}

fn plain_question(name: &[u8; 5]) -> Vec<u8> {
    let head = [1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    let kind = b"\x07example\x00\x00\x01\x00\x01";
    [&head[..], b"\x05", name, kind].concat()
}

/// Has the core answer for all name servers, with what `servers` say.
fn answering(servers: &str) -> String {
    format!(
        "proxies: [{{name: dns, type: dns}}]\nrules: ['MATCH,dns']\ndns:\n  enable: true\n  ipv6: false\n  use-system-hosts: false\n  nameserver: ['{servers}']"
    )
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
    let profile = answering(&format!(
        "https://127.0.0.1:{port}/dns-query#skip-cert-verify=true"
    ));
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

/// An answer to a question for an address.
fn answer_with(question: &[u8], id: [u8; 2], address: [u8; 4]) -> Vec<u8> {
    let head = [0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    let record = [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4];
    [&id[..], &head, &question[12..], &record, &address].concat()
}

const FALSE: [u8; 4] = [192, 0, 2, 66];
const TRUE: [u8; 4] = [192, 0, 2, 7];

#[tokio::test]
async fn an_answer_that_nobody_asked_for_is_passed_over() {
    let any = (Ipv4Addr::LOCALHOST, 0);
    let server = UdpSocket::bind(any).await.expect("a socket");
    let other = UdpSocket::bind(any).await.expect("a socket");
    let port = server.local_addr().expect("an address").port();
    let (_core, address) = start(&answering(&format!("127.0.0.1:{port}"))).await;
    let answers = async {
        let mut buffer = [0; 500];
        let (count, from) = server.recv_from(&mut buffer).await.expect("a question");
        // The core may put more behind the question.
        let asked = &buffer[..count.min(12 + 19)];
        let id = [asked[0], asked[1]];
        let send = async |socket: &UdpSocket, id, address| {
            let answer = answer_with(asked, id, address);
            socket.send_to(&answer, from).await.expect("the core");
        };
        send(&other, id, FALSE).await;
        send(&server, [id[0], !id[1]], FALSE).await;
        sleep(Duration::from_millis(50)).await;
        send(&server, id, TRUE).await;
    };
    let client = client_of(address).await;
    let asked = question(b"which");
    let both = async { tokio::join!(ask_by_packet(&client, &asked, LONG), answers) };
    let (answer, ()) = timeout(LONG, both).await.expect("soon");
    let answer = answer.expect("an answer");
    assert!(answer.ends_with(&TRUE), "{answer:?}");
}

#[tokio::test]
async fn an_answer_to_another_question_is_an_error() {
    let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let port = server.local_addr().expect("an address").port();
    let (_core, address) = start(&answering(&format!("tcp://127.0.0.1:{port}"))).await;
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = server.accept().await.expect("the core");
            let length = stream.read_u16().await.expect("a question");
            let mut asked = vec![0; usize::from(length)];
            stream.read_exact(&mut asked).await.expect("a question");
            asked.truncate(12 + 19);
            let answer = answer_with(&asked, [asked[0], !asked[1]], FALSE);
            let length = u16::try_from(answer.len()).expect("a short answer");
            let answer = [&length.to_be_bytes()[..], &answer].concat();
            // The core may have hung up.
            let _ = stream.write_all(&answer).await;
        }
    });
    let client = client_of(address).await;
    let answer = ask_by_packet(&client, &question(b"which"), LONG).await;
    let answer = answer.expect("an answer");
    assert_eq!(answer[10 + 3] & 15, 2, "it was taken: {answer:?}");
}

/// The server may have done what it was asked, and only the answer was lost.
#[tokio::test]
async fn a_request_that_changes_something_is_sent_once() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let target = listener.local_addr().expect("an address");
    let (_core, address) = start("").await;
    let mut client = TcpStream::connect(address).await.expect("the core");
    let request = format!(
        "POST http://{target}/ HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: keep-alive\r\nContent-Length: 0\r\n\r\n"
    );
    client
        .write_all(request.as_bytes())
        .await
        .expect("the core");
    let (mut server, _) = listener.accept().await.expect("the core");
    read_to(&mut server, b"\r\n\r\n").await;
    server.write_all(OK).await.expect("the core");
    read_to(&mut client, b"\r\n\r\n").await;
    client
        .write_all(request.as_bytes())
        .await
        .expect("the core");
    read_to(&mut server, b"\r\n\r\n").await;
    drop(server);
    let again = timeout(Duration::from_millis(300), listener.accept()).await;
    assert!(again.is_err(), "it was sent twice");
    read_to(&mut client, b"\r\n\r\n").await;
}

#[tokio::test]
async fn packets_do_not_come_back_to_the_core() {
    let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a socket");
    let (_core, address) = start("").await;
    let to = |target: SocketAddr, packet: &[u8]| {
        let port = target.port().to_be_bytes();
        [&[0, 0, 0, 1, 127, 0, 0, 1][..], &port, packet].concat()
    };
    let target = echo.local_addr().expect("an address");
    let round = to(address, &to(target, b"round"));
    client_of(address)
        .await
        .send(&round)
        .await
        .expect("the core");
    let mut buffer = [0; 100];
    let came = timeout(Duration::from_millis(500), echo.recv_from(&mut buffer)).await;
    assert!(came.is_err(), "it went through the core twice");
    let client = client_of(address).await;
    client.send(&to(target, b"once")).await.expect("the core");
    let (count, _) = timeout(LONG, echo.recv_from(&mut buffer))
        .await
        .expect("soon")
        .expect("a packet");
    assert_eq!(&buffer[..count], b"once");
}

/// Starts a core that has nothing but a port for DNS.
async fn start_dns() -> (Core, SocketAddr) {
    let (core, address, _) = start_dns_with("nameserver: ['192.0.2.2']", "").await;
    (core, address)
}

/// Starts a core that has nothing but a port for DNS, and gives its profile, too.
async fn start_dns_with(dns: &str, more: &str) -> (Core, SocketAddr, String) {
    loop {
        let port = {
            let any = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await;
            any.and_then(|any| any.local_addr()).expect("a port").port()
        };
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let profile = format!(
            "hosts: {{which.example: 192.0.2.7}}\ndns: {{enable: true, listen: '{address}', ipv6: false, use-system-hosts: false, {dns}}}\n{more}"
        );
        let core = Core::new(config(&profile)).expect("a core");
        let mut lines = core.hub.now().log.listen();
        core.open().await;
        // Someone else may have one side of it, and would be taken for the core.
        let is_ours = std::iter::from_fn(|| lines.try_recv().ok())
            .all(|line| !line.text.contains("DNS server("));
        if is_ours && core.hub.ports() == [(Speaks::Dns, address)] {
            return (core, address, profile);
        }
    }
}

/// Two servers that answer answers would never stop.
#[tokio::test]
async fn an_answer_gets_no_answer() {
    let (_core, address) = start_dns().await;
    let client = client_of(address).await;
    let mut asked = plain_question(b"which");
    let answer = ask_by_packet(&client, &asked, LONG).await;
    assert!(answer.expect("an answer").ends_with(&TRUE));
    asked[2] |= 0x80;
    let answer = ask_by_packet(&client, &asked, Duration::from_millis(300)).await;
    assert_eq!(answer, None);
}

#[tokio::test(start_paused = true)]
async fn a_client_of_the_dns_port_that_says_nothing_has_to_go() {
    let (_core, address) = start_dns().await;
    let mut client = TcpStream::connect(address).await.expect("the core");
    // The clock jumps whenever nobody is at work, and the network does not. So it gets some real time after each hour.
    let mut is_over = false;
    for _ in 0..100 {
        let read = timeout(Duration::from_secs(3600), client.read(&mut [0; 1])).await;
        is_over = matches!(read, Ok(Ok(0)));
        if is_over {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(is_over, "it may stay");
}

/// Runs a test in a process of its own, for which the system has just the roots in one file.
#[cfg(target_os = "linux")]
#[test]
fn the_name_to_verify_is_verified() {
    let folder = std::env::temp_dir().join(format!("clash-roots-{}", std::process::id()));
    std::fs::create_dir_all(&folder).expect("a folder");
    let program = std::env::current_exe().expect("a program");
    let output = std::process::Command::new(program)
        .args(["--exact", "with_a_root_of_our_own", "--ignored"])
        .env("SSL_CERT_FILE", folder.join("roots.pem"))
        .env_remove("SSL_CERT_DIR")
        .output();
    std::fs::remove_dir_all(&folder).expect("a folder");
    let output = output.expect("a program");
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && said.contains("1 passed"),
        "{said}"
    );
}

/// A server of DNS that shows the usual certificate, and signs with a key that may be another.
#[cfg(target_os = "linux")]
async fn signing_with(
    key: &rcgen::KeyPair,
    version: &'static tokio_rustls::rustls::SupportedProtocolVersion,
) -> u16 {
    use std::sync::Arc;
    use tokio_rustls::rustls::{ServerConfig, crypto::ring, server, sign};

    #[derive(Debug)]
    struct Shown(Arc<sign::CertifiedKey>);

    impl server::ResolvesServerCert for Shown {
        fn resolve(&self, _: server::ClientHello<'_>) -> Option<Arc<sign::CertifiedKey>> {
            Some(Arc::clone(&self.0))
        }
    }

    let key = tokio_rustls::rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
    let key = ring::sign::any_supported_type(&key).expect("a key");
    let chain = vec![common::names::MADE.cert.der().clone()];
    let shown = Shown(Arc::new(sign::CertifiedKey::new(chain, key)));
    #[allow(deprecated, reason = "the core uses it as well")]
    let setup = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_protocol_versions(&[version])
        .expect("a version")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(shown));
    let greeter = tokio_rustls::TlsAcceptor::from(Arc::new(setup));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let port = listener.local_addr().expect("an address").port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            // The core may refuse it.
            let Ok(mut stream) = greeter.accept(stream).await else {
                continue;
            };
            let Ok(length) = stream.read_u16().await else {
                continue;
            };
            let mut asked = vec![0; usize::from(length)];
            stream.read_exact(&mut asked).await.expect("a question");
            let answer = many(&asked, 1);
            let length = u16::try_from(answer.len()).expect("a short answer");
            let answer = [&length.to_be_bytes()[..], &answer].concat();
            stream.write_all(&answer).await.expect("the core");
            stream.flush().await.expect("the core");
        }
    });
    port
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "another test starts it, with a file for the roots"]
async fn with_a_root_of_our_own() {
    let file = std::env::var_os("SSL_CERT_FILE").expect("a file for the roots");
    std::fs::write(file, common::names::MADE.cert.pem()).expect("a file");
    let ports = common::names::serve(&common::names::Notes::default())
        .await
        .expect("name servers");
    let other = rcgen::KeyPair::generate().expect("a key");
    let port = |wanted: &str| {
        let found = ports.iter().find(|(name, _)| *name == wanted);
        found.expect("a server").1
    };
    for version in [
        &tokio_rustls::rustls::version::TLS12,
        &tokio_rustls::rustls::version::TLS13,
    ] {
        for (key, is_own) in [(&common::names::MADE.signing_key, true), (&other, false)] {
            let port = signing_with(key, version).await;
            let server = format!("tls://127.0.0.1:{port}#name-cert-verify=server.example");
            let (_core, address) = start(&answering(&server)).await;
            let client = client_of(address).await;
            let answer = ask_by_packet(&client, &question(b"which"), LONG).await;
            let answer = answer.expect("an answer");
            assert_eq!(answer[10 + 3] & 15 == 0, is_own, "{version:?}");
        }
    }
    for server in [
        format!("tls://127.0.0.1:{}", port("tls")),
        format!("https://127.0.0.1:{}/dns-query", port("https")),
    ] {
        for (params, is_good) in [
            ("", false),
            ("#name-cert-verify=server.example", true),
            ("#name-cert-verify=other.example", false),
        ] {
            let (_core, address) = start(&answering(&format!("{server}{params}"))).await;
            let client = client_of(address).await;
            let answer = ask_by_packet(&client, &question(b"which"), LONG).await;
            let answer = answer.expect("an answer");
            assert_eq!(answer[10 + 3] & 15 == 0, is_good, "{server}{params}");
        }
    }
}

#[tokio::test]
async fn a_client_that_stays_goes_by_the_new_profile() {
    let web = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let target = web.local_addr().expect("an address");
    let (core, address) = start("rules: ['MATCH,REJECT']").await;
    let mut client = TcpStream::connect(address).await.expect("the core");
    let request = format!(
        "GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: keep-alive\r\n\r\n"
    );
    client
        .write_all(request.as_bytes())
        .await
        .expect("the core");
    let mut start = [0; 12];
    client.read_exact(&mut start).await.expect("an answer");
    assert_eq!(&start, b"HTTP/1.1 502");
    read_to(&mut client, b"\r\n\r\n").await;
    let profile = format!("mixed-port: {}\nrules: ['MATCH,DIRECT']", address.port());
    core.change(config(&profile)).await.expect("a change");
    client
        .write_all(request.as_bytes())
        .await
        .expect("the core");
    timeout(LONG, web.accept())
        .await
        .expect("it still goes by the old rules")
        .expect("the core");
}

/// A server of DNS that says what `answers` makes of a question, over UDP and TCP.
async fn names_from(
    answers: impl Fn(&[u8], bool) -> Option<Vec<u8>> + Send + Sync + 'static,
) -> u16 {
    let (packets, streams) = common::names::both().await.expect("a port");
    let port = packets.local_addr().expect("an address").port();
    let answers = std::sync::Arc::new(answers);
    let own = std::sync::Arc::clone(&answers);
    tokio::spawn(async move {
        let mut buffer = [0; 2000];
        while let Ok((count, from)) = packets.recv_from(&mut buffer).await {
            if let Some(answer) = own(&buffer[..count], false) {
                packets.send_to(&answer, from).await.expect("the core");
            }
        }
    });
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = streams.accept().await {
            let length = stream.read_u16().await.expect("a question");
            let mut asked = vec![0; usize::from(length)];
            stream.read_exact(&mut asked).await.expect("a question");
            if let Some(answer) = answers(&asked, true) {
                let length = u16::try_from(answer.len()).expect("a short answer");
                let answer = [&length.to_be_bytes()[..], &answer].concat();
                stream.write_all(&answer).await.expect("the core");
            }
        }
    });
    port
}

#[tokio::test]
async fn what_comes_back_does_not_wait_for_a_name() {
    let port = names_from(|_, _| None).await;
    let profile =
        format!("dns: {{enable: true, use-system-hosts: false, nameserver: ['127.0.0.1:{port}']}}");
    let (_core, address) = start(&profile).await;
    let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a socket");
    let port = echo.local_addr().expect("an address").port().to_be_bytes();
    let client = client_of(address).await;
    let known = [&[0, 0, 0, 1, 127, 0, 0, 1][..], &port, b"x"].concat();
    client.send(&known).await.expect("the core");
    let mut buffer = [0; 100];
    let (_, way_out) = timeout(LONG, echo.recv_from(&mut buffer))
        .await
        .expect("soon")
        .expect("a packet");
    let unknown = [&b"\0\0\0\x03\x0cslow.example"[..], &port, b"x"].concat();
    client.send(&unknown).await.expect("the core");
    sleep(Duration::from_millis(200)).await;
    echo.send_to(b"back", way_out).await.expect("the core");
    let count = timeout(Duration::from_secs(2), client.recv(&mut buffer))
        .await
        .expect("it waits for the name")
        .expect("a packet");
    assert!(buffer[..count].ends_with(b"back"));
}

/// An answer with so many addresses, of which the last is good.
fn many(question: &[u8], count: u16) -> Vec<u8> {
    let question = &question[..12 + 19];
    let record = |address: [u8; 4]| {
        let head = [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4];
        [&head[..], &address].concat()
    };
    let mut answer = question.to_vec();
    answer[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0]);
    answer[6..8].copy_from_slice(&count.to_be_bytes());
    for _ in 1..count {
        answer.extend(record(FALSE));
    }
    answer.extend(record(TRUE));
    answer
}

#[tokio::test]
async fn an_answer_that_is_cut_is_asked_for_over_tcp() {
    let port = names_from(|question, is_stream| {
        let mut answer = many(question, 3);
        if !is_stream {
            answer[2] |= 2;
            answer.truncate(answer.len() - 5);
        }
        Some(answer)
    });
    let (_core, address) = start(&answering(&format!("127.0.0.1:{}", port.await))).await;
    let client = client_of(address).await;
    let answer = ask_by_packet(&client, &question(b"which"), LONG).await;
    let answer = answer.expect("an answer");
    assert_eq!(answer[10 + 3] & 15, 0, "the lookup failed");
    assert_eq!(answer[10 + 7], 3);
}

#[tokio::test]
async fn a_client_gets_as_much_as_it_asks_for() {
    let port = names_from(|question, is_stream| (!is_stream).then(|| many(question, 300))).await;
    let profile = format!("nameserver: ['127.0.0.1:{port}']");
    let (_core, address) = loop {
        let free = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await;
        let address = free.and_then(|free| free.local_addr()).expect("a port");
        let profile = format!("dns: {{enable: true, listen: '{address}', {profile}}}");
        let core = Core::new(config(&profile)).expect("a core");
        core.open().await;
        if TcpStream::connect(address).await.is_ok() {
            break (core, address);
        }
    };
    let client = client_of(address).await;
    let mut asked = plain_question(b"which");
    asked[11] = 1;
    asked.extend([0, 0, 41, 0x20, 0, 0, 0, 0, 0, 0, 0]);
    client.send(&asked).await.expect("the core");
    let mut buffer = vec![0; 9000];
    let count = timeout(LONG, client.recv(&mut buffer)).await.expect("soon");
    let count = count.expect("an answer");
    assert_eq!(buffer[3] & 15, 0, "the lookup failed");
    assert!(count > 4096, "only {count} bytes");
}

#[tokio::test]
async fn all_name_servers_learn_of_another_network() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let port = listener.local_addr().expect("an address").port();
    // Plain HTTP, so that there is a connection to keep.
    let server = format!("http://127.0.0.1:{port}/dns-query");
    let profile = format!(
        "{}\n  nameserver-policy: {{'+.example': '{server}'}}",
        answering("127.0.0.1:1")
    );
    let (came, mut counted) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            came.send(()).expect("the test");
            tokio::spawn(async move {
                loop {
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") {
                        let Ok(byte) = stream.read_u8().await else {
                            return;
                        };
                        head.push(byte);
                    }
                    // Whatever is asked, it is refused, and the connection stays.
                    let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n\0\0\x81\x83\0\0\0\0\0\0\0\0";
                    stream.write_all(answer).await.expect("the core");
                }
            });
        }
    });
    let (core, address) = start(&profile).await;
    let client = client_of(address).await;
    for name in [b"which", b"other"] {
        ask_by_packet(&client, &question(name), LONG)
            .await
            .expect("an answer");
    }
    assert!(counted.try_recv().is_ok());
    assert!(counted.try_recv().is_err(), "nothing is kept");
    core.hub.network_changed();
    ask_by_packet(&client, &question(b"again"), LONG)
        .await
        .expect("an answer");
    assert!(counted.try_recv().is_ok(), "the old connection is used");
}

#[tokio::test]
async fn packets_do_not_come_back_by_another_address() {
    let any = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .await
        .expect("a socket");
    // Nothing is sent. The system says from where it would be.
    let own = match any.connect((Ipv4Addr::new(192, 0, 2, 1), 1)).await {
        Ok(()) => any.local_addr().expect("an address").ip(),
        // This machine has no other address.
        Err(_) => return,
    };
    let (core, address) = start("allow-lan: true").await;
    let target = any.local_addr().expect("an address");
    let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a socket");
    let inner = [
        &[0, 0, 0, 1, 127, 0, 0, 1][..],
        &echo.local_addr().expect("an address").port().to_be_bytes(),
        b"round",
    ];
    let std::net::IpAddr::V4(ip) = own else {
        panic!("{target} is no address of IPv4");
    };
    let outer = [
        &[0, 0, 0, 1][..],
        &ip.octets(),
        &address.port().to_be_bytes(),
        &inner.concat(),
    ];
    let client = client_of((Ipv4Addr::LOCALHOST, address.port()).into()).await;
    client.send(&outer.concat()).await.expect("the core");
    let mut buffer = [0; 100];
    let came = timeout(Duration::from_millis(500), echo.recv_from(&mut buffer)).await;
    assert!(came.is_err(), "it went through the core twice");
    drop(core);
}

#[tokio::test]
async fn a_server_that_is_kept_can_be_let_go() {
    let web = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let target = web.local_addr().expect("an address");
    let (core, address) = start("").await;
    let mut client = TcpStream::connect(address).await.expect("the core");
    let request = format!(
        "GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: keep-alive\r\n\r\n"
    );
    for _ in 0..3 {
        client
            .write_all(request.as_bytes())
            .await
            .expect("the core");
        let (mut server, _) = timeout(LONG, web.accept())
            .await
            .expect("the old one is used")
            .expect("the core");
        read_to(&mut server, b"\r\n\r\n").await;
        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody";
        server.write_all(answer).await.expect("the core");
        read_to(&mut client, b"\r\n\r\nbody").await;
        // It is about a connection that waits. One that is at work ends, and the client with it.
        sleep(Duration::from_millis(50)).await;
        let tunnel = core.hub.now();
        for open in tunnel.connections.all() {
            open.close();
        }
        assert!(read_for(&mut server, LONG).await.1, "it is still open");
        assert!(tunnel.connections.all().is_empty());
    }
}

#[tokio::test]
async fn a_download_needs_a_server_that_is_known() {
    use clash_core::geo::{Host, Request};

    let ports = common::names::serve(&common::names::Notes::default())
        .await
        .expect("servers");
    let (_, port) = ports
        .into_iter()
        .find(|(name, _)| *name == "https")
        .expect("one that speaks HTTPS");
    let request = Request {
        url: format!("https://127.0.0.1:{port}/"),
        login: None,
        user_agent: String::new(),
    };
    let fetch = move || clash_core::DirectWeb.fetch(&request, &mut Vec::new());
    let fetched = tokio::task::spawn_blocking(fetch).await.expect("no panic");
    let why = format!("{:?}", fetched.expect_err("no answer"));
    assert!(why.to_lowercase().contains("certificate"), "{why}");
}

/// What cannot go through a proxy must not go around it.
#[tokio::test]
async fn packets_for_a_proxy_that_is_not_spoken_to_go_nowhere() {
    let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a socket");
    let port = echo.local_addr().expect("an address").port().to_be_bytes();
    let packet = [&[0, 0, 0, 1, 127, 0, 0, 1][..], &port, b"x"].concat();
    let proxy = "{name: a, type: ss, server: 192.0.2.1, port: 1, cipher: aes-128-gcm, password: b, udp: true}";
    for rules in [
        "rules: ['MATCH,a']",
        "rules: ['MATCH,g']",
        "rules: ['NETWORK,udp,a', 'MATCH,DIRECT']",
    ] {
        let profile = format!(
            "proxies: [{proxy}]\nproxy-groups: [{{name: g, type: select, proxies: [a, DIRECT]}}]\n{rules}"
        );
        let (_core, address) = start(&profile).await;
        client_of(address)
            .await
            .send(&packet)
            .await
            .expect("the core");
        let mut buffer = [0; 10];
        let came = timeout(Duration::from_millis(300), echo.recv_from(&mut buffer)).await;
        assert!(came.is_err(), "{rules}: it went out directly");
    }
}

/// The rules look at one address of a name. Packets go to that one, whatever the servers say next.
#[tokio::test]
async fn packets_go_to_the_address_that_the_rules_saw() {
    let count = std::sync::atomic::AtomicUsize::new(0);
    let port = names_from(move |question, _| {
        // The next answer is another, and none may be kept.
        let is_first = count.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0;
        let address = if is_first {
            [127, 0, 0, 1]
        } else {
            [192, 0, 2, 66]
        };
        let mut answer = answer_with(question, [question[0], question[1]], address);
        let ttl = answer.len() - 10;
        answer[ttl..ttl + 4].fill(0);
        Some(answer)
    })
    .await;
    let profile = format!(
        "ipv6: false\nrules: ['IP-CIDR,192.0.2.0/24,REJECT', 'MATCH,DIRECT']\ndns: {{enable: true, ipv6: false, use-system-hosts: false, nameserver: ['127.0.0.1:{port}']}}"
    );
    let (_core, address) = start(&profile).await;
    let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a socket");
    let port = echo.local_addr().expect("an address").port().to_be_bytes();
    let client = client_of(address).await;
    for _ in 0..2 {
        let packet = [&b"\0\0\0\x03\x0cmany.example"[..], &port, b"x"].concat();
        client.send(&packet).await.expect("the core");
        let mut buffer = [0; 10];
        timeout(Duration::from_secs(2), echo.recv_from(&mut buffer))
            .await
            .expect("it went to an address that the rules refuse")
            .expect("a packet");
    }
}

/// Runs in a thread of its own, as nothing could end it from within.
#[test]
fn a_name_that_stands_for_itself_has_no_address() {
    let (done, is_done) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().expect("a runtime");
        runtime.block_on(async {
            let hosts = "hosts: {'+.a.example': x.a.example}";
            let (_core, address) = start(&format!("{}\n{hosts}", answering("127.0.0.1:1"))).await;
            let client = client_of(address).await;
            let asked = [
                &question(b"which")[..22],
                b"\x01y\x01a\x07example\0\0\x01\0\x01",
            ]
            .concat();
            ask_by_packet(&client, &asked, LONG)
                .await
                .expect("an answer");
            let (_core, address) = start(hosts).await;
            let mut stream = TcpStream::connect(address).await.expect("the core");
            let request = b"GET http://y.a.example:1/ HTTP/1.1\r\nHost: y.a.example:1\r\n\r\n";
            stream.write_all(request).await.expect("the core");
            assert!(read_for(&mut stream, LONG).await.1, "it goes on and on");
        });
        done.send(()).expect("the test");
    });
    let patience = Duration::from_secs(30);
    is_done.recv_timeout(patience).expect("the core hangs");
}

/// The list of members comes from the web, and nobody fetches it yet.
#[tokio::test]
async fn a_group_that_waits_for_its_members_lets_nothing_out() {
    let packets = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a socket");
    let target = packets.local_addr().expect("an address");
    let streams = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let profile = "proxy-providers: {far: {type: http, url: 'http://192.0.2.1/list', path: far.yaml}}
proxy-groups: [{name: g, type: select, use: [far]}, {name: h, type: url-test, url: 'http://192.0.2.1', proxies: [g]}]
rules: ['DST-PORT,1,DIRECT', 'MATCH,h']";
    let (_core, address) = start(profile).await;
    let port = target.port().to_be_bytes();
    let packet = [&[0, 0, 0, 1, 127, 0, 0, 1][..], &port, b"x"].concat();
    client_of(address)
        .await
        .send(&packet)
        .await
        .expect("the core");
    let to = streams.local_addr().expect("an address").to_string();
    let mut stream = connect(address, &to).await;
    assert!(read_for(&mut stream, LONG).await.1, "it is not refused");
    let wait = Duration::from_millis(300);
    assert!(timeout(wait, streams.accept()).await.is_err());
    let mut buffer = [0; 10];
    let came = timeout(wait, packets.recv_from(&mut buffer)).await;
    assert!(came.is_err(), "it went out directly");
}

/// A server that takes its time must not make the core hold all that a client has to say.
#[tokio::test]
async fn a_client_cannot_send_ahead_without_end() {
    let web = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let target = web.local_addr().expect("an address");
    let (_core, address) = start("").await;
    let mut client = TcpStream::connect(address).await.expect("the core");
    let request = format!("GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\n\r\n");
    client
        .write_all(request.as_bytes())
        .await
        .expect("the core");
    let _server = web.accept().await.expect("the core");
    // What the system holds on the way is less than this.
    let part = vec![b'x'; 1 << 20];
    let all = async {
        for _ in 0..64 {
            client.write_all(&part).await.expect("the core");
        }
    };
    let sent = timeout(Duration::from_secs(3), all).await;
    assert!(sent.is_err(), "the core took all of it");
}

/// A connection that is there already must not make a request for `https:` go out for everyone to read.
#[tokio::test]
async fn a_plain_request_for_https_is_refused_on_a_kept_connection() {
    let web = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let target = web.local_addr().expect("an address");
    let (_core, address) = start("").await;
    let mut client = TcpStream::connect(address).await.expect("the core");
    let request = |scheme: &str| {
        format!(
            "GET {scheme}://{target}/ HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: keep-alive\r\n\r\n"
        )
    };
    client
        .write_all(request("http").as_bytes())
        .await
        .expect("the core");
    let (mut server, _) = web.accept().await.expect("the core");
    read_to(&mut server, b"\r\n\r\n").await;
    server.write_all(OK).await.expect("the core");
    read_to(&mut client, b"\r\n\r\n").await;
    client
        .write_all(request("https").as_bytes())
        .await
        .expect("the core");
    let mut start = [0; 12];
    let read = timeout(LONG, client.read_exact(&mut start)).await;
    read.expect("soon").expect("an answer");
    assert_eq!(&start, b"HTTP/1.1 502");
    let more = timeout(Duration::from_millis(300), server.read_u8()).await;
    assert!(!matches!(more, Ok(Ok(_))), "it was sent as it is");
}

/// A server that wants to be left alone must not get the same question again at once, and again.
#[tokio::test]
async fn a_server_that_refuses_is_not_asked_without_end() {
    let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let port = server.local_addr().expect("an address").port();
    let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = std::sync::Arc::clone(&count);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = server.accept().await {
            let counted = std::sync::Arc::clone(&counted);
            tokio::spawn(async move {
                let refused = b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n";
                loop {
                    read_to(&mut stream, b"\r\n\r\n").await;
                    counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if stream.write_all(refused).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let dns = format!("nameserver: ['http://127.0.0.1:{port}/dns-query']");
    let (_core, address, _) = start_dns_with(&dns, "").await;
    let client = client_of(address).await;
    for name in [b"first", b"again"] {
        let answer = ask_by_packet(&client, &plain_question(name), Duration::from_secs(2)).await;
        assert_eq!(answer.map(|answer| answer[3] & 15), Some(2));
    }
    // Each is tried once more when nobody waits.
    sleep(Duration::from_millis(300)).await;
    let count = count.load(std::sync::atomic::Ordering::Relaxed);
    assert!((2..=4).contains(&count), "{count} requests");
}

/// The other servers are there for just this.
#[tokio::test]
async fn the_fallback_answers_if_the_others_say_nothing() {
    let silent = names_from(|_, _| None).await;
    let good =
        names_from(|question, _| Some(answer_with(question, [question[0], question[1]], TRUE)))
            .await;
    let dns = format!(
        "nameserver: ['127.0.0.1:{silent}'], fallback: ['127.0.0.1:{good}'], fallback-filter: {{geoip: false}}"
    );
    let (_core, address, _) = start_dns_with(&dns, "").await;
    let client = client_of(address).await;
    let answer = ask_by_packet(&client, &plain_question(b"other"), LONG).await;
    assert!(answer.expect("an answer").ends_with(&TRUE));
    // It is known from now on.
    let soon = Duration::from_secs(1);
    let answer = ask_by_packet(&client, &plain_question(b"other"), soon).await;
    assert!(answer.expect("an answer").ends_with(&TRUE));
}

/// The system tells that nobody has the port, so that there is nothing to wait for.
#[tokio::test]
async fn a_server_that_is_not_there_is_not_waited_for() {
    let nobody = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .and_then(|socket| socket.local_addr())
        .expect("a port");
    let good =
        names_from(|question, _| Some(answer_with(question, [question[0], question[1]], TRUE)))
            .await;
    let dns = format!(
        "nameserver: ['{nobody}'], fallback: ['127.0.0.1:{good}'], fallback-filter: {{geoip: false}}"
    );
    let (_core, address, _) = start_dns_with(&dns, "").await;
    let client = client_of(address).await;
    let soon = Duration::from_secs(2);
    let answer = ask_by_packet(&client, &plain_question(b"other"), soon).await;
    assert!(answer.expect("an answer").ends_with(&TRUE));
}

/// An address of the old profile may belong to another name in the new one.
#[tokio::test]
async fn a_client_of_the_dns_port_that_stays_goes_by_the_new_profile() {
    let dns = "enhanced-mode: fake-ip, fake-ip-range: 198.18.0.1/16, nameserver: ['192.0.2.2']";
    let (core, address, profile) = start_dns_with(dns, "").await;
    let mut stays = TcpStream::connect(address).await.expect("the core");
    let mut ask = async |name| {
        let asked = plain_question(name);
        let length = u16::try_from(asked.len()).expect("a short one");
        let asked = [&length.to_be_bytes()[..], &asked].concat();
        stays.write_all(&asked).await.expect("the core");
        let length = timeout(LONG, stays.read_u16()).await.expect("soon");
        let mut answer = vec![0; usize::from(length.expect("an answer"))];
        stays.read_exact(&mut answer).await.expect("an answer");
        answer
    };
    ask(b"first").await;
    core.change(config(&profile)).await.expect("a change");
    let second = ask(b"other").await;
    let client = client_of(address).await;
    let third = ask_by_packet(&client, &plain_question(b"third"), LONG).await;
    let third = third.expect("an answer");
    assert_ne!(second[second.len() - 4..], third[third.len() - 4..]);
}

/// Starts a core that makes up addresses, and answers for all servers of DNS.
async fn start_making_up() -> (Core, SocketAddr, String) {
    let more = "hosts: {'+.example': 127.0.0.1}\nproxies: [{name: dns, type: dns}]\nrules: ['DST-PORT,53,dns', 'MATCH,DIRECT']\ndns: {enable: true, ipv6: false, use-hosts: false, use-system-hosts: false, enhanced-mode: fake-ip, fake-ip-range: 198.18.0.1/16, nameserver: ['192.0.2.2']}";
    let (core, address) = start(more).await;
    (
        core,
        address,
        format!("mixed-port: {}\n{more}", address.port()),
    )
}

/// The packet of SOCKS that goes to an address.
fn packet_to(address: &[u8], port: u16) -> Vec<u8> {
    [&[0, 0, 0, 1], address, &port.to_be_bytes(), b"x"].concat()
}

/// A program may send packets from the same port for as long as it runs.
#[tokio::test]
async fn a_client_that_goes_on_sending_goes_by_the_new_profile() {
    let (core, address, profile) = start_making_up().await;
    let target = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a socket");
    let port = target.local_addr().expect("an address").port();
    let (asks, sends) = (client_of(address).await, client_of(address).await);
    let mut made_up = Vec::new();
    for name in [b"first", b"other"] {
        // Both clients are there before and after.
        let answer = ask_by_packet(&asks, &question(name), LONG).await;
        let answer = answer.expect("an answer");
        made_up.push(answer[answer.len() - 4..].to_vec());
        let to = made_up.last().expect("an address");
        sends.send(&packet_to(to, port)).await.expect("the core");
        let came = timeout(Duration::from_secs(3), target.recv_from(&mut [0; 10])).await;
        assert!(came.is_ok(), "nothing comes for {to:?}");
        core.change(config(&profile)).await.expect("a change");
    }
    // Nobody else gets what the first one was told after the change.
    let other = client_of(address).await;
    let answer = ask_by_packet(&other, &question(b"third"), LONG).await;
    let answer = answer.expect("an answer");
    assert!(!made_up.iter().any(|known| answer.ends_with(known)));
}

/// A packet that leads nowhere takes only itself away.
#[tokio::test]
async fn a_bad_packet_does_not_take_the_next_one_away() {
    let (_core, address, _) = start_making_up().await;
    let target = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a socket");
    let port = target.local_addr().expect("an address").port();
    for _ in 0..20 {
        let client = client_of(address).await;
        // Nobody was told this address.
        let unknown = packet_to(&[198, 18, 77, 77], port);
        client.send(&unknown).await.expect("the core");
        let good = packet_to(&[127, 0, 0, 1], port);
        client.send(&good).await.expect("the core");
        let came = timeout(Duration::from_secs(2), target.recv_from(&mut [0; 10])).await;
        assert!(came.is_ok(), "the good one is gone, too");
    }
}

/// A server of DNS may fail once, as it does right after the network changed.
#[tokio::test]
async fn a_name_that_is_not_found_at_once_does_not_cost_a_packet() {
    let count = std::sync::atomic::AtomicUsize::new(0);
    let port = names_from(move |question, _| {
        let id = [question[0], question[1]];
        if count.fetch_add(1, std::sync::atomic::Ordering::Relaxed) > 0 {
            return Some(answer_with(question, id, [127, 0, 0, 1]));
        }
        let failed = [0x81, 0x82, 0, 1, 0, 0, 0, 0, 0, 0];
        Some([&id[..], &failed, &question[12..]].concat())
    })
    .await;
    let dns = format!(
        "ipv6: false\ndns: {{enable: true, ipv6: false, use-system-hosts: false, nameserver: ['127.0.0.1:{port}']}}"
    );
    let (_core, address) = start(&dns).await;
    let target = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a socket");
    let port = target.local_addr().expect("an address").port();
    let client = client_of(address).await;
    let packet = [
        &b"\0\0\0\x03\x0dother.example"[..],
        &port.to_be_bytes(),
        b"x",
    ]
    .concat();
    client.send(&packet).await.expect("the core");
    let came = timeout(Duration::from_secs(4), target.recv_from(&mut [0; 10])).await;
    assert!(came.is_ok(), "the packet is lost");
}

/// A client that asks first does not send what it has if the answer is no. Its next request must not be taken for that.
#[tokio::test]
async fn a_client_that_asked_first_is_not_waited_for() {
    let web = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let target = web.local_addr().expect("an address");
    let (_core, address) = start("authentication: ['me:pw']").await;
    for host in [target.to_string(), String::new()] {
        let mut client = TcpStream::connect(address).await.expect("the core");
        let login = if host.is_empty() {
            "Proxy-Authorization: Basic bWU6cHc=\r\n"
        } else {
            ""
        };
        let scheme = if host.is_empty() { "" } else { "http://" };
        let request = format!(
            "POST {scheme}{host}/ HTTP/1.1\r\n{login}Proxy-Connection: keep-alive\r\nExpect: 100-continue\r\nContent-Length: 5000\r\n\r\n"
        );
        client
            .write_all(request.as_bytes())
            .await
            .expect("the core");
        let (answer, is_over) = read_for(&mut client, Duration::from_secs(5)).await;
        let answer = String::from_utf8_lossy(&answer);
        let status = if host.is_empty() { "400" } else { "407" };
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status}")),
            "{answer}"
        );
        assert!(is_over && answer.contains("Connection: close"), "{answer}");
    }
}

/// What is no request could mean something else to the server than it does here.
#[tokio::test]
async fn a_line_that_is_no_request_goes_nowhere() {
    let web = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let target = web.local_addr().expect("an address");
    let (_core, address) = start("").await;
    for (method, version) in [
        ("GET\rX:", "HTTP/1.1"),
        ("G(T", "HTTP/1.1"),
        ("", "HTTP/1.1"),
        ("GET", "HTTP/x"),
        ("GET", "HTTP/1.1 x"),
        ("GET", "HTTP/1.1\rX: y"),
    ] {
        let mut client = TcpStream::connect(address).await.expect("the core");
        let request = format!("{method} http://{target}/ {version}\r\nHost: {target}\r\n\r\n");
        client
            .write_all(request.as_bytes())
            .await
            .expect("the core");
        let (answer, is_over) = read_for(&mut client, Duration::from_secs(2)).await;
        assert!(is_over && answer.is_empty(), "{request:?}");
    }
    let came = timeout(Duration::from_millis(100), web.accept()).await;
    assert!(came.is_err(), "it was passed on");
}

/// Whoever relays packets has to go with the core, or the next core does not get the port.
#[tokio::test]
async fn a_dropped_core_lets_its_clients_go() {
    let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a socket");
    let port = echo.local_addr().expect("an address").port();
    let (core, address) = start("").await;
    let client = client_of(address).await;
    let packet = packet_to(&[127, 0, 0, 1], port);
    client.send(&packet).await.expect("the core");
    let mut buffer = [0; 100];
    let (_, way_out) = timeout(LONG, echo.recv_from(&mut buffer))
        .await
        .expect("soon")
        .expect("a packet");
    drop(core);
    let end = Instant::now() + LONG;
    for place in [address, way_out] {
        while UdpSocket::bind(place).await.is_err() {
            assert!(Instant::now() < end, "it still has {place}");
            sleep(Duration::from_millis(20)).await;
        }
    }
    echo.send_to(b"late", way_out).await.expect("a socket");
    let came = timeout(Duration::from_millis(300), client.recv(&mut buffer)).await;
    assert!(!matches!(came, Ok(Ok(_))), "it still hands on");
}

/// A profile with long lists takes much room, and a connection may stay open for days.
#[tokio::test]
async fn nobody_keeps_an_old_profile() {
    let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let target = echo.local_addr().expect("an address");
    let packets = UdpSocket::bind(target).await.expect("a socket");
    let (core, address, profile) = start_making_up().await;
    let old = std::sync::Arc::downgrade(&core.hub.now());
    // One that says nothing yet, one that is connected, one that asks for names over a stream, and the same with packets.
    let mut idle = TcpStream::connect(address).await.expect("the core");
    idle.write_all(b"G").await.expect("the core");
    let _connected = connect(address, &target.to_string()).await;
    let _server = echo.accept().await.expect("the core");
    let mut names = connect(address, "192.0.2.1:53").await;
    let asked = plain_question(b"first");
    let length = u16::try_from(asked.len()).expect("a short one");
    let asked = [&length.to_be_bytes()[..], &asked].concat();
    names.write_all(&asked).await.expect("the core");
    names.read_u16().await.expect("an answer");
    let (sends, asks) = (client_of(address).await, client_of(address).await);
    let packet = packet_to(&[127, 0, 0, 1], target.port());
    sends.send(&packet).await.expect("the core");
    let came = timeout(LONG, packets.recv_from(&mut [0; 10])).await;
    came.expect("soon").expect("a packet");
    let answer = ask_by_packet(&asks, &question(b"first"), LONG).await;
    answer.expect("an answer");

    core.change(config(&profile)).await.expect("a change");
    let end = Instant::now() + Duration::from_secs(3);
    while old.strong_count() > 0 {
        assert!(Instant::now() < end, "{} keep it", old.strong_count());
        sleep(Duration::from_millis(20)).await;
    }
    // All of them are still served.
    sends.send(&packet).await.expect("the core");
    let came = timeout(LONG, packets.recv_from(&mut [0; 10])).await;
    came.expect("soon").expect("a packet");
    let answer = ask_by_packet(&asks, &question(b"other"), LONG).await;
    answer.expect("an answer");
    names.write_all(&asked).await.expect("the core");
    timeout(LONG, names.read_u8())
        .await
        .expect("soon")
        .expect("an answer");
}

/// The same with a client of the port for DNS.
#[tokio::test]
async fn nobody_who_asks_for_names_keeps_an_old_profile() {
    let (core, address, profile) = start_dns_with("nameserver: ['192.0.2.2']", "").await;
    let old = std::sync::Arc::downgrade(&core.hub.now());
    let _stays = TcpStream::connect(address).await.expect("the core");
    let client = client_of(address).await;
    let answer = ask_by_packet(&client, &plain_question(b"which"), LONG).await;
    answer.expect("an answer");
    core.change(config(&profile)).await.expect("a change");
    let end = Instant::now() + Duration::from_secs(3);
    while old.strong_count() > 0 {
        assert!(Instant::now() < end, "someone keeps it");
        sleep(Duration::from_millis(20)).await;
    }
}

/// Nobody could tell why an upgrade for `wss:` leads nowhere if there was no answer.
#[tokio::test]
async fn an_upgrade_that_is_refused_is_answered() {
    let web = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let target = web.local_addr().expect("an address");
    let (_core, address) = start("").await;
    for scheme in ["wss", "https"] {
        let mut client = TcpStream::connect(address).await.expect("the core");
        let request = format!(
            "GET {scheme}://{target}/ HTTP/1.1\r\nHost: {target}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
        );
        client
            .write_all(request.as_bytes())
            .await
            .expect("the core");
        let (answer, _) = read_for(&mut client, Duration::from_secs(2)).await;
        assert!(answer.starts_with(b"HTTP/1.1 502"), "{scheme}");
    }
    let came = timeout(Duration::from_millis(100), web.accept()).await;
    assert!(came.is_err(), "it was sent as it is");
}

/// Someone may end a connection that neither side would end.
#[tokio::test]
async fn a_connection_can_be_ended_from_outside() {
    let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let target = echo.local_addr().expect("an address");
    let packets = UdpSocket::bind(target).await.expect("a socket");
    let (core, address) = start("").await;
    let mut client = connect(address, &target.to_string()).await;
    let (mut server, _) = echo.accept().await.expect("the core");
    let sends = client_of(address).await;
    let packet = packet_to(&[127, 0, 0, 1], target.port());
    sends.send(&packet).await.expect("the core");
    let mut buffer = [0; 10];
    let came = timeout(LONG, packets.recv_from(&mut buffer)).await;
    let (_, way_out) = came.expect("soon").expect("a packet");
    let tunnel = core.hub.now();
    let open = tunnel.connections.all();
    assert_eq!(open.len(), 2);
    open.iter().for_each(|one| one.close());
    let (_, client_is_over) = read_for(&mut client, LONG).await;
    let (_, server_is_over) = read_for(&mut server, LONG).await;
    assert!(client_is_over && server_is_over);
    let end = Instant::now() + LONG;
    while !tunnel.connections.all().is_empty() || UdpSocket::bind(way_out).await.is_err() {
        assert!(Instant::now() < end, "it is still there");
        sleep(Duration::from_millis(20)).await;
    }
}

/// Packets have no end, so that only silence tells that they are over.
#[tokio::test(start_paused = true)]
async fn a_client_that_sends_no_more_packets_is_forgotten() {
    let target = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a socket");
    let port = target.local_addr().expect("an address").port();
    let (core, address) = start("").await;
    let client = client_of(address).await;
    let packet = packet_to(&[127, 0, 0, 1], port);
    client.send(&packet).await.expect("the core");
    let connections = &core.hub.now().connections;
    let mut waited = Duration::ZERO;
    let pause = Duration::from_secs(5);
    while waited < Duration::from_secs(600) {
        sleep(pause).await;
        waited += pause;
        // The network does not go by the clock that jumps.
        std::thread::sleep(Duration::from_millis(5));
        if waited < Duration::from_secs(50) {
            continue;
        }
        if connections.all().is_empty() {
            break;
        }
    }
    target.try_recv(&mut [0; 10]).expect("the packet came");
    assert!(waited < Duration::from_secs(100), "it stays for {waited:?}");
}

/// What a profile asks for in vain is in the log of a core that opens, and of one that goes on with another profile.
#[tokio::test]
async fn what_has_no_effect_is_told_of() {
    let core = Core::new(config("ntp: {enable: true}\ngeo-auto-update: true")).expect("a core");
    let mut lines = core.hub.now().log.listen();
    let mut warnings = || {
        let all = std::iter::from_fn(|| lines.try_recv().ok());
        let all = all.filter(|line| line.level == LogLevel::Warning);
        all.map(|line| line.text).collect::<Vec<_>>()
    };
    let told = |what: &str| format!("{what}: not supported yet, and has no effect");
    core.open().await;
    assert_eq!(warnings(), [told("ntp"), told("geo-auto-update")]);
    let change = core.change(config("iptables: {enable: true}")).await;
    change.expect("a change");
    assert_eq!(warnings(), [told("iptables")]);
    core.change(config("")).await.expect("a change");
    assert!(warnings().is_empty());
}

/// What a server says that hangs up before it has heard all.
const EARLY: &[u8] = b"that is enough";
/// How many answers are awaited, one after the other.
const ANSWERS: usize = 40;

/// Has a server answer and hang up while clients still send, and counts the answers that arrive. `ready` opens a
/// connection through the core, up to where bytes just go through.
async fn count_early_answers(ready: impl AsyncFn(SocketAddr, SocketAddr) -> TcpStream) -> usize {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let target = listener.local_addr().expect("an address");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut start = [0; 1];
                stream.read_exact(&mut start).await?;
                if start == *b"G" {
                    // The request for an upgrade.
                    read_to(&mut stream, b"\r\n\r\n").await;
                    stream.write_all(SWITCHED).await?;
                }
                // Something is left unread, so that the system resets the connection.
                stream.read_exact(&mut [0; 1000]).await?;
                stream.write_all(EARLY).await
            });
        }
    });
    let (_core, address) = start("").await;
    let mut count = 0;
    for _ in 0..ANSWERS {
        let client = ready(address, target).await;
        let (mut reader, mut writer) = client.into_split();
        let sends = tokio::spawn(async move {
            let part = [b'x'; 10_000];
            for _ in 0..200 {
                if writer.write_all(&part).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
            writer
        });
        let mut read = Vec::new();
        let ended = timeout(LONG, reader.read_to_end(&mut read)).await;
        assert!(ended.is_ok(), "the client waits for ever");
        count += usize::from(read == EARLY);
        sends.await.expect("no panic");
    }
    count
}

const SWITCHED: &[u8] =
    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: echo\r\nConnection: Upgrade\r\n\r\n";

async fn connect_by_socks(core: SocketAddr, target: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(core).await.expect("the core");
    let port = target.port().to_be_bytes();
    let asked = [&[5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1][..], &port].concat();
    stream.write_all(&asked).await.expect("the core");
    let mut answer = [0; 12];
    stream.read_exact(&mut answer).await.expect("an answer");
    assert_eq!(answer[..4], [5, 0, 5, 0]);
    stream
}

async fn connect_by_upgrade(core: SocketAddr, target: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(core).await.expect("the core");
    let request = format!(
        "GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .expect("the core");
    read_to(&mut stream, b"\r\n\r\n").await;
    stream
}

#[tokio::test(flavor = "multi_thread")]
async fn an_early_answer_arrives_over_socks() {
    assert_eq!(count_early_answers(connect_by_socks).await, ANSWERS);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_early_answer_arrives_over_connect() {
    let ready = async |core, target: SocketAddr| connect(core, &target.to_string()).await;
    assert_eq!(count_early_answers(ready).await, ANSWERS);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_early_answer_arrives_after_an_upgrade() {
    assert_eq!(count_early_answers(connect_by_upgrade).await, ANSWERS);
}

/// Waits until the core has no connection any more, and tells how long that took.
async fn until_none(core: &Core) -> Duration {
    let (start, tunnel) = (Instant::now(), core.hub.now());
    while !tunnel.connections.all().is_empty() {
        assert!(start.elapsed() < LONG * 2, "it is still there");
        sleep(Duration::from_millis(20)).await;
    }
    start.elapsed()
}

/// Resets a connection, as the system does when a program is gone.
fn reset(stream: TcpStream) {
    stream.set_zero_linger().expect("a socket");
}

#[tokio::test(flavor = "multi_thread")]
async fn nobody_stays_with_an_end_that_is_gone() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let target = listener.local_addr().expect("an address");
    let (core, address) = start("").await;
    for is_upgrade in [false, true] {
        let both = async || {
            let accepts = async {
                let (mut server, _) = listener.accept().await.expect("a client");
                if is_upgrade {
                    read_to(&mut server, b"\r\n\r\n").await;
                    server.write_all(SWITCHED).await.expect("the core");
                }
                server
            };
            let (mut client, mut server) = if is_upgrade {
                tokio::join!(connect_by_upgrade(address, target), accepts)
            } else {
                tokio::join!(connect_by_socks(address, target), accepts)
            };
            // Before this the core may still connect, and would do so again.
            client.write_all(b"x").await.expect("the core");
            read_to(&mut server, b"x").await;
            (client, server)
        };
        // The one who stays says nothing and does not close.
        let (client, mut server) = both().await;
        reset(client);
        assert!(read_for(&mut server, LONG).await.1, "the server waits");
        assert!(until_none(&core).await < LONG / 5);

        let (mut client, server) = both().await;
        reset(server);
        assert!(read_for(&mut client, LONG).await.1, "the client waits");
        assert!(until_none(&core).await < LONG / 5);

        let (mut client, mut server) = both().await;
        server.write_all(EARLY).await.expect("the core");
        let mut read = [0; EARLY.len()];
        client.read_exact(&mut read).await.expect("the answer");
        reset(server);
        assert!(read_for(&mut client, LONG).await.1, "the client waits");
        until_none(&core).await;

        // Someone may end it while it is only waited for the client to stop.
        let (mut client, mut server) = both().await;
        server.write_all(EARLY).await.expect("the core");
        client.read_exact(&mut read).await.expect("the answer");
        reset(server);
        assert!(read_for(&mut client, LONG).await.1, "the client waits");
        for open in core.hub.now().connections.all() {
            open.close();
        }
        assert!(until_none(&core).await < LONG / 5);
    }
}
