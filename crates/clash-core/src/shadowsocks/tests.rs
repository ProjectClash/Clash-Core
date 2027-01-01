//! Holds what goes over the wire to `parity/shadowsocks`, and tries what a broken or hostile server may send.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

use super::address::Address;
use super::cipher::{NONCE, TAG};
use super::keys::{Block, Key};
use super::method::{Kind, METHODS};
use super::{Server, connect, header, packets, tcp, udp};
use crate::config::proxy_options::Shadowsocks;
use crate::packets::{BoxPackets, Direct, Packets};
use crate::stream::BoxStream;

/// When everything in `parity/shadowsocks` happens.
const NOW: u64 = 1_800_000_000;
const LONG: Duration = Duration::from_secs(20);

#[derive(Deserialize)]
struct Cases<T> {
    cases: BTreeMap<String, T>,
}

#[derive(Deserialize)]
struct Case {
    cipher: String,
    keys: usize,
    target: String,
    says: Vec<usize>,
    hears: Vec<usize>,
    packets: Vec<Sent>,
}

#[derive(Deserialize)]
struct Sent {
    to: SocketAddr,
    length: usize,
}

#[derive(Deserialize)]
struct Answer {
    request: String,
    response: String,
    sent: Option<Vec<String>>,
    received: Option<Vec<String>>,
}

fn read<T: serde::de::DeserializeOwned>(what: &str) -> BTreeMap<String, T> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../parity/shadowsocks");
    let text = fs::read(root.join(what).join("talks.json")).expect("a file");
    let all: Cases<T> = serde_json::from_slice(&text).expect("cases");
    all.cases
}

fn talks() -> Vec<(String, Case, Answer)> {
    let answers = read("answers").into_iter();
    let all = read("cases").into_iter().zip(answers);
    all.map(|((name, case), (same, answer))| {
        assert_eq!(name, same);
        (name, case, answer)
    })
    .collect()
}

fn from_hex(text: &str) -> Vec<u8> {
    let digit = |at: usize| u8::from_str_radix(&text[at..at + 2], 16).expect("hex");
    (0..text.len()).step_by(2).map(digit).collect()
}

/// What both ends say: as many bytes as asked for.
fn pattern(count: usize) -> Vec<u8> {
    (0..count).map(|at| (at % 251) as u8).collect()
}

/// A server with a password that is made up, or so many keys.
fn server_with(cipher: &str, keys: usize, password: &str) -> Server {
    let length = if cipher.contains("128") { 16 } else { 32 };
    let key = |index: usize| {
        let key: Vec<_> = (0..length).map(|at| (16 * index + at) as u8).collect();
        crate::base64::encode(&key)
    };
    let password = match keys {
        0 => password.to_owned(),
        _ => (0..keys).map(key).collect::<Vec<_>>().join(":"),
    };
    let options = Shadowsocks {
        server: "example.com".to_owned(),
        port: 8388,
        cipher: cipher.to_owned(),
        password,
        ..Shadowsocks::default()
    };
    Server::new(&options).expect("a cipher")
}

fn server(cipher: &str, keys: usize) -> Server {
    server_with(cipher, keys, "made up")
}

fn target(text: &str) -> Address<'_> {
    match text.parse() {
        Ok(ip) => Address::Ip(ip),
        Err(_) => {
            let (name, port) = text.rsplit_once(':').expect("a port");
            Address::Name(name, port.parse().expect("a port"))
        }
    }
}

/// Every cipher that is there, with how many keys it takes.
fn ciphers() -> impl Iterator<Item = (&'static str, usize, Kind)> {
    let there = METHODS.iter().filter(|method| {
        let secret = match method.kind {
            Kind::Plain => super::Secret::None,
            _ => super::Secret::Password(b"made up".to_vec()),
        };
        Server::with(method, secret).is_some()
    });
    there.map(|method| {
        let keys = matches!(method.kind, Kind::Sealed2022 { .. }).into();
        (method.name, keys, method.kind)
    })
}

/// A wire that gives what it holds in pieces of every size, and keeps what is written.
#[derive(Clone, Default)]
struct Wire {
    held: VecDeque<u8>,
    written: Arc<Mutex<Vec<u8>>>,
    turn: usize,
}

impl Wire {
    fn new(held: Vec<u8>) -> Self {
        Self {
            held: held.into(),
            ..Self::default()
        }
    }

    /// How much goes this time. Every third time there is nothing yet.
    fn piece(&mut self, cx: &Context<'_>) -> Option<usize> {
        self.turn += 1;
        if self.turn.is_multiple_of(3) {
            cx.waker().wake_by_ref();
            return None;
        }
        Some([1, 7, 30, 2, 5000, 17][self.turn % 6])
    }
}

impl AsyncRead for Wire {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Some(piece) = self.piece(cx) else {
            return Poll::Pending;
        };
        let count = piece.min(buf.remaining()).min(self.held.len());
        for byte in self.held.drain(..count) {
            buf.put_slice(&[byte]);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Wire {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Some(piece) = self.piece(cx) else {
            return Poll::Pending;
        };
        let count = piece.min(buf.len());
        self.written.lock().expect("no panic").extend(&buf[..count]);
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Finds out with which salt and how much padding a request was written.
fn chance_of(server: &Server, request: &[u8], to: Address<'_>) -> tcp::Chance {
    let salt = request[..server.method.salt].to_vec();
    let mut padding = 0;
    if let Kind::Sealed2022 { .. } = server.method.kind {
        let start = salt.len() + 16 * (server.keys.len() - 1);
        let mut first = request[start..start + header::REQUEST + TAG].to_vec();
        let cipher = server.of_session(&salt).expect("a cipher");
        cipher.open(&[0; NONCE], &mut first).expect("a header");
        let mut address = Vec::new();
        to.write(&mut address).expect("an address");
        let length = u16::from_be_bytes([first[9], first[10]]);
        padding = length - 2 - address.len() as u16;
    }
    tcp::Chance {
        salt,
        now: NOW,
        padding,
    }
}

#[tokio::test]
async fn connections_are_as_in_the_reference() {
    let mut count = 0;
    for (name, case, answer) in talks() {
        let (request, response) = (from_hex(&answer.request), from_hex(&answer.response));
        let server = server(&case.cipher, case.keys);
        let to = target(&case.target);
        let chance = chance_of(&server, &request, to);
        let wire = Wire::new(response);
        let written = Arc::clone(&wire.written);
        let stream = tcp::begin(&server, Box::new(wire), to, chance, || NOW).await;
        let mut stream = stream.expect("a stream");
        for length in case.says {
            stream.write_all(&pattern(length)).await.expect("a wire");
        }
        stream.flush().await.expect("a wire");
        assert!(*written.lock().expect("no panic") == request, "{name}");
        if answer.response.is_empty() {
            continue;
        }
        count += 1;
        for length in case.hears {
            let mut bytes = vec![0; length];
            stream.read_exact(&mut bytes).await.expect(&name);
            assert!(bytes == pattern(length), "{name}");
        }
        // Then it is over, and not broken.
        assert_eq!(stream.read(&mut [0; 9]).await.expect(&name), 0);
    }
    assert!(count >= 37, "only {count}");
}

/// The session of a packet of the edition of 2022, and what made it another one.
fn packet_chance(server: &Server, packet: &[u8]) -> (u64, udp::Chance) {
    let mut front = [0; NONCE];
    let session_of = |head: &[u8]| u64::from_be_bytes(head[..8].try_into().expect("8 bytes"));
    if !matches!(server.method.kind, Kind::Sealed2022 { .. }) {
        front[..server.method.salt].copy_from_slice(&packet[..server.method.salt]);
        let padding = 0;
        return (
            0,
            udp::Chance {
                front,
                now: NOW,
                padding,
            },
        );
    }
    let (session, opened) = if server.method.name.contains("chacha") {
        front[..24].copy_from_slice(&packet[..24]);
        let cipher = super::Sealing::long(server.method.name, &server.keys[0]).expect("a cipher");
        let mut opened = packet[24..].to_vec();
        cipher.open(&front, &mut opened).expect("a packet");
        (session_of(&opened), opened[16..].to_vec())
    } else {
        let mut head: [u8; 16] = packet[..16].try_into().expect("16 bytes");
        Block::new(&server.keys[0])
            .expect("a key")
            .decrypt(&mut head);
        let mut opened = packet[16 * server.keys.len()..].to_vec();
        let mut nonce = [0; NONCE];
        nonce[..12].copy_from_slice(&head[4..]);
        let cipher = server.of_session(&head[..8]).expect("a cipher");
        cipher.open(&nonce, &mut opened).expect("a packet");
        (session_of(&head), opened)
    };
    let padding = u16::from_be_bytes([opened[9], opened[10]]);
    (
        session,
        udp::Chance {
            front,
            now: NOW,
            padding,
        },
    )
}

#[test]
fn packets_are_as_in_the_reference() {
    let mut count = 0;
    for (name, case, answer) in talks() {
        let server = server(&case.cipher, case.keys);
        let sent: Vec<_> = answer
            .sent
            .iter()
            .flatten()
            .map(|one| from_hex(one))
            .collect();
        let Some(first) = sent.first() else { continue };
        let (session, _) = packet_chance(&server, first);
        let post = udp::Post::new(&server, session).expect("a cipher");
        for (packet, want) in case.packets.iter().zip(&sent) {
            let (_, chance) = packet_chance(&server, want);
            let mut out = Vec::new();
            let held = pattern(packet.length);
            post.write(&chance, &held, Address::Ip(packet.to), &mut out)
                .expect("a packet");
            assert!(out == *want, "{name} to {}", packet.to);
        }
        for (packet, came) in case.packets.iter().zip(answer.received.iter().flatten()) {
            count += 1;
            let mut came = from_hex(came);
            let (from, held) = post.read(&mut came, NOW).expect(&name);
            assert_eq!(from, Address::Ip(packet.to), "{name}");
            assert!(held == pattern(packet.length), "{name}");
        }
    }
    assert!(count >= 100, "only {count}");
}

/// The talks with each cipher of its own.
fn each_cipher() -> impl Iterator<Item = (Server, Case, Answer)> {
    let all = talks().into_iter();
    all.filter(|(name, ..)| name.starts_with("ciphers/") || name.starts_with("keys/two"))
        .map(|(_, case, answer)| (server(&case.cipher, case.keys), case, answer))
}

/// Reads an answer to the end. Gives what came, and how it went.
async fn hear(
    server: &Server,
    case: &Case,
    answer: &Answer,
    response: Vec<u8>,
    clock: fn() -> u64,
) -> (Vec<u8>, io::Result<usize>) {
    let to = target(&case.target);
    let chance = chance_of(
        &self::server(&case.cipher, case.keys),
        &from_hex(&answer.request),
        to,
    );
    let stream = tcp::begin(server, Box::new(Wire::new(response)), to, chance, clock).await;
    let mut read = Vec::new();
    let end = stream.expect("a stream").read_to_end(&mut read).await;
    (read, end)
}

#[tokio::test]
async fn a_changed_byte_is_noticed() {
    for (server, case, answer) in each_cipher() {
        let response = from_hex(&answer.response);
        let right: Vec<u8> = case
            .hears
            .iter()
            .flat_map(|count| pattern(*count))
            .collect();
        let is_sealed = matches!(server.method.kind, Kind::Sealed | Kind::Sealed2022 { .. });
        for at in 0..response.len() {
            let mut changed = response.clone();
            changed[at] ^= 1;
            let (read, end) = hear(&server, &case, &answer, changed, || NOW).await;
            if is_sealed {
                let why = end.expect_err("an error").to_string();
                assert!(why.starts_with("Clash Core: "), "{why}");
                assert!(why.contains("message authentication fail"), "{why}");
                assert!(right.starts_with(&read) && read.len() < right.len());
            }
        }
    }
}

#[tokio::test]
async fn a_connection_that_is_cut_short_gives_nothing_wrong() {
    for (server, case, answer) in each_cipher() {
        let response = from_hex(&answer.response);
        let right: Vec<u8> = case
            .hears
            .iter()
            .flat_map(|count| pattern(*count))
            .collect();
        let mut clean = 0;
        for end in 0..response.len() {
            let (read, over) =
                hear(&server, &case, &answer, response[..end].to_vec(), || NOW).await;
            assert!(right.starts_with(&read));
            match over {
                Ok(_) => clean += 1,
                Err(why) => assert_eq!(why.to_string(), "Clash Core: unexpected EOF"),
            }
        }
        if matches!(server.method.kind, Kind::Sealed | Kind::Sealed2022 { .. }) {
            // Before the first byte, behind the salt, and between two chunks. The edition of 2022 has the first of
            // them in its header.
            let expected = if case.keys > 0 { 2 } else { 3 };
            assert_eq!(clean, expected, "{}", case.cipher);
        }
    }
}

#[tokio::test]
async fn another_password_opens_nothing() {
    for (server, case, answer) in each_cipher() {
        if server.method.kind == Kind::Plain {
            continue;
        }
        let mut other = server_with(&case.cipher, case.keys, "another");
        if case.keys > 0 {
            other.keys = vec![Key::new(&vec![0xee; server.method.key]).expect("a key")];
        }
        let response = from_hex(&answer.response);
        let (read, end) = hear(&other, &case, &answer, response, || NOW).await;
        let post = udp::Post::new(&other, 0).expect("a cipher");
        let mut packet = from_hex(&answer.received.as_ref().expect("packets")[0]);
        let opened = post.read(&mut packet, NOW);
        if server.method.kind == Kind::Unchecked {
            // Nothing tells that it is wrong. It is not what was said, though.
            assert!(!read.starts_with(&pattern(7)));
            assert!(!matches!(opened, Ok((Address::Ip(from), _)) if from == case.packets[0].to));
        } else {
            assert!(read.is_empty() && end.is_err(), "{}", case.cipher);
            assert!(opened.is_err(), "{}", case.cipher);
        }
    }
}

#[tokio::test]
async fn an_answer_has_to_be_of_now_and_for_us() {
    for (server, case, answer) in each_cipher().filter(|(_, case, _)| case.keys > 0) {
        let response = from_hex(&answer.response);
        let late: fn() -> u64 = || NOW + 31;
        let (read, end) = hear(&server, &case, &answer, response.clone(), late).await;
        assert!(read.is_empty());
        assert_eq!(
            end.expect_err("an error").to_string(),
            "Clash Core: bad timestamp: received 1800000000, diff 31s"
        );
        // The same answer once more, to another request.
        let chance = tcp::Chance {
            salt: vec![9; server.method.salt],
            now: NOW,
            padding: 1,
        };
        let wire = Box::new(Wire::new(response));
        let stream = tcp::begin(&server, wire, target(&case.target), chance, || NOW).await;
        let why = stream.expect("a stream").read(&mut [0; 9]).await;
        assert_eq!(
            why.expect_err("an error").to_string(),
            "Clash Core: bad request salt"
        );
    }
}

#[tokio::test]
async fn a_stream_that_failed_stays_broken() {
    let (server, case, answer) = each_cipher().nth(1).expect("a cipher");
    let mut response = from_hex(&answer.response);
    response[20] ^= 1;
    let to = target(&case.target);
    let chance = chance_of(&server, &from_hex(&answer.request), to);
    let stream = tcp::begin(&server, Box::new(Wire::new(response)), to, chance, || NOW).await;
    let mut stream = stream.expect("a stream");
    for _ in 0..3 {
        assert!(stream.read(&mut [0; 9]).await.is_err());
    }
}

#[test]
fn a_broken_packet_is_an_error() {
    for (server, case, answer) in each_cipher() {
        let packet = from_hex(&answer.received.as_ref().expect("packets")[0]);
        let first = from_hex(&answer.sent.as_ref().expect("packets")[0]);
        let (session, _) = packet_chance(&server, &first);
        let post = udp::Post::new(&server, session).expect("a cipher");
        let is_sealed = matches!(server.method.kind, Kind::Sealed | Kind::Sealed2022 { .. });
        for at in 0..packet.len() {
            let mut changed = packet.clone();
            changed[at] ^= 1;
            let read = post.read(&mut changed, NOW);
            assert!(!is_sealed || read.is_err(), "{} {at}", case.cipher);
            let read = post.read(&mut packet[..at].to_vec(), NOW).is_err();
            assert!(!is_sealed || read, "{} {at}", case.cipher);
        }
        // None of this keeps out the right one.
        assert!(
            post.read(&mut packet.clone(), NOW).is_ok(),
            "{}",
            case.cipher
        );
        if case.keys > 0 {
            let why = |now, packet: &[u8]| {
                let read = post.read(&mut packet.to_vec(), now).map(|_| ());
                read.expect_err("an error").to_string()
            };
            assert_eq!(why(NOW, &packet), "Clash Core: packet id not unique");
            let next = from_hex(&answer.received.as_ref().expect("packets")[1]);
            assert_eq!(
                why(NOW + 31, &next),
                "Clash Core: bad timestamp: received 1800000000, diff 31s"
            );
            let other = udp::Post::new(&server, session ^ 1).expect("a cipher");
            let read = other.read(&mut next.clone(), NOW).map(|_| ());
            assert_eq!(
                read.expect_err("an error").to_string(),
                "Clash Core: bad client session id"
            );
        }
    }
}

/// Gives packets one after the other, and then none.
struct Queue(Mutex<VecDeque<Vec<u8>>>);

impl Packets for Queue {
    fn poll_send(&self, _: &mut Context<'_>, _: &[u8], to: SocketAddr) -> Poll<io::Result<()>> {
        assert_eq!(to, "192.0.2.7:8388".parse().expect("an address"));
        Poll::Ready(Ok(()))
    }

    fn poll_receive(
        &self,
        _: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        let Some(packet) = self.0.lock().expect("no panic").pop_front() else {
            return Poll::Pending;
        };
        room.put_slice(&packet);
        Poll::Ready(Ok("192.0.2.7:8388".parse().expect("an address")))
    }
}

#[tokio::test]
async fn packets_that_are_wrong_are_dropped_and_others_come() {
    let server = server("aes-128-gcm", 0);
    let post = udp::Post::new(&server, 0).expect("a cipher");
    let sealed = |from: Address<'_>, held: &[u8]| {
        let chance = udp::Chance {
            front: [3; NONCE],
            now: NOW,
            padding: 0,
        };
        let mut out = Vec::new();
        post.write(&chance, held, from, &mut out).expect("a packet");
        out
    };
    let from: SocketAddr = "192.0.2.1:53".parse().expect("an address");
    let mut broken = sealed(Address::Ip(from), b"one");
    broken[30] ^= 1;
    let all = [
        broken,
        Vec::new(),
        vec![1; 9],
        sealed(Address::Name("example.com", 53), b"from a name"),
        sealed(Address::Ip(from), b"two"),
        sealed(Address::Ip(from), b""),
        sealed(Address::Ip(from), b"too long for the room"),
    ];
    let inner = Box::new(Queue(Mutex::new(all.into())));
    let at = "192.0.2.7:8388".parse().expect("an address");
    let through = packets(&server, inner, at).expect("a way out");
    through.send(b"hello", from).await.expect("a way out");
    let mut room = [0; 4];
    for held in [&b"two"[..], b"", b"too "] {
        assert_eq!(
            through.receive(&mut room).await.expect("a packet"),
            (held.len(), from)
        );
        assert_eq!(&room[..held.len()], held);
    }
    let nothing = timeout(Duration::from_millis(20), through.receive(&mut room));
    assert!(nothing.await.is_err());
}

#[tokio::test]
async fn a_target_without_a_name_is_refused_before_anything_is_sent() {
    let wire = Wire::default();
    let written = Arc::clone(&wire.written);
    let to = Address::Name("not a name", 80);
    let stream = connect(&server("aes-128-gcm", 0), Box::new(wire), to).await;
    let why = stream.err().expect("an error").to_string();
    assert_eq!(why, "Clash Core: unsupported address");
    assert!(written.lock().expect("no panic").is_empty());
}

/// Sends back what it gets, until the other end says no more.
async fn echo() -> (SocketAddr, SocketAddr) {
    let local = (Ipv4Addr::LOCALHOST, 0);
    let listener = TcpListener::bind(local).await.expect("a port");
    let socket = UdpSocket::bind(local).await.expect("a port");
    let ends = (
        listener.local_addr().expect("an address"),
        socket.local_addr().expect("an address"),
    );
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
                // Only what comes behind the end shows that it went through.
                let _ = writer.write_all(b"over").await;
                let _ = writer.shutdown().await;
            });
        }
    });
    tokio::spawn(async move {
        let mut buffer = vec![0; 65535];
        while let Ok((count, from)) = socket.recv_from(&mut buffer).await {
            let _ = socket.send_to(&buffer[..count], from).await;
        }
    });
    ends
}

/// A connection whose bytes go in small pieces.
struct Pieces(TcpStream);

impl AsyncRead for Pieces {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut byte = [0; 11];
        let mut piece = ReadBuf::new(&mut byte[..buf.remaining().min(11)]);
        std::task::ready!(Pin::new(&mut self.0).poll_read(cx, &mut piece))?;
        buf.put_slice(piece.filled());
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Pieces {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // The reference wants the head of a request of 2022 at once. What follows may come in any pieces.
        let count = if buf.len() < 1500 { buf.len() } else { 1001 };
        Pin::new(&mut self.0).poll_write(cx, &buf[..count])
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// Says a lot at once and hears it again, then says no more and hears the rest.
async fn talk(stream: BoxStream, long: usize) {
    let (mut reader, mut writer) = tokio::io::split(stream);
    for count in [1, 0, 100, 16_383, 16_384, 40_000, 3, long] {
        let said = pattern(count);
        let mut heard = vec![0; count];
        let says = async {
            writer.write_all(&said).await?;
            writer.flush().await
        };
        let (says, hears) = tokio::join!(says, reader.read_exact(&mut heard));
        says.expect("a server");
        hears.expect("an echo");
        assert!(said == heard, "{count} bytes came back as others");
    }
    writer.write_all(b"last").await.expect("a server");
    writer.shutdown().await.expect("a server");
    let mut rest = Vec::new();
    reader.read_to_end(&mut rest).await.expect("an end");
    assert_eq!(rest, b"lastover");
}

#[tokio::test]
#[ignore = "it needs the servers that `go test .` in parity/oracle opens"]
async fn it_speaks_to_the_servers_of_the_reference() {
    let servers = std::env::var("SHADOWSOCKS_SERVERS").expect("servers");
    let (streams, sockets) = echo().await;
    let mut count = 0;
    for line in servers.split(',') {
        let mut parts = line.split(' ');
        let (cipher, keys, port) = (parts.next(), parts.next(), parts.next());
        let (cipher, keys) = (cipher.expect("a cipher"), keys.expect("a count"));
        let port: u16 = port.expect("a port").parse().expect("a port");
        let server = server(cipher, keys.parse().expect("a count"));
        let at = SocketAddr::from((Ipv4Addr::LOCALHOST, port));

        let dial = async || TcpStream::connect(at).await.expect("a server");
        for (wire, long) in [
            (Box::new(dial().await) as BoxStream, 3_000_000),
            (Box::new(Pieces(dial().await)), 100_000),
        ] {
            let to = Address::Name("localhost", streams.port());
            let stream = connect(&server, wire, to).await.expect("a server");
            // The slowest ciphers take a while where nothing is optimized.
            let patience = Duration::from_secs(120);
            timeout(patience, talk(stream, long)).await.expect(line);
        }

        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("a port");
        let through: BoxPackets =
            packets(&server, Box::new(Direct(socket, ())), at).expect("a way out");
        let mut room = vec![0; 65535];
        // The server of the reference has room for 16 KiB, with all that is in front.
        for length in [5, 0, 1, 1200, 1472, 9000, 16_200, 0, 7] {
            let said = pattern(length);
            through.send(&said, sockets).await.expect("a server");
            let heard = timeout(LONG, through.receive(&mut room)).await;
            let (heard, from) = heard
                .unwrap_or_else(|_| panic!("{line}: {length} bytes"))
                .expect("a packet");
            assert_eq!(from, sockets);
            assert!(room[..heard] == said, "{line}: {length} bytes");
        }
        count += 1;
    }
    println!("spoke to {count} servers");
}

/// Takes everything, and gives what it holds as fast as it is asked for.
struct Memory {
    held: Arc<Vec<u8>>,
    at: usize,
}

impl AsyncRead for Memory {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let count = buf.remaining().min(self.held.len() - self.at);
        buf.put_slice(&self.held[self.at..self.at + count]);
        self.at += count;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Memory {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// What a server answers to a request with this salt: so many chunks of 16 KiB less one byte.
fn answer_of(server: &Server, asked: &[u8], chunks: usize) -> Vec<u8> {
    let salt = vec![5; server.method.salt];
    let mut out = salt.clone();
    if server.method.kind == Kind::Unchecked {
        let start = out.len();
        out.resize(start + chunks * 0x3fff, 1);
        let mut cipher = server.turning(&salt, true).expect("a cipher");
        cipher.turn(&mut out[start..]).expect("a keystream");
        return out;
    }
    let is_2022 = matches!(server.method.kind, Kind::Sealed2022 { .. });
    let cipher = if is_2022 {
        server.of_session(&salt)
    } else {
        server.behind_salt(&salt)
    };
    let cipher = cipher.expect("a cipher");
    let mut count = 0_u64;
    let mut seal = |bytes: &[u8]| {
        let mut nonce = [0; NONCE];
        nonce[..8].copy_from_slice(&count.to_le_bytes());
        count += 1;
        let start = out.len();
        out.extend(bytes);
        let tag = cipher.seal(&nonce, &mut out[start..]).expect("a tag");
        out.extend(tag);
    };
    let length = 0x3fff_u16.to_be_bytes();
    if is_2022 {
        seal(&[&[1], &NOW.to_be_bytes()[..], asked, &length].concat());
    }
    for at in 0..chunks {
        if at > 0 || !is_2022 {
            seal(&length);
        }
        seal(&[1; 0x3fff]);
    }
    out
}

/// Run it with `cargo test --release -p clash-core --lib -- --ignored --exact --nocapture
/// shadowsocks::tests::how_fast_it_is`.
#[tokio::test]
#[ignore = "it takes a while, and tells something only in a release build"]
async fn how_fast_it_is() {
    const PACKET: usize = 1200;
    const TIMES: usize = 100_000;
    let from: SocketAddr = "192.0.2.1:443".parse().expect("an address");
    let at: SocketAddr = "192.0.2.7:8388".parse().expect("an address");
    let piece = vec![1; 16 << 10];
    println!(
        "{} bytes for a connection that nothing came from yet",
        tcp::SIZE
    );
    println!("cipher | write MiB/s | read MiB/s | sent packets/s | received packets/s");
    for (name, keys, _) in ciphers().filter(|(.., kind)| *kind != Kind::Plain) {
        let server = server(name, keys);
        let start = Instant::now();
        let wire = Memory {
            held: Arc::default(),
            at: 0,
        };
        let to = Address::Name("example.com", 443);
        let mut stream = connect(&server, Box::new(wire), to)
            .await
            .expect("a stream");
        let mut written = 0;
        while start.elapsed() < Duration::from_millis(500) {
            for _ in 0..64 {
                stream.write_all(&piece).await.expect("a stream");
                written += piece.len();
            }
        }
        let speed = |bytes: usize, start: Instant| {
            bytes as f64 / f64::from(1 << 20) / start.elapsed().as_secs_f64()
        };
        let writes = speed(written, start);

        let salt = vec![9; server.method.salt];
        let held = Arc::new(answer_of(&server, &salt, 2048));
        let (start, mut read) = (Instant::now(), 0);
        let mut room = vec![0; 16 << 10];
        while start.elapsed() < Duration::from_millis(500) {
            let held = Arc::clone(&held);
            let chance = tcp::Chance {
                salt: salt.clone(),
                now: NOW,
                padding: 1,
            };
            let wire = Box::new(Memory { held, at: 0 });
            let stream = tcp::begin(&server, wire, to, chance, || NOW).await;
            let mut stream = stream.expect("a stream");
            loop {
                match stream.read(&mut room).await.expect("a stream") {
                    0 => break,
                    count => read += count,
                }
            }
        }
        let reads = speed(read, start);

        let through = packets(&server, Box::new(Queue(Mutex::default())), at).expect("a way out");
        let start = Instant::now();
        for _ in 0..TIMES {
            through
                .send(&piece[..PACKET], from)
                .await
                .expect("a way out");
        }
        let sent = TIMES as f64 / start.elapsed().as_secs_f64();

        let post = udp::Post::new(&server, 7).expect("a cipher");
        let came: Vec<_> = (0..TIMES)
            .map(|number| {
                packet_from_server(&server, &post, 7, number as u64, from, &piece[..PACKET])
            })
            .collect();
        let start = Instant::now();
        for mut packet in came {
            post.read(&mut packet, NOW).expect("a packet");
        }
        let received = TIMES as f64 / start.elapsed().as_secs_f64();
        println!("{name} | {writes:.0} | {reads:.0} | {sent:.0} | {received:.0}");
    }
}

/// A packet as the server writes it, for a session of ours.
fn packet_from_server(
    server: &Server,
    post: &udp::Post,
    ours: u64,
    number: u64,
    from: SocketAddr,
    held: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut front = [3; NONCE];
    front[..8].copy_from_slice(&number.to_be_bytes());
    if !matches!(server.method.kind, Kind::Sealed2022 { .. }) {
        let chance = udp::Chance {
            front,
            now: NOW,
            padding: 0,
        };
        post.write(&chance, held, Address::Ip(from), &mut out)
            .expect("a packet");
        return out;
    }
    let mut head = [0; 16];
    head[..8].copy_from_slice(&99_u64.to_be_bytes());
    head[8..].copy_from_slice(&number.to_be_bytes());
    let mut body = vec![1];
    body.extend(NOW.to_be_bytes());
    body.extend(ours.to_be_bytes());
    body.extend([0, 0]);
    Address::Ip(from).write(&mut body).expect("an address");
    body.extend(held);
    if server.method.name.contains("chacha") {
        let cipher = super::Sealing::long(server.method.name, &server.keys[0]).expect("a cipher");
        body.splice(..0, head);
        let tag = cipher.seal(&front, &mut body).expect("a tag");
        return [&front[..24], &body, &tag].concat();
    }
    let mut nonce = [0; NONCE];
    nonce[..12].copy_from_slice(&head[4..]);
    let cipher = server.of_session(&head[..8]).expect("a cipher");
    let tag = cipher.seal(&nonce, &mut body).expect("a tag");
    Block::new(&server.keys[0])
        .expect("a key")
        .encrypt(&mut head);
    [&head[..], &body, &tag].concat()
}
