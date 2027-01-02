//! `talks.json` holds what the client and the server of the reference, `sing-vmess`, say to each other, with random
//! bytes that count up from 0 and a clock that stands still.

use std::cell::Cell;
use std::collections::{BTreeMap, HashSet};
use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::Acceptor;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufWriter, DuplexStream, ReadBuf, duplex,
};
use tokio::task::yield_now;
use tokio::time::timeout;
use tokio_rustls::LazyConfigAcceptor;

use super::chunks::{Chunks, Security, Shape};
use super::header::{Chance, Command, Session, derive};
use super::{Encoding, Setup, encoding, security};
use crate::config::IpVersion;
use crate::config::proxy_options::{Grpc, H2, HttpTransport, Vmess, Ws};
use crate::packets::BoxPackets;
use crate::proxies::address::Address;
use crate::proxies::testing::Near;
use crate::proxies::{Opening, Protocol, Way, user};
use crate::stream::{BoxStream, Stream};
use crate::tls::CRYPTO;

const LONG: Duration = Duration::from_secs(10);

thread_local! {
    static NEXT: Cell<u8> = const { Cell::new(0) };
    static PADDING: Cell<u8> = const { Cell::new(0) };
    static CLOCK: Cell<u64> = const { Cell::new(1_800_000_000) };
}

/// What comes instead of chance: 0, 1, 2 and so on.
const COUNTING: Chance = Chance {
    fill: |out| {
        for byte in out {
            *byte = NEXT.replace(NEXT.get().wrapping_add(1));
        }
    },
    padding: || PADDING.get(),
    clock: || CLOCK.get(),
};

static MADE: LazyLock<rcgen::CertifiedKey<rcgen::KeyPair>> = LazyLock::new(|| {
    rcgen::generate_simple_self_signed(["server.example".to_owned()]).expect("a certificate")
});

/// What a server needs for TLS.
fn setup() -> Arc<ServerConfig> {
    setup_with(vec![MADE.cert.der().clone()], &MADE.signing_key)
}

/// The same with these certificates, the first of which is for this key.
fn setup_with(chain: Vec<CertificateDer<'static>>, key: &rcgen::KeyPair) -> Arc<ServerConfig> {
    let key = PrivateKeyDer::Pkcs8(key.serialize_der().into());
    let config = ServerConfig::builder_with_provider(Arc::clone(&CRYPTO))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("a certificate");
    Arc::new(config)
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Talk {
    cipher: String,
    global_padding: bool,
    authenticated_length: bool,
    packet_encoding: String,
    to: Vec<String>,
    says: Vec<usize>,
    hears: Vec<usize>,
    padding: u8,
    request: String,
    response: String,
}

fn talks() -> BTreeMap<String, Talk> {
    serde_json::from_str(include_str!("talks.json")).expect("talks")
}

/// Runs a test that would wait for good if something broke.
async fn soon(test: impl Future<Output = ()>) {
    // Some go through every byte of every talk.
    let done = timeout(6 * LONG, test).await;
    done.expect("nobody waits for good");
}

fn from_hex(text: &str) -> Vec<u8> {
    let digit = |at: usize| u8::from_str_radix(&text[at..at + 2], 16).expect("hex");
    (0..text.len()).step_by(2).map(digit).collect()
}

fn pattern(count: usize) -> Vec<u8> {
    (0..count).map(|at| (at % 251) as u8).collect()
}

fn options() -> Vmess {
    Vmess {
        server: "server.example".to_owned(),
        port: 443,
        uuid: "00112233-4455-6677-8899-aabbccddeeff".to_owned(),
        cipher: "auto".to_owned(),
        udp: true,
        ..Vmess::default()
    }
}

impl Talk {
    fn options(&self) -> Vmess {
        Vmess {
            cipher: self.cipher.clone(),
            global_padding: self.global_padding,
            authenticated_length: self.authenticated_length,
            packet_encoding: self.packet_encoding.clone(),
            ..options()
        }
    }

    fn setup(&self) -> Setup {
        NEXT.set(0);
        PADDING.set(self.padding);
        let options = self.options();
        let security = security(&options.cipher).unwrap().unwrap();
        Setup {
            chance: COUNTING,
            ..Setup::new(&options, security)
        }
    }

    fn is_stream(&self) -> bool {
        self.packet_encoding == "tcp"
    }

    fn target(&self, at: usize) -> SocketAddr {
        self.to[at % self.to.len()].parse().expect("an address")
    }

    async fn connect(&self, stream: DuplexStream) -> BoxStream {
        let to = match self.to[0].parse() {
            Ok(ip) => Address::Ip(ip),
            Err(_) => Address::Name("example.com", 443),
        };
        let setup = self.setup();
        let opened = setup.connect(Box::new(stream), Command::Connect, Some(to));
        Box::new(opened.await.expect("a server"))
    }

    async fn packets(&self, stream: impl Stream + 'static) -> BoxPackets {
        let encoding = encoding(&self.options());
        let opened = self.setup().packets(Box::new(stream), encoding, None).await;
        opened.expect("a server")
    }

    /// Says what the client of the reference says.
    async fn say(&self, packets: &BoxPackets) {
        for (at, count) in self.says.iter().enumerate() {
            let sent = packets.send(&pattern(*count), self.target(at)).await;
            sent.expect("a server");
        }
    }

    /// Whether nobody else has the same shape. The ciphers differ in nothing but the keys.
    fn is_one_of_a_kind(&self) -> bool {
        self.cipher != "chacha20-poly1305" || !(self.global_padding || self.authenticated_length)
    }

    /// Whether every byte of an answer is looked at. Nobody looks at padding.
    fn is_checked(&self) -> bool {
        self.cipher != "none" && !self.global_padding
    }
}

/// Hears packets until something is wrong.
async fn hear(packets: &BoxPackets) -> (Vec<(Vec<u8>, SocketAddr)>, io::Error) {
    let mut all = Vec::new();
    let mut room = vec![0; 65_535];
    loop {
        match timeout(LONG, packets.receive(&mut room))
            .await
            .expect("an end")
        {
            Ok((count, from)) => all.push((room[..count].to_vec(), from)),
            Err(why) => return (all, why),
        }
    }
}

#[tokio::test]
async fn streams_are_as_in_the_reference() {
    soon(async {
        for (name, talk) in talks().into_iter().filter(|(_, talk)| talk.is_stream()) {
            let (near, mut server) = duplex(1 << 16);
            let mut stream = talk.connect(near).await;
            for count in &talk.says {
                stream.write_all(&pattern(*count)).await.unwrap();
            }
            stream.shutdown().await.unwrap();
            let mut request = Vec::new();
            server.read_to_end(&mut request).await.unwrap();
            assert!(request == from_hex(&talk.request), "{name}");

            server.write_all(&from_hex(&talk.response)).await.unwrap();
            drop(server);
            let mut heard = Vec::new();
            stream.read_to_end(&mut heard).await.expect(&name);
            let expected: Vec<_> = talk.hears.iter().copied().flat_map(pattern).collect();
            assert!(heard == expected, "{name}");
        }
    })
    .await;
}

#[tokio::test]
async fn packets_are_as_in_the_reference() {
    soon(async {
        let mut count = 0;
        for (name, talk) in talks().into_iter().filter(|(_, talk)| !talk.is_stream()) {
            let (near, mut server) = duplex(1 << 16);
            let packets = talk.packets(near).await;
            talk.say(&packets).await;
            let expected = from_hex(&talk.request);
            let mut request = vec![0; expected.len()];
            server.read_exact(&mut request).await.expect(&name);
            assert!(request == expected, "{name}");

            server.write_all(&from_hex(&talk.response)).await.unwrap();
            drop(server);
            let (heard, why) = hear(&packets).await;
            assert_eq!(why.kind(), io::ErrorKind::UnexpectedEof, "{name}");
            let hears = talk.hears.iter().enumerate();
            let expected: Vec<_> = hears
                .map(|(at, count)| (pattern(*count), talk.target(at)))
                .collect();
            assert!(heard == expected, "{name}");
            count += 1;
        }
        assert_eq!(count, 13);
    })
    .await;
}

/// The first frame has the number of the client, as from the reference, and no other one has.
#[tokio::test]
async fn a_server_may_know_a_client_again() {
    soon(async {
        let client = Some("192.0.2.9:5000".parse().unwrap());
        let number = user::client(client).unwrap();
        let options = Vmess {
            cipher: "none".to_owned(),
            packet_encoding: "xudp".to_owned(),
            ..options()
        };
        let (near, mut server) = Near::new().await;
        let packets = options.packets(&near, client).await.unwrap();
        let (start, rest) = ("00140000010102003501c0000201", "00027030");
        let first = [from_hex(start), number.to_vec(), from_hex(rest)].concat();
        let second = from_hex("0018000002010201bb0320010db800000000000000000000000100027031");
        for (packet, to, expected) in [
            (b"p0", "192.0.2.1:53", first),
            (b"p1", "[2001:db8::1]:443", second),
        ] {
            packets.send(packet, to.parse().unwrap()).await.unwrap();
            // Somebody always listens, which gets out what could not go at once.
            tokio::select! {
                () = hear_up_to(&mut server.stream, &expected) => {}
                _ = packets.receive(&mut []) => panic!("nobody answers"),
            }
        }
    })
    .await;
}

/// Hears what comes of an answer that may be broken, as one piece. It has to come to an end.
async fn outcome(talk: &Talk, response: &[u8]) -> (Vec<u8>, bool) {
    let (near, mut server) = duplex(1 << 16);
    if talk.is_stream() {
        let mut stream = talk.connect(near).await;
        server.write_all(response).await.unwrap();
        drop(server);
        let mut heard = Vec::new();
        let read = timeout(LONG, stream.read_to_end(&mut heard)).await;
        let is_over = read.expect("an end").is_ok();
        // It stays that way.
        let again = stream.read(&mut [0]).await;
        assert!(if is_over {
            again.unwrap() == 0
        } else {
            again.is_err()
        });
        (heard, is_over)
    } else {
        let packets = talk.packets(near).await;
        talk.say(&packets).await;
        server.write_all(response).await.unwrap();
        drop(server);
        let (heard, _) = hear(&packets).await;
        (
            heard.into_iter().flat_map(|(packet, _)| packet).collect(),
            false,
        )
    }
}

#[tokio::test]
async fn a_changed_byte_is_noticed() {
    soon(async {
        for (name, talk) in talks()
            .into_iter()
            .filter(|(_, talk)| talk.cipher != "none")
        {
            let response = from_hex(&talk.response);
            let expected: Vec<_> = talk.hears.iter().copied().flat_map(pattern).collect();
            for at in 0..response.len() {
                let mut changed = response.clone();
                changed[at] ^= 1 << (at % 8);
                let (heard, is_over) = outcome(&talk, &changed).await;
                // Whoever changes something on the way cannot make it look like the end.
                assert!(!is_over || !talk.is_checked(), "{name}: {at}");
                assert!(expected.starts_with(&heard), "{name}: {at}");
                let is_less = heard.len() < expected.len();
                assert!(is_less || !talk.is_checked(), "{name}: {at}");
            }
        }
    })
    .await;
}

#[tokio::test]
async fn an_answer_that_is_cut_gives_nothing_wrong() {
    soon(async {
        for (name, talk) in talks()
            .into_iter()
            .filter(|(_, talk)| talk.is_one_of_a_kind())
        {
            let response = from_hex(&talk.response);
            let expected: Vec<_> = talk.hears.iter().copied().flat_map(pattern).collect();
            let mut ends = Vec::new();
            for end in 0..response.len() {
                let (heard, is_over) = outcome(&talk, &response[..end]).await;
                assert!(expected.starts_with(&heard), "{name}: {end}");
                assert!(heard.len() < expected.len(), "{name}: {end}");
                if is_over {
                    ends.push(end);
                }
            }
            // Only between two chunks nothing is missing that was announced.
            if talk.is_stream() && talk.cipher != "none" {
                let chunks = talk.hears.iter().filter(|count| **count > 0).count();
                assert_eq!(ends.len(), 1 + chunks, "{name}: {ends:?}");
            }
            // Inside of the first part it is an error, and before it an end.
            for (end, is_end) in [(0, true), (1, false), (17, false), (18, false), (37, false)] {
                let (heard, is_over) = outcome(&talk, &response[..end]).await;
                assert!(heard.is_empty());
                assert_eq!(is_over, is_end && talk.is_stream(), "{name}: {end}");
            }
        }
    })
    .await;
}

#[tokio::test]
async fn an_answer_may_come_in_any_pieces() {
    soon(async {
        for (name, talk) in talks().into_iter().filter(|(_, talk)| talk.is_stream()) {
            let (near, mut server) = duplex(1 << 16);
            let mut stream = talk.connect(near).await;
            let mut heard: Vec<u8> = Vec::new();
            for byte in from_hex(&talk.response) {
                server.write_all(&[byte]).await.unwrap();
                let mut room = [0; 3];
                loop {
                    let mut room = ReadBuf::new(&mut room);
                    let read = poll_fn(|cx| {
                        Poll::Ready(std::pin::Pin::new(&mut stream).poll_read(cx, &mut room))
                    });
                    match read.await {
                        Poll::Ready(read) => read.expect(&name),
                        Poll::Pending => break,
                    }
                    heard.extend(room.filled());
                }
            }
            let expected: Vec<_> = talk.hears.iter().copied().flat_map(pattern).collect();
            assert!(heard == expected, "{name}");
        }
    })
    .await;
}

#[tokio::test]
async fn an_answer_to_another_request_is_refused() {
    soon(async {
        for (name, talk) in talks().into_iter().filter(|(_, talk)| talk.is_stream()) {
            let (near, mut server) = duplex(1 << 16);
            let mut setup = talk.setup();
            setup.chance = super::CHANCE;
            let to = Some(Address::Name("example.com", 443));
            let stream = setup.connect(Box::new(near), Command::Connect, to).await;
            server.write_all(&from_hex(&talk.response)).await.unwrap();
            let why = stream.unwrap().read(&mut [0]).await.expect_err(&name);
            let why = why.to_string();
            assert_eq!(why, "Clash Core: cipher: message authentication failed");
        }
        // The keys are right, and the sign is not.
        let session = Session {
            key: [1; 16],
            nonce: [2; 16],
            sign: 3,
        };
        let other = Session { sign: 4, ..session };
        let mut first = sealed_first(&session);
        assert!(session.answer().open_first(&mut first.clone()).is_ok());
        let why = other.answer().open_first(&mut first).unwrap_err();
        assert_eq!(why.to_string(), "Clash Core: bad response header");
    })
    .await;
}

/// The first part of an answer, as a server seals it.
fn sealed_first(session: &Session) -> Vec<u8> {
    use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    let answer = session.answer();
    let key = super::header::derive::<16>(&answer.key, &[b"AEAD Resp Header Key"]);
    let nonce = super::header::derive(&answer.nonce, &[b"AEAD Resp Header IV"]);
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key).unwrap());
    let mut first = vec![session.sign, 0, 0, 0];
    let nonce = Nonce::assume_unique_for_key(nonce);
    key.seal_in_place_append_tag(nonce, Aad::empty(), &mut first)
        .unwrap();
    first
}

/// Every way to make chunks.
fn shapes() -> impl Iterator<Item = Shape> {
    let all = [Security::Aes, Security::ChaCha, Security::None];
    all.into_iter().flat_map(|security| {
        (0..4).map(move |bits| Shape {
            security,
            has_chunks: true,
            pads: bits & 1 != 0,
            seals_lengths: bits & 2 != 0,
        })
    })
}

#[test]
fn chunks_of_every_length_come_back() {
    let session = Session {
        key: [1; 16],
        nonce: [2; 16],
        sign: 3,
    };
    for shape in shapes() {
        let mut writes = Chunks::new(shape, &session, &session);
        let mut reads = Chunks::new(shape, &session, &session);
        // More than the nonce can count, for what is sealed twice.
        let more = if shape.pads && shape.seals_lengths {
            65_600
        } else {
            0
        };
        let counts = [1, 0, 15_000, 65_456].into_iter();
        for count in counts.chain(std::iter::repeat_n(1, more)) {
            let (held, mut out) = (pattern(count), Vec::new());
            let (front, back) = held.split_at(count / 3);
            writes
                .write(&[front, back], COUNTING.fill, &mut out)
                .unwrap();
            let (length, rest) = out.split_at_mut(reads.length());
            let (length, padding) = reads.read_length(length).unwrap();
            assert_eq!(rest.len(), length + padding);
            assert!(padding < if shape.pads { 64 } else { 1 });
            let count = reads.open(&mut rest[..length]).unwrap();
            assert!(rest[..count] == held);
        }
        let too_long = writes.write(&[&pattern(65_536)], COUNTING.fill, &mut Vec::new());
        too_long.expect_err("there is no room");
    }
}

#[tokio::test]
async fn nothing_is_held_for_a_target_that_is_none() {
    soon(async {
        let (near, mut server) = Near::new().await;
        let name = "a".repeat(256);
        let refused = options().connect(&near, Address::Name(&name, 1)).await;
        let why = refused.err().expect("an error").to_string();
        assert_eq!(why, "Clash Core: fqdn too long");
        drop(near);
        assert_eq!(server.stream.read(&mut [0]).await.unwrap(), 0);
    })
    .await;
}

#[tokio::test]
async fn packets_without_a_target_go_to_the_first_one_only() {
    soon(async {
        for name in ["udp/aes-128-gcm", "udp/none"] {
            let talk = talks().remove(name).unwrap();
            let (near, mut server) = duplex(1 << 16);
            let packets = talk.packets(near).await;
            let (first, other) = (talk.target(0), "192.0.2.2:53".parse().unwrap());
            // One that is empty would end the connection.
            packets.send(b"", first).await.unwrap();
            packets.send(&pattern(talk.says[0]), first).await.unwrap();
            packets.send(b"lost", other).await.unwrap();
            for count in &talk.says[1..] {
                packets.send(&pattern(*count), first).await.unwrap();
            }
            drop(packets);
            let mut request = Vec::new();
            server.read_to_end(&mut request).await.unwrap();
            assert!(request == from_hex(&talk.request));
        }
    })
    .await;
}

#[tokio::test]
async fn a_packet_waits_for_those_before_it() {
    soon(async {
        for name in ["packetaddr/aes-128-gcm", "xudp/aes-128-gcm"] {
            let talk = talks().remove(name).unwrap();
            let (near, mut server) = duplex(1000);
            let packets = talk.packets(near).await;
            let mut room = [0; 1000];
            // The first is taken, though it does not fit. The next one waits, and the way back is free.
            packets.send(&pattern(3000), talk.target(0)).await.unwrap();
            let answer = from_hex(&talk.response);
            let sending = packets.send(b"second", talk.target(1));
            let receiving = packets.receive(&mut room);
            let serving = async {
                let mut heard = vec![0; 3100];
                server.read_exact(&mut heard).await.unwrap();
                server.write_all(&answer).await.unwrap();
            };
            let all = async { tokio::join!(sending, receiving, serving) };
            let (sent, received, ()) = timeout(LONG, all).await.expect("nobody waits for good");
            sent.unwrap();
            assert_eq!(received.unwrap(), (talk.hears[0], talk.target(0)));
        }
    })
    .await;
}

#[tokio::test]
async fn a_packet_from_nobody_is_dropped_and_the_next_one_comes() {
    soon(async {
        let talk = talks().remove("packetaddr/none").unwrap();
        let (near, mut server) = duplex(1 << 16);
        let packets = talk.packets(near).await;
        packets.send(b"hello", talk.target(0)).await.unwrap();
        let first = &from_hex(&talk.response)[..38];
        let chunks =
        b"\0\x01\x07\0\x03\x01\x01\x01\0\x06\x01\xc0\0\x02\x01\0\0\x09\x01\xc0\0\x02\x01\0\x35ok";
        server.write_all(&[first, chunks].concat()).await.unwrap();
        drop(server);
        let (heard, _) = hear(&packets).await;
        assert_eq!(heard, [(b"ok".to_vec(), talk.target(0))]);
    })
    .await;
}

/// A stream that takes nothing any more once it is told so.
struct Half(DuplexStream, Arc<AtomicBool>);

impl AsyncRead for Half {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, room)
    }
}

impl AsyncWrite for Half {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.1.load(Relaxed) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut self.0).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// What a talk is made of that has nothing sealed, for both ways that have a target in front.
fn open_talks() -> impl Iterator<Item = Talk> {
    let names = ["packetaddr/none", "xudp/none"].into_iter();
    names.map(|name| talks().remove(name).expect("a talk"))
}

/// Hears everything up to some bytes.
async fn hear_up_to(server: &mut DuplexStream, end: &[u8]) {
    let mut heard = Vec::new();
    while !heard.ends_with(end) {
        heard.push(server.read_u8().await.expect("more"));
    }
}

#[tokio::test]
async fn what_came_is_read_though_nothing_can_be_sent() {
    soon(async {
        for (name, talk) in talks().into_iter().filter(|(_, talk)| !talk.is_stream()) {
            let (near, mut server) = duplex(1 << 16);
            let is_broken = Arc::new(AtomicBool::new(false));
            let packets = talk.packets(Half(near, Arc::clone(&is_broken))).await;
            talk.say(&packets).await;
            server.write_all(&from_hex(&talk.response)).await.unwrap();
            is_broken.store(true, Relaxed);
            for _ in 0..2 {
                let sent = packets.send(b"ping", talk.target(0)).await;
                sent.expect_err("it is broken");
            }
            let mut room = [0; 1000];
            for (at, count) in talk.hears.iter().enumerate() {
                let received = packets.receive(&mut room).await.expect(&name);
                assert_eq!(received, (*count, talk.target(at)), "{name}");
            }
        }
    })
    .await;
}

#[tokio::test]
async fn packets_that_cannot_go_do_not_pile_up() {
    soon(async {
        for talk in open_talks() {
            let (near, mut server) = duplex(1 << 16);
            let is_broken = Arc::new(AtomicBool::new(false));
            let packets = talk.packets(Half(near, Arc::clone(&is_broken))).await;
            is_broken.store(true, Relaxed);
            for _ in 0..50 {
                let sent = packets.send(&[b'#'; 1000], talk.target(0)).await;
                sent.expect_err("it is broken");
            }
            // No stream goes on after that. This one does, to show what was held.
            is_broken.store(false, Relaxed);
            packets.send(b"last", talk.target(0)).await.unwrap();
            drop(packets);
            let mut heard = Vec::new();
            server.read_to_end(&mut heard).await.unwrap();
            assert!(heard.len() < 4000, "{} bytes", heard.len());
        }
    })
    .await;
}

#[tokio::test]
async fn a_packet_gets_there_while_another_task_waits_for_answers() {
    soon(async {
        for talk in open_talks() {
            let (near, mut server) = duplex(1000);
            let packets = Arc::new(talk.packets(near).await);
            let receiver = tokio::spawn({
                let packets = Arc::clone(&packets);
                async move { packets.receive(&mut [0; 1000]).await }
            });
            // It waits before there is anything to send.
            yield_now().await;
            let long = [&pattern(3000)[..], b"end"].concat();
            packets.send(&long, talk.target(0)).await.unwrap();
            hear_up_to(&mut server, b"end").await;
            server.write_all(&from_hex(&talk.response)).await.unwrap();
            let received = receiver.await.unwrap().unwrap();
            assert_eq!(received, (talk.hears[0], talk.target(0)));
        }
    })
    .await;
}

#[tokio::test]
async fn a_sender_goes_on_when_somebody_else_got_its_bytes_out() {
    soon(async {
        for talk in open_talks() {
            let (near, mut server) = duplex(1000);
            let packets = Arc::new(talk.packets(near).await);
            let to = talk.target(0);
            packets.send(&pattern(3000), to).await.unwrap();
            let sender = tokio::spawn({
                let packets = Arc::clone(&packets);
                async move { packets.send(b"second", to).await }
            });
            yield_now().await;
            // The stream knows only of the last one who asked.
            let receiver = tokio::spawn(async move { packets.receive(&mut [0; 100]).await });
            yield_now().await;
            hear_up_to(&mut server, b"second").await;
            sender.await.unwrap().unwrap();
            receiver.abort();
        }
    })
    .await;
}

#[tokio::test]
async fn a_sender_goes_on_when_nobody_waits_for_answers_any_more() {
    soon(async {
        for talk in open_talks() {
            // The one who waited is stopped, or hears that it is over.
            for is_over in [false, true] {
                let (near, mut server) = duplex(1000);
                let packets = Arc::new(talk.packets(near).await);
                let to = talk.target(0);
                packets.send(&pattern(3000), to).await.unwrap();
                let sender = tokio::spawn({
                    let packets = Arc::clone(&packets);
                    async move { packets.send(b"second", to).await }
                });
                yield_now().await;
                let receiver = tokio::spawn(async move { packets.receive(&mut [0; 100]).await });
                yield_now().await;
                if is_over {
                    server.write_all(&[0; 100]).await.unwrap();
                    receiver.await.unwrap().expect_err("nonsense");
                } else {
                    receiver.abort();
                    receiver.await.expect_err("it was stopped");
                }
                hear_up_to(&mut server, b"second").await;
                sender.await.unwrap().unwrap();
            }
        }
    })
    .await;
}

#[tokio::test]
async fn everyone_who_waits_to_send_goes_on() {
    soon(async {
        for talk in open_talks() {
            let (near, mut server) = duplex(1000);
            let packets = Arc::new(talk.packets(near).await);
            let to = talk.target(0);
            packets.send(&pattern(3000), to).await.unwrap();
            let senders: Vec<_> = (0..3)
                .map(|_| {
                    let packets = Arc::clone(&packets);
                    tokio::spawn(async move { packets.send(b"one of them", to).await })
                })
                .collect();
            yield_now().await;
            for _ in 0..3 {
                hear_up_to(&mut server, b"one of them").await;
            }
            for sender in senders {
                sender.await.unwrap().unwrap();
            }
        }
    })
    .await;
}

#[tokio::test]
async fn a_packet_gets_there_though_who_waited_to_send_is_gone() {
    soon(async {
        for talk in open_talks() {
            let (near, mut server) = duplex(1000);
            let packets = Arc::new(talk.packets(near).await);
            let to = talk.target(0);
            let receiver = tokio::spawn({
                let packets = Arc::clone(&packets);
                async move { packets.receive(&mut [0; 100]).await }
            });
            yield_now().await;
            let long = [&pattern(3000)[..], b"end"].concat();
            packets.send(&long, to).await.unwrap();
            let sender = tokio::spawn(async move { packets.send(b"second", to).await });
            yield_now().await;
            sender.abort();
            sender.await.expect_err("it was stopped");
            hear_up_to(&mut server, b"end").await;
            receiver.abort();
        }
    })
    .await;
}

#[tokio::test]
async fn who_waits_sleeps() {
    soon(async {
        for talk in open_talks() {
            let (near, mut server) = duplex(1000);
            let packets = talk.packets(near).await;
            let to = talk.target(0);
            packets.send(&pattern(3000), to).await.unwrap();
            let mut polls = 0;
            let mut room = [0; 100];
            // One task for both, as the core has it.
            let waiting = poll_fn(|cx| {
                polls += 1;
                assert!(packets.poll_send(cx, b"second", to).is_pending());
                let mut room = ReadBuf::new(&mut room);
                assert!(packets.poll_receive(cx, &mut room).is_pending());
                Poll::<()>::Pending
            });
            let listening = async {
                yield_now().await;
                // The server takes a little, and then no more.
                server.read_exact(&mut [0; 10]).await.unwrap();
                std::future::pending::<()>().await;
            };
            let both = async { tokio::join!(waiting, listening) };
            let waited = timeout(Duration::from_millis(50), both).await;
            waited.expect_err("nothing else happens");
            assert!(polls < 5, "{polls} times");
        }
    })
    .await;
}

#[tokio::test]
async fn a_stream_that_holds_bytes_back_is_told_to_send_them() {
    soon(async {
        for talk in open_talks() {
            let (near, mut server) = duplex(1 << 16);
            let packets = talk.packets(BufWriter::new(near)).await;
            packets.send(b"ping", talk.target(0)).await.unwrap();
            hear_up_to(&mut server, b"ping").await;
        }
    })
    .await;
}

#[tokio::test]
async fn who_asks_after_an_error_hears_that_it_is_over() {
    soon(async {
        for (name, talk) in talks().into_iter().filter(|(_, talk)| !talk.is_stream()) {
            let (near, mut server) = duplex(1 << 16);
            let packets = talk.packets(near).await;
            talk.say(&packets).await;
            server.write_all(&[0; 100]).await.unwrap();
            let mut room = [0; 1000];
            let why = packets.receive(&mut room).await.expect_err(&name);
            assert_eq!(why.kind(), io::ErrorKind::InvalidData, "{name}");
            // Who reads goes round for good if it does not hear of an end.
            let why = packets.receive(&mut room).await.expect_err(&name);
            assert_eq!(why.kind(), io::ErrorKind::UnexpectedEof, "{name}");
        }
    })
    .await;
}

#[tokio::test]
async fn our_own_certificate_goes_with_its_key() {
    soon(async {
        let (certificate, key) = (MADE.cert.pem(), MADE.signing_key.serialize_pem());
        for (certificate, private_key, is_right) in [
            (certificate.clone(), key.clone(), true),
            (certificate, "none".to_owned(), false),
            ("none".to_owned(), key, false),
        ] {
            let (near, server) = Near::new().await;
            let options = Vmess {
                tls: true,
                skip_cert_verify: true,
                certificate,
                private_key,
                ..options()
            };
            let serving = async {
                let hello =
                    LazyConfigAcceptor::new(rustls::server::Acceptor::default(), server.stream);
                let Ok(hello) = hello.await else { return };
                // The client may be gone already.
                let _ = hello.into_stream(setup()).await;
            };
            let connecting = async {
                let to = Address::Name("a.test", 1);
                let is_opened = options.connect(&near, to).await.is_ok();
                drop(near);
                is_opened
            };
            let (is_opened, ()) = tokio::join!(connecting, serving);
            assert_eq!(is_opened, is_right);
        }
    })
    .await;
}

#[tokio::test]
async fn a_request_is_not_held_back() {
    soon(async {
        let talk = talks().remove("tcp/none").unwrap();
        let (near, mut server) = duplex(1 << 16);
        let to = Some(Address::Ip(talk.target(0)));
        let stream = Box::new(BufWriter::new(near));
        let opened = talk.setup().connect(stream, Command::Connect, to).await;
        let _opened = opened.unwrap();
        // All but what is said after it.
        let request = from_hex(&talk.request);
        let mut heard = vec![0; request.len() - talk.says.iter().sum::<usize>()];
        server.read_exact(&mut heard).await.unwrap();
        assert!(request.starts_with(&heard));
    })
    .await;
}

#[tokio::test]
async fn an_error_names_the_server() {
    soon(async {
        for name in ["tcp/none", "xudp/none"] {
            let talk = talks().remove(name).unwrap();
            let (near, _server) = duplex(1 << 16);
            let stream = Half(near, Arc::new(AtomicBool::new(true)));
            let way = Once(Mutex::new(Some(Box::new(stream))));
            let options = talk.options();
            let why = if talk.is_stream() {
                let opened = options.connect(&way, Address::Name("a.test", 1)).await;
                opened.err()
            } else {
                options.packets(&way, None).await.err()
            };
            let why = why.expect("it is broken").to_string();
            assert_eq!(why, "Clash Core: near:1 connect error: broken pipe");
        }
    })
    .await;
}

/// A way to a server that refuses, which says its name or not.
struct Refused(&'static str);

impl Way for Refused {
    fn name(&self) -> String {
        "near:1".to_owned()
    }

    fn stream(&self) -> Opening<'_, BoxStream> {
        Box::pin(async { Err(io::Error::new(io::ErrorKind::ConnectionRefused, self.0)) })
    }

    fn address(&self, _: Option<IpVersion>) -> Opening<'_, SocketAddr> {
        unreachable!()
    }

    fn packets(&self, _: SocketAddr) -> Opening<'_, BoxPackets> {
        unreachable!()
    }

    fn file(&self, path: &str) -> Result<PathBuf, crate::Error> {
        Ok(path.into())
    }
}

#[tokio::test]
async fn a_server_that_refuses_is_named_once() {
    soon(async {
        for said in ["refused", "Clash Core: near:1 connect error: refused"] {
            let (way, options) = (Refused(said), options());
            let connected = options.connect(&way, Address::Name("a.test", 1)).await;
            let packets = options.packets(&way, None).await;
            for why in [connected.err(), packets.err()] {
                let why = why.expect("an error");
                assert_eq!(why.kind(), io::ErrorKind::ConnectionRefused);
                let expected = "Clash Core: near:1 connect error: refused";
                assert_eq!(why.to_string(), expected);
            }
        }
    })
    .await;
}

/// A way to a server that is there once.
struct Once(Mutex<Option<BoxStream>>);

impl Way for Once {
    fn name(&self) -> String {
        "near:1".to_owned()
    }

    fn stream(&self) -> Opening<'_, BoxStream> {
        let stream = self.0.lock().unwrap().take().expect("it is asked for once");
        Box::pin(async move { Ok(stream) })
    }

    fn address(&self, _: Option<IpVersion>) -> Opening<'_, SocketAddr> {
        unreachable!()
    }

    fn packets(&self, _: SocketAddr) -> Opening<'_, BoxPackets> {
        unreachable!()
    }

    fn file(&self, path: &str) -> Result<PathBuf, crate::Error> {
        Ok(path.into())
    }
}

#[tokio::test]
async fn protocols_that_cannot_be_offered_are_refused_and_nothing_is_sent() {
    soon(async {
        for (alpn, why) in [
            (vec![String::new()], "invalid NextProtos value"),
            (
                vec!["h2".to_owned(), "a".repeat(256)],
                "invalid NextProtos value",
            ),
            (vec!["a".repeat(255); 256], "NextProtos values too large"),
            // They fit by themselves, and not with the rest of a greeting.
            (
                [vec!["a".repeat(255); 255], vec!["a".repeat(254)]].concat(),
                "NextProtos values too large",
            ),
        ] {
            let (near, mut server) = Near::new().await;
            let options = Vmess {
                tls: true,
                alpn,
                ..options()
            };
            let opened = options.connect(&near, Address::Name("a.test", 1)).await;
            let found = opened.err().expect("an error").to_string();
            let expected = format!("Clash Core: near:1 connect error: tls: {why}");
            assert_eq!(found, expected);
            drop(near);
            assert_eq!(server.stream.read(&mut [0]).await.unwrap(), 0);
        }
    })
    .await;
}

#[test]
fn packets_are_taken_if_the_profile_says_so() {
    for udp in [true, false] {
        assert_eq!(Vmess { udp, ..options() }.takes_udp(), udp);
    }
}

/// The request must not go straight to the server where something was asked for in between.
#[tokio::test]
async fn a_transport_goes_between() {
    soon(async {
        for (network, has_options) in [
            ("ws", false),
            ("ws", true),
            ("http", false),
            ("http", true),
            ("h2", false),
            ("h2", true),
            ("grpc", false),
            ("grpc", true),
        ] {
            let (near, mut server) = Near::new().await;
            let ws = || Ws {
                path: "/here".to_owned(),
                ..Ws::default()
            };
            let http = || HttpTransport {
                path: vec!["/here".to_owned()],
                ..HttpTransport::default()
            };
            let options = Vmess {
                network: network.to_owned(),
                ws_opts: has_options.then(|| Box::new(ws())),
                http_opts: has_options.then(|| Box::new(http())),
                h2_opts: has_options.then(Box::default),
                grpc_opts: has_options.then(Box::default),
                ..options()
            };
            let connecting = async {
                let opened = options.connect(&near, Address::Name("a.test", 1)).await;
                match opened {
                    // It is not there yet.
                    Err(why) if why.kind() == io::ErrorKind::Unsupported => {}
                    Err(why) => panic!("{network}: {why}"),
                    Ok(_) => std::future::pending().await,
                }
            };
            let serving = async {
                let mut heard = Vec::new();
                // Only a transport that is there says something.
                while let Ok(byte) = server.stream.read_u8().await {
                    heard.push(byte);
                    if ["ws", "http"].contains(&network) && heard.ends_with(b"\r\n\r\n") {
                        let heard = String::from_utf8(heard).expect("a request");
                        let path = if has_options { "/here" } else { "/" };
                        let start = format!("GET {path} HTTP/1.1\r\nHost: server.example\r\n");
                        assert!(heard.starts_with(&start), "{heard}");
                        return;
                    }
                    if ["h2", "grpc"].contains(&network) && heard.len() == 24 {
                        assert_eq!(heard, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
                        return;
                    }
                }
                std::future::pending().await
            };
            tokio::select! { () = connecting => {}, () = serving => {} }
        }
    })
    .await;
}

/// Lets a server send these frames, and gives what comes of them.
async fn framed(frames: &[u8]) -> (Vec<(Vec<u8>, SocketAddr)>, String) {
    let talk = talks().remove("xudp/none").unwrap();
    let (near, mut server) = duplex(1 << 18);
    let packets = talk.packets(near).await;
    packets.send(b"hello", talk.target(0)).await.unwrap();
    // What comes before the frames of the reference is the first part of the answer.
    let first = &from_hex(&talk.response)[..38];
    server.write_all(&[first, frames].concat()).await.unwrap();
    drop(server);
    let (heard, why) = hear(&packets).await;
    (heard, why.to_string())
}

#[tokio::test]
async fn frames_of_all_kinds_are_understood() {
    soon(async {
        let eof = "Clash Core: unexpected EOF";
        let first = "192.0.2.1:53".parse().unwrap();
        // Without a sender it is the first target.
        let (heard, why) = framed(b"\0\x04\0\0\x02\x01\0\x02ok").await;
        assert_eq!((heard, &*why), (vec![(b"ok".to_vec(), first)], eof));
        // Nothing in it, one that keeps the connection alive with bytes that nobody wants, one from a name, and a packet.
        let frames =
        b"\0\x04\0\0\x02\0\0\x04\0\0\x04\x01\0\x01!\0\x0a\0\0\x02\x01\x02\0\x35\x02\x01a\0\x01?\
        \0\x04\0\0\x02\x01\0\0";
        let (heard, why) = framed(frames).await;
        assert_eq!((heard, &*why), (vec![(Vec::new(), first)], eof));
        for (frames, expected) in [
            (&b"\0\x04\0\0\x01\x01\0\0"[..], "unexpected frame new"),
            (b"\0\x04\0\0\x09\0", "unexpected frame: 9"),
            (b"\0\x04\0\0\x02\x02", "remote closed"),
            (b"\0\x03\0\0\x02\0", "bad frame: 3 bytes"),
            (b"\xff\xff\0\0\x02\0", "bad frame: 65535 bytes"),
            (b"\0\x05\0\0\x02\0\x02", "unexpected EOF"),
            (
                b"\0\x08\0\0\x02\0\x02\0\x35\x07",
                "unknown address family: 7",
            ),
        ] {
            let (heard, why) = framed(frames).await;
            assert_eq!((heard.len(), why), (0, format!("Clash Core: {expected}")));
        }
        // IPv4 inside of IPv6 is IPv4.
        let head = b"\0\x18\0\0\x02\x01\x02\0\x35\x03\0\0\0\0\0\0\0\0\0\0\xff\xff";
        let frame = [&head[..], &[192, 0, 2, 2], b"\0\x02ok"].concat();
        let (heard, _) = framed(&frame).await;
        let from = "192.0.2.2:53".parse().unwrap();
        assert_eq!(heard, [(b"ok".to_vec(), from)]);
        let (_, why) = framed(b"\0\x04\0\0\x03\0").await;
        assert_eq!(why, "unexpected end of file");
    })
    .await;
}

#[test]
fn packets_go_as_the_profile_says() {
    for (packet_addr, xudp, text, expected) in [
        (false, false, "", Encoding::Plain),
        (false, false, "none", Encoding::Plain),
        (true, false, "", Encoding::Addressed),
        (false, true, "", Encoding::Framed),
        (true, true, "", Encoding::Framed),
        (false, false, "packet", Encoding::Addressed),
        (false, false, "packetaddr", Encoding::Addressed),
        (true, false, "xudp", Encoding::Framed),
        (false, true, "packet", Encoding::Framed),
    ] {
        let options = Vmess {
            packet_addr,
            xudp,
            packet_encoding: text.to_owned(),
            ..options()
        };
        let found = encoding(&options);
        assert!(found == expected, "{packet_addr} {xudp} {text}");
    }
}

/// What `NewClient` of the reference said to each.
#[test]
fn ciphers_are_those_of_mihomo() {
    let quick = if cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
        Security::Aes
    } else {
        Security::ChaCha
    };
    for (name, expected) in [
        ("auto", Some(quick)),
        ("AUTO", Some(quick)),
        ("aes-128-gcm", Some(Security::Aes)),
        ("chacha20-poly1305", Some(Security::ChaCha)),
        ("none", Some(Security::None)),
        ("zero", Some(Security::None)),
        ("aes-128-cfb", None),
    ] {
        assert!(security(name).unwrap() == expected, "{name}");
    }
    for name in ["aes-256-gcm", ""] {
        let options = Vmess {
            cipher: name.to_owned(),
            ..options()
        };
        let expected = format!("vmess: unsupported security type: {name}");
        assert_eq!(
            options.check(&|_| unreachable!("no file")).unwrap_err().0,
            expected
        );
    }
}

#[tokio::test]
async fn tls_asks_for_what_the_profile_says() {
    soon(async {
        let none: &[&str] = &[];
        for (servername, field, alpn, network, name, protocols) in [
            ("", "", none, "", "server.example", none),
            (
                "b.example",
                "",
                &["a", "b"][..],
                "",
                "b.example",
                &["a", "b"][..],
            ),
            ("", "", &["a"], "http", "server.example", &["a"]),
            ("", "", &["a"], "h2", "server.example", &["h2"]),
            ("", "", &["a"], "grpc", "server.example", &["h2"]),
            ("", "", &["a"], "ws", "server.example", &["http/1.1"]),
            ("", "c.example", none, "ws", "c.example", &["http/1.1"]),
            (
                "b.example",
                "c.example",
                none,
                "ws",
                "b.example",
                &["http/1.1"],
            ),
            ("", "c.example", none, "", "server.example", none),
        ] {
            let (near, server) = Near::new().await;
            let mut ws = Ws::default();
            ws.headers.insert("host", field.to_owned());
            let options = Vmess {
                tls: true,
                skip_cert_verify: true,
                servername: servername.to_owned(),
                alpn: alpn.iter().map(|&one| one.to_owned()).collect(),
                network: network.to_owned(),
                ws_opts: Some(Box::new(ws)),
                ..options()
            };
            let connecting = async {
                let opened = options.connect(&near, Address::Name("a.test", 1)).await;
                std::future::pending::<()>().await;
                drop(opened);
            };
            let greeted = tokio::select! {
                greeted = LazyConfigAcceptor::new(Acceptor::default(), server.stream) => greeted,
                () = connecting => unreachable!(),
            };
            let greeted = greeted.expect("a greeting");
            let hello = greeted.client_hello();
            assert_eq!(hello.server_name(), Some(name), "{network}");
            let found = hello.alpn().map(|all| all.map(<[u8]>::to_vec).collect());
            let found: Vec<_> = found.unwrap_or_default();
            let wanted: Vec<_> = protocols
                .iter()
                .map(|one| one.as_bytes().to_vec())
                .collect();
            assert_eq!(found, wanted, "{network}");
        }
    })
    .await;
}

fn with(change: impl Fn(&mut Vmess)) -> Vmess {
    let mut options = Vmess {
        tls: true,
        ..options()
    };
    change(&mut options);
    options
}

/// Every browser that mihomo can look like.
const BROWSERS: [&str; 18] = [
    "chrome",
    "firefox",
    "safari",
    "ios",
    "android",
    "edge",
    "360",
    "qq",
    "random",
    "chrome120",
    "firefox120",
    "safari16",
    "chrome_psk",
    "chrome_psk_shuffle",
    "chrome_padding_psk_shuffle",
    "chrome_pq",
    "chrome_pq_psk",
    "randomized",
];

/// Profiles that ask for something that is not done yet, for each way to ask, and how errors call it.
fn unsupported() -> Vec<(Vmess, String)> {
    let text = || "a".to_owned();
    let mut all = Vec::new();
    let mut add = |name: &str, change: &dyn Fn(&mut Vmess)| {
        let mut options = with(|_| {});
        change(&mut options);
        all.push((options, name.to_owned()));
    };
    add("tlsmirror-opts", &|options| {
        options.tlsmirror_opts.insert(Box::default()).primary_key = text();
    });
    add("alterId other than 0", &|options| options.alterid = 1);
    add("alterId other than 0", &|options| options.alterid = -1);
    for network in ["mkcp", "kcp", "mekya"] {
        add(&format!("network {network}"), &|options| {
            options.network = network.to_owned();
        });
    }
    add("cipher aes-128-cfb", &|options| {
        options.cipher = "aes-128-cfb".to_owned();
    });
    add("reality-opts", &|options| {
        options.reality_opts.insert(Box::default()).public_key = text();
    });
    add("ech-opts", &|options| {
        options.ech_opts.insert(Box::default()).enable = true;
    });
    add("shadow-tls-opts", &|options| {
        options.shadow_tls_opts.insert(Box::default()).version = 3;
    });
    add("shadow-tls-opts", &|options| {
        options.shadow_tls_opts.insert(Box::default()).password = text();
    });
    add("restls-opts", &|options| {
        options.restls_opts.insert(Box::default()).version_hint = text();
    });
    add("restls-opts", &|options| {
        options.restls_opts.insert(Box::default()).password = text();
    });
    add("restls-opts", &|options| {
        options.restls_opts.insert(Box::default()).restls_script = text();
    });
    add("jls-opts", &|options| {
        options.jls_opts.insert(Box::default()).username = text();
    });
    add("jls-opts", &|options| {
        options.jls_opts.insert(Box::default()).password = text();
    });
    for browser in BROWSERS {
        add("client-fingerprint", &|options| {
            options.client_fingerprint = browser.to_owned();
        });
    }
    all
}

#[tokio::test]
async fn what_is_not_done_yet_is_refused_and_nothing_is_sent() {
    soon(async {
        for (options, name) in unsupported() {
            assert_eq!(
                options.check(&|_| unreachable!("no file")),
                Ok(()),
                "the rest of the profile works"
            );
            let (near, mut server) = Near::new().await;
            let connected = options.connect(&near, Address::Name("a.test", 1)).await;
            let packets = options.packets(&near, None).await;
            for why in [connected.err(), packets.err()] {
                let why = why.expect("an error");
                assert_eq!(why.kind(), io::ErrorKind::Unsupported);
                let text = format!("Clash Core: {name} is not supported yet");
                assert_eq!(why.to_string(), text);
            }
            drop(near);
            assert_eq!(server.stream.read(&mut [0]).await.unwrap(), 0, "{name}");
        }
    })
    .await;
}

#[tokio::test]
async fn what_is_there_but_not_in_use_is_no_reason_to_refuse() {
    soon(async {
        let all = with(|options| {
            options.shadow_tls_opts = Some(Box::default());
            options.restls_opts = Some(Box::default());
            options.jls_opts = Some(Box::default());
            options.reality_opts = Some(Box::default());
            options.tlsmirror_opts = Some(Box::default());
            options.ech_opts = Some(Box::default());
            options.mkcp_opts = Some(Box::default());
            options.mekya_opts = Some(Box::default());
            options.client_fingerprint = "none".to_owned();
        });
        // Without TLS nobody is greeted like a browser.
        let plain = with(|options| {
            options.tls = false;
            options.client_fingerprint = "chrome".to_owned();
        });
        for options in [all, plain] {
            assert_eq!(options.check(&|_| unreachable!("no file")), Ok(()));
            assert!(super::refuse(&options).is_ok());
        }
    })
    .await;
}

#[test]
fn wrong_options_are_refused_in_the_words_of_mihomo() {
    let why = |options: &Vmess| {
        options
            .check(&|_| unreachable!("no file"))
            .expect_err("an error")
            .0
    };
    let shadow_tls = with(|options| {
        options.shadow_tls_opts.insert(Box::default()).version = 3;
    });
    let jls = with(|options| {
        options.jls_opts.insert(Box::default()).username = "a".to_owned();
    });
    // Any two of them are too many.
    let all = ["ShadowTLS", "Restls", "JLS", "REALITY", "TLSMirror"];
    for first in 0..all.len() {
        for second in first + 1..all.len() {
            let options = with(|options| {
                for at in [first, second] {
                    let text = "a".to_owned();
                    match at {
                        0 => options.shadow_tls_opts.insert(Box::default()).version = 3,
                        1 => options.restls_opts.insert(Box::default()).password = text,
                        2 => options.jls_opts.insert(Box::default()).username = text,
                        3 => options.reality_opts.insert(Box::default()).public_key = text,
                        _ => options.tlsmirror_opts.insert(Box::default()).primary_key = text,
                    }
                }
            });
            let used = [all[first], all[second]].join(", ");
            let expected = format!("security modes are mutually exclusive: {used}");
            assert_eq!(why(&options), expected);
        }
    }
    let plain = Vmess {
        tls: false,
        ..jls.clone()
    };
    assert_eq!(why(&plain), "JLS requires TLS");
    let kcp = Vmess {
        network: "kcp".to_owned(),
        ..shadow_tls
    };
    assert_eq!(why(&kcp), "ShadowTLS only supports TCP transports");
}

/// A server refuses a request that is two minutes off, and one that it heard before.
#[test]
fn a_request_has_the_time_and_chance_of_its_own() {
    let seconds = || {
        let since = SystemTime::now().duration_since(UNIX_EPOCH);
        since.expect("later").as_secs()
    };
    let setup = Setup::new(&options(), Security::None);
    let before = seconds();
    assert!((before..=seconds()).contains(&(setup.chance.clock)()));

    let all: HashSet<[u8; 32]> = (0..8)
        .map(|_| {
            let mut bytes = [0; 32];
            (setup.chance.fill)(&mut bytes);
            bytes
        })
        .collect();
    assert_eq!(all.len(), 8);
    let paddings: HashSet<u8> = (0..2000).map(|_| (setup.chance.padding)()).collect();
    assert_eq!(paddings, (0..16).collect());
}

/// The first packet may come long after the way for it was opened, and a server refuses a request that is two minutes off.
#[tokio::test]
async fn the_time_is_that_of_the_request_and_not_of_the_way() {
    soon(async {
        let talk = talks()
            .into_values()
            .find(|talk| talk.packet_encoding.is_empty())
            .expect("one");
        let mut heard = Vec::new();
        for opened in [1_800_000_500, 1_800_000_000] {
            CLOCK.set(opened);
            let (near, mut server) = duplex(1 << 16);
            let packets = talk
                .setup()
                .packets(Box::new(near), Encoding::Plain, None)
                .await;
            let packets = packets.unwrap();
            NEXT.set(0);
            CLOCK.set(1_800_000_500);
            packets.send(b"hello", talk.target(0)).await.unwrap();
            drop(packets);
            let mut all = Vec::new();
            server.read_to_end(&mut all).await.unwrap();
            heard.push(all);
        }
        assert!(!heard[0].is_empty());
        assert_eq!(heard[0], heard[1]);
        CLOCK.set(1_800_000_000);
    })
    .await;
}

/// The longest packet of UDP over IPv4 has 65,507 bytes, and a chunk has room for it unless it may be padded.
#[tokio::test]
async fn the_longest_packets_go_with_their_target() {
    soon(async {
        for (cipher, tag) in [("none", 0), ("aes-128-gcm", 16), ("chacha20-poly1305", 16)] {
            let options = Vmess {
                cipher: cipher.to_owned(),
                ..options()
            };
            let setup = Setup::new(&options, security(cipher).unwrap().unwrap());
            let (near, mut server) = duplex(1 << 20);
            let packets = setup
                .packets(Box::new(near), Encoding::Addressed, None)
                .await;
            let packets = packets.unwrap();
            let to = "192.0.2.1:53".parse().unwrap();
            packets.send(b"", to).await.unwrap();
            let mut room = vec![0; 1 << 20];
            let first = server.read(&mut room).await.unwrap();
            assert!(first > 0);
            for length in [65_448, 65_449, 65_507] {
                packets.send(&pattern(length), to).await.unwrap();
                let chunk = 2 + 1 + 4 + 2 + length + tag;
                let read = timeout(LONG, server.read_exact(&mut room[..chunk])).await;
                read.expect("it was sent").unwrap();
            }
            // One that no packet of UDP can hold is not sent.
            packets.send(&pattern(65_529), to).await.unwrap();
            let more = timeout(Duration::from_millis(20), server.read_u8()).await;
            assert!(more.is_err(), "{more:?}");
        }
    })
    .await;
}

/// Up to 63 bytes of padding go with a packet, and nobody knows how many before. One that has no room beside the most there
/// can be is dropped each time, and not only when it gets many.
#[tokio::test]
async fn the_longest_packets_leave_room_for_padding() {
    soon(async {
        for cipher in ["aes-128-gcm", "chacha20-poly1305"] {
            let options = Vmess {
                cipher: cipher.to_owned(),
                global_padding: true,
                ..options()
            };
            let setup = Setup::new(&options, security(cipher).unwrap().unwrap());
            let (near, mut server) = duplex(1 << 20);
            let packets = setup
                .packets(Box::new(near), Encoding::Addressed, None)
                .await;
            let packets = packets.unwrap();
            let to = "192.0.2.1:53".parse().unwrap();
            packets.send(b"", to).await.unwrap();
            let mut room = vec![0; 1 << 20];
            assert!(server.read(&mut room).await.unwrap() > 0);
            let mut paddings = HashSet::new();
            for _ in 0..200 {
                // Else the stream waits at some time to let others work, and a packet would go with the next one only.
                tokio::task::yield_now().await;
                for length in [65_450, 65_507, 65_449] {
                    packets.send(&pattern(length), to).await.unwrap();
                }
                // All of the last one is there, and nothing of the others.
                let read = timeout(LONG, server.read(&mut room)).await;
                let count = read.expect("it was sent").unwrap();
                let chunk = 2 + 1 + 4 + 2 + 65_449 + 16;
                assert!((chunk..chunk + 64).contains(&count), "{cipher}: {count}");
                paddings.insert(count - chunk);
            }
            assert!(paddings.len() > 20, "{paddings:?}");
        }
    })
    .await;
}

/// Without a seal and a target, each chunk is a packet to the server, so that none may be cut.
#[tokio::test]
async fn long_packets_stay_whole_without_a_seal() {
    soon(async {
        for cipher in ["none", "zero"] {
            let options = Vmess {
                cipher: cipher.to_owned(),
                ..options()
            };
            let setup = Setup::new(&options, security(cipher).unwrap().unwrap());
            let (near, mut server) = duplex(1 << 20);
            let packets = setup.packets(Box::new(near), Encoding::Plain, None).await;
            let packets = packets.unwrap();
            let to = "192.0.2.1:53".parse().unwrap();
            packets.send(b"hello", to).await.unwrap();
            let mut room = vec![0; 1 << 20];
            assert!(server.read(&mut room).await.unwrap() > 0);
            for length in [15_000, 15_001, 20_000, 65_507] {
                packets.send(&pattern(length), to).await.unwrap();
                let read = timeout(LONG, server.read(&mut room)).await;
                let count = read.expect("it was sent").unwrap();
                let chunk = [&(length as u16).to_be_bytes()[..], &pattern(length)].concat();
                assert!(room[..count] == chunk, "{cipher}: {length}, {count}");
            }
        }
    })
    .await;
}

/// Opens a request with the key of its user, and gives the command and what stands behind it.
fn opened(request: &[u8]) -> (u8, Vec<u8>) {
    let user = super::header::key(&crate::proxies::user::id(&options().uuid));
    let (who, rest) = request.split_at(16);
    let (length, rest) = rest.split_at(18);
    let (once, held) = rest.split_at(8);
    let open = |name: &[u8], nonce: &[u8], bytes: &[u8]| {
        let mut bytes = bytes.to_vec();
        let key = derive(&user, &[name, who, once]);
        let nonce = derive(&user, &[nonce, who, once]);
        open_with(&key, nonce, who, &mut bytes);
        bytes
    };
    let length = open(
        b"VMess Header AEAD Key_Length",
        b"VMess Header AEAD Nonce_Length",
        length,
    );
    let length = usize::from(u16::from_be_bytes([length[0], length[1]]));
    let held = open(
        b"VMess Header AEAD Key",
        b"VMess Header AEAD Nonce",
        &held[..length + 16],
    );
    (held[37], held[38..length].to_vec())
}

fn open_with(key: &[u8; 16], nonce: [u8; 12], who: &[u8], bytes: &mut [u8]) {
    use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key).unwrap());
    let nonce = Nonce::assume_unique_for_key(nonce);
    key.open_in_place(nonce, Aad::from(who), bytes)
        .expect("it is ours");
}

#[tokio::test]
async fn the_server_hears_of_the_target() {
    soon(async {
        let v6 = [&[1, 187, 3][..], &[0x20, 1, 0xd, 0xb8], &[0; 11], &[1]].concat();
        for (to, expected) in [
            (
                Address::Name("a.test", 443),
                b"\x01\xbb\x02\x06a.test".to_vec(),
            ),
            (
                Address::Name("192.0.2.1", 443),
                vec![1, 187, 1, 192, 0, 2, 1],
            ),
            (
                Address::Name("[192.0.2.1]", 443),
                vec![1, 187, 1, 192, 0, 2, 1],
            ),
            (Address::Name("2001:db8::1", 443), v6.clone()),
            (Address::Name("[2001:db8::1]", 443), v6.clone()),
            (Address::Name("2001:db8::1%en0", 443), v6.clone()),
            (Address::Name("[2001:db8::1%en0]", 443), v6.clone()),
            // The zone goes from the first sign to the end.
            (Address::Name("2001:db8::1%a%b", 443), v6.clone()),
            // What is no address stays a name.
            (
                Address::Name("[2001:db8::1", 443),
                b"\x01\xbb\x02\x0c[2001:db8::1".to_vec(),
            ),
            (
                Address::Name("fe80::1%", 443),
                b"\x01\xbb\x02\x08fe80::1%".to_vec(),
            ),
            (
                Address::Name("192.0.2.1%a", 443),
                b"\x01\xbb\x02\x0b192.0.2.1%a".to_vec(),
            ),
            (
                Address::Ip("[2001:db8::1]:443".parse().unwrap()),
                v6.clone(),
            ),
            (
                Address::Ip("[::ffff:192.0.2.1]:443".parse().unwrap()),
                vec![1, 187, 1, 192, 0, 2, 1],
            ),
        ] {
            let (near, mut server) = Near::new().await;
            let _stream = options().connect(&near, to).await.unwrap();
            let mut request = vec![0; 1000];
            let count = server.stream.read(&mut request).await.unwrap();
            let (command, target) = opened(&request[..count]);
            assert_eq!(command, 1, "{to}");
            assert_eq!(target[..expected.len()], expected, "{to}");
        }
    })
    .await;
}

/// The reference reads through a buffer of 16 KiB, and breaks off at a chunk that is longer.
#[tokio::test]
async fn much_is_cut_into_chunks() {
    soon(async {
        let mut talk = talks().remove("tcp/aes-128-gcm").unwrap();
        talk.to = vec!["192.0.2.1:443".to_owned()];
        let (near, mut server) = duplex(1 << 20);
        let mut stream = talk.connect(near).await;
        let mut room = vec![0; 1 << 20];
        let first = server.read(&mut room).await.unwrap();
        assert!(first > 0);
        assert_eq!(stream.write(&pattern(100_000)).await.unwrap(), 15_000);
        assert_eq!(server.read(&mut room).await.unwrap(), 2 + 15_000 + 16);
    })
    .await;
}

fn digest(certificate: &[u8]) -> String {
    let digest = Sha256::digest(certificate);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Connects to a server with this setup.
async fn greeted(
    options: &Vmess,
    near: Near,
    server: DuplexStream,
    setup: Arc<ServerConfig>,
) -> io::Result<()> {
    let serving = async {
        let hello = LazyConfigAcceptor::new(Acceptor::default(), server);
        let Ok(hello) = hello.await else { return };
        // The client may be gone already.
        let _ = hello.into_stream(setup).await;
    };
    let connecting = async {
        let opened = options.connect(&near, Address::Name("a.test", 1)).await;
        drop(near);
        opened.map(drop)
    };
    tokio::join!(connecting, serving).0
}

/// Whoever signed the certificate is known, so that only the name decides.
#[tokio::test]
async fn a_certificate_may_be_for_another_name() {
    soon(async {
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().unwrap();
        let issuer = rcgen::CertifiedIssuer::self_signed(params, key).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let own = rcgen::CertificateParams::new(["front.example".to_owned()]).unwrap();
        let own = own.signed_by(&key, &issuer).unwrap();
        let chain = vec![own.der().clone(), issuer.der().clone()];
        for (name, is_trusted) in [
            ("", false),
            ("front.example", true),
            ("other.example", false),
        ] {
            let (near, server) = Near::new().await;
            let options = Vmess {
                tls: true,
                fingerprint: digest(issuer.der()),
                name_cert_verify: name.to_owned(),
                ..options()
            };
            let setup = setup_with(chain.clone(), &key);
            let opened = greeted(&options, near, server.stream, setup).await;
            assert_eq!(opened.is_ok(), is_trusted, "{name}: {opened:?}");
        }
    })
    .await;
}

#[tokio::test]
async fn nobody_in_between_is_taken_for_the_server() {
    soon(async {
        let own = digest(MADE.cert.der());
        for (skips, fingerprint, name, is_trusted) in [
            (false, "", "", false),
            (true, "", "", true),
            (false, &*own, "", true),
            (false, &"00".repeat(32), "", false),
            (false, "", "other.example", false),
        ] {
            let (near, server) = Near::new().await;
            let options = Vmess {
                tls: true,
                skip_cert_verify: skips,
                fingerprint: fingerprint.to_owned(),
                name_cert_verify: name.to_owned(),
                ..options()
            };
            let opened = greeted(&options, near, server.stream, setup()).await;
            assert_eq!(opened.is_ok(), is_trusted, "{skips} {fingerprint} {name}");
        }
    })
    .await;
}

/// The reference leaves out what makes no sense without a seal, and the server counts on that.
#[tokio::test]
async fn nothing_is_padded_that_is_not_sealed() {
    soon(async {
        for cipher in ["none", "zero"] {
            let bare = Setup::new(&options(), Security::None).shape.numbers();
            let options = Vmess {
                cipher: cipher.to_owned(),
                global_padding: true,
                authenticated_length: true,
                ..options()
            };
            let setup = Setup::new(&options, security(cipher).unwrap().unwrap());
            assert_eq!(setup.shape.numbers(), bare);
            let (near, mut server) = duplex(1 << 16);
            let packets = setup
                .packets(Box::new(near), Encoding::Addressed, None)
                .await;
            let packets = packets.unwrap();
            let to = "192.0.2.1:53".parse().unwrap();
            packets.send(b"", to).await.unwrap();
            let mut room = [0; 1000];
            assert!(server.read(&mut room).await.unwrap() > 0);
            for _ in 0..20 {
                packets.send(b"hello", to).await.unwrap();
                assert_eq!(server.read(&mut room).await.unwrap(), 2 + 7 + 5);
            }
        }
    })
    .await;
}

/// What does not fit is lost, as it is with UDP.
#[tokio::test]
async fn a_packet_is_cut_to_the_room_there_is() {
    soon(async {
        for (name, talk) in talks().into_iter().filter(|(_, talk)| !talk.is_stream()) {
            let (near, mut server) = duplex(1 << 16);
            let packets = talk.packets(near).await;
            talk.say(&packets).await;
            server.write_all(&from_hex(&talk.response)).await.unwrap();
            for count in &talk.hears {
                let mut room = [0; 3];
                let (length, _) = packets.receive(&mut room).await.expect(&name);
                assert_eq!(length, (*count).min(3), "{name}");
                assert_eq!(room[..length], pattern(*count)[..length]);
            }
        }
    })
    .await;
}

/// What the first request of a transport says: how it asks, whom, and for what.
async fn requested(options: &Vmess) -> (String, String, String) {
    let (near, server) = Near::new().await;
    let mut stream = server.stream;
    let connecting = async {
        let opened = options.connect(&near, Address::Name("a.test", 1)).await;
        let _stream = opened.expect("a server");
        std::future::pending().await
    };
    let serving = async {
        if ["h2", "grpc"].contains(&&*options.network) {
            let mut connection = h2::server::handshake(stream).await.unwrap();
            let (request, _answer) = connection.accept().await.unwrap().unwrap();
            let kind = request.headers().get("content-type");
            let kind = kind.map_or("", |kind| kind.to_str().unwrap());
            return (
                format!("{} {kind}", request.method()),
                request.uri().authority().unwrap().to_string(),
                request.uri().path().to_owned(),
            );
        }
        let mut heard = Vec::new();
        while !heard.ends_with(b"\r\n\r\n") {
            heard.push(stream.read_u8().await.unwrap());
        }
        let heard = String::from_utf8(heard).unwrap();
        let field = |name: &str| {
            let mut lines = heard.lines().filter_map(|line| line.split_once(": "));
            let found = lines.find(|(field, _)| field.eq_ignore_ascii_case(name));
            found.map_or("", |(_, value)| value)
        };
        let mut words = heard.split(' ');
        let (how, path) = (words.next().unwrap(), words.next().unwrap());
        (
            format!("{how} {}", field("upgrade")),
            field("host").to_owned(),
            path.to_owned(),
        )
    };
    tokio::select! { () = connecting => unreachable!(), asked = serving => asked }
}

#[tokio::test]
async fn a_transport_asks_for_the_right_server() {
    soon(async {
        let plain = |network: &str| Vmess {
            network: network.to_owned(),
            ..options()
        };
        for (network, how, host, path) in [
            ("ws", "GET websocket", "server.example", "/"),
            ("http", "GET ", "server.example", "/"),
            ("h2", "PUT ", "www.example.com", "/"),
            (
                "grpc",
                "POST application/grpc",
                "server.example:443",
                "/GunService/Tun",
            ),
        ] {
            let (asked, whom, what) = requested(&plain(network)).await;
            assert_eq!((&*asked, &*whom, &*what), (how, host, path), "{network}");

            // The name for TLS is that of the server to gRPC alone.
            let named = Vmess {
                servername: "name.example".to_owned(),
                ..plain(network)
            };
            let host = if network == "grpc" {
                "name.example"
            } else {
                host
            };
            assert_eq!(requested(&named).await.1, host, "{network}");
        }
        let by_address = Vmess {
            server: "2001:db8::1".to_owned(),
            ..plain("grpc")
        };
        assert_eq!(requested(&by_address).await.1, "[2001:db8::1]:443");

        // What the profile says about a transport reaches it.
        let mut ws = Ws {
            path: "/ws".to_owned(),
            ..Ws::default()
        };
        ws.headers.set("Host", "ws.example");
        let h2 = H2 {
            host: vec!["h2.example".to_owned()],
            path: "/h2".to_owned(),
        };
        let all = |network| Vmess {
            ws_opts: Some(Box::new(ws.clone())),
            http_opts: Some(Box::new(HttpTransport {
                path: vec!["/http".to_owned()],
                ..HttpTransport::default()
            })),
            h2_opts: Some(Box::new(h2.clone())),
            grpc_opts: Some(Box::new(Grpc {
                grpc_service_name: "grpc".to_owned(),
                ..Grpc::default()
            })),
            ..plain(network)
        };
        for (network, host, path) in [
            ("ws", "ws.example", "/ws"),
            ("http", "server.example", "/http"),
            ("h2", "h2.example", "/h2"),
            ("grpc", "server.example:443", "/grpc/Tun"),
        ] {
            let (_, whom, what) = requested(&all(network)).await;
            assert_eq!((&*whom, &*what), (host, path), "{network}");
        }
    })
    .await;
}

/// The chunks of a server that has said all of a talk.
fn server_chunks(talk: &Talk) -> Chunks {
    let mut next = 0..;
    let mut count = || std::array::from_fn(|_| next.next().unwrap());
    // What COUNTING gives for a request.
    let session = Session {
        key: count(),
        nonce: count(),
        sign: 0,
    };
    let mut chunks = Chunks::new(talk.setup().shape, &session, &session.answer());
    for count in &talk.hears {
        let out = &mut Vec::new();
        chunks
            .write(&[&pattern(*count)], COUNTING.fill, out)
            .unwrap();
    }
    chunks
}

/// Some servers end that way, and leave the connection open.
#[tokio::test]
async fn a_chunk_with_nothing_in_it_is_the_end() {
    soon(async {
        for (name, talk) in talks()
            .into_iter()
            .filter(|(_, talk)| talk.is_stream() && talk.cipher != "none")
        {
            for has_tag in [true, false] {
                let is_plain = !talk.global_padding && !talk.authenticated_length;
                if !has_tag && !is_plain {
                    continue;
                }
                let (near, mut server) = duplex(1 << 16);
                let mut stream = talk.connect(near).await;
                server.write_all(&from_hex(&talk.response)).await.unwrap();
                let expected: Vec<_> = talk.hears.iter().copied().flat_map(pattern).collect();
                let mut heard = vec![0; expected.len()];
                stream.read_exact(&mut heard).await.expect(&name);
                assert!(heard == expected, "{name}");

                // The server goes on from there. Nobody reads what stands behind the end.
                let mut chunks = server_chunks(&talk);
                let mut out = Vec::new();
                chunks.write(&[], COUNTING.fill, &mut out).unwrap();
                if !has_tag {
                    // Its length is only hidden, so that it can be made 0 from 16.
                    out.truncate(2);
                    out[1] ^= 16;
                }
                chunks.write(&[b"more"], COUNTING.fill, &mut out).unwrap();
                server.write_all(&out).await.unwrap();
                for _ in 0..2 {
                    assert_eq!(stream.read(&mut [0; 9]).await.expect(&name), 0, "{name}");
                }
            }
        }
    })
    .await;
}
