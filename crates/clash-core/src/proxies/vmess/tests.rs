//! `talks.json` holds what the client and the server of the reference, `sing-vmess`, say to each other, with random
//! bytes that count up from 0 and a clock that stands still.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::task::Poll;
use std::time::Duration;

use rustls::server::Acceptor;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream, ReadBuf, duplex};
use tokio::time::timeout;
use tokio_rustls::LazyConfigAcceptor;

use super::chunks::{Chunks, Security, Shape};
use super::header::{Chance, Command, Session};
use super::{Encoding, Setup, encoding, security};
use crate::config::proxy_options::{Ech, Jls, Reality, Restls, ShadowTls, TlsMirror, Vmess, Ws};
use crate::packets::BoxPackets;
use crate::proxies::Protocol;
use crate::proxies::address::Address;
use crate::proxies::testing::Near;
use crate::stream::BoxStream;

const LONG: Duration = Duration::from_secs(10);

thread_local! {
    static NEXT: Cell<u8> = const { Cell::new(0) };
    static PADDING: Cell<u8> = const { Cell::new(0) };
}

/// What comes instead of chance: 0, 1, 2 and so on.
const COUNTING: Chance = Chance {
    fill: |out| {
        for byte in out {
            *byte = NEXT.replace(NEXT.get().wrapping_add(1));
        }
    },
    padding: || PADDING.get(),
};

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
            now: 1_800_000_000,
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

    async fn packets(&self, stream: DuplexStream) -> BoxPackets {
        let encoding = encoding(&self.options());
        let opened = self.setup().packets(Box::new(stream), encoding).await;
        opened.expect("a server")
    }

    /// Says what the client of the reference says.
    async fn say(&self, packets: &BoxPackets) {
        for (at, count) in self.says.iter().enumerate() {
            let sent = packets.send(&pattern(*count), self.target(at)).await;
            sent.expect("a server");
        }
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
                let (heard, _) = outcome(&talk, &changed).await;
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
        for (name, talk) in talks() {
            let response = from_hex(&talk.response);
            let expected: Vec<_> = talk.hears.iter().copied().flat_map(pattern).collect();
            for end in 0..response.len() {
                let (heard, _) = outcome(&talk, &response[..end]).await;
                assert!(expected.starts_with(&heard), "{name}: {end}");
                assert!(heard.len() < expected.len(), "{name}: {end}");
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
        let talk = talks().remove("udp/aes-128-gcm").unwrap();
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
        assert_eq!(options.check().unwrap_err().0, expected);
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

/// Profiles with something that is not done yet, each with how errors call it.
fn unsupported() -> [(Vmess, &'static str); 11] {
    let text = || "a".to_owned();
    let (mut ech, mut shadow_tls, mut restls) =
        (Ech::default(), ShadowTls::default(), Restls::default());
    let (mut jls, mut reality, mut mirror) =
        (Jls::default(), Reality::default(), TlsMirror::default());
    ech.enable = true;
    shadow_tls.version = 3;
    restls.version_hint = text();
    jls.username = text();
    reality.public_key = text();
    mirror.primary_key = text();
    let network = |name: &str| with(|options| options.network = name.to_owned());
    [
        (
            with(|options| options.shadow_tls_opts = Some(Box::new(shadow_tls.clone()))),
            "shadow-tls-opts",
        ),
        (
            with(|options| options.restls_opts = Some(Box::new(restls.clone()))),
            "restls-opts",
        ),
        (
            with(|options| options.jls_opts = Some(Box::new(jls.clone()))),
            "jls-opts",
        ),
        (
            with(|options| options.reality_opts = Some(Box::new(reality.clone()))),
            "reality-opts",
        ),
        (
            with(|options| options.tlsmirror_opts = Some(Box::new(mirror.clone()))),
            "tlsmirror-opts",
        ),
        (
            with(|options| options.ech_opts = Some(Box::new(ech.clone()))),
            "ech-opts",
        ),
        (
            with(|options| options.client_fingerprint = "chrome".to_owned()),
            "client-fingerprint",
        ),
        (with(|options| options.alterid = 1), "alterId other than 0"),
        (network("mkcp"), "network mkcp"),
        (network("mekya"), "network mekya"),
        (
            with(|options| options.cipher = "aes-128-cfb".to_owned()),
            "cipher aes-128-cfb",
        ),
    ]
}

#[tokio::test]
async fn what_is_not_done_yet_is_refused_and_nothing_is_sent() {
    soon(async {
        for (options, name) in unsupported() {
            assert_eq!(options.check(), Ok(()), "the rest of the profile works");
            let (near, mut server) = Near::new().await;
            let connected = options.connect(&near, Address::Name("a.test", 1)).await;
            let packets = options.packets(&near).await;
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
            assert_eq!(options.check(), Ok(()));
            assert!(super::refuse(&options).is_ok());
        }
    })
    .await;
}

#[test]
fn wrong_options_are_refused_in_the_words_of_mihomo() {
    let why = |options: &Vmess| options.check().expect_err("an error").0;
    let [(shadow_tls, _), _, (jls, _), _, (mirror, _), ..] = unsupported();
    let both = Vmess {
        jls_opts: jls.jls_opts.clone(),
        tlsmirror_opts: mirror.tlsmirror_opts,
        ..shadow_tls.clone()
    };
    assert_eq!(
        why(&both),
        "security modes are mutually exclusive: ShadowTLS, JLS, TLSMirror"
    );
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
