//! The bytes to compare with were written by the code of the reference, `WriteHeader` and `WritePacket` in
//! `transport/trojan`, for the password "made up".

use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::ServerConfig;
use rustls::pki_types::PrivateKeyDer;
use sha2::{Digest, Sha256};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufWriter, DuplexStream, ReadBuf, duplex,
};
use tokio::task::yield_now;
use tokio::time::timeout;
use tokio_rustls::server::TlsStream;
use tokio_rustls::{LazyConfigAcceptor, StartHandshake};

use super::packets::Packed;
use super::{is_browser, is_cipher, say};
use crate::config::IpVersion;
use crate::config::proxy_options::{Grpc, Trojan, TrojanSs, Ws};
use crate::packets::BoxPackets;
use crate::proxies::address::Address;
use crate::proxies::testing::Near;
use crate::proxies::{Opening, Protocol, Way};
use crate::stream::BoxStream;
use crate::tls::CRYPTO;

const LONG: Duration = Duration::from_secs(10);

/// The key for the password, and what is behind it in every greeting.
const KEY: &str = "30623563323437383564636336306638626432643062336163346662326330636362326461373735343461\
                   386438363930363932663131390d0a";

static MADE: LazyLock<rcgen::CertifiedKey<rcgen::KeyPair>> = LazyLock::new(|| {
    rcgen::generate_simple_self_signed(["server.example".to_owned()]).expect("a certificate")
});

/// Runs a test that would wait for good if something broke.
async fn soon(test: impl Future<Output = ()>) {
    let done = timeout(LONG, test).await;
    done.expect("nobody waits for good");
}

fn from_hex(text: &str) -> Vec<u8> {
    let digit = |at: usize| u8::from_str_radix(&text[at..at + 2], 16).expect("hex");
    (0..text.len()).step_by(2).map(digit).collect()
}

fn pattern(count: usize) -> Vec<u8> {
    (0..count).map(|at| (at % 251) as u8).collect()
}

fn at(text: &str) -> SocketAddr {
    text.parse().expect("an address")
}

fn options() -> Trojan {
    Trojan {
        server: "server.example".to_owned(),
        port: 443,
        password: "made up".to_owned(),
        skip_cert_verify: true,
        udp: true,
        ..Trojan::default()
    }
}

/// What a server needs for TLS.
fn setup() -> Arc<ServerConfig> {
    let key = PrivateKeyDer::Pkcs8(MADE.signing_key.serialize_der().into());
    let mut config = ServerConfig::builder_with_provider(Arc::clone(&CRYPTO))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![MADE.cert.der().clone()], key)
        .expect("a certificate");
    config.alpn_protocols = ["h2", "http/1.1"].map(Into::into).into();
    Arc::new(config)
}

/// Hears how a server is greeted.
async fn greeting(stream: DuplexStream) -> StartHandshake<DuplexStream> {
    let hello = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream).await;
    hello.expect("a greeting")
}

/// Takes the greeting of TLS as a server does.
async fn accept(stream: DuplexStream) -> TlsStream<DuplexStream> {
    let hello = greeting(stream).await;
    hello.into_stream(setup()).await.expect("a client")
}

async fn hear(stream: &mut (impl AsyncReadExt + Unpin), count: usize) -> Vec<u8> {
    let mut heard = vec![0; count];
    let read = timeout(LONG, stream.read_exact(&mut heard)).await;
    read.expect("soon").expect("as much");
    heard
}

#[tokio::test]
async fn a_connection_starts_with_the_key_and_the_target() {
    soon(async {
        for (to, rest) in [
            (
                Address::Name("example.com", 443),
                "01030b6578616d706c652e636f6d01bb0d0a",
            ),
            (Address::Ip(at("192.0.2.1:53")), "0101c000020100350d0a"),
            (
                Address::Ip(at("[2001:db8::1]:53")),
                "010420010db800000000000000000000000100350d0a",
            ),
        ] {
            let (near, server) = Near::new().await;
            let options = options();
            let (stream, greeted) = tokio::join!(options.connect(&near, to), accept(server.stream));
            let (mut stream, mut server) = (stream.expect("a server"), greeted);
            // It does not wait for what the client says.
            let expected = from_hex(&format!("{KEY}{rest}"));
            assert_eq!(hear(&mut server, expected.len()).await, expected, "{to}");

            // What follows has nothing around it, and each side ends by itself.
            stream.write_all(b"ping").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut heard = Vec::new();
            server.read_to_end(&mut heard).await.unwrap();
            assert_eq!(heard, b"ping");
            server.write_all(b"pong").await.unwrap();
            server.shutdown().await.unwrap();
            heard.clear();
            stream.read_to_end(&mut heard).await.unwrap();
            assert_eq!(heard, b"pong");
        }
    })
    .await;
}

#[tokio::test]
async fn a_name_that_is_too_long_is_refused_before_anything_is_sent() {
    soon(async {
        let (near, mut server) = Near::new().await;
        let name = "a".repeat(256);
        let refused = options().connect(&near, Address::Name(&name, 1)).await;
        let why = refused.err().expect("an error").to_string();
        assert_eq!(why, "Clash Core: unsupported address");
        drop(near);
        assert_eq!(server.stream.read(&mut [0]).await.unwrap(), 0);
    })
    .await;
}

#[tokio::test]
async fn tls_asks_for_what_the_profile_says() {
    soon(async {
        let none: &[&str] = &[];
        for (sni, alpn, network, name, protocols) in [
            ("", none, "", "server.example", &["h2", "http/1.1"][..]),
            ("", none, "tcp", "server.example", &["h2", "http/1.1"]),
            ("b.example", &["a", "b"], "", "b.example", &["a", "b"]),
            ("", none, "ws", "server.example", &["http/1.1"]),
            ("", &["a"], "ws", "server.example", &["a"]),
            // Nothing else would do.
            ("", &["a"], "grpc", "server.example", &["h2"]),
        ] {
            let (near, server) = Near::new().await;
            let options = Trojan {
                sni: sni.to_owned(),
                alpn: alpn.iter().map(|&one| one.to_owned()).collect(),
                network: network.to_owned(),
                ..options()
            };
            let connecting = async {
                // What is said inside of TLS is for other tests.
                let opened = options.connect(&near, Address::Name("a.test", 1)).await;
                std::future::pending::<()>().await;
                drop(opened);
            };
            let greeted = tokio::select! {
                greeted = greeting(server.stream) => greeted,
                () = connecting => unreachable!(),
            };
            let hello = greeted.client_hello();
            assert_eq!(hello.server_name(), Some(name), "{network}");
            let found = hello.alpn().expect("some");
            let wanted = protocols.iter().map(|name| name.as_bytes());
            assert!(found.eq(wanted), "{network}");
        }
    })
    .await;
}

#[tokio::test]
async fn a_server_that_is_not_trusted_hears_nothing() {
    soon(async {
        let digest = |bytes: &[u8]| {
            let digest = Sha256::digest(bytes);
            digest.iter().map(|byte| format!("{byte:02x}")).collect()
        };
        for (fingerprint, is_trusted) in [
            (String::new(), false),
            (digest(b"another"), false),
            (digest(MADE.cert.der()), true),
        ] {
            let (near, server) = Near::new().await;
            let options = Trojan {
                skip_cert_verify: false,
                fingerprint,
                ..options()
            };
            let serving = async {
                let hello = greeting(server.stream).await;
                let mut stream = hello.into_stream(setup()).await.ok()?;
                let mut first = [0; 3];
                stream.read_exact(&mut first).await.ok()
            };
            let to = Address::Name("a.test", 1);
            let (opened, heard) = tokio::join!(options.connect(&near, to), serving);
            let found = (opened.is_ok(), heard.is_some());
            assert_eq!(found, (is_trusted, is_trusted));
            if let Err(why) = opened {
                let why = why.to_string();
                let start = "Clash Core: near:1 connect error: ";
                assert!(why.starts_with(start), "{why}");
            }
        }
    })
    .await;
}

#[tokio::test]
async fn names_and_certificates_of_the_profile_are_used() {
    soon(async {
        let text = str::to_owned;
        for (options, part) in [
            (
                Trojan {
                    name_cert_verify: text("no name"),
                    ..options()
                },
                "no name is not the name of a server",
            ),
            (
                Trojan {
                    certificate: text("none"),
                    private_key: text("none"),
                    ..options()
                },
                "parse certificate failed",
            ),
        ] {
            let (near, mut server) = Near::new().await;
            let opened = options.connect(&near, Address::Name("a.test", 1)).await;
            let why = opened.err().expect("an error").to_string();
            assert!(why.contains(part), "{why}");
            assert_eq!(server.stream.read(&mut [0]).await.unwrap(), 0);
        }
    })
    .await;
}

/// A way out for packets over a stream, without TLS.
fn over(stream: BoxStream) -> BoxPackets {
    Box::new(Packed::new(stream, "made up"))
}

/// One with what the server has of it.
fn packed() -> (BoxPackets, DuplexStream) {
    let (stream, server) = duplex(1 << 16);
    (over(Box::new(stream)), server)
}

#[tokio::test]
async fn packets_have_their_target_in_front() {
    soon(async {
        let (near, server) = Near::new().await;
        let options = options();
        let (packets, greeted) = tokio::join!(options.packets(&near, None), accept(server.stream));
        let (packets, mut server) = (packets.expect("a server"), greeted);
        let (first, second) = (at("192.0.2.1:53"), at("[2001:db8::1]:53"));
        packets.send(b"ping", first).await.unwrap();
        packets.send(b"", second).await.unwrap();
        let expected = from_hex(&format!(
            "{KEY}0301c000020100350d0a01c0000201003500040d0a70696e67\
         0420010db8000000000000000000000001003500000d0a"
        ));
        assert_eq!(hear(&mut server, expected.len()).await, expected);

        // They come back in the same shape.
        server.write_all(&expected[68..]).await.unwrap();
        server.flush().await.unwrap();
        let mut room = [0; 100];
        let received = timeout(LONG, packets.receive(&mut room)).await;
        assert_eq!(received.unwrap().unwrap(), (4, first));
        assert_eq!(&room[..4], b"ping");
        let received = timeout(LONG, packets.receive(&mut room)).await;
        assert_eq!(received.unwrap().unwrap(), (0, second));
    })
    .await;
}

#[tokio::test]
async fn long_packets_go_in_pieces() {
    soon(async {
        let (packets, mut server) = packed();
        // An address of IPv4 inside of IPv6 is one of IPv4.
        let to = at("[::ffff:192.0.2.1]:53");
        for count in [8192, 8193, 20_000] {
            packets.send(&pattern(count), to).await.unwrap();
        }
        let heard = hear(&mut server, 36_519).await;
        let digest = "64629d75dee6e265dc33bc25e61ce9c7aa9fe2feaa2aeb400e92051c370278d1";
        assert_eq!(Sha256::digest(&heard)[..], from_hex(digest));
    })
    .await;
}

#[tokio::test]
async fn a_packet_waits_for_those_before_it() {
    soon(async {
        let (stream, mut server) = duplex(1000);
        let packets = over(Box::new(stream));
        let to = at("192.0.2.1:53");
        // The first is taken, though it does not fit. The next one waits, and the way back is free.
        packets.send(&pattern(3000), to).await.unwrap();
        let mut room = [0; 100];
        let sending = packets.send(b"second", to);
        let receiving = packets.receive(&mut room);
        let serving = async {
            let heard = hear(&mut server, 68 + 11 + 3000 + 11 + 6).await;
            assert!(heard.ends_with(b"second"));
            let back = from_hex("01c0000201003500010d0a21");
            server.write_all(&back).await.unwrap();
        };
        let all = async { tokio::join!(sending, receiving, serving) };
        let (sent, received, ()) = timeout(LONG, all).await.expect("nobody waits for good");
        sent.unwrap();
        assert_eq!(received.unwrap(), (1, to));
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

#[tokio::test]
async fn what_came_is_read_though_nothing_can_be_sent() {
    soon(async {
        let (near, mut server) = duplex(1 << 16);
        let is_broken = Arc::new(AtomicBool::new(false));
        let stream = Half(near, Arc::clone(&is_broken));
        let packets = over(Box::new(stream));
        let to = at("192.0.2.1:53");
        packets.send(b"ping", to).await.unwrap();
        server.write_all(&two()).await.unwrap();
        is_broken.store(true, Relaxed);
        for _ in 0..2 {
            packets.send(b"ping", to).await.expect_err("it is broken");
        }
        let mut room = [0; 100];
        assert_eq!(packets.receive(&mut room).await.unwrap(), (4, to));
        assert_eq!(packets.receive(&mut room).await.unwrap().0, 2);
    })
    .await;
}

#[tokio::test]
async fn packets_that_cannot_go_do_not_pile_up() {
    soon(async {
        let (near, mut server) = duplex(1 << 16);
        let is_broken = Arc::new(AtomicBool::new(true));
        let packets = over(Box::new(Half(near, Arc::clone(&is_broken))));
        let to = at("192.0.2.1:53");
        for _ in 0..50 {
            let sent = packets.send(b"lost", to).await;
            sent.expect_err("it is broken");
        }
        // No stream goes on after that. This one does, to show what was held.
        is_broken.store(false, Relaxed);
        packets.send(b"last", to).await.unwrap();
        drop(packets);
        let mut heard = Vec::new();
        server.read_to_end(&mut heard).await.unwrap();
        assert_eq!(heard.len(), 68 + 2 * (11 + 4));
    })
    .await;
}

#[tokio::test]
async fn a_packet_gets_there_while_another_task_waits_for_answers() {
    soon(async {
        let (near, mut server) = duplex(100);
        let packets = Arc::new(over(Box::new(near)));
        let receiver = tokio::spawn({
            let packets = Arc::clone(&packets);
            async move { packets.receive(&mut [0; 100]).await }
        });
        // It waits before there is anything to send.
        yield_now().await;
        let to = at("192.0.2.1:53");
        packets.send(&pattern(3000), to).await.unwrap();
        hear(&mut server, 68 + 11 + 3000).await;
        server.write_all(&two()).await.unwrap();
        assert_eq!(receiver.await.unwrap().unwrap(), (4, to));
    })
    .await;
}

#[tokio::test]
async fn a_sender_goes_on_when_somebody_else_got_its_bytes_out() {
    soon(async {
        let (near, mut server) = duplex(100);
        let packets = Arc::new(over(Box::new(near)));
        let to = at("192.0.2.1:53");
        packets.send(&pattern(3000), to).await.unwrap();
        let sender = tokio::spawn({
            let packets = Arc::clone(&packets);
            async move { packets.send(b"second", to).await }
        });
        yield_now().await;
        // The stream knows only of the last one who asked.
        let receiver = tokio::spawn(async move { packets.receive(&mut [0; 100]).await });
        yield_now().await;
        let heard = hear(&mut server, 68 + 11 + 3000 + 11 + 6).await;
        assert!(heard.ends_with(b"second"));
        sender.await.unwrap().unwrap();
        receiver.abort();
    })
    .await;
}

#[tokio::test]
async fn a_sender_goes_on_when_nobody_waits_for_answers_any_more() {
    soon(async {
        // The one who waited is stopped, or hears that it is over.
        for is_over in [false, true] {
            let (near, mut server) = duplex(100);
            let packets = Arc::new(over(Box::new(near)));
            let to = at("192.0.2.1:53");
            packets.send(&pattern(3000), to).await.unwrap();
            let sender = tokio::spawn({
                let packets = Arc::clone(&packets);
                async move { packets.send(b"second", to).await }
            });
            yield_now().await;
            let receiver = tokio::spawn(async move { packets.receive(&mut [0; 100]).await });
            yield_now().await;
            if is_over {
                server.write_all(&[0]).await.unwrap();
                receiver.await.unwrap().expect_err("nonsense");
            } else {
                receiver.abort();
                receiver.await.expect_err("it was stopped");
            }
            let heard = hear(&mut server, 68 + 11 + 3000 + 11 + 6).await;
            assert!(heard.ends_with(b"second"));
            sender.await.unwrap().unwrap();
        }
    })
    .await;
}

#[tokio::test]
async fn everyone_who_waits_to_send_goes_on() {
    soon(async {
        let (near, mut server) = duplex(100);
        let packets = Arc::new(over(Box::new(near)));
        let to = at("192.0.2.1:53");
        packets.send(&pattern(3000), to).await.unwrap();
        let senders: Vec<_> = (0..3)
            .map(|_| {
                let packets = Arc::clone(&packets);
                tokio::spawn(async move { packets.send(b"one of them", to).await })
            })
            .collect();
        yield_now().await;
        hear(&mut server, 68 + 11 + 3000 + 3 * (11 + 11)).await;
        for sender in senders {
            sender.await.unwrap().unwrap();
        }
    })
    .await;
}

#[tokio::test]
async fn a_packet_gets_there_though_who_waited_to_send_is_gone() {
    soon(async {
        let (near, mut server) = duplex(100);
        let packets = Arc::new(over(Box::new(near)));
        let to = at("192.0.2.1:53");
        let receiver = tokio::spawn({
            let packets = Arc::clone(&packets);
            async move { packets.receive(&mut [0; 100]).await }
        });
        yield_now().await;
        packets.send(&pattern(3000), to).await.unwrap();
        let sender = tokio::spawn(async move { packets.send(b"second", to).await });
        yield_now().await;
        sender.abort();
        sender.await.expect_err("it was stopped");
        hear(&mut server, 68 + 11 + 3000).await;
        receiver.abort();
    })
    .await;
}

#[tokio::test]
async fn who_waits_sleeps() {
    soon(async {
        let (near, mut server) = duplex(100);
        let packets = over(Box::new(near));
        let to = at("192.0.2.1:53");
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
            hear(&mut server, 10).await;
            std::future::pending::<()>().await;
        };
        let both = async { tokio::join!(waiting, listening) };
        let waited = timeout(Duration::from_millis(50), both).await;
        waited.expect_err("nothing else happens");
        assert!(polls < 5, "{polls} times");
    })
    .await;
}

#[tokio::test]
async fn a_stream_that_holds_bytes_back_is_told_to_send_them() {
    soon(async {
        let (near, mut server) = duplex(1 << 16);
        let packets = over(Box::new(BufWriter::new(near)));
        packets.send(b"ping", at("192.0.2.1:53")).await.unwrap();
        assert!(hear(&mut server, 68 + 11 + 4).await.ends_with(b"ping"));
    })
    .await;
}

/// Two packets as a server sends them.
fn two() -> Vec<u8> {
    from_hex("01c0000201003500040d0a70696e670420010db8000000000000000000000001003500020d0a6f6b")
}

#[tokio::test]
async fn an_answer_that_is_cut_is_an_error() {
    soon(async {
        let whole = two();
        for end in 0..whole.len() {
            let (packets, mut server) = packed();
            server.write_all(&whole[..end]).await.unwrap();
            drop(server);
            let mut room = [0; 100];
            if end >= 15 {
                assert_eq!(packets.receive(&mut room).await.unwrap().0, 4);
                assert_eq!(&room[..4], b"ping");
            }
            for _ in 0..2 {
                let why = packets.receive(&mut room).await.expect_err("an error");
                assert_eq!(why.kind(), io::ErrorKind::UnexpectedEof, "{end}");
            }
        }
    })
    .await;
}

#[tokio::test]
async fn an_answer_may_come_in_any_pieces() {
    soon(async {
        let (packets, mut server) = packed();
        let mut room = [0; 100];
        for _ in 0..3 {
            for byte in two() {
                let mut free = ReadBuf::new(&mut room);
                let waits = poll_fn(|cx| Poll::Ready(packets.poll_receive(cx, &mut free))).await;
                assert!(waits.is_pending());
                server.write_all(&[byte]).await.unwrap();
                let mut free = ReadBuf::new(&mut room);
                let got = poll_fn(|cx| Poll::Ready(packets.poll_receive(cx, &mut free))).await;
                match (byte, got) {
                    (b'g', Poll::Ready(from)) => {
                        assert_eq!(from.unwrap(), at("192.0.2.1:53"));
                        assert_eq!(free.filled(), b"ping");
                    }
                    (b'k', Poll::Ready(from)) => {
                        assert_eq!(from.unwrap(), at("[2001:db8::1]:53"));
                        assert_eq!(free.filled(), b"ok");
                    }
                    (_, got) => assert!(got.is_pending()),
                }
            }
        }
    })
    .await;
}

#[tokio::test]
async fn what_does_not_fit_is_lost_and_the_next_one_is_whole() {
    soon(async {
        let (packets, mut server) = packed();
        server.write_all(&two()).await.unwrap();
        let mut room = [0; 2];
        assert_eq!(packets.receive(&mut room).await.unwrap().0, 2);
        assert_eq!(&room, b"pi");
        assert_eq!(packets.receive(&mut room).await.unwrap().0, 2);
        assert_eq!(&room, b"ok");
    })
    .await;
}

#[tokio::test]
async fn nonsense_is_an_error() {
    soon(async {
        for (said, why) in [
            // One byte more than the longest packet.
            ("01c0000201003520010d0a", "packet invalid"),
            (
                "030b6578616d706c652e636f6d003500010d0a21",
                "parse addr error",
            ),
            ("00", "read addr error"),
            ("485454502f312e31", "read addr error"),
        ] {
            let (packets, mut server) = packed();
            server.write_all(&from_hex(said)).await.unwrap();
            let mut room = [0; 100];
            let found = packets.receive(&mut room).await.expect_err("an error");
            assert_eq!(found.to_string(), format!("Clash Core: {why}"));
            // Who asks again hears that it is over, and does not go round for good.
            let found = packets.receive(&mut room).await.expect_err("the end");
            assert_eq!(found.kind(), io::ErrorKind::UnexpectedEof);
        }
        let (packets, mut server) = packed();
        let longest = [&from_hex("01c0000201003520000d0a")[..], &pattern(8192)].concat();
        server.write_all(&longest).await.unwrap();
        let mut room = vec![0; 65_535];
        assert_eq!(packets.receive(&mut room).await.unwrap().0, 8192);
        assert_eq!(room[..8192], pattern(8192));
    })
    .await;
}

#[tokio::test]
async fn protocols_that_cannot_be_offered_are_refused_and_nothing_is_sent() {
    soon(async {
        let long = "a".repeat(256);
        let many = vec!["a".repeat(255); 256];
        for (alpn, why) in [
            (vec![String::new()], "invalid NextProtos value"),
            (vec!["h2".to_owned(), long], "invalid NextProtos value"),
            (many, "NextProtos values too large"),
        ] {
            let (near, mut server) = Near::new().await;
            let options = Trojan { alpn, ..options() };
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
            let options = Trojan {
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
async fn the_first_bytes_are_not_held_back() {
    soon(async {
        let (near, mut far) = duplex(64);
        let mut stream: BoxStream = Box::new(BufWriter::new(near));
        let way = Near::new().await.0;
        say(&way, &mut stream, b"first").await.unwrap();
        assert_eq!(hear(&mut far, 5).await, b"first");
    })
    .await;
}

#[tokio::test]
async fn an_error_names_the_server() {
    soon(async {
        let (near, far) = duplex(1 << 16);
        let is_broken = Arc::new(AtomicBool::new(false));
        let stream = Box::new(Half(near, Arc::clone(&is_broken)));
        let (mut stream, _far): (BoxStream, _) = (stream, far);
        is_broken.store(true, Relaxed);
        let way = Near::new().await.0;
        let why = say(&way, &mut stream, b"first").await;
        let why = why.expect_err("it is broken").to_string();
        assert_eq!(why, "Clash Core: near:1 connect error: broken pipe");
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

#[test]
fn packets_are_taken_if_the_profile_says_so() {
    for udp in [true, false] {
        assert_eq!(Trojan { udp, ..options() }.takes_udp(), udp);
    }
}

/// The password must never stand in front where a web socket or gRPC was asked for.
#[tokio::test]
async fn a_transport_goes_between() {
    soon(async {
        for (network, sni, has_options) in [
            ("ws", "", false),
            ("ws", "b.example", true),
            ("grpc", "", false),
            ("grpc", "b.example", true),
        ] {
            let (near, server) = Near::new().await;
            let options = Trojan {
                network: network.to_owned(),
                sni: sni.to_owned(),
                ws_opts: has_options.then(|| {
                    Box::new(Ws {
                        path: "/here".to_owned(),
                        ..Ws::default()
                    })
                }),
                grpc_opts: has_options.then(|| {
                    Box::new(Grpc {
                        grpc_service_name: "there".to_owned(),
                        ..Grpc::default()
                    })
                }),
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
                let mut server = accept(server.stream).await;
                let mut heard = Vec::new();
                // Only a transport that is there says something.
                while let Ok(byte) = server.read_u8().await {
                    heard.push(byte);
                    if network == "ws" && heard.ends_with(b"\r\n\r\n") {
                        let heard = String::from_utf8(heard).expect("a request");
                        let (path, host) = match has_options {
                            true => ("/here", "b.example"),
                            false => ("/", "server.example"),
                        };
                        let start = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n");
                        assert!(heard.starts_with(&start), "{heard}");
                        return;
                    }
                    if network == "grpc" && heard.len() == 24 {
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
fn unsupported() -> Vec<(Trojan, &'static str)> {
    let text = || "a".to_owned();
    let mut all = Vec::new();
    let mut add = |name, change: &dyn Fn(&mut Trojan)| {
        let mut options = options();
        change(&mut options);
        all.push((options, name));
    };
    add("ss-opts", &|options| {
        let ss = options.ss_opts.insert(Box::default());
        (ss.enabled, ss.password) = (true, text());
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
        let options = Trojan {
            ss_opts: Some(Box::default()),
            reality_opts: Some(Box::default()),
            ech_opts: Some(Box::default()),
            shadow_tls_opts: Some(Box::default()),
            restls_opts: Some(Box::default()),
            jls_opts: Some(Box::default()),
            client_fingerprint: "none".to_owned(),
            ..options()
        };
        assert_eq!(options.check(&|_| unreachable!("no file")), Ok(()));
        let (near, server) = Near::new().await;
        let to = Address::Name("a.test", 1);
        let (stream, _greeted) = tokio::join!(options.connect(&near, to), accept(server.stream));
        stream.expect("a server");
        assert!(is_browser("chrome120") && !is_browser("") && !is_browser("Chrome"));
    })
    .await;
}

#[test]
fn wrong_options_are_refused_in_the_words_of_mihomo() {
    let ss = |method: &str, password: &str| Trojan {
        ss_opts: Some(Box::new(TrojanSs {
            enabled: true,
            method: method.to_owned(),
            password: password.to_owned(),
        })),
        ..options()
    };
    let why = |options: &Trojan| {
        options
            .check(&|_| unreachable!("no file"))
            .expect_err("an error")
            .0
    };
    assert_eq!(why(&ss("", "")), "empty password");
    assert_eq!(why(&ss("no-cipher", "a")), "cipher not supported");
    assert_eq!(ss("", "a").check(&|_| unreachable!("no file")), Ok(()));
    // Nobody looks at what is switched off.
    let mut off = ss("no-cipher", "");
    off.ss_opts.as_mut().expect("some").enabled = false;
    assert_eq!(off.check(&|_| unreachable!("no file")), Ok(()));

    // Any two of them are too many.
    let all = ["ShadowTLS", "Restls", "JLS", "REALITY"];
    for first in 0..all.len() {
        for second in first + 1..all.len() {
            let mut options = options();
            for at in [first, second] {
                let text = "a".to_owned();
                match at {
                    0 => options.shadow_tls_opts.insert(Box::default()).version = 3,
                    1 => options.restls_opts.insert(Box::default()).password = text,
                    2 => options.jls_opts.insert(Box::default()).username = text,
                    _ => options.reality_opts.insert(Box::default()).public_key = text,
                }
            }
            let used = [all[first], all[second]].join(", ");
            let expected = format!("security modes are mutually exclusive: {used}");
            assert_eq!(why(&options), expected);
        }
    }
}

/// What `PickCipher` of the reference said to each.
#[test]
fn ciphers_are_those_of_mihomo() {
    for name in [
        "AEAD_AES_128_CCM",
        "AEAD_AES_128_GCM",
        "AEAD_AES_192_CCM",
        "AEAD_AES_192_GCM",
        "AEAD_AES_256_CCM",
        "AEAD_AES_256_GCM",
        "AEAD_CHACHA20_POLY1305",
        "AEAD_CHACHA8_POLY1305",
        "AEAD_XCHACHA20_POLY1305",
        "AEAD_XCHACHA8_POLY1305",
        "AES-128-CFB",
        "AES-128-CTR",
        "AES-192-CFB",
        "AES-192-CTR",
        "AES-256-CFB",
        "AES-256-CTR",
        "CHACHA20",
        "CHACHA20-IETF",
        "RC4-MD5",
        "XCHACHA20",
        "dummy",
        "aes-128-gcm",
        "aes-192-gcm",
        "aes-256-gcm",
        "chacha20-ietf-poly1305",
        "xchacha20-ietf-poly1305",
        "chacha8-ietf-poly1305",
        "xchacha8-ietf-poly1305",
        "aes-128-ccm",
        "aes-192-ccm",
        "aes-256-ccm",
    ] {
        assert!(is_cipher(name), "{name}");
    }
    for name in [
        "aes-128-gcm-siv",
        "2022-blake3-aes-128-gcm",
        "none",
        "",
        "chacha20-poly1305",
        "aead_rc4_md5",
        "aead-aes-128-gcm",
        "aead_aes-128-gcm",
    ] {
        assert!(!is_cipher(name), "{name}");
    }
}
