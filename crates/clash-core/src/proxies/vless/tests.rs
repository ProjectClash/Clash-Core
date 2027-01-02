//! What is compared with here was said by mihomo v1.19.36: requests by its way out, answers by the server it is built
//! with, and errors by the reading of its profiles.

use std::future::{pending, poll_fn};
use std::io::{self, Cursor, ErrorKind};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufWriter, ReadBuf, duplex, join, sink,
    split,
};
use tokio::task::yield_now;
use tokio::time::{sleep, timeout};

use crate::Error;
use crate::config::IpVersion;
use crate::config::proxy_options::{Ech, Jls, Reality, Restls, ShadowTls, Vless};
use crate::packets::{BoxPackets, Packets};
use crate::proxies::address::Address;
use crate::proxies::testing::{Near, Server};
use crate::proxies::{Opening, Protocol, Way, user};
use crate::stream::BoxStream;

use super::packets::{Encoding, Framed};

const USER: &str = "00112233-4455-6677-8899-aabbccddeeff";
/// What the additions of a flow look like.
const ADDITIONS: &str = "0a1078746c732d727072782d766973696f6e";

fn with(change: impl FnOnce(&mut Vless)) -> Vless {
    let mut options = Vless {
        name: "a".to_owned(),
        server: "a.test".to_owned(),
        port: 1,
        uuid: USER.to_owned(),
        udp: true,
        ..Vless::default()
    };
    change(&mut options);
    options
}

type Change = fn(&mut Vless);

fn plain() -> Vless {
    with(|_| ())
}

fn packet_addr() -> Vless {
    with(|options| options.packet_encoding = "packetaddr".to_owned())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn bytes(hex: &str) -> Vec<u8> {
    let digits: Vec<_> = hex.chars().filter_map(|digit| digit.to_digit(16)).collect();
    (digits.chunks(2))
        .map(|pair| (pair[0] * 16 + pair[1]) as u8)
        .collect()
}

fn ip(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// A way to a stream that a test made.
struct Given(Mutex<Option<BoxStream>>);

impl Given {
    fn new(stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static) -> Self {
        Self(Mutex::new(Some(Box::new(stream))))
    }
}

impl Way for Given {
    fn name(&self) -> String {
        "given:1".to_owned()
    }

    fn stream(&self) -> Opening<'_, BoxStream> {
        let stream = self.0.lock().unwrap().take();
        Box::pin(async { Ok(stream.expect("it is opened once")) })
    }

    fn address(&self, _: Option<IpVersion>) -> Opening<'_, SocketAddr> {
        Box::pin(async { unreachable!("nothing but a stream is asked for") })
    }

    fn packets(&self, _: SocketAddr) -> Opening<'_, BoxPackets> {
        Box::pin(async { unreachable!("nothing but a stream is asked for") })
    }

    fn file(&self, path: &str) -> Result<PathBuf, Error> {
        Ok(path.into())
    }
}

type Pieces = Arc<Mutex<Vec<Vec<u8>>>>;

/// Keeps every piece that is written to it, and never answers. It takes so many bytes at once, and lets everyone wait
/// before each piece if that is not all. With 0 they wait for ever.
struct Kept {
    pieces: Pieces,
    most: usize,
    waited: bool,
}

impl Kept {
    fn way(most: usize) -> (Given, Pieces) {
        let pieces = Pieces::default();
        let kept = Self {
            pieces: Arc::clone(&pieces),
            most,
            waited: false,
        };
        (Given::new(kept), pieces)
    }
}

impl AsyncRead for Kept {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for Kept {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.most == 0 {
            return Poll::Pending;
        }
        self.waited = !self.waited && self.most < usize::MAX;
        if self.waited {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let count = buf.len().min(self.most);
        self.pieces.lock().unwrap().push(buf[..count].to_vec());
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn shown(pieces: &Pieces) -> Vec<String> {
    pieces.lock().unwrap().iter().map(|one| hex(one)).collect()
}

const TO_NAME: &str = "0000112233445566778899aabbccddeeff000101bb0206612e74657374";

#[tokio::test]
async fn a_request_goes_with_the_first_bytes() {
    for (to, wanted) in [
        (Address::Name("a.test", 443), TO_NAME),
        (
            Address::Ip(ip("192.0.2.1:258")),
            "0000112233445566778899aabbccddeeff0001010201c0000201",
        ),
        (
            Address::Ip(ip("[::ffff:192.0.2.1]:258")),
            "0000112233445566778899aabbccddeeff0001010201c0000201",
        ),
        (
            Address::Ip(ip("[2001:db8::1]:65535")),
            "0000112233445566778899aabbccddeeff0001ffff0320010db8000000000000000000000001",
        ),
    ] {
        let (way, pieces) = Kept::way(usize::MAX);
        let mut stream = plain().connect(&way, to).await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        stream.write_all(b"more").await.unwrap();
        stream.flush().await.unwrap();
        let wanted = format!("{wanted}70696e67");
        assert_eq!(shown(&pieces), [&wanted, "6d6f7265"], "{to}");

        // The same through something narrow.
        let (way, pieces) = Kept::way(3);
        let mut stream = plain().connect(&way, to).await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        stream.write_all(b"more").await.unwrap();
        stream.flush().await.unwrap();
        assert_eq!(shown(&pieces).concat(), format!("{wanted}6d6f7265"));
    }
}

#[tokio::test]
async fn much_at_once_arrives_whole() {
    let much: Vec<_> = (0..100_000_u32).map(|at| (at % 251) as u8).collect();
    let (way, pieces) = Kept::way(7001);
    let to = Address::Name("a.test", 443);
    let mut stream = plain().connect(&way, to).await.unwrap();
    stream.write_all(&much).await.unwrap();
    stream.shutdown().await.unwrap();
    let said = pieces.lock().unwrap().concat();
    assert_eq!(hex(&said[..29]), TO_NAME);
    assert!(said[29..] == much);
}

/// A server that takes nothing makes whoever writes wait, and no memory is filled for it.
#[tokio::test]
async fn a_server_that_takes_nothing_holds_back_who_writes() {
    let (way, pieces) = Kept::way(0);
    let to = Address::Name("a.test", 443);
    let mut stream = plain().connect(&way, to).await.unwrap();
    let much = vec![7; 1 << 20];
    let mut cx = Context::from_waker(Waker::noop());
    let Poll::Ready(Ok(count)) = Pin::new(&mut stream).poll_write(&mut cx, &much) else {
        panic!("there is room for the first bytes");
    };
    assert_eq!(count, 16 << 10);
    let second = Pin::new(&mut stream).poll_write(&mut cx, &much);
    assert!(second.is_pending());
    assert!(shown(&pieces).is_empty());
}

/// The server is slow, so that part of the first bytes waits when it comes to the end. Whoever reads in another task is no
/// reason to forget who waits for that.
#[tokio::test(start_paused = true)]
async fn the_end_is_said_while_someone_reads() {
    let (near, mut server) = duplex(8);
    let to = Address::Name("a.test", 443);
    let stream = plain().connect(&Given::new(near), to).await.unwrap();
    let (mut reads, mut writes) = split(stream);
    writes.write_all(b"ping").await.unwrap();
    let ended = tokio::spawn(async move { writes.shutdown().await });
    yield_now().await;
    let read = tokio::spawn(async move { reads.read(&mut [0; 1]).await });
    yield_now().await;
    let mut said = Vec::new();
    let heard = timeout(Duration::from_secs(5), server.read_to_end(&mut said));
    heard.await.expect("an end").unwrap();
    assert!(said.ends_with(b"ping"));
    ended.await.unwrap().unwrap();
    read.abort();
}

/// Whoever only ends or flushes sends the request, and is not forgotten for someone who reads, either.
#[tokio::test(start_paused = true)]
async fn nothing_to_write_is_sent_while_someone_reads() {
    for ends in [true, false] {
        let (near, mut server) = duplex(8);
        let to = Address::Name("a.test", 443);
        let stream = plain().connect(&Given::new(near), to).await.unwrap();
        let (mut reads, mut writes) = split(stream);
        let sent = tokio::spawn(async move {
            if ends {
                writes.shutdown().await
            } else {
                writes.flush().await
            }
        });
        yield_now().await;
        let read = tokio::spawn(async move { reads.read(&mut [0; 1]).await });
        // So long that whoever reads would send it.
        sleep(Duration::from_secs(1)).await;
        let mut said = [0; 29];
        let heard = timeout(Duration::from_secs(5), server.read_exact(&mut said));
        heard.await.expect("a request").unwrap();
        assert_eq!(hex(&said), TO_NAME);
        let sent = timeout(Duration::from_secs(5), sent).await;
        sent.expect("it ends").unwrap().unwrap();
        read.abort();
    }
}

/// A stream that takes nothing more: it fails, or says that none of it went.
struct Broken(bool);

impl AsyncRead for Broken {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for Broken {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(if self.0 {
            Err(ErrorKind::BrokenPipe.into())
        } else {
            Ok(0)
        })
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn whoever_writes_hears_that_it_did_not_go() {
    for (fails, kind) in [(true, ErrorKind::BrokenPipe), (false, ErrorKind::WriteZero)] {
        let to = Address::Name("a.test", 443);
        let way = Given::new(Broken(fails));
        let mut stream = plain().connect(&way, to).await.unwrap();
        let why = stream.write(b"ping").await.unwrap_err();
        assert_eq!(why.kind(), kind);
        assert_eq!(stream.flush().await.unwrap_err().kind(), kind);
    }
}

/// Mihomo makes an id of any text.
#[tokio::test]
async fn a_user_may_have_any_text() {
    let (way, pieces) = Kept::way(usize::MAX);
    let options = with(|options| options.uuid = "001122334455-6677-8899-aabbccddeeff".to_owned());
    let to = Address::Name("a.test", 443);
    let mut stream = options.connect(&way, to).await.unwrap();
    stream.flush().await.unwrap();
    let said = shown(&pieces).concat();
    assert_eq!(said[2..34], *"bc9c06bdcf295c259ccf2f3a1e7967c5");
}

/// TLS and others keep bytes until they are told to send them.
#[tokio::test(start_paused = true)]
async fn nothing_is_left_below_when_all_has_to_go() {
    for writes in [true, false] {
        let (near, mut server) = duplex(1 << 10);
        let way = Given::new(BufWriter::new(near));
        let to = Address::Name("a.test", 443);
        let mut stream = plain().connect(&way, to).await.unwrap();
        let mut said = [0; 33];
        let count = if writes { 33 } else { 29 };
        let hears = timeout(
            Duration::from_secs(5),
            server.read_exact(&mut said[..count]),
        );
        let client = async {
            if writes {
                stream.write_all(b"ping").await.unwrap();
                stream.flush().await.unwrap();
            }
            // Who only listens has the request sent, too.
            stream.read_u8().await
        };
        tokio::select! {
            heard = hears => heard.expect("all of it").unwrap(),
            _ = client => unreachable!("there is no answer"),
        };
        assert_eq!(hex(&said[..29]), TO_NAME);
        assert_eq!(&said[29..count], &b"ping"[..count - 29]);
    }
}

#[tokio::test]
async fn names_that_do_not_fit_are_refused() {
    for (length, fits) in [(0, false), (1, true), (255, true), (256, false)] {
        let (near, mut server) = Near::new().await;
        let name = "a".repeat(length);
        let opened = plain().connect(&near, Address::Name(&name, 1)).await;
        assert_eq!(opened.is_ok(), fits, "{length}");
        if let Ok(mut stream) = opened {
            stream.shutdown().await.unwrap();
        }
        let mut said = Vec::new();
        drop(near);
        server.stream.read_to_end(&mut said).await.unwrap();
        assert_eq!(said.len(), if fits { 23 + length } else { 0 });
    }
}

#[tokio::test(start_paused = true)]
async fn a_server_may_speak_first() {
    let (near, mut server) = Near::new().await;
    let to = Address::Name("a.test", 443);
    let mut stream = plain().connect(&near, to).await.unwrap();
    let client = async {
        let mut heard = [0; 5];
        stream.read_exact(&mut heard).await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        heard
    };
    let server = async {
        let mut asked = [0; 29];
        server.stream.read_exact(&mut asked).await.unwrap();
        server.stream.write_all(b"\0\0hello").await.unwrap();
        let mut said = [0; 4];
        server.stream.read_exact(&mut said).await.unwrap();
        (asked, said)
    };
    let both = timeout(Duration::from_millis(210), async {
        tokio::join!(client, server)
    });
    let (heard, (asked, said)) = both.await.expect("nobody waits for the other");
    assert_eq!(hex(&asked), TO_NAME);
    assert_eq!((&heard, &said), (b"hello", b"ping"));
}

#[tokio::test(start_paused = true)]
async fn who_listens_first_still_sends_the_request_with_the_first_bytes() {
    let (way, pieces) = Kept::way(usize::MAX);
    let to = Address::Name("a.test", 443);
    let stream = plain().connect(&way, to).await.unwrap();
    let (mut reader, mut writer) = tokio::io::split(stream);
    let late = async {
        sleep(Duration::from_millis(199)).await;
        writer.write_all(b"ping").await.unwrap();
        sleep(Duration::from_secs(1)).await;
    };
    tokio::select! {
        _ = reader.read_u8() => unreachable!("there is no answer"),
        () = late => {}
    }
    assert_eq!(shown(&pieces), [format!("{TO_NAME}70696e67")]);
}

/// Connects, lets the server say something in pieces and then hang up. Gives what came of it.
async fn hear(said: &[u8], piece: usize) -> (Vec<u8>, io::Result<()>) {
    let (near, server) = Near::new().await;
    let to = Address::Name("a.test", 443);
    let mut stream = plain().connect(&near, to).await.unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut server = server.stream;
    let speak = async {
        for piece in said.chunks(piece) {
            server.write_all(piece).await.unwrap();
            tokio::task::yield_now().await;
        }
        server.shutdown().await.unwrap();
    };
    let mut heard = Vec::new();
    let (read, ()) = tokio::join!(stream.read_to_end(&mut heard), speak);
    (heard, read.map(drop))
}

#[tokio::test]
async fn answers_are_read_with_and_without_additions() {
    let with_additions = [&[0, 18], &*bytes(ADDITIONS), b"pongmore"].concat();
    let longest = [&[0, 255][..], &[7; 255], b"pongmore"].concat();
    for said in [&bytes("0000706f6e676d6f7265"), &with_additions, &longest] {
        for piece in [1, 2, 3, 20, 1000] {
            let (heard, read) = hear(said, piece).await;
            read.unwrap();
            assert_eq!(heard, b"pongmore", "{piece}");
        }
    }
}

#[tokio::test]
async fn an_answer_may_be_cut_anywhere() {
    for additions in [Vec::new(), bytes(ADDITIONS)] {
        let front = 2 + additions.len();
        let said = [&[0, additions.len() as u8], &*additions, b"pong"].concat();
        for end in 0..=said.len() {
            let (heard, read) = hear(&said[..end], 1000).await;
            assert_eq!(heard, &said[front.min(end)..end], "{end}");
            match read {
                // So does a server that does not reach the target.
                Ok(()) => assert!(end == 0 || end >= front, "{end}"),
                Err(why) => {
                    assert!((1..front).contains(&end), "{end}");
                    assert_eq!(why.kind(), ErrorKind::UnexpectedEof);
                }
            }
        }
    }
    let (heard, read) = hear(b"\x01\0pong", 1000).await;
    assert!(heard.is_empty());
    assert_eq!(
        read.unwrap_err().to_string(),
        "Clash Core: unexpected response version"
    );
}

const TARGETS: [&str; 3] = ["192.0.2.1:53", "[2001:db8::1]:443", "192.0.2.1:53"];

/// What mihomo sends if `p0`, `p1` and `p2` go to these targets.
const XUDP: [&str; 3] = [
    "0000112233445566778899aabbccddeeff0003000c0000010102003501c000020100027030",
    "0018000002010201bb0320010db800000000000000000000000100027031",
    "000c0000020102003501c000020100027032",
];
const PACKET_ADDR: [&str; 3] = [
    "0000112233445566778899aabbccddeeff000201bb021973702e7061636b65742d616464722e7632666c792e61727061000901c0000201003570\
     30",
    "00150220010db800000000000000000000000101bb7031",
    "000901c000020100357032",
];

/// Waits for answers until nothing is left to be sent.
fn settle(packets: &BoxPackets) {
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..100 {
        let mut room = ReadBuf::new(&mut []);
        assert!(packets.poll_receive(&mut cx, &mut room).is_pending());
    }
}

#[tokio::test]
async fn packets_are_sent_as_by_mihomo() {
    for (options, wanted) in [(plain(), XUDP), (packet_addr(), PACKET_ADDR)] {
        for most in [usize::MAX, 3] {
            let (way, pieces) = Kept::way(most);
            let packets = options.packets(&way, None).await.unwrap();
            for (at, to) in TARGETS.iter().enumerate() {
                let packet = format!("p{at}");
                packets.send(packet.as_bytes(), ip(to)).await.unwrap();
                settle(&packets);
                assert_eq!(shown(&pieces).concat(), wanted[..=at].concat());
            }
            if most == usize::MAX {
                assert_eq!(shown(&pieces), wanted);
            }
        }
    }
}

/// The first frame has the number of the client, as from the reference, and no other one has.
#[tokio::test]
async fn a_server_may_know_a_client_again() {
    let client = Some(ip("192.0.2.9:5000"));
    let number = hex(&user::client(client).unwrap());
    let (way, pieces) = Kept::way(usize::MAX);
    let packets = plain().packets(&way, client).await.unwrap();
    for (at, to) in TARGETS.iter().enumerate() {
        let packet = format!("p{at}");
        packets.send(packet.as_bytes(), ip(to)).await.unwrap();
    }
    let first = "0000112233445566778899aabbccddeeff000300140000010102003501c0000201";
    let first = format!("{first}{number}00027030");
    assert_eq!(shown(&pieces), [&*first, XUDP[1], XUDP[2]]);

    let (way, pieces) = Kept::way(usize::MAX);
    let packets = packet_addr().packets(&way, client).await.unwrap();
    packets.send(b"p0", ip(TARGETS[0])).await.unwrap();
    assert_eq!(shown(&pieces), PACKET_ADDR[..1]);
}

#[tokio::test]
async fn ipv4_inside_ipv6_is_sent_as_ipv4() {
    for (options, wanted) in [(plain(), XUDP), (packet_addr(), PACKET_ADDR)] {
        let (way, pieces) = Kept::way(usize::MAX);
        let packets = options.packets(&way, None).await.unwrap();
        packets
            .send(b"p0", ip("[::ffff:192.0.2.1]:53"))
            .await
            .unwrap();
        assert_eq!(shown(&pieces), wanted[..1]);
    }
}

#[tokio::test]
async fn the_encoding_of_packets_is_chosen_as_by_mihomo() {
    for (encoding, packet_addr, xudp, command) in [
        ("", false, false, 3),
        ("", true, false, 2),
        ("", false, true, 3),
        ("", true, true, 3),
        ("packetaddr", false, true, 2),
        ("packet", false, false, 2),
        ("xudp", true, false, 2),
        ("none", false, false, 3),
        ("other", true, true, 3),
    ] {
        let options = with(|options| {
            options.packet_encoding = encoding.to_owned();
            (options.packet_addr, options.xudp) = (packet_addr, xudp);
        });
        let (way, pieces) = Kept::way(usize::MAX);
        let packets = options.packets(&way, None).await.unwrap();
        packets.send(b"p0", ip(TARGETS[0])).await.unwrap();
        let sent = pieces.lock().unwrap().concat();
        assert_eq!(sent[18], command, "{encoding} {packet_addr} {xudp}");
    }
}

#[tokio::test]
async fn the_longest_packets_go_through_and_longer_ones_do_not() {
    for (options, longest) in [(plain(), 65535), (packet_addr(), 65535 - 7)] {
        let (way, pieces) = Kept::way(7001);
        let packets = options.packets(&way, None).await.unwrap();
        let long = vec![7; longest + 1];
        let to = ip(TARGETS[0]);
        assert!(packets.send(&long, to).await.is_err());
        assert!(shown(&pieces).is_empty());
        packets.send(&long[1..], to).await.unwrap();
        settle(&packets);
        let sent = pieces.lock().unwrap().concat();
        assert!(sent.ends_with(&long[1..]));
    }
}

/// A packet that had to wait, and that nobody waits for any more, does not go.
#[tokio::test]
async fn a_packet_that_was_given_up_is_followed_by_the_next() {
    let (way, pieces) = Kept::way(3);
    let packets = plain().packets(&way, None).await.unwrap();
    packets.send(b"p0", ip(TARGETS[0])).await.unwrap();
    {
        let mut second = pin!(packets.send(b"no", ip(TARGETS[1])));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(second.as_mut().poll(&mut cx).is_pending());
    }
    packets.send(b"p1", ip(TARGETS[1])).await.unwrap();
    settle(&packets);
    assert_eq!(shown(&pieces).concat(), XUDP[..2].concat());
}

#[tokio::test]
async fn packets_that_are_much_the_same_are_all_sent() {
    let [to, other] = [ip(TARGETS[0]), ip(TARGETS[1])];
    let mut said = Vec::new();
    for most in [usize::MAX, 3] {
        let (way, pieces) = Kept::way(most);
        let packets = plain().packets(&way, None).await.unwrap();
        for (packet, to) in [(b"p0", to), (b"p0", to), (b"p0", other), (b"p1", other)] {
            packets.send(packet, to).await.unwrap();
        }
        settle(&packets);
        said.push(shown(&pieces).concat());
    }
    assert_eq!(said[0].matches("7030").count(), 3);
    assert_eq!(said[0], said[1]);
}

/// The server is slow. Each of them waits for its turn, in one task or in several, and nobody is forgotten.
#[tokio::test(start_paused = true)]
async fn several_may_send_at_once() {
    for apart in [false, true] {
        for room in [20, 64, 1000] {
            let (near, mut server) = duplex(room);
            let packets: Arc<dyn Packets> =
                Arc::from(plain().packets(&Given::new(near), None).await.unwrap());
            let sends = |from: u8| {
                let packets = Arc::clone(&packets);
                async move {
                    for at in from..from + 50 {
                        let packet = [at; 200];
                        packets.send(&packet, ip(TARGETS[0])).await.unwrap();
                    }
                }
            };
            let (one, other) = (sends(0), sends(100));
            let waits = {
                let packets = Arc::clone(&packets);
                tokio::spawn(async move { packets.receive(&mut [0; 1]).await })
            };
            let server = async {
                // The request, then the packets. Only the first has its target.
                let mut head = [0; 19];
                server.read_exact(&mut head).await.unwrap();
                let mut heard = Vec::new();
                for _ in 0..100 {
                    let length = server.read_u16().await.unwrap();
                    let mut head = vec![0; usize::from(length)];
                    server.read_exact(&mut head).await.unwrap();
                    assert_eq!(server.read_u16().await.unwrap(), 200);
                    let mut packet = [0; 200];
                    server.read_exact(&mut packet).await.unwrap();
                    assert_eq!(packet, [packet[0]; 200]);
                    heard.push(packet[0]);
                }
                heard
            };
            let clients = async {
                if apart {
                    let (one, other) = (tokio::spawn(one), tokio::spawn(other));
                    one.await.unwrap();
                    other.await.unwrap();
                } else {
                    tokio::join!(one, other);
                }
            };
            let both = async { tokio::join!(server, clients) };
            let (heard, ()) = timeout(Duration::from_secs(5), both).await.expect("an end");
            let (one, other): (Vec<u8>, Vec<u8>) = heard.into_iter().partition(|at| *at < 100);
            assert_eq!(one, (0..50).collect::<Vec<u8>>());
            assert_eq!(other, (100..150).collect::<Vec<u8>>());
            waits.abort();
        }
    }
}

/// Whoever waited for answers would have got the rest out.
#[tokio::test(start_paused = true)]
async fn a_sender_goes_on_when_nobody_waits_for_answers_any_more() {
    let (near, mut server) = duplex(100);
    let packets: Arc<dyn Packets> =
        Arc::from(plain().packets(&Given::new(near), None).await.unwrap());
    let to = ip(TARGETS[0]);
    packets.send(&[1; 3000], to).await.unwrap();
    let sender = tokio::spawn({
        let packets = Arc::clone(&packets);
        async move { packets.send(b"second", to).await }
    });
    yield_now().await;
    let receiver = tokio::spawn(async move { packets.receive(&mut [0; 1]).await });
    yield_now().await;
    receiver.abort();
    let mut said = Vec::new();
    let all = timeout(Duration::from_secs(5), server.read_to_end(&mut said));
    let (_, sent) = tokio::join!(all, sender);
    sent.unwrap().unwrap();
    assert!(said.ends_with(b"second"));
}

/// Says to everything what the test wants, and wakes nobody. Notes the most bytes it was offered at once.
#[derive(Clone)]
struct Told(Arc<Mutex<(Saying, usize)>>);

type Saying = Poll<Result<(), ErrorKind>>;

impl AsyncRead for Told {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for Told {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut told = self.0.lock().unwrap();
        told.1 = told.1.max(buf.len());
        told.0.map_ok(|()| buf.len()).map_err(io::Error::from)
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.lock().unwrap().0.map_err(io::Error::from)
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Notes that someone was woken.
#[derive(Default)]
struct Woken(AtomicBool);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

#[tokio::test]
async fn a_sender_goes_on_when_someone_else_got_the_bytes_out() {
    let told = Told(Arc::new(Mutex::new((Poll::Pending, 0))));
    let packets = plain()
        .packets(&Given::new(told.clone()), None)
        .await
        .unwrap();
    let to = ip(TARGETS[0]);
    packets.send(b"p0", to).await.unwrap();
    let woken = Arc::<Woken>::default();
    let waker = Waker::from(Arc::clone(&woken));
    let mut cx = Context::from_waker(&waker);
    assert!(packets.poll_send(&mut cx, b"p1", to).is_pending());
    assert!(!woken.0.load(Ordering::Relaxed));
    told.0.lock().unwrap().0 = Poll::Ready(Ok(()));
    settle(&packets);
    assert!(woken.0.load(Ordering::Relaxed));
}

/// What could not go is not followed by more and more.
#[tokio::test]
async fn nothing_piles_up_behind_an_error() {
    let told = Told(Arc::new(Mutex::new((
        Poll::Ready(Err(ErrorKind::BrokenPipe)),
        0,
    ))));
    let packets: BoxPackets = Box::new(Framed::new(Box::new(told.clone()), Encoding::Xudp, None));
    for _ in 0..3 {
        let why = packets.send(&[1; 100], ip(TARGETS[0])).await.unwrap_err();
        assert_eq!(why.kind(), ErrorKind::BrokenPipe);
    }
    assert!(told.0.lock().unwrap().1 < 200);
}

/// As the core has it, one task waits for both.
#[tokio::test(start_paused = true)]
async fn who_waits_sleeps() {
    let (near, mut server) = duplex(100);
    let packets = plain().packets(&Given::new(near), None).await.unwrap();
    let to = ip(TARGETS[0]);
    packets.send(&[1; 3000], to).await.unwrap();
    let mut polls = 0;
    let waiting = poll_fn(|cx| {
        polls += 1;
        assert!(packets.poll_send(cx, b"second", to).is_pending());
        let mut room = ReadBuf::new(&mut []);
        assert!(packets.poll_receive(cx, &mut room).is_pending());
        Poll::<()>::Pending
    });
    let listening = async {
        // The server takes a little, and then no more.
        server.read_exact(&mut [0; 10]).await.unwrap();
        pending::<()>().await;
    };
    let both = async { tokio::join!(waiting, listening) };
    timeout(Duration::from_secs(1), both).await.unwrap_err();
    assert!(polls < 6, "{polls} times");
}

/// Opens a way for packets, sends one to the first target, and has the server answer and hang up.
async fn receive(options: &Vless, said: &[u8]) -> (Vec<(Vec<u8>, SocketAddr)>, io::Error) {
    let (near, server) = Near::new().await;
    let packets = options.packets(&near, None).await.unwrap();
    packets.send(b"p0", ip(TARGETS[0])).await.unwrap();
    let Server { mut stream, .. } = server;
    stream.write_all(said).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut got = Vec::new();
    let mut room = vec![0; 1 << 16];
    loop {
        match packets.receive(&mut room).await {
            Ok((count, from)) => got.push((room[..count].to_vec(), from)),
            Err(why) => {
                // It does not get better, and whoever listens knows that by the kind.
                let again = packets.receive(&mut room).await.unwrap_err();
                assert_eq!(again.kind(), ErrorKind::UnexpectedEof);
                return (got, why);
            }
        }
    }
}

/// What the server that mihomo is built with sends back, if it puts `re:` in front of each of two packets.
const XUDP_ANSWER: &str = "0000000c0000020102003501c0000201000572653a7030\
    0018000002010201bb0320010db8000000000000000000000001000572653a7031\
    000f000002010200350206612e7465737400056e616d6564000400000300";
const PACKET_ADDR_ANSWER: &str = "0000000c01c0000201003572653a7030\
    00180220010db800000000000000000000000101bb72653a7031";

#[tokio::test]
async fn packets_come_back() {
    let both = [
        (b"re:p0".to_vec(), ip(TARGETS[0])),
        (b"re:p1".to_vec(), ip(TARGETS[1])),
    ];
    let (got, why) = receive(&plain(), &bytes(XUDP_ANSWER)).await;
    assert_eq!(got[..2], both);
    // It said the name of a host instead of an address. Mihomo takes the first target then.
    assert_eq!(got[2..], [(b"named".to_vec(), ip(TARGETS[0]))]);
    assert_eq!(why.kind(), ErrorKind::UnexpectedEof);
    let (got, why) = receive(&packet_addr(), &bytes(PACKET_ADDR_ANSWER)).await;
    assert_eq!(got, both);
    assert_eq!(why.kind(), ErrorKind::UnexpectedEof);
}

#[tokio::test]
async fn packets_may_be_cut_anywhere() {
    for (options, answer, ends) in [
        (plain(), XUDP_ANSWER, [23, 56, 80].as_slice()),
        (packet_addr(), PACKET_ADDR_ANSWER, &[16, 42]),
    ] {
        let answer = bytes(answer);
        for end in 0..=answer.len() {
            let (got, why) = receive(&options, &answer[..end]).await;
            let whole = ends.iter().filter(|one| **one <= end).count();
            assert_eq!(got.len(), whole, "{end}");
            assert_eq!(why.kind(), ErrorKind::UnexpectedEof, "{end}");
        }
    }
}

/// Frames, the packets in them with who sent them, and why there are no more.
type Said = (
    &'static str,
    &'static [(&'static str, &'static str)],
    &'static str,
);

#[tokio::test]
async fn frames_are_read_as_by_mihomo() {
    const EOF: &str = "unexpected EOF";
    const FIRST: &str = "192.0.2.1:53";
    const OTHER: &str = "192.0.2.2:53";
    let xudp: &[Said] = &[
        ("0004 0000 01 01 0001 61", &[], "unexpected frame new"),
        ("0004 0000 03 00", &[], "EOF"),
        ("0004 0000 03 01 0001 61", &[], "EOF"),
        ("0004 0000 02 01 0001 61", &[("a", FIRST)], "EOF"),
        (
            "0004 0000 02 00 0004 0000 02 01 0001 61",
            &[("a", FIRST)],
            "EOF",
        ),
        (
            "0004 0000 04 00 0004 0000 02 01 0001 61",
            &[("a", FIRST)],
            "EOF",
        ),
        // Mihomo hands on the first as if it came from `:0`.
        (
            "0004 0000 04 01 0001 62 0004 0000 02 01 0001 61",
            &[("a", FIRST)],
            "EOF",
        ),
        // What else a sign of life holds is passed over.
        (
            "0006 0000 04 00 ffff 0004 0000 02 01 0001 61",
            &[("a", FIRST)],
            "EOF",
        ),
        ("0004 0000 02 02", &[], "remote closed"),
        ("0004 0000 02 03 0001 61", &[], "remote closed"),
        ("0004 0000 09 01 0001 61", &[], "unexpected frame: 9"),
        (
            "000e 0000 02 01 02 0035 01 c0000202 ffff 0001 61",
            &[("a", OTHER)],
            "EOF",
        ),
        (
            "0016 0000 02 01 02 0035 02 0d 5b323030313a6462383a3a315d 0001 61",
            &[("a", "[2001:db8::1]:53")],
            "EOF",
        ),
        // It is no address without the other bracket, and a name tells nothing.
        (
            "0015 0000 02 01 02 0035 02 0c 5b323030313a6462383a3a31 0001 61",
            &[("a", FIRST)],
            "EOF",
        ),
        // Nor does one that is no text.
        (
            "000a 0000 02 01 02 0035 02 01 ff 0001 61",
            &[("a", FIRST)],
            "EOF",
        ),
        (
            "0018 0000 02 01 02 0035 03 00000000000000000000ffffc0000202 0001 61",
            &[("a", OTHER)],
            "EOF",
        ),
        (
            "0012 0000 02 01 02 0035 02 09 3139322e302e322e32 0001 61",
            &[("a", OTHER)],
            "EOF",
        ),
        (
            "0019 0000 02 01 02 0035 02 10 3a3a666666663a3139322e302e322e32 0001 61",
            &[("a", OTHER)],
            "EOF",
        ),
        (
            "001b 0000 02 01 02 0035 02 12 5b3a3a666666663a3139322e302e322e325d 0001 61",
            &[("a", OTHER)],
            "EOF",
        ),
        (
            "000c 0007 02 01 02 0035 01 c0000202 0001 61",
            &[("a", OTHER)],
            "EOF",
        ),
        (
            "000c 0000 02 01 02 0035 01 c0000202 0000",
            &[("", OTHER)],
            "EOF",
        ),
        (
            "000c 0000 02 01 02 0035 09 c0000202 0001 61",
            &[],
            "unknown address family: 9",
        ),
        (
            "000a 0000 02 01 02 0035 01 c000 0001 61",
            &[],
            "read ipv4 address: unexpected EOF",
        ),
        ("0005 0000 02 01 02 0001 61", &[], "read port: EOF"),
        ("0003 0000 02 01 0001 61", &[], "the frame is too short"),
        ("0004 0000 02 01 0002 61", &[], EOF),
    ];
    let packet_addr_frames: &[Said] = &[
        ("0008 01 c0000202 0035 61", &[("a", OTHER)], "EOF"),
        (
            "0014 02 00000000000000000000ffffc0000202 0035 61",
            &[("a", OTHER)],
            "EOF",
        ),
        (
            "0008 03 c0000202 0035 61 0008 01 c0000202 0035 61",
            &[],
            "unknown address family: 3",
        ),
        ("0007 01 c0000202 0035", &[("", OTHER)], "EOF"),
        ("0000", &[], "EOF"),
        ("0003 01 c000", &[], "read ipv4 address: unexpected EOF"),
        ("0008 01 c0000202 0035", &[], EOF),
    ];
    for (options, cases) in [(plain(), xudp), (packet_addr(), packet_addr_frames)] {
        for (said, wanted, end) in cases {
            let (got, why) = receive(&options, &bytes(&format!("0000{said}"))).await;
            let wanted: Vec<_> = (wanted.iter())
                .map(|(packet, from)| (packet.as_bytes().to_vec(), ip(from)))
                .collect();
            assert_eq!(got, wanted, "{said}");
            assert_eq!(why.to_string(), format!("Clash Core: {end}"), "{said}");
            assert_eq!(why.kind(), ErrorKind::UnexpectedEof, "{said}");
        }
    }
}

#[tokio::test]
async fn a_packet_that_does_not_fit_is_cut_and_the_next_is_whole() {
    let (near, mut server) = Near::new().await;
    let packets = plain().packets(&near, None).await.unwrap();
    packets.send(b"p0", ip(TARGETS[0])).await.unwrap();
    server.stream.write_all(&bytes(XUDP_ANSWER)).await.unwrap();
    let mut room = [0; 4];
    assert_eq!(packets.receive(&mut room).await.unwrap().0, 4);
    assert_eq!(&room, b"re:p");
    let mut room = [0; 9];
    let (count, from) = packets.receive(&mut room).await.unwrap();
    assert_eq!((&room[..count], from), (&b"re:p1"[..], ip(TARGETS[1])));
}

/// As whoever listens may be there before the first packet.
#[tokio::test(start_paused = true)]
async fn nothing_is_sent_before_the_first_packet() {
    let (near, mut server) = Near::new().await;
    let packets: Arc<dyn Packets> = Arc::from(plain().packets(&near, None).await.unwrap());
    let listener = Arc::clone(&packets);
    let listen = tokio::spawn(async move {
        let mut room = [0; 9];
        listener.receive(&mut room).await.unwrap()
    });
    let mut said = [0; 100];
    let early = timeout(Duration::from_secs(5), server.stream.read(&mut said)).await;
    assert!(early.is_err());
    packets.send(b"p0", ip(TARGETS[0])).await.unwrap();
    let count = server.stream.read(&mut said).await.unwrap();
    assert_eq!(hex(&said[..count]), XUDP[0]);
    server.stream.write_all(&bytes(XUDP_ANSWER)).await.unwrap();
    let received = timeout(Duration::from_secs(5), listen).await;
    let received = received.expect("whoever listens is told").unwrap();
    assert_eq!(received, (5, ip(TARGETS[0])));
}

/// A server that is gone in any way sends nothing more. Whoever listens asks again after every other kind of error.
#[tokio::test]
async fn packets_are_over_when_reading_fails() {
    struct Reset;

    impl AsyncRead for Reset {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(ErrorKind::ConnectionReset.into()))
        }
    }

    for options in [plain(), packet_addr()] {
        let way = Given::new(tokio::io::join(Reset, tokio::io::sink()));
        let packets = options.packets(&way, None).await.unwrap();
        packets.send(b"p0", ip(TARGETS[0])).await.unwrap();
        for _ in 0..2 {
            let why = packets.receive(&mut [0; 8]).await.unwrap_err();
            assert_eq!(why.kind(), ErrorKind::UnexpectedEof);
        }
    }
}

/// Gives what it holds, and then fails.
struct Breaks(Cursor<Vec<u8>>);

impl AsyncRead for Breaks {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.0.position() == self.0.get_ref().len() as u64 {
            return Poll::Ready(Err(ErrorKind::ConnectionReset.into()));
        }
        Pin::new(&mut self.0).poll_read(cx, room)
    }
}

/// Only a server that hangs up has nothing more to say.
#[tokio::test]
async fn a_connection_that_breaks_is_no_end() {
    for additions in [Vec::new(), bytes(ADDITIONS)] {
        let front = 2 + additions.len();
        let said = [&[0, additions.len() as u8], &*additions, b"pong"].concat();
        for end in 0..=said.len() {
            let breaks = Breaks(Cursor::new(said[..end].to_vec()));
            let way = Given::new(join(breaks, sink()));
            let to = Address::Name("a.test", 443);
            let mut stream = plain().connect(&way, to).await.unwrap();
            stream.write_all(b"ping").await.unwrap();
            let mut heard = Vec::new();
            let why = stream.read_to_end(&mut heard).await.unwrap_err();
            assert_eq!(why.kind(), ErrorKind::ConnectionReset, "{end}");
            assert_eq!(heard, &said[front.min(end)..end], "{end}");
        }
    }
}

#[tokio::test]
async fn what_came_is_read_though_nothing_can_be_sent() {
    for (options, answer) in [(plain(), XUDP_ANSWER), (packet_addr(), PACKET_ADDR_ANSWER)] {
        let told = Told(Arc::new(Mutex::new((Poll::Ready(Ok(())), 0))));
        let answer = Cursor::new(bytes(answer));
        let way = Given::new(join(answer, told.clone()));
        let packets = options.packets(&way, None).await.unwrap();
        packets.send(b"p0", ip(TARGETS[0])).await.unwrap();
        // The second one is on its way when the connection breaks.
        told.0.lock().unwrap().0 = Poll::Pending;
        packets.send(b"p1", ip(TARGETS[1])).await.unwrap();
        told.0.lock().unwrap().0 = Poll::Ready(Err(ErrorKind::BrokenPipe));
        for (at, to) in TARGETS[..2].iter().enumerate() {
            let mut room = [0; 9];
            let (count, from) = packets.receive(&mut room).await.unwrap();
            assert_eq!(room[..count], *format!("re:p{at}").as_bytes());
            assert_eq!(from, ip(to));
        }
        let why = packets.send(b"p2", ip(TARGETS[2])).await.unwrap_err();
        assert_eq!(why.kind(), ErrorKind::BrokenPipe);
    }
}

/// One that is refused is none: the server has not heard of a session yet.
#[tokio::test]
async fn packets_begin_with_the_first_that_fits() {
    for (options, wanted) in [(plain(), XUDP), (packet_addr(), PACKET_ADDR)] {
        let (way, pieces) = Kept::way(usize::MAX);
        let packets = options.packets(&way, None).await.unwrap();
        for _ in 0..2 {
            let refused = packets.send(&[7; 1 << 16], ip(TARGETS[1])).await;
            let why = refused.unwrap_err().to_string();
            assert_eq!(why, "Clash Core: the packet is too long");
        }
        for (at, to) in TARGETS.iter().enumerate() {
            let packet = format!("p{at}");
            packets.send(packet.as_bytes(), ip(to)).await.unwrap();
        }
        assert_eq!(shown(&pieces), wanted);
    }
}

/// Their length has 16 bits, and each of them counts.
#[tokio::test]
async fn packets_of_every_length_come_back() {
    for (options, head, around) in [
        (plain(), "0004 0000 02 01", 0),
        (packet_addr(), "", bytes("01 c0000201 0035").len()),
    ] {
        for length in [255, 256, 32_768, 65_535] {
            let packet: Vec<_> = (0..length - around).map(|at| (at % 251) as u8).collect();
            let mut said = bytes(&format!("0000 {head} {length:04x}"));
            if around > 0 {
                said.extend(bytes("01 c0000201 0035"));
            }
            said.extend(&packet);
            let way = Given::new(join(Cursor::new(said), sink()));
            let packets = options.packets(&way, None).await.unwrap();
            packets.send(b"p0", ip(TARGETS[0])).await.unwrap();
            let mut room = vec![0; 1 << 16];
            let (count, from) = packets.receive(&mut room).await.unwrap();
            assert_eq!((count, from), (packet.len(), ip(TARGETS[0])));
            assert!(room[..count] == packet, "{length}");
        }
    }
}

/// Who the user is goes to the server inside of what the profile asks for, or not at all.
#[tokio::test(start_paused = true)]
async fn no_network_is_passed_over() {
    let second = Duration::from_secs(1);
    for network in ["ws", "http", "h2", "grpc"] {
        for is_stream in [true, false] {
            let options = with(|options| options.network = network.to_owned());
            let (near, mut server) = Near::new().await;
            let said = async {
                if is_stream {
                    let to = Address::Name("a.test", 443);
                    let mut stream = options.connect(&near, to).await?;
                    stream.write_all(b"ping").await?;
                    stream.flush().await
                } else {
                    let packets = options.packets(&near, None).await?;
                    packets.send(b"p0", ip(TARGETS[0])).await
                }
            };
            // Some wait for an answer first, which never comes.
            if let Ok(Err(why)) = timeout(second, said).await {
                let why = why.to_string();
                assert!(why.contains("near:1 connect error: "), "{network}: {why}");
            }
            let mut heard = [0; 64];
            let read = timeout(second, server.stream.read(&mut heard)).await;
            let heard = &heard[..read.map_or(0, Result::unwrap)];
            // What is bare begins with the version, and then the user.
            assert_ne!(heard.first(), Some(&0), "{network}: {}", hex(heard));
        }
    }
}

#[test]
fn what_is_taken_is_known() {
    assert!(plain().is_spoken());
    assert!(plain().takes_udp());
    assert!(!with(|options| options.udp = false).takes_udp());
}

#[tokio::test]
async fn with_tls_nothing_is_said_in_the_open() {
    use rustls::ServerConfig;
    use rustls::pki_types::PrivateKeyDer;
    use tokio_rustls::TlsAcceptor;

    let made = rcgen::generate_simple_self_signed(["b.test".to_owned()]).unwrap();
    let key = PrivateKeyDer::Pkcs8(made.signing_key.serialize_der().into());
    let mut config = ServerConfig::builder_with_provider(Arc::clone(&crate::tls::CRYPTO))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![made.cert.der().clone()], key)
        .unwrap();
    config.alpn_protocols = vec![b"y".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let options = |is_trusting: bool| {
        with(|options| {
            options.tls = true;
            options.servername = "b.test".to_owned();
            options.alpn = vec!["x".to_owned(), "y".to_owned()];
            options.skip_cert_verify = is_trusting;
        })
    };

    let (near, server) = Near::new().await;
    let trusting = options(true);
    let client = async {
        let to = Address::Name("a.test", 443);
        let mut stream = trusting.connect(&near, to).await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut heard = [0; 4];
        stream.read_exact(&mut heard).await.unwrap();
        heard
    };
    let server = async {
        let mut stream = acceptor.accept(server.stream).await.unwrap();
        let (_, greeting) = stream.get_ref();
        assert_eq!(greeting.server_name(), Some("b.test"));
        assert_eq!(greeting.alpn_protocol(), Some(&b"y"[..]));
        let mut said = [0; 33];
        stream.read_exact(&mut said).await.unwrap();
        stream.write_all(b"\0\0pong").await.unwrap();
        stream.flush().await.unwrap();
        (said, stream)
    };
    let (heard, (said, _)) = tokio::join!(client, server);
    assert_eq!(hex(&said), format!("{TO_NAME}70696e67"));
    assert_eq!(&heard, b"pong");

    // Nobody knows who signed this.
    let (near, server) = Near::new().await;
    let careful = options(false);
    let to = Address::Name("a.test", 443);
    let (opened, accepted) =
        tokio::join!(careful.connect(&near, to), acceptor.accept(server.stream));
    assert!(opened.is_err());
    assert!(accepted.is_err());
}

const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn reality(key: &str, id: &str) -> Option<Box<Reality>> {
    Some(Box::new(Reality {
        public_key: key.to_owned(),
        short_id: id.to_owned(),
        ..Reality::default()
    }))
}

fn ech(enable: bool, config: &str) -> Option<Box<Ech>> {
    Some(Box::new(Ech {
        enable,
        config: config.to_owned(),
        ..Ech::default()
    }))
}

fn jls(username: &str, password: &str) -> Option<Box<Jls>> {
    Some(Box::new(Jls {
        username: username.to_owned(),
        password: password.to_owned(),
    }))
}

fn shadow_tls(version: isize, password: &str) -> Option<Box<ShadowTls>> {
    Some(Box::new(ShadowTls {
        password: password.to_owned(),
        version,
    }))
}

fn restls_script(script: &str) -> Option<Box<Restls>> {
    Some(Box::new(Restls {
        restls_script: script.to_owned(),
        ..Restls::default()
    }))
}

fn restls(password: &str, hint: &str) -> Option<Box<Restls>> {
    Some(Box::new(Restls {
        password: password.to_owned(),
        version_hint: hint.to_owned(),
        ..Restls::default()
    }))
}

#[test]
fn what_mihomo_refuses_in_a_profile_is_refused() {
    let check = |change: Change| match with(change).check(&|_| unreachable!("no file")) {
        Ok(()) => String::new(),
        Err(why) => why.0,
    };
    let flow = |flow: &str| match with(|options| options.flow = flow.to_owned())
        .check(&|_| unreachable!("no file"))
    {
        Ok(()) => String::new(),
        Err(why) => why.0,
    };
    for fine in [
        "",
        "xtls-rprx",
        "xtls-rprx-vision",
        "xtls-rprx-vision-udp443",
    ] {
        assert_eq!(flow(fine), "");
    }
    assert_eq!(
        flow("xtls-rprx-direct-more"),
        "unsupported xtls flow type: xtls-rprx-direct"
    );
    // Cut in the middle of a letter.
    assert_eq!(
        flow("\u{540d}\u{5b57}\u{540d}\u{5b57}\u{540d}\u{5b57}"),
        "unsupported xtls flow type: \u{540d}\u{5b57}\u{540d}\u{5b57}\u{540d}\u{fffd}"
    );

    let encryption = |text: &str| {
        let refused = with(|options| options.encryption = text.to_owned())
            .check(&|_| unreachable!("no file"));
        refused.map_err(|why| why.0)
    };
    assert_eq!(encryption("none"), Ok(()));
    assert_eq!(
        encryption(&format!("mlkem768x25519plus.native.0rtt.{KEY}")),
        Ok(())
    );
    for wrong in [
        "auto",
        "mlkem768x25519plus.native.0rtt",
        &format!("mlkem768x25519plus.other.0rtt.{KEY}"),
        &format!("mlkem768x25519plus.random.2rtt.{KEY}"),
        &format!("mlkem768x25519plus.xorpub.1rtt.{}", &KEY[..30]),
        &format!("mlkem768x25519plus.xorpub.1rtt.{}=", &KEY[..42]),
    ] {
        let why = format!("invaild vless encryption value: {wrong}");
        assert_eq!(encryption(wrong), Err(why));
    }
    assert_eq!(
        encryption("mlkem768x25519plus.xorpub.1rtt.100-111-1111"),
        Err("failed to use encryption: empty nfsPKeysBytes".to_owned())
    );
    // A key of ML-KEM-768 holds numbers below 3329. Zeros are some, and ones are not.
    let long = |digit: &str| digit.repeat(1579);
    let keys = |keys: &str| encryption(&format!("mlkem768x25519plus.native.0rtt.{keys}"));
    assert_eq!(keys(&long("A")), Ok(()));
    let broken = "failed to use encryption: mlkem: invalid polynomial encoding";
    for some in [long("_"), format!("{KEY}.{}.{}", long("_"), long("A"))] {
        assert_eq!(keys(&some), Err(broken.to_owned()));
    }
    // How they are written is looked at first.
    let why = keys(&format!("{}.{}", long("_"), &KEY[..30])).unwrap_err();
    assert!(why.starts_with("invaild vless encryption value: "), "{why}");

    let cases: &[(Change, &str)] = &[
        (|options| options.ech_opts = ech(false, "!"), ""),
        (|options| options.ech_opts = ech(true, "AAAA"), ""),
        (|options| options.ech_opts = ech(true, ""), ""),
        (
            |options| options.ech_opts = ech(true, "AAA!"),
            "base64 decode ech config string failed: illegal base64 data at input byte 3",
        ),
        (
            |options| options.ech_opts = ech(true, "AAA"),
            "base64 decode ech config string failed: illegal base64 data at input byte 0",
        ),
        (
            |options| options.shadow_tls_opts = shadow_tls(0, "a"),
            "ShadowTLS requires TLS",
        ),
        (
            |options| options.shadow_tls_opts = shadow_tls(4, ""),
            "shadow-tls: unknown protocol version: 4",
        ),
        (
            |options| {
                options.tls = true;
                options.shadow_tls_opts = shadow_tls(3, "");
            },
            "",
        ),
        (
            |options| options.jls_opts = jls("", "a"),
            "jls: username is required",
        ),
        (
            |options| options.jls_opts = jls("a", ""),
            "jls: password is required",
        ),
        (
            |options| options.jls_opts = jls("a", "a"),
            "JLS requires TLS",
        ),
        (
            |options| options.restls_opts = restls("a", ""),
            "invalid version hint: should be either tls12 or tls13",
        ),
        (
            |options| options.restls_opts = restls("a", "TLS13"),
            "Restls requires TLS",
        ),
        (
            |options| options.reality_opts = reality("a", ""),
            "invalid REALITY public key",
        ),
        (
            |options| options.reality_opts = reality(KEY, ""),
            "REALITY requires TLS",
        ),
        (
            |options| {
                options.tls = true;
                options.reality_opts = reality(KEY, "0011223344556677");
            },
            "",
        ),
        (
            |options| options.reality_opts = reality(KEY, "001122334455667788"),
            "invalid REALITY short id",
        ),
        (
            |options| options.reality_opts = reality(KEY, "00112233445566778"),
            "invalid REALITY short ID",
        ),
        (
            |options| options.reality_opts = reality(KEY, "001"),
            "invalid REALITY short ID",
        ),
        (
            |options| options.reality_opts = reality(KEY, "0g"),
            "invalid REALITY short ID",
        ),
        (|options| options.reality_opts = reality("", "0g"), ""),
        (
            |options| {
                options.reality_opts = reality(KEY, "");
                options.shadow_tls_opts = shadow_tls(1, "");
                options.jls_opts = jls("a", "a");
                options.restls_opts = restls("", "tls12");
            },
            "security modes are mutually exclusive: ShadowTLS, Restls, JLS, REALITY",
        ),
        (|options| options.network = "other".to_owned(), ""),
        (
            |options| {
                options.tls = true;
                options.fingerprint = "zz".to_owned();
            },
            "",
        ),
    ];
    for (at, (change, wanted)) in cases.iter().enumerate() {
        assert_eq!(check(*change), *wanted, "{at}");
    }
}

#[test]
fn options_have_the_limits_of_mihomo() {
    let said = |change: &dyn Fn(&mut Vless)| match with(change).check(&|_| unreachable!("no file"))
    {
        Ok(()) => String::new(),
        Err(why) => why.0,
    };
    // A key has 32 bytes.
    for (letters, is_key) in [(4, false), (42, false), (43, true), (44, false)] {
        let why = said(&|options| {
            options.tls = true;
            options.reality_opts = reality(&"A".repeat(letters), "");
        });
        let wanted = if is_key {
            ""
        } else {
            "invalid REALITY public key"
        };
        assert_eq!(why, wanted, "{letters}");
    }
    // It is written in the letters of Base64 that may stand in a URL.
    for (letters, wanted) in [
        ("-_", ""),
        ("+A", "invalid REALITY public key"),
        ("/A", "invalid REALITY public key"),
    ] {
        let key = letters.to_owned() + &KEY[2..];
        let why = said(&|options| {
            options.tls = true;
            options.reality_opts = reality(&key, "");
        });
        assert_eq!(why, wanted, "{letters}");
    }
    let encryption = |rest: &str| {
        let text = format!("mlkem768x25519plus.{rest}");
        let why = said(&|options| options.encryption.clone_from(&text));
        why.replace(&text, "$")
    };
    for mode in ["native", "xorpub", "random"] {
        for trips in ["0rtt", "1rtt"] {
            assert_eq!(encryption(&format!("{mode}.{trips}.{KEY}")), "");
        }
    }
    // What has 20 letters is a key, and then none of a length there is.
    let none = "failed to use encryption: empty nfsPKeysBytes";
    let wrong = "invaild vless encryption value: $";
    for (letters, wanted) in [(14, none), (19, none), (20, wrong), (21, wrong)] {
        let why = encryption(&format!("native.0rtt.{}", "1".repeat(letters)));
        assert_eq!(why, wanted, "{letters}");
    }
    for version in [-2, -1] {
        let why = said(&|options| {
            options.tls = true;
            options.shadow_tls_opts = shadow_tls(version, "a");
        });
        let wanted = format!("shadow-tls: unknown protocol version: {version}");
        assert_eq!(why, wanted);
    }
    // These two stand for 62 and 63. In a URL others do.
    for (config, at) in [
        ("+/+/", None),
        ("++//", None),
        ("-_-_", Some(0)),
        ("+-", Some(1)),
        ("AAA_", Some(3)),
    ] {
        let why = said(&|options| options.ech_opts = ech(true, config));
        let wanted = at.map_or_else(String::new, |at| {
            format!(
                "base64 decode ech config string failed: illegal base64 data at input byte {at}"
            )
        });
        assert_eq!(why, wanted, "{config}");
    }
}

#[tokio::test]
async fn what_is_not_done_is_refused_and_nothing_is_sent() {
    let cases: &[(Change, &str)] = &[
        (
            |options| options.flow = "xtls-rprx-vision".to_owned(),
            "flow",
        ),
        (
            |options| options.encryption = format!("mlkem768x25519plus.native.0rtt.{KEY}"),
            "encryption",
        ),
        (
            |options| options.encryption = "auto".to_owned(),
            "encryption",
        ),
        (
            |options| options.network = "xhttp".to_owned(),
            "network: xhttp",
        ),
        (
            |options| options.reality_opts = reality(KEY, ""),
            "reality-opts",
        ),
        (
            |options| {
                options.tls = true;
                options.ech_opts = ech(true, "");
            },
            "ech-opts",
        ),
        (
            |options| {
                options.tls = true;
                options.client_fingerprint = "chrome".to_owned();
            },
            "client-fingerprint",
        ),
        (
            |options| options.shadow_tls_opts = shadow_tls(3, ""),
            "shadow-tls-opts",
        ),
        (
            |options| options.restls_opts = restls("", "tls13"),
            "restls-opts",
        ),
        (
            |options| options.restls_opts = restls_script("300?100"),
            "restls-opts",
        ),
        (|options| options.jls_opts = jls("a", ""), "jls-opts"),
    ];
    for (change, what) in cases {
        let options = with(*change);
        let wanted = format!("{what}: not supported yet");
        let (near, mut server) = Near::new().await;
        let to = Address::Name("a.test", 443);
        let refused = options.connect(&near, to).await.err().expect(what);
        assert_eq!(refused.to_string(), wanted);
        assert_eq!(refused.kind(), ErrorKind::Unsupported);
        let refused = options.packets(&near, None).await.err().expect(what);
        assert_eq!(refused.to_string(), wanted);
        drop(near);
        assert_eq!(server.stream.read(&mut [0; 1]).await.unwrap(), 0);
    }
}

#[test]
fn only_browsers_that_mihomo_knows_are_refused() {
    let refused = |name: &str| {
        let options = with(|options| {
            options.tls = true;
            options.client_fingerprint = name.to_owned();
        });
        options.refuse_undone().is_err()
    };
    for known in [
        "360",
        "android",
        "chrome",
        "chrome120",
        "chrome_padding_psk_shuffle",
        "chrome_pq",
        "chrome_pq_psk",
        "chrome_psk",
        "chrome_psk_shuffle",
        "edge",
        "firefox",
        "firefox120",
        "ios",
        "qq",
        "random",
        "randomized",
        "safari",
        "safari16",
    ] {
        assert!(refused(known), "{known}");
    }
    for other in [
        "",
        "none",
        "None",
        "Chrome",
        " chrome",
        "chrom",
        "chrome121",
    ] {
        assert!(!refused(other), "{other}");
    }
}

#[tokio::test]
async fn what_has_no_effect_in_mihomo_does_not_hinder() {
    let cases: &[Change] = &[
        |options| options.flow = "xtls-rprx".to_owned(),
        |options| options.encryption = "none".to_owned(),
        |options| options.network = "other".to_owned(),
        |options| options.client_fingerprint = "chrome".to_owned(),
        |options| options.ech_opts = ech(true, "AAAA"),
        |options| options.ech_opts = ech(false, "AAAA"),
        |options| options.reality_opts = reality("", "00"),
        |options| options.shadow_tls_opts = shadow_tls(0, ""),
        |options| options.restls_opts = restls("", ""),
        |options| options.jls_opts = jls("", ""),
        |options| options.xhttp_opts = Some(Box::default()),
        |options| options.servername = "b.test".to_owned(),
    ];
    for (at, change) in cases.iter().enumerate() {
        let (way, pieces) = Kept::way(usize::MAX);
        let to = Address::Name("a.test", 443);
        let mut stream = with(*change).connect(&way, to).await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        assert_eq!(shown(&pieces), [format!("{TO_NAME}70696e67")], "{at}");
    }
}
