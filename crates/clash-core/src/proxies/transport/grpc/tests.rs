use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use h2::server::{Connection, SendResponse};
use h2::{Reason, RecvStream, SendStream};
use http::{HeaderMap, Request, Response, StatusCode};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufWriter, DuplexStream, ReadBuf, duplex,
};
use tokio::sync::Notify;
use tokio::time::{Instant, sleep, timeout};

use super::{SHARE, WINDOW, decoded, open};
use crate::config::proxy_options::Grpc;
use crate::stream::BoxStream;

// What `gun.StreamGunWithConn` of mihomo v1.19.36 sends, and what `gun.NewServerHandler` answers, as they went over the
// wire. It wrote `abcde`, then the alphabet five times, then `bye`. The server sent the first two back and then left.

/// How a connection starts.
const START: &str = "505249202a20485454502f322e300d0a0d0a534d0d0a0d0a0000180400000000000002000000000004004000\
    00000500004000000600a0000000000408000000000040000000";
/// For `example.com:443`, with no options.
const PLAIN: &str = "000036010400000001418b2f91d35d055c87a6e34d3383458c6315b56e2d9dcc42b1bedabf877a8a9acac8b4\
    c7602bb2e2e05f8b1d75d0620d263d4c4d6564";
/// For `example.com`, with the service `made.up` and the program `made-up/1`.
const NAMED: &str = "00002d01040000000141882f91d35d055c87a78345896291c855edad8df6d5877a87a472156b6b603f5f8b1d\
    75d0620d263d4c4d6564";
/// For `example.com`, with the service `/a/b%20c`.
const PATH: &str = "00002d01040000000141882f91d35d055c87a7834586606c46a8804f875f8b1d75d0620d263d4c4d65647a8a\
    9acac8b4c7602bb2e2e0";
/// What was written.
const SAID: [&str; 3] = [
    "00000c00000000000100000000070a056162636465",
    "00008a00000000000100000000850a82016162636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c\
     6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e\
     6f707172737475767778797a6162636465666768696a6b6c6d6e6f707172737475767778797a",
    "00000a00000000000100000000050a03627965",
];
/// What the server answered: the settings, the two messages, and the end.
const ANSWER: &str = "00001e0400000000000005001000000003000000fa00060010014000010000100000040010000000000408\
    0000000000000f0001000000040100000000000031010400000001885f8b1d75d0620d263d4c4d656440027465864d833505b11f6196c3\
    61be940054ca3a941004ea8015c69ab80654c5a37f00000c00000000000100000000070a05616263646500008a00000000000100000000\
    850a82016162636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f70717273747576777879\
    7a6162636465666768696a6b6c6d6e6f707172737475767778797a6162636465666768696a6b6c6d6e6f707172737475767778797a6162\
    636465666768696a6b6c6d6e6f707172737475767778797a00000000010000000100000403000000000100000000";
/// What it answered where nobody spoke gRPC.
const ELSEWHERE: &str = "00001e0400000000000005001000000003000000fa0006001001400001000010000004001000000000040\
    80000000000000f00010000000401000000000000490104000000018d5f92497ca58ae819aafb50938ec415305a99567b4090f2b10f524b\
    52564faacab1eb498f523f85a8e8a8d2cb5c0231396196c361be940054ca3a941004ea8015c69ab80654c5a37f00001300010000000134\
    30342070616765206e6f7420666f756e640a00000403000000000100000000";

fn bytes(digits: &str) -> Vec<u8> {
    let digits: Vec<_> = digits
        .chars()
        .map(|digit| digit.to_digit(16).unwrap() as u8)
        .collect();
    digits
        .chunks(2)
        .map(|pair| pair[0] << 4 | pair[1])
        .collect()
}

/// The messages of [`SAID`] without the frames around them.
fn messages() -> Vec<u8> {
    let frames = SAID.iter().map(|frame| bytes(frame)[9..].to_vec());
    frames.collect::<Vec<_>>().concat()
}

fn alphabet() -> Vec<u8> {
    (b'a'..=b'z').collect::<Vec<_>>().repeat(5)
}

fn boxed(stream: DuplexStream) -> BoxStream {
    Box::new(stream)
}

/// Waits for the request, with something that goes on working on the connection.
async fn asked(stream: DuplexStream) -> (Request<RecvStream>, SendResponse<Bytes>) {
    let mut connection: Connection<_, Bytes> = h2::server::handshake(stream).await.unwrap();
    let asked = connection.accept().await.unwrap().unwrap();
    tokio::spawn(async move { while connection.accept().await.is_some() {} });
    asked
}

/// Reads to the end, and says that there is room for more.
async fn whole(body: &mut RecvStream) -> Vec<u8> {
    let mut read = Vec::new();
    while let Some(part) = body.data().await {
        let part = part.unwrap();
        read.extend_from_slice(&part);
        body.flow_control().release_capacity(part.len()).unwrap();
    }
    read
}

/// A stream, and the server that has said yes to it.
async fn both() -> (BoxStream, RecvStream, SendStream<Bytes>) {
    let (near, far) = duplex(1 << 16);
    let options = Grpc::default();
    let stream = open(boxed(near), "example.com", &options).await.unwrap();
    let (request, mut answer) = asked(far).await;
    let answer = answer.send_response(Response::new(()), false).unwrap();
    (stream, request.into_body(), answer)
}

#[tokio::test]
async fn the_request_is_that_of_the_reference() {
    let named = Grpc {
        grpc_service_name: "made.up".to_owned(),
        grpc_user_agent: "made-up/1".to_owned(),
        ..Grpc::default()
    };
    let path = Grpc {
        grpc_service_name: "/a/b%20c".to_owned(),
        ..Grpc::default()
    };
    for (host, options, head) in [
        ("example.com:443", Grpc::default(), PLAIN),
        ("example.com", named, NAMED),
        ("example.com", path, PATH),
    ] {
        let (mut near, far) = duplex(1 << 16);
        let recorded = [START, head, SAID[0], SAID[1], SAID[2]].concat();
        near.write_all(&bytes(&recorded)).await.unwrap();
        let (theirs, _answer) = asked(far).await;

        let (near, far) = duplex(1 << 16);
        // The server says nothing before it was asked, so that this must not wait for it.
        let mut stream = open(boxed(near), host, &options).await.unwrap();
        let talk = async {
            stream.write_all(b"abcde").await.unwrap();
            stream.write_all(&alphabet()).await.unwrap();
            stream.write_all(b"bye").await.unwrap();
            stream.shutdown().await.unwrap();
        };
        let ((ours, _answer), ()) = tokio::join!(asked(far), talk);

        assert_eq!(ours.method(), theirs.method());
        assert_eq!(ours.uri(), theirs.uri());
        assert_eq!(ours.headers(), theirs.headers());
        let (mut ours, mut theirs) = (ours.into_body(), theirs.into_body());
        let ours = whole(&mut ours).await;
        let mut expected = Vec::new();
        while expected.len() < ours.len() {
            expected.extend_from_slice(&theirs.data().await.unwrap().unwrap());
        }
        assert_eq!(ours, expected);
        assert_eq!(ours, messages());
    }
}

#[tokio::test]
async fn an_address_of_ipv6_is_put_in_brackets() {
    for (host, sent) in [
        ("2001:db8::1", "[2001:db8::1]"),
        ("[2001:db8::1]:443", "[2001:db8::1]:443"),
        // It may say where it is good, as `tls` takes it.
        ("fe80::1%en0", "[fe80::1%en0]"),
        ("[fe80::1%en0]", "[fe80::1%en0]"),
        ("[fe80::1%en0]:443", "[fe80::1%en0]:443"),
    ] {
        let (near, far) = duplex(1 << 16);
        let _stream = open(boxed(near), host, &Grpc::default()).await.unwrap();
        let (request, _answer) = asked(far).await;
        assert_eq!(request.uri().authority().unwrap(), sent);
    }
}

/// Answers the first message with what was recorded.
async fn replay(recorded: &str) -> BoxStream {
    let (near, mut far) = duplex(1 << 16);
    let options = Grpc::default();
    let mut stream = open(boxed(near), "example.com", &options).await.unwrap();
    stream.write_all(b"abcde").await.unwrap();
    stream.flush().await.unwrap();
    let mut heard = Vec::new();
    while !heard.ends_with(b"abcde") {
        far.read_buf(&mut heard).await.unwrap();
    }
    far.write_all(&bytes(recorded)).await.unwrap();
    tokio::spawn(async move { while far.read(&mut [0; 64]).await.is_ok_and(|count| count > 0) {} });
    stream
}

#[tokio::test]
async fn the_server_of_the_reference_is_understood() {
    let mut read = Vec::new();
    let mut stream = replay(ANSWER).await;
    stream.read_to_end(&mut read).await.unwrap();
    assert_eq!(read, [b"abcde".to_vec(), alphabet()].concat());

    let why = replay(ELSEWHERE).await.read_u8().await.unwrap_err();
    assert_eq!(
        why.to_string(),
        "Clash Core: gRPC: the server answered 404 Not Found"
    );
}

#[tokio::test]
async fn messages_come_in_any_pieces() {
    let (mut stream, _body, mut answer) = both().await;
    // Protobuf leaves out a field that is empty.
    let empty = [0; 5];
    for byte in [&messages()[..], &empty, &messages()].concat() {
        let byte = Bytes::copy_from_slice(&[byte]);
        answer.send_data(byte, false).unwrap();
    }
    answer.send_data(Bytes::new(), true).unwrap();
    let once = [&b"abcde"[..], &alphabet(), b"bye"].concat();
    let mut read = Vec::new();
    let mut room = [0; 3];
    loop {
        match stream.read(&mut room).await.unwrap() {
            0 => break,
            count => read.extend_from_slice(&room[..count]),
        }
    }
    assert_eq!(read, once.repeat(2));
    assert_eq!(stream.read(&mut room).await.unwrap(), 0);
}

#[tokio::test]
async fn what_is_no_message_is_refused() {
    let whole = bytes(SAID[0])[9..].to_vec();
    for (at, byte, why) in [
        (0, 1, "a message is compressed"),
        (5, 0x12, "a message has no data"),
        (6, 6, "invalid length"),
        (6, 0xff, "invalid length"),
        (4, 1, "invalid length"),
    ] {
        let (mut stream, _body, mut answer) = both().await;
        let mut message = whole.clone();
        message[at] = byte;
        answer.send_data(message.into(), true).unwrap();
        for _ in 0..3 {
            let said = stream.read_u8().await.unwrap_err().to_string();
            assert_eq!(said, format!("Clash Core: gRPC: {why}"), "{at}");
        }
    }
    // What came before it is read all the same.
    let (mut stream, _body, mut answer) = both().await;
    let parts = [&whole[..], &[1]].concat();
    answer.send_data(parts.into(), false).unwrap();
    let mut read = Vec::new();
    stream.read_to_end(&mut read).await.unwrap_err();
    assert_eq!(read, b"abcde");
    // A field may hold nothing.
    let (mut stream, _body, mut answer) = both().await;
    let parts = [&[0, 0, 0, 0, 2, 10, 0], &whole[..]].concat();
    answer.send_data(parts.into(), true).unwrap();
    let mut read = Vec::new();
    stream.read_to_end(&mut read).await.unwrap();
    assert_eq!(read, b"abcde");
    // One that is cut short, in its head and in what it holds.
    for count in [3, whole.len() - 1] {
        let (mut stream, _body, mut answer) = both().await;
        let part = Bytes::copy_from_slice(&whole[..count]);
        answer.send_data(part, true).unwrap();
        let why = stream.read_to_end(&mut Vec::new()).await.unwrap_err();
        assert_eq!(why.kind(), ErrorKind::UnexpectedEof, "{count}");
    }
}

#[tokio::test]
async fn much_goes_both_ways_at_once() {
    let (stream, mut body, mut answer) = both().await;
    // Sends back what comes, as fast as it is let.
    tokio::spawn(async move {
        while let Some(part) = body.data().await {
            let mut part = part.unwrap();
            body.flow_control().release_capacity(part.len()).unwrap();
            while !part.is_empty() {
                answer.reserve_capacity(part.len());
                let room = std::future::poll_fn(|cx| answer.poll_capacity(cx)).await;
                let now = part.split_to(room.unwrap().unwrap().min(part.len()));
                answer.send_data(now, false).unwrap();
            }
        }
        answer.send_data(Bytes::new(), true).unwrap();
    });
    let sent: Vec<_> = (0..5_000_000_u32).map(|at| (at % 251) as u8).collect();
    let mut read = Vec::new();
    let (mut reader, mut writer) = tokio::io::split(stream);
    let write = async {
        for part in sent.chunks(100_001) {
            writer.write_all(part).await.unwrap();
        }
        writer.shutdown().await.unwrap();
    };
    let (_, count) = tokio::join!(write, reader.read_to_end(&mut read));
    assert_eq!(count.unwrap(), sent.len());
    assert!(read == sent);
}

#[tokio::test(start_paused = true)]
async fn neither_side_takes_more_than_there_is_room_for() {
    let (mut stream, _body, mut answer) = both().await;
    // The server does not read, and nobody reads what it sends.
    let much = vec![0; 1 << 20];
    let wrote = timeout(Duration::from_secs(1), stream.write_all(&much)).await;
    assert!(wrote.is_err());
    answer.reserve_capacity(8 * WINDOW as usize);
    let mut sent = 0;
    while let Ok(room) = timeout(
        Duration::from_secs(1),
        std::future::poll_fn(|cx| answer.poll_capacity(cx)),
    )
    .await
    {
        let room = room.unwrap().unwrap();
        answer.send_data(vec![0; room].into(), false).unwrap();
        sent += room;
    }
    assert_eq!(sent, WINDOW as usize);
}

#[tokio::test(start_paused = true)]
async fn many_short_messages_may_wait() {
    let (mut stream, _body, mut answer) = both().await;
    let message = Bytes::from(bytes(SAID[1])).slice(9..);
    let count = WINDOW as usize / message.len();
    for _ in 0..count {
        answer.reserve_capacity(message.len());
        while answer.capacity() < message.len() {
            let room = std::future::poll_fn(|cx| answer.poll_capacity(cx)).await;
            room.unwrap().unwrap();
        }
        answer.send_data(message.clone(), false).unwrap();
    }
    answer.send_data(Bytes::new(), true).unwrap();
    // All of it is here before the first is read.
    sleep(Duration::from_secs(1)).await;
    let mut read = Vec::new();
    stream.read_to_end(&mut read).await.unwrap();
    assert_eq!(read.len(), count * alphabet().len());
}

/// The shortest there are can fill the window, too.
#[tokio::test]
async fn the_shortest_messages_may_wait() {
    let (mut stream, _body, mut answer) = both().await;
    let message = Bytes::from_static(&[0, 0, 0, 0, 3, 10, 1, b'x']);
    let count = WINDOW as usize / message.len();
    for _ in 0..count {
        answer.reserve_capacity(message.len());
        while answer.capacity() < message.len() {
            let room = std::future::poll_fn(|cx| answer.poll_capacity(cx));
            let room = timeout(Duration::from_secs(20), room).await;
            room.expect("the connection is there").unwrap().unwrap();
        }
        answer.send_data(message.clone(), false).unwrap();
    }
    answer.send_data(Bytes::new(), true).unwrap();
    sleep(Duration::from_millis(300)).await;
    let mut read = Vec::new();
    stream.read_to_end(&mut read).await.unwrap();
    assert!(read == vec![b'x'; count]);
}

/// What takes everything and keeps it until it is told to send, as TLS may.
#[tokio::test]
async fn short_messages_are_sent_before_it_is_said() {
    for is_shut in [false, true] {
        let (near, mut far) = duplex(1 << 16);
        let options = Grpc::default();
        let near = Box::new(BufWriter::with_capacity(1 << 16, near));
        let mut stream = open(near, "example.com", &options).await.unwrap();
        stream.write_all(b"abcde").await.unwrap();
        match is_shut {
            true => stream.shutdown().await.unwrap(),
            false => stream.flush().await.unwrap(),
        }
        // It is there already, without waiting for it.
        let mut heard = vec![0; 1 << 16];
        let count = timeout(Duration::ZERO, far.read(&mut heard))
            .await
            .unwrap()
            .unwrap();
        let message = bytes(SAID[0])[9..].to_vec();
        assert!(
            heard[..count]
                .windows(message.len())
                .any(|part| part == message)
        );
        let end = [0, 0, 0, 0, 1, 0, 0, 0, 1];
        assert_eq!(heard[..count].ends_with(&end), is_shut);
    }
}

#[tokio::test(start_paused = true)]
async fn short_messages_that_cannot_go_are_not_said_to_be_sent() {
    // The server takes the greeting and no more.
    let (near, mut far) = duplex(200);
    let options = Grpc::default();
    let mut stream = open(boxed(near), "example.com", &options).await.unwrap();
    let second = Duration::from_secs(1);
    stream.flush().await.unwrap();
    sleep(second).await;
    far.read_exact(&mut [0; 20]).await.unwrap();
    for _ in 0..40 {
        stream.write_all(b"abcde").await.unwrap();
    }
    assert!(timeout(second, stream.flush()).await.is_err());
    assert!(timeout(second, stream.shutdown()).await.is_err());
    drop(far);
    for _ in 0..2 {
        stream.flush().await.unwrap_err();
        stream.shutdown().await.unwrap_err();
    }
}

/// What is around the bytes takes room as well, and is given back.
/// What takes nothing more once it is told so.
struct Stalled(DuplexStream, Arc<AtomicBool>);

impl AsyncRead for Stalled {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, room)
    }
}

impl AsyncWrite for Stalled {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.1.load(Ordering::Relaxed) {
            return Poll::Pending;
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

/// There is nothing in it, so that it is easily forgotten.
#[tokio::test(start_paused = true)]
async fn an_end_that_cannot_go_is_not_said_to_be_sent() {
    let (near, mut far) = duplex(1 << 16);
    let is_stalled = Arc::new(AtomicBool::new(false));
    let near = Box::new(Stalled(near, Arc::clone(&is_stalled)));
    let options = Grpc::default();
    let mut stream = open(near, "example.com", &options).await.unwrap();
    stream.write_all(b"abcde").await.unwrap();
    stream.flush().await.unwrap();
    is_stalled.store(true, Ordering::Relaxed);
    let second = Duration::from_secs(1);
    assert!(timeout(second, stream.shutdown()).await.is_err());
    // The server leaves, and does not know that this was all.
    far.read_exact(&mut [0; 24]).await.unwrap();
    is_stalled.store(false, Ordering::Relaxed);
    drop(far);
    sleep(second).await;
    let said = timeout(second, stream.shutdown()).await.unwrap();
    said.unwrap_err();
}

#[tokio::test]
async fn a_server_is_told_to_open_nothing_and_what_there_is_room_for() {
    let (near, mut far) = duplex(1 << 16);
    let options = Grpc::default();
    let _stream = open(boxed(near), "example.com", &options).await.unwrap();
    // Behind the greeting comes a frame of settings, of six bytes each.
    let mut head = [0; 24 + 9];
    far.read_exact(&mut head).await.unwrap();
    let [.., 0, 0, length, 4, 0, 0, 0, 0, 0] = head else {
        panic!("{head:?}");
    };
    let mut settings = vec![0; length.into()];
    far.read_exact(&mut settings).await.unwrap();
    let settings: Vec<_> = settings.chunks(6).collect();
    assert!(settings.contains(&&[0, 2, 0, 0, 0, 0][..]), "{settings:?}");
    let room = [&[0, 4][..], &WINDOW.to_be_bytes()].concat();
    assert!(settings.contains(&&room[..]), "{settings:?}");
}

#[tokio::test]
async fn short_messages_come_for_longer_than_the_window() {
    let (mut stream, _body, mut answer) = both().await;
    let message = Bytes::from_static(&[0, 0, 0, 0, 3, 10, 1, b'x']);
    let count = 3 * WINDOW as usize / message.len();
    let sent = async {
        for _ in 0..count {
            answer.reserve_capacity(message.len());
            while answer.capacity() < message.len() {
                let room = std::future::poll_fn(|cx| answer.poll_capacity(cx)).await;
                room.unwrap().unwrap();
            }
            answer.send_data(message.clone(), false).unwrap();
        }
        answer.send_data(Bytes::new(), true).unwrap();
    };
    let mut read = Vec::new();
    let both = async { tokio::join!(sent, stream.read_to_end(&mut read)) };
    let ((), end) = timeout(Duration::from_secs(40), both).await.expect("room");
    assert_eq!(end.unwrap(), count);
}

#[tokio::test]
async fn a_message_may_be_longer_than_the_window() {
    let (mut stream, _body, mut answer) = both().await;
    let length = 3 * WINDOW as usize;
    // As long as it is, this takes four times seven bits.
    let size = [0x80, 0x80, 0xc0, 0x01];
    let whole = (1 + size.len() + length) as u32;
    let head = [&[0], &whole.to_be_bytes()[..], &[10], &size].concat();
    let sent = async {
        answer.send_data(head.into(), false).unwrap();
        let mut left = length;
        while left > 0 {
            answer.reserve_capacity(left);
            let room = std::future::poll_fn(|cx| answer.poll_capacity(cx)).await;
            let room = room.unwrap().unwrap().min(left);
            answer.send_data(vec![7; room].into(), false).unwrap();
            left -= room;
        }
        answer.send_data(Bytes::new(), true).unwrap();
    };
    let mut read = Vec::new();
    let both = async { tokio::join!(sent, stream.read_to_end(&mut read)) };
    let ((), end) = timeout(Duration::from_secs(40), both).await.expect("room");
    assert_eq!(end.unwrap(), length);
    assert!(read.iter().all(|byte| *byte == 7));
}

#[tokio::test(start_paused = true)]
async fn a_server_hears_at_once_that_nobody_listens() {
    let (stream, mut body, mut answer) = both().await;
    drop(stream);
    let since = Instant::now();
    let why = body.data().await.unwrap().unwrap_err();
    assert_eq!(why.reason(), Some(Reason::CANCEL));
    let gone = std::future::poll_fn(|cx| answer.poll_reset(cx)).await;
    assert_eq!(gone.unwrap(), Reason::CANCEL);
    assert!(since.elapsed() < Duration::from_secs(1));
}

#[tokio::test(start_paused = true)]
async fn a_slow_server_hears_it_too() {
    let (near, mut far) = duplex(64);
    let options = Grpc::default();
    let mut stream = open(boxed(near), "example.com", &options).await.unwrap();
    stream.write_all(&[0; 10_000]).await.unwrap();
    let second = Duration::from_secs(1);
    assert!(timeout(second, stream.flush()).await.is_err());
    drop(stream);
    sleep(3 * second).await;
    let mut heard = Vec::new();
    far.read_to_end(&mut heard).await.unwrap();
    // Behind the greeting there are frames, each with its length and its kind. One of the last is a reset, of kind 3.
    let (mut left, mut kinds) = (&heard[24..], Vec::new());
    while let Some((head, rest)) = left.split_first_chunk::<9>() {
        let length = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        kinds.push(head[3]);
        left = rest.get(length..).expect("a whole frame");
    }
    assert!(kinds.contains(&3), "{kinds:?}");
}

#[tokio::test]
async fn the_shortest_frames_may_come_at_once() {
    let (mut stream, _body, mut answer) = both().await;
    let message = [0, 0, 0, 0, 3, 10, 1, b'x'];
    let count = 30_000;
    for byte in message.repeat(count) {
        let byte = Bytes::copy_from_slice(&[byte]);
        answer.send_data(byte, false).unwrap();
    }
    answer.send_data(Bytes::new(), true).unwrap();
    let mut read = Vec::new();
    stream.read_to_end(&mut read).await.unwrap();
    assert!(read == vec![b'x'; count]);
}

/// How many `h2` lets pass is not for us to say. The head of this file tells it.
#[tokio::test]
async fn frames_with_nothing_in_them_may_not_come_for_ever() {
    for (count, is_read) in [(101, true), (102, false)] {
        let (mut stream, _body, mut answer) = both().await;
        for _ in 0..count {
            answer.send_data(Bytes::new(), false).unwrap();
        }
        answer.send_data(messages().into(), true).unwrap();
        let read = stream.read_to_end(&mut Vec::new()).await;
        assert_eq!(read.is_ok(), is_read, "{count}: {read:?}");
    }
    // One behind each that has something in it does not count.
    let (mut stream, _body, mut answer) = both().await;
    let message = [0, 0, 0, 0, 3, 10, 1, b'x'];
    for _ in 0..1000 {
        answer.send_data(message.to_vec().into(), false).unwrap();
        answer.send_data(Bytes::new(), false).unwrap();
    }
    answer.send_data(Bytes::new(), true).unwrap();
    let mut read = Vec::new();
    stream.read_to_end(&mut read).await.unwrap();
    assert_eq!(read, [b'x'; 1000]);
}

/// A window full of them is there before anyone looks. They are taken out while the rest is read, as `h2` needs 80 times
/// as much for each as is in it. Its limit ends the connection if they are not.
#[tokio::test]
async fn a_window_full_of_the_shortest_frames_may_be_there_at_once() {
    let (near, mut far) = duplex(1 << 24);
    // Settings, that ours are known, and the status 200.
    let mut all = bytes("00000004000000000000000004010000000000000101040000000188");
    let message = [0, 0, 0, 0, 3, 10, 1, b'x'];
    let count = WINDOW as usize / message.len();
    for byte in message.repeat(count) {
        all.extend([0, 0, 1, 0, 0, 0, 0, 0, 1, byte]);
    }
    let options = Grpc::default();
    let mut stream = open(boxed(near), "example.com", &options).await.unwrap();
    stream.write_all(b"abcde").await.unwrap();
    stream.flush().await.unwrap();
    far.write_all(&all).await.unwrap();
    let mut read = vec![0; count];
    stream.read_exact(&mut read).await.unwrap();
    assert!(read == vec![b'x'; count]);
}

#[tokio::test]
async fn the_end_is_sent_before_the_stream_goes() {
    let (mut stream, mut body, _answer) = both().await;
    stream.write_all(b"abcde").await.unwrap();
    stream.flush().await.unwrap();
    stream.shutdown().await.unwrap();
    drop(stream);
    assert_eq!(whole(&mut body).await, bytes(SAID[0])[9..]);
    assert!(body.is_end_stream());
}

/// The server has room for much, and then does not read.
#[tokio::test(start_paused = true)]
async fn little_is_taken_before_the_server_has_it() {
    let second = Duration::from_secs(1);
    let (near, mut far) = duplex(256);
    // Its settings, and that there is more room.
    far.write_all(&bytes(ANSWER)[..52]).await.unwrap();
    let options = Grpc::default();
    let mut stream = open(boxed(near), "example.com", &options).await.unwrap();
    sleep(second).await;
    let mut taken = 0;
    while let Ok(count) = timeout(second, stream.write(&[0; 4096])).await {
        taken += count.unwrap();
    }
    assert!((64 << 10..128 << 10).contains(&taken), "{taken}");
    assert!(timeout(second, stream.flush()).await.is_err());
    assert!(timeout(second, stream.shutdown()).await.is_err());
}

/// Whoever asks again must not take it for a good end.
#[tokio::test]
async fn an_error_is_told_every_time() {
    let (mut stream, _body, mut answer) = both().await;
    answer.send_data(messages().into(), false).unwrap();
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", "14".parse().unwrap());
    answer.send_trailers(trailers).unwrap();
    stream.read_to_end(&mut Vec::new()).await.unwrap_err();
    let (mut short, _body, mut answer) = both().await;
    let part = Bytes::copy_from_slice(&messages()[..3]);
    answer.send_data(part, true).unwrap();
    let (mut reset, _body, mut answer) = both().await;
    answer.send_reset(Reason::REFUSED_STREAM);
    let mut elsewhere = replay(ELSEWHERE).await;
    for stream in [&mut stream, &mut short, &mut reset, &mut elsewhere] {
        let mut first = String::new();
        for _ in 0..3 {
            let why = stream.read(&mut [0; 9]).await.unwrap_err().to_string();
            assert!(first.is_empty() || first == why, "{first}, then {why}");
            first = why;
        }
    }
}

#[tokio::test]
async fn what_is_lost_is_not_said_to_be_sent() {
    for is_shut in [false, true] {
        // The server takes the greeting, and little of what follows.
        let (near, mut far) = duplex(256);
        let options = Grpc::default();
        let mut stream = open(boxed(near), "example.com", &options).await.unwrap();
        stream.write_all(&[7; 30_000]).await.unwrap();
        let leaves = async move { far.read_exact(&mut [0; 200]).await.map(drop) };
        let sent = async {
            match is_shut {
                true => stream.shutdown().await,
                false => stream.flush().await,
            }
        };
        let both = async { tokio::join!(sent, leaves) };
        let (sent, _) = timeout(Duration::from_secs(20), both).await.unwrap();
        assert_eq!(sent.unwrap_err().kind(), ErrorKind::BrokenPipe);
        // Nor later.
        stream.flush().await.unwrap_err();
        stream.shutdown().await.unwrap_err();
    }
}

#[test]
fn what_a_server_says_is_decoded() {
    for (sent, text) in [
        ("made up", "made up"),
        ("made%20up%3a%3A", "made up::"),
        ("%E4%BD%A0%E5%A5%BD", "你好"),
        ("%25", "%"),
        // What is no code stays as it is.
        ("%", "%"),
        ("%2", "%2"),
        ("100% %zz %+1", "100% %zz %+1"),
        ("%ff", "\u{fffd}"),
    ] {
        assert_eq!(decoded(sent.as_bytes()), text);
    }
}

#[tokio::test]
async fn a_server_says_in_the_end_how_it_went() {
    let trailers = |status: &'static str| {
        let mut trailers = HeaderMap::new();
        trailers.insert("grpc-status", status.parse().unwrap());
        trailers.insert("grpc-message", "made%20up".parse().unwrap());
        trailers
    };
    let (mut stream, _body, mut answer) = both().await;
    answer.send_data(messages().into(), false).unwrap();
    answer.send_trailers(trailers("0")).unwrap();
    let mut read = Vec::new();
    stream.read_to_end(&mut read).await.unwrap();
    assert_eq!(read.len(), 138);

    let (mut stream, _body, mut answer) = both().await;
    answer.send_data(messages().into(), false).unwrap();
    answer.send_trailers(trailers("14")).unwrap();
    let mut read = Vec::new();
    let why = stream.read_to_end(&mut read).await.unwrap_err();
    assert_eq!(read.len(), 138);
    let said = "Clash Core: gRPC: the server ended with status 14: made up";
    assert_eq!(why.to_string(), said);

    // Without anything in front of it, it comes in the head.
    let (near, far) = duplex(1 << 16);
    let options = Grpc::default();
    let mut stream = open(boxed(near), "example.com", &options).await.unwrap();
    let (_request, mut answer) = asked(far).await;
    let mut head = Response::new(());
    *head.headers_mut() = trailers("14");
    answer.send_response(head, true).unwrap();
    assert_eq!(stream.read_u8().await.unwrap_err().to_string(), said);
}

#[tokio::test]
async fn a_server_that_leaves_is_noticed() {
    // In the middle of everything.
    let (near, mut far) = duplex(1 << 16);
    let options = Grpc::default();
    let mut stream = open(boxed(near), "example.com", &options).await.unwrap();
    far.read_u8().await.unwrap();
    drop(far);
    stream.read_u8().await.unwrap_err();
    let wrote = async {
        while stream.write_all(b"?").await.is_ok() {
            tokio::task::yield_now().await;
        }
    };
    timeout(Duration::from_secs(5), wrote).await.unwrap();
    for _ in 0..2 {
        stream.flush().await.unwrap_err();
        stream.shutdown().await.unwrap_err();
    }

    // Or from this stream alone.
    let (mut stream, _body, mut answer) = both().await;
    answer.send_data(messages().into(), false).unwrap();
    answer.send_reset(Reason::REFUSED_STREAM);
    let why = stream.read_to_end(&mut Vec::new()).await.unwrap_err();
    assert!(why.to_string().contains("refused"), "{why}");
    let why = stream.write_all(b"?").await.unwrap_err();
    assert_eq!(why.kind(), ErrorKind::BrokenPipe);
    assert!(why.to_string().contains("refused"), "{why}");
    stream.shutdown().await.unwrap_err();
}

/// The server has said all and gone. That we say no more then is no loss, and what it said can still be read.
#[tokio::test]
async fn a_client_may_end_after_a_server_that_is_done() {
    for is_closed in [false, true] {
        let (near, mut far) = duplex(1 << 20);
        let options = Grpc::default();
        let mut stream = open(boxed(near), "example.com", &options).await.unwrap();
        stream.write_all(b"abcde").await.unwrap();
        stream.flush().await.unwrap();
        // Settings, that ours are known, the status 200, a message, and the end.
        let mut all = bytes("00000004000000000000000004010000000000000101040000000188");
        all.extend(bytes("00000800000000000100000000030a0178"));
        all.extend(bytes("000000000100000001"));
        far.write_all(&all).await.unwrap();
        if is_closed {
            far.shutdown().await.unwrap();
        }
        sleep(Duration::from_millis(50)).await;
        for _ in 0..2 {
            stream.shutdown().await.unwrap();
        }
        let mut read = Vec::new();
        stream.read_to_end(&mut read).await.unwrap();
        assert_eq!(read, b"x");
    }
}

#[tokio::test]
async fn one_way_can_end_before_the_other() {
    let (mut stream, mut body, mut answer) = both().await;
    stream.write_all(b"abcde").await.unwrap();
    stream.shutdown().await.unwrap();
    stream.shutdown().await.unwrap();
    let why = stream.write_all(b"?").await.unwrap_err();
    assert_eq!(why.kind(), ErrorKind::BrokenPipe);
    assert_eq!(whole(&mut body).await, bytes(SAID[0])[9..]);
    answer.send_data(messages().into(), true).unwrap();
    let mut read = Vec::new();
    stream.read_to_end(&mut read).await.unwrap();
    assert_eq!(read.len(), 138);
}

#[tokio::test(start_paused = true)]
async fn the_connection_ends_with_the_stream() {
    // What was written still goes out.
    let (near, mut far) = duplex(1 << 16);
    let options = Grpc::default();
    let mut stream = open(boxed(near), "example.com", &options).await.unwrap();
    stream.write_all(b"abcde").await.unwrap();
    stream.flush().await.unwrap();
    drop(stream);
    let mut heard = Vec::new();
    far.read_to_end(&mut heard).await.unwrap();
    let message = bytes(SAID[0])[9..].to_vec();
    assert!(heard.windows(message.len()).any(|part| part == message));

    // A server that takes nothing any more holds it up for a while only.
    let (near, mut far) = duplex(64);
    let mut stream = open(boxed(near), "example.com", &options).await.unwrap();
    stream.write_all(&[0; 10_000]).await.unwrap();
    let flushed = timeout(Duration::from_secs(1), stream.flush()).await;
    assert!(flushed.is_err());
    drop(stream);
    sleep(Duration::from_secs(6)).await;
    let mut heard = Vec::new();
    far.read_to_end(&mut heard).await.unwrap();
    assert!(heard.len() <= 64);
}

/// Nobody has to ask for that.
#[tokio::test(start_paused = true)]
async fn what_was_written_goes_out_though_the_stream_is_gone() {
    for length in [5, 60_000, 200_000] {
        let (mut stream, mut body, _answer) = both().await;
        let count = stream.write(&vec![7; length]).await.unwrap();
        drop(stream);
        let mut heard = Vec::new();
        while let Some(Ok(part)) = body.data().await {
            heard.extend_from_slice(&part);
            let _ = body.flow_control().release_capacity(part.len());
            sleep(Duration::from_millis(10)).await;
        }
        assert!(heard.ends_with(&vec![7; count]), "{count} {}", heard.len());
    }

    // The server has not said anything yet.
    let (near, mut far) = duplex(1 << 16);
    let options = Grpc::default();
    let mut stream = open(boxed(near), "example.com", &options).await.unwrap();
    stream.flush().await.unwrap();
    sleep(Duration::from_secs(1)).await;
    stream.write_all(b"abcde").await.unwrap();
    drop(stream);
    let mut heard = Vec::new();
    far.read_to_end(&mut heard).await.unwrap();
    let message = bytes(SAID[0])[9..].to_vec();
    assert!(heard.windows(message.len()).any(|part| part == message));
}

/// `h2` has a short message, and nobody below it.
#[tokio::test(start_paused = true)]
async fn a_short_message_that_is_lost_is_not_said_to_be_sent() {
    let (near, mut far) = duplex(200);
    let options = Grpc::default();
    let mut stream = open(boxed(near), "example.com", &options).await.unwrap();
    let second = Duration::from_secs(1);
    stream.flush().await.unwrap();
    sleep(second).await;
    far.read_exact(&mut [0; 20]).await.unwrap();
    for _ in 0..40 {
        stream.write_all(b"abcde").await.unwrap();
    }
    assert!(timeout(second, stream.flush()).await.is_err());
    drop(far);
    for _ in 0..2 {
        stream.flush().await.unwrap_err();
    }
}

#[tokio::test(start_paused = true)]
async fn what_a_reset_throws_away_is_not_said_to_be_sent() {
    for is_shut in [false, true] {
        // The server takes a little of it, ends this stream alone, and then takes all that comes.
        let (near, mut far) = duplex(1 << 10);
        let options = Grpc::default();
        let mut stream = open(boxed(near), "example.com", &options).await.unwrap();
        stream.write_all(&[7; 60_000]).await.unwrap();
        let sent = async {
            match is_shut {
                true => stream.shutdown().await,
                false => stream.flush().await,
            }
        };
        let resets = async {
            far.read_exact(&mut [0; 2000]).await.unwrap();
            let reset = bytes("00000004000000000000000403000000000100000008");
            far.write_all(&reset).await.unwrap();
            let _ = timeout(Duration::from_secs(1), far.read_to_end(&mut Vec::new())).await;
        };
        let both = async { tokio::join!(sent, resets) };
        let (sent, ()) = timeout(Duration::from_secs(20), both).await.unwrap();
        assert_eq!(sent.unwrap_err().kind(), ErrorKind::BrokenPipe);
        stream.flush().await.unwrap_err();
        stream.shutdown().await.unwrap_err();
    }
}

#[tokio::test]
async fn only_200_is_an_answer() {
    for status in [200, 201, 204, 206, 302, 500] {
        let (near, far) = duplex(1 << 16);
        let options = Grpc::default();
        let mut stream = open(boxed(near), "example.com", &options).await.unwrap();
        let (_request, mut answer) = asked(far).await;
        let status = StatusCode::from_u16(status).unwrap();
        let head = Response::builder().status(status).body(()).unwrap();
        let mut answer = answer.send_response(head, false).unwrap();
        answer.send_data(messages().into(), true).unwrap();
        let read = stream.read_to_end(&mut Vec::new()).await;
        assert_eq!(read.is_ok(), status == StatusCode::OK, "{status}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_quiet_server_is_asked_whether_it_is_there() {
    let options = Grpc {
        ping_interval: 30,
        ..Grpc::default()
    };
    // This one answers.
    let (near, far) = duplex(1 << 16);
    let mut stream = open(boxed(near), "example.com", &options).await.unwrap();
    let (_request, mut answer) = asked(far).await;
    let mut answer = answer.send_response(Response::new(()), false).unwrap();
    let quiet = timeout(Duration::from_secs(3600), stream.read_u8()).await;
    assert!(quiet.is_err());
    answer.send_data(messages().into(), false).unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), b'a');

    // This one does not. It is asked 30 seconds after the last it said, not earlier.
    let (near, mut far) = duplex(1 << 16);
    let mut stream = open(boxed(near), "example.com", &options).await.unwrap();
    sleep(Duration::from_secs(20)).await;
    far.write_all(&bytes("000000040000000000")).await.unwrap();
    let since = Instant::now();
    stream.read_u8().await.unwrap_err();
    let waited = since.elapsed();
    let whole = Duration::from_secs(30 + 15);
    assert!(
        waited >= whole && waited < whole + Duration::from_secs(1),
        "{waited:?}"
    );

    // Nobody is asked who should not be.
    for ping_interval in [0, -1] {
        let (near, mut far) = duplex(1 << 16);
        let options = Grpc {
            ping_interval,
            ..Grpc::default()
        };
        let mut stream = open(boxed(near), "example.com", &options).await.unwrap();
        let quiet = timeout(Duration::from_secs(3600), stream.read_u8()).await;
        assert!(quiet.is_err());
        let mut heard = vec![0; 1 << 16];
        let count = far.read(&mut heard).await.unwrap();
        // A ping has eight bytes, and is of kind 6.
        let ping = [0, 0, 8, 6, 0];
        assert!(!heard[..count].windows(5).any(|part| part == ping));
    }
}

#[tokio::test]
async fn what_is_not_done_is_refused_and_sends_nothing() {
    let plain = Grpc::default;
    let service = |name: &str| Grpc {
        grpc_service_name: name.to_owned(),
        ..plain()
    };
    for (options, why) in [
        (
            Grpc {
                max_connections: 1,
                ..plain()
            },
            "max-connections is not supported yet",
        ),
        (
            Grpc {
                min_streams: 1,
                ..plain()
            },
            "min-streams is not supported yet",
        ),
        (
            Grpc {
                max_streams: -1,
                ..plain()
            },
            "max-streams is not supported yet",
        ),
        (
            Grpc {
                grpc_user_agent: "a\nb".to_owned(),
                ..plain()
            },
            "grpc-user-agent cannot be sent",
        ),
        (service("a b"), "grpc-service-name cannot be sent"),
        (service("/a#b"), "grpc-service-name cannot be sent"),
    ] {
        let (near, mut far) = duplex(1 << 16);
        let refused = open(boxed(near), "example.com", &options).await;
        let said = refused.err().expect("an error").to_string();
        assert_eq!(said, format!("Clash Core: gRPC: {why}"));
        assert_eq!(far.read(&mut [0; 1]).await.unwrap(), 0);
    }
    let (near, _far) = duplex(1 << 16);
    let refused = open(boxed(near), "a b", &plain()).await;
    let said = refused.err().expect("an error").to_string();
    assert_eq!(said, "Clash Core: gRPC: a b is not the name of a server");
}

/// HTTP/2 has no room for who asks in front of the name.
#[tokio::test]
async fn a_user_in_front_of_the_host_is_refused() {
    for host in [
        "user@example.com",
        "user@example.com:443",
        "user:word@example.com",
        "@example.com",
        "fe80::1%a@b",
        "[fe80::1%a@b]:443",
    ] {
        let (near, mut far) = duplex(1 << 16);
        let refused = open(boxed(near), host, &Grpc::default()).await;
        let said = refused.err().expect(host).to_string();
        assert!(said.ends_with(" is not the name of a server"), "{said}");
        assert_eq!(far.read(&mut [0; 1]).await.unwrap(), 0);
    }
}

/// All of it went out, but for the end.
#[tokio::test]
async fn an_end_that_comes_after_the_server_left_is_not_said_to_be_sent() {
    for is_noticed in [false, true] {
        let (near, mut far) = duplex(1 << 16);
        let options = Grpc::default();
        let mut stream = open(boxed(near), "example.com", &options).await.unwrap();
        stream.write_all(b"abcde").await.unwrap();
        stream.flush().await.unwrap();
        far.read_u8().await.unwrap();
        drop(far);
        if is_noticed {
            // Whoever reads hears of it once the connection is gone.
            stream.read_u8().await.unwrap_err();
        }
        for _ in 0..2 {
            let why = stream.shutdown().await.unwrap_err();
            assert_eq!(why.kind(), ErrorKind::BrokenPipe, "{is_noticed}");
        }
    }
}

/// The server is done and hangs up, which the connection does not know yet. Nobody is left who needs an end.
#[tokio::test]
async fn an_end_is_not_missed_by_a_server_that_is_done() {
    let (near, mut far) = duplex(1 << 16);
    let options = Grpc::default();
    let mut stream = open(boxed(near), "example.com", &options).await.unwrap();
    stream.write_all(b"abcde").await.unwrap();
    stream.flush().await.unwrap();
    // Settings, that ours are known, the status 200, and the end.
    let all = "00000004000000000000000004010000000000000101040000000188000000000100000001";
    far.write_all(&bytes(all)).await.unwrap();
    drop(far);
    for _ in 0..2 {
        stream.shutdown().await.unwrap();
    }
    assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
}

/// The settings of a server, and that ours are known.
const GREETING: &str = "000000040000000000000000040100000000";

/// What a server says about our stream before we end it, or while the end waits.
struct Word {
    name: String,
    frames: Vec<u8>,
    /// Whether nothing more goes to the server then.
    is_closing: bool,
    /// Whether the server still waits for our end.
    is_waiting: bool,
}

/// Every way in which a server can be through with a stream, and some in which it is not.
fn words() -> Vec<Word> {
    let yes = "00000101040000000188";
    let word = |name: &str, frames: &str, is_closing, is_waiting| Word {
        name: name.to_owned(),
        frames: bytes(frames),
        is_closing,
        is_waiting,
    };
    let trailers = |status| {
        // The field is `grpc-status`.
        format!("{yes}00000f010500000001000b677270632d73746174757301{status}")
    };
    let mut words = vec![
        word("nothing", "", false, true),
        word("yes", yes, false, true),
        word("end", &format!("{yes}000000000100000001"), false, false),
        word("trailers", &trailers("30"), false, false),
        word("a bad end", &trailers("39"), false, false),
        word("404", "0000010104000000018d", false, false),
        // It took no stream at all, or takes this one and no other.
        word("refused", "0000080700000000000000000000000000", true, false),
        word("leaving", "0000080700000000000000000100000000", false, true),
        // The name of a field has a capital letter, and bytes belong to no stream. Then we end it, not the server.
        word("no answer", "000006010400000001880001410141", true, true),
        word("no stream", "000000000000000000", true, true),
    ];
    for reason in 0..14 {
        for before in ["", yes] {
            let frames = format!("{before}000004030000000001000000{reason:02x}");
            words.push(word(&format!("reset {reason}"), &frames, true, false));
        }
    }
    words
}

/// When the end is to be sent: it waits already as the server says its word, it comes before the word was heard, or after.
#[derive(Clone, Copy, Debug, PartialEq)]
enum When {
    Before,
    AtOnce,
    After,
}

/// What the server does next: it stays and reads, it is gone, or nothing goes either way any more.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Then {
    Stays,
    Leaves,
    Stalls,
}

/// Ends a stream in front of whose end so many bytes wait. Gives what is said of it, which is always the same.
async fn ended(word: &Word, when: When, then: Then, count: usize) -> bool {
    let second = Duration::from_secs(1);
    let case = format!("{}, {when:?}, {then:?}, {count}", word.name);
    let (near, mut far) = duplex(1 << 20);
    let is_stalled = Arc::new(AtomicBool::new(false));
    let near = Box::new(Stalled(near, Arc::clone(&is_stalled)));
    let options = Grpc {
        ping_interval: 30,
        ..Grpc::default()
    };
    let mut stream = open(near, "example.com", &options).await.unwrap();
    far.write_all(&bytes(GREETING)).await.unwrap();
    stream.write_all(b"abcde").await.unwrap();
    stream.flush().await.unwrap();
    sleep(second).await;
    if when == When::Before {
        is_stalled.store(true, Ordering::Relaxed);
        stream.write_all(&vec![7; count]).await.unwrap();
        let waits = timeout(second, stream.shutdown()).await;
        assert!(waits.is_err(), "{case}");
    }
    is_stalled.store(then == Then::Stalls, Ordering::Relaxed);
    far.write_all(&word.frames).await.unwrap();
    // One that stays asks whether we are there, so that a connection that waited looks again.
    far.write_all(&bytes("0000080600000000000000000000000000"))
        .await
        .unwrap();
    let _far = (then != Then::Leaves).then_some(far);
    if when == When::After {
        sleep(second).await;
    }
    if when != When::Before {
        // It may be an error here already.
        let _ = stream.write_all(&vec![7; count]).await;
    }
    let first = timeout(60 * second, stream.shutdown()).await;
    let first = first.unwrap_or_else(|_| panic!("{case}"));
    if let Err(why) = &first {
        assert_eq!(why.kind(), ErrorKind::BrokenPipe, "{case}");
    }
    for _ in 0..2 {
        sleep(second).await;
        assert_eq!(stream.shutdown().await.is_ok(), first.is_ok(), "{case}");
        assert_eq!(stream.flush().await.is_ok(), first.is_ok(), "{case}");
    }
    first.is_ok()
}

/// It is an error if bytes did not go out, whatever the server wanted, and if the end did not while the server waited for it.
/// The order in which the stream and the connection go makes no difference.
#[tokio::test(start_paused = true)]
async fn an_end_is_lost_only_if_somebody_waited_for_it() {
    let mut wrong = Vec::new();
    for word in words() {
        for when in [When::Before, When::AtOnce, When::After] {
            for then in [Then::Stays, Then::Leaves, Then::Stalls] {
                for count in [0, 60_000] {
                    // What is on its way already still goes. Of many bytes that is only the first part.
                    let is_on_its_way = when == When::Before && count == 0;
                    let goes = then == Then::Stays && (is_on_its_way || !word.is_closing);
                    let is_good = goes || count == 0 && !word.is_waiting;
                    if ended(&word, when, then, count).await != is_good {
                        wrong.push(format!("{} {when:?} {then:?} {count}", word.name));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{} {wrong:#?}", wrong.len());
}

/// Whoever ends the stream may do it while the connection is at work on what the server said, in any part of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_end_at_any_time_gives_the_same() {
    let words = words();
    let chosen = |word: &&Word| ["end", "reset 7", "nothing"].contains(&&*word.name);
    for turn in 0..200 {
        for word in words.iter().filter(chosen) {
            let (near, mut far) = duplex(1 << 16);
            let options = Grpc::default();
            let mut stream = open(boxed(near), "example.com", &options).await.unwrap();
            far.write_all(&bytes(GREETING)).await.unwrap();
            stream.write_all(b"abcde").await.unwrap();
            stream.flush().await.unwrap();
            far.write_all(&word.frames).await.unwrap();
            drop(far);
            for _ in 0..turn % 20 {
                std::thread::yield_now();
            }
            let sent = timeout(Duration::from_secs(20), stream.shutdown()).await;
            let case = format!("{turn} {}", word.name);
            assert_eq!(sent.expect(&case).is_ok(), !word.is_waiting, "{case}");
        }
    }
}

/// Nobody is left to hear whether the end was wanted, so nothing waits for that.
#[tokio::test(start_paused = true)]
async fn a_connection_ends_at_once_if_nobody_hears_of_the_reset() {
    let (near, mut far) = duplex(1 << 16);
    let options = Grpc::default();
    let mut stream = open(boxed(near), "example.com", &options).await.unwrap();
    far.write_all(&bytes(GREETING)).await.unwrap();
    stream.write_all(b"abcde").await.unwrap();
    stream.flush().await.unwrap();
    far.write_all(&bytes("00000403000000000100000008"))
        .await
        .unwrap();
    let asked = timeout(Duration::ZERO, stream.shutdown()).await;
    asked.unwrap_err();
    drop(stream);
    let began = Instant::now();
    far.read_to_end(&mut Vec::new()).await.unwrap();
    assert!(began.elapsed() < Duration::from_secs(1));
}

/// What the connection has already when the server says no more still goes out.
#[tokio::test(start_paused = true)]
async fn what_goes_out_after_the_server_said_all_is_not_lost() {
    for (count, is_shut) in [(5, false), (5_000, false), (5_000, true), (0, true)] {
        let (near, mut far) = duplex(1 << 16);
        let is_stalled = Arc::new(AtomicBool::new(false));
        let near = Box::new(Stalled(near, Arc::clone(&is_stalled)));
        let options = Grpc::default();
        let mut stream = open(near, "example.com", &options).await.unwrap();
        stream.flush().await.unwrap();
        sleep(Duration::from_secs(1)).await;
        is_stalled.store(true, Ordering::Relaxed);
        stream.write_all(&vec![7; count]).await.unwrap();
        // The end goes right behind the bytes only if they are few. Else the connection has not taken it yet.
        let mut sent = Box::pin(async {
            match is_shut {
                true => stream.shutdown().await,
                false => stream.flush().await,
            }
        });
        let second = Duration::from_secs(1);
        assert!(timeout(second, &mut sent).await.is_err());
        is_stalled.store(false, Ordering::Relaxed);
        far.shutdown().await.unwrap();
        let sent = timeout(second, sent).await.unwrap();
        let mut heard = Vec::new();
        far.read_to_end(&mut heard).await.unwrap();
        assert!(heard.ends_with(&vec![7; count]) || is_shut && count == 0);
        assert_eq!(sent.is_ok(), !is_shut || count == 0, "{count} {is_shut}");
    }
}

/// What a server sends, as one piece, before it ends. Gives what is read of it.
async fn read_of(message: &[u8]) -> Result<Vec<u8>, String> {
    let (mut stream, _body, mut answer) = both().await;
    let message = Bytes::copy_from_slice(message);
    answer.send_data(message, true).unwrap();
    let mut read = Vec::new();
    let end = stream.read_to_end(&mut read).await;
    end.map(|_| read).map_err(|why| why.to_string())
}

#[tokio::test]
async fn a_message_may_have_several_fields() {
    let twice = [0, 0, 0, 0, 6, 10, 1, b'a', 10, 1, b'b'];
    assert_eq!(read_of(&twice).await.unwrap(), b"ab");
    assert_eq!(read_of(&twice.repeat(2)).await.unwrap(), b"abab");
}

#[tokio::test]
async fn a_field_that_holds_nothing_may_be_the_last() {
    let nothing = [0, 0, 0, 0, 2, 10, 0];
    assert_eq!(read_of(&nothing).await.unwrap(), b"");
    let behind = [&[0, 0, 0, 0, 3, 10, 1, b'x'][..], &nothing].concat();
    assert_eq!(read_of(&behind).await.unwrap(), b"x");
    let inside = [0, 0, 0, 0, 5, 10, 1, b'x', 10, 0];
    assert_eq!(read_of(&inside).await.unwrap(), b"x");
}

/// A small length may be written in more bytes than it needs, but not in any number of them.
#[tokio::test]
async fn a_length_ends_after_five_bytes() {
    for (length, is_read) in [
        (&[0x81, 0][..], true),
        (&[0x81, 0x80, 0x80, 0x80, 0], true),
        (&[0x81, 0x80, 0x80, 0x80, 0x80, 0], false),
    ] {
        let whole = (1 + length.len() + 1) as u8;
        let message = [&[0, 0, 0, 0, whole, 10][..], length, b"x"].concat();
        let read = read_of(&message).await;
        let wanted = if is_read {
            Ok(b"x".to_vec())
        } else {
            Err("Clash Core: gRPC: invalid length".to_owned())
        };
        assert_eq!(read, wanted, "{length:?}");
    }
}

/// The window is full, and whoever reads takes its time. The server may go on before all of it is read.
#[tokio::test(start_paused = true)]
async fn a_server_hears_early_that_there_is_room_again() {
    let (mut stream, _body, mut answer) = both().await;
    let second = Duration::from_secs(1);
    let window = WINDOW as usize;
    // One message, which is longer than all that is sent here.
    let head = [0, 0, 0x40, 0, 5, 10, 0x80, 0x80, 0x80, 2];
    let mut left = [&head[..], &vec![7; window - head.len()]].concat();
    answer.reserve_capacity(2 * window);
    while !left.is_empty() {
        let room = std::future::poll_fn(|cx| answer.poll_capacity(cx)).await;
        let rest = left.split_off(room.unwrap().unwrap().min(left.len()));
        answer.send_data(left.into(), false).unwrap();
        left = rest;
    }
    let mut more = async || {
        let room = std::future::poll_fn(|cx| answer.poll_capacity(cx));
        timeout(second, room)
            .await
            .map(|room| room.unwrap().unwrap())
    };
    // Nobody reads, and then too little of it to be worth a word.
    assert!(more().await.is_err());
    stream.read_exact(&mut vec![0; SHARE / 2]).await.unwrap();
    assert!(more().await.is_err());
    stream.read_exact(&mut vec![0; SHARE / 2]).await.unwrap();
    let room = more().await.expect("the server hears of it");
    assert!((SHARE..2 * SHARE).contains(&room), "{room}");
}

/// What lies below, which breaks in its own way.
struct Broken(DuplexStream);

impl AsyncRead for Broken {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(ErrorKind::HostUnreachable.into()))
    }
}

impl AsyncWrite for Broken {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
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
async fn an_error_keeps_its_kind() {
    let (near, _far) = duplex(1 << 16);
    let options = Grpc::default();
    let near = Box::new(Broken(near));
    let mut broken = open(near, "example.com", &options).await.unwrap();
    let mut elsewhere = replay(ELSEWHERE).await;
    let (mut ended, _body, mut answer) = both().await;
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", "14".parse().unwrap());
    answer.send_trailers(trailers).unwrap();
    for (stream, kind) in [
        (&mut broken, ErrorKind::HostUnreachable),
        (&mut elsewhere, ErrorKind::InvalidData),
        (&mut ended, ErrorKind::InvalidData),
    ] {
        for _ in 0..2 {
            assert_eq!(stream.read_u8().await.unwrap_err().kind(), kind);
        }
    }
}

#[tokio::test]
async fn who_writes_nothing_sends_nothing() {
    let (mut stream, mut body, _answer) = both().await;
    assert_eq!(stream.write(b"").await.unwrap(), 0);
    stream.write_all(b"abcde").await.unwrap();
    assert_eq!(stream.write(b"").await.unwrap(), 0);
    stream.shutdown().await.unwrap();
    assert_eq!(whole(&mut body).await, bytes(SAID[0])[9..]);
}

/// Says when it heard that nothing follows.
struct Ending(DuplexStream, Arc<Notify>);

impl AsyncRead for Ending {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, room)
    }
}

impl AsyncWrite for Ending {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.1.notify_one();
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// TLS says so itself, and must not just stop.
#[tokio::test(start_paused = true)]
async fn the_stream_below_hears_of_the_end() {
    let (near, far) = duplex(1 << 16);
    let has_ended = Arc::new(Notify::new());
    let near = Box::new(Ending(near, Arc::clone(&has_ended)));
    let options = Grpc::default();
    let stream = open(near, "example.com", &options).await.unwrap();
    let _asked = asked(far).await;
    drop(stream);
    let long = Duration::from_secs(60);
    timeout(long, has_ended.notified()).await.expect("an end");
}

/// In which way nothing goes out any more.
#[derive(Clone, Copy, Debug)]
enum Refusal {
    Write,
    /// As many streams do that are full for good.
    TakesNothing,
    /// What is written is kept, and cannot be sent on.
    Flush,
}

/// What lies below when the other side leaves: from some point on nothing can be written, and what has arrived is known only
/// piece by piece, each a while after somebody asked for it in vain, as a runtime learns of it.
struct Leaving {
    stream: DuplexStream,
    /// Whether that point was reached.
    has_left: Arc<AtomicBool>,
    refusal: Refusal,
    /// How long a piece is, and whether somebody has to ask for it first.
    piece: usize,
    is_late: bool,
    is_known: Arc<AtomicBool>,
    /// How long a piece takes, if it is not known at once.
    pause: Duration,
}

impl Leaving {
    fn new(stream: DuplexStream, refusal: Refusal, piece: usize, is_late: bool) -> Self {
        Self {
            stream,
            has_left: Arc::default(),
            refusal,
            piece,
            is_late,
            is_known: Arc::default(),
            pause: Duration::ZERO,
        }
    }
}

impl AsyncRead for Leaving {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let is_paced = self.is_late && self.has_left.load(Ordering::Relaxed);
        if is_paced && !self.is_known.swap(false, Ordering::Relaxed) {
            let (is_known, waker) = (Arc::clone(&self.is_known), cx.waker().clone());
            // One that takes its time is known at the next turn, so that no timer can come first.
            let turns = if self.pause.is_zero() { 3 } else { 0 };
            std::thread::sleep(self.pause);
            tokio::spawn(async move {
                for _ in 0..turns {
                    tokio::task::yield_now().await;
                }
                is_known.store(true, Ordering::Relaxed);
                waker.wake();
            });
            return Poll::Pending;
        }
        let mut piece = vec![0; self.piece.min(room.remaining())];
        let mut piece = ReadBuf::new(&mut piece);
        let read = Pin::new(&mut self.stream).poll_read(cx, &mut piece);
        room.put_slice(piece.filled());
        read
    }
}

impl AsyncWrite for Leaving {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.refusal {
            _ if !self.has_left.load(Ordering::Relaxed) => {}
            Refusal::Write => return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
            Refusal::TakesNothing => return Poll::Ready(Ok(0)),
            Refusal::Flush => return Poll::Ready(Ok(bytes.len())),
        }
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(self.refusal, Refusal::Flush) && self.has_left.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// A stream whose first bytes went out. Then the server says something, and nothing goes to it any more.
async fn left(
    refusal: Refusal,
    piece: usize,
    is_late: bool,
    said: &[u8],
) -> (BoxStream, DuplexStream) {
    let (near, mut far) = duplex(1 << 21);
    let near = Leaving::new(near, refusal, piece, is_late);
    let has_left = Arc::clone(&near.has_left);
    let options = Grpc::default();
    let mut stream = open(Box::new(near), "example.com", &options).await.unwrap();
    stream.write_all(b"abcde").await.unwrap();
    stream.flush().await.unwrap();
    sleep(Duration::from_secs(1)).await;
    has_left.store(true, Ordering::Relaxed);
    far.write_all(said).await.unwrap();
    (stream, far)
}

/// The acknowledgement of the settings is the first that cannot go. What came behind them is there all the same.
#[tokio::test(start_paused = true)]
async fn what_a_server_said_before_it_left_is_heard() {
    let second = Duration::from_secs(1);
    let trailers = "00000f010500000001000b677270632d73746174757301";
    let words = [
        ("000000000100000001".to_owned(), None),
        (format!("{trailers}30"), None),
        (format!("{trailers}39"), Some("status 9")),
        (
            "00000403000000000100000008".to_owned(),
            Some("no longer needed"),
        ),
        (String::new(), Some("")),
    ];
    for (word, why) in &words {
        for refusal in [Refusal::Write, Refusal::TakesNothing, Refusal::Flush] {
            for (piece, is_late) in [(1, true), (20, true), (1 << 16, true), (20, false)] {
                for (stays, more) in [(false, 0), (true, 0), (false, 5), (true, 5_000)] {
                    let case = format!("{word} {refusal:?} {piece} {is_late} {stays} {more}");
                    let said = [GREETING, "00000101040000000188", SAID[0], word].concat();
                    let (mut stream, far) = left(refusal, piece, is_late, &bytes(&said)).await;
                    let _far = stays.then_some(far);
                    stream.write_all(&vec![7; more]).await.unwrap();

                    let mut read = Vec::new();
                    let end = timeout(second, stream.read_to_end(&mut read)).await;
                    let end = end.expect(&case);
                    assert_eq!(read, b"abcde", "{case}");
                    match why {
                        None => assert_eq!(end.expect(&case), 5),
                        // It had no last word, so that what is told is why nothing could be written.
                        Some("") => {
                            let kind = match refusal {
                                Refusal::TakesNothing => ErrorKind::WriteZero,
                                _ => ErrorKind::ConnectionReset,
                            };
                            assert_eq!(end.unwrap_err().kind(), kind, "{case}");
                        }
                        Some(why) => {
                            let end = end.unwrap_err().to_string();
                            assert!(end.contains(why), "{case}: {end}");
                        }
                    }
                    for _ in 0..2 {
                        let sent = timeout(second, stream.flush()).await.expect(&case);
                        assert_eq!(sent.is_ok(), more == 0, "{case}");
                    }
                    // Our end never went, which is a loss only if the server waited for it.
                    for _ in 0..2 {
                        let sent = timeout(second, stream.shutdown()).await.expect(&case);
                        let is_good = more == 0 && !word.is_empty();
                        assert_eq!(sent.is_ok(), is_good, "{case}");
                    }
                }
            }
        }
    }
}

/// A task may do only so much in one go, and is told then that there is nothing, which is not so.
#[tokio::test(start_paused = true)]
async fn however_much_a_server_said_is_heard() {
    let message = [&[0, 1, 0x86, 0xa4, 10, 0xa0, 0x8d, 6][..], &[7; 100_000]].concat();
    let message = [&[0][..], &message].concat();
    let mut said = bytes(&[GREETING, "00000101040000000188"].concat());
    for part in message.repeat(9).chunks(16_000) {
        said.extend_from_slice(&(part.len() as u32).to_be_bytes()[1..]);
        said.extend_from_slice(&[0, 0, 0, 0, 0, 1]);
        said.extend_from_slice(part);
    }
    said.extend(bytes("000000000100000001"));
    for stays in [false, true] {
        let (mut stream, far) = left(Refusal::Write, 500, false, &said).await;
        let _far = stays.then_some(far);
        let mut read = Vec::new();
        let end = timeout(Duration::from_secs(1), stream.read_to_end(&mut read)).await;
        end.expect("an end").unwrap();
        assert!(read == vec![7; 900_000], "{}", read.len());
    }
}

/// The other side only stopped to listen, and says nothing either.
#[tokio::test(start_paused = true)]
async fn nobody_waits_for_a_last_word_that_does_not_come() {
    let second = Duration::from_secs(1);
    for is_late in [false, true] {
        for refusal in [Refusal::Write, Refusal::TakesNothing, Refusal::Flush] {
            let (mut stream, _far) = left(refusal, 20, is_late, b"").await;
            stream.write_all(b"fghij").await.unwrap();
            for _ in 0..2 {
                let sent = timeout(second, stream.flush()).await.expect("an end");
                assert_eq!(sent.unwrap_err().kind(), ErrorKind::BrokenPipe);
                let sent = timeout(second, stream.shutdown()).await.expect("an end");
                assert_eq!(sent.unwrap_err().kind(), ErrorKind::BrokenPipe);
                let read = timeout(second, stream.read_u8()).await.expect("an end");
                read.unwrap_err();
            }

            // Nor does the connection, if nobody holds the stream any more.
            let (mut stream, mut far) = left(refusal, 20, is_late, &bytes(GREETING)).await;
            stream.write_all(b"fghij").await.unwrap();
            drop(stream);
            let mut rest = Vec::new();
            let gone = timeout(second, far.read_to_end(&mut rest));
            gone.await.expect("an end").unwrap();
        }
    }
}

/// Before a connection has begun there is no last word to wait for.
#[tokio::test(start_paused = true)]
async fn a_connection_that_cannot_begin_is_not_opened() {
    for (refusal, kind) in [
        (Refusal::Write, ErrorKind::ConnectionReset),
        (Refusal::TakesNothing, ErrorKind::WriteZero),
    ] {
        let (near, _far) = duplex(1 << 16);
        let near = Leaving::new(near, refusal, 20, false);
        near.has_left.store(true, Ordering::Relaxed);
        let opened = open(Box::new(near), "example.com", &Grpc::default()).await;
        assert_eq!(opened.err().expect("an error").kind(), kind);
    }
}

/// A server that wants to hear no more and has no error: it resets the stream, or leaves having done nothing for it.
const NO_MORE: [&[u8]; 2] = [
    b"\0\0\x04\x03\0\0\0\0\x01\0\0\0\0",
    b"\0\0\x08\x07\0\0\0\0\0\0\0\0\0\0\0\0\0",
];

/// What happens around bytes that never go out.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Event {
    /// They are written.
    Written,
    /// From here on nothing can be written below.
    Refused,
    /// The server says that it wants no more.
    Said,
    /// The server is gone.
    Gone,
    /// Somebody begins to wait until they are sent.
    Awaited,
}

/// How much time there is between two of them.
#[derive(Clone, Copy, Debug)]
enum Pause {
    No,
    /// Enough for the connection to work, and too little for a timer.
    Turns,
    Long,
}

/// Opens one to a server that says yes and takes nothing but the request, over a way with so much room.
async fn unheard(room: usize) -> (BoxStream, DuplexStream, Arc<AtomicBool>) {
    unheard_over(room, false).await
}

/// The same, where what is below may keep all that is written until it is told to send it.
async fn unheard_over(room: usize, is_kept: bool) -> (BoxStream, DuplexStream, Arc<AtomicBool>) {
    let (near, mut far) = duplex(room);
    let near = Leaving::new(near, Refusal::Write, 1 << 16, false);
    let has_left = Arc::clone(&near.has_left);
    let near: BoxStream = match is_kept {
        true => Box::new(BufWriter::with_capacity(1 << 17, near)),
        false => Box::new(near),
    };
    let options = Grpc::default();
    let stream = open(near, "example.com", &options).await.unwrap();
    sleep(Duration::from_secs(1)).await;
    let said = [GREETING, "00000101040000000188"].concat();
    far.write_all(&bytes(&said)).await.unwrap();
    sleep(Duration::from_secs(1)).await;
    (stream, far, has_left)
}

/// Waits until all was sent, in one of both ways.
async fn finished(stream: &mut BoxStream, is_shutdown: bool) -> io::Result<()> {
    match is_shutdown {
        true => stream.shutdown().await,
        false => stream.flush().await,
    }
}

/// Bytes that did not go out are not sent, whatever the server wanted, and whichever of it is known first.
#[tokio::test(start_paused = true)]
async fn bytes_that_never_went_are_lost_though_the_server_wants_no_more() {
    use Event::{Awaited, Gone, Refused, Said, Written};
    use Pause::{Long, No, Turns};
    let second = Duration::from_secs(1);
    // On a way with room only what is refused stays behind. The server has not been heard yet when they are written.
    let free: [(&[Event], &[Pause]); 5] = [
        (&[Refused, Written, Said, Awaited], &[No, Turns]),
        (&[Refused, Written, Awaited, Said], &[No, Turns]),
        (&[Written, Refused, Said, Awaited], &[No]),
        (&[Said, Refused, Written, Awaited], &[No]),
        (&[Refused, Said, Written, Awaited], &[No]),
    ];
    // On a full one all of it does.
    let full: [(&[Event], &[Pause]); 6] = [
        (&[Written, Said, Awaited, Refused, Gone], &[No, Turns, Long]),
        (&[Written, Awaited, Said, Refused, Gone], &[No, Turns, Long]),
        (&[Written, Refused, Said, Gone, Awaited], &[No, Turns, Long]),
        (&[Written, Said, Refused, Gone, Awaited], &[No, Turns, Long]),
        (&[Written, Said, Awaited, Gone], &[No, Turns, Long]),
        (&[Written, Awaited, Said, Gone], &[No, Turns, Long]),
    ];
    let orders = (free.iter().map(|order| (1 << 16, order)))
        .chain(full.iter().map(|order| (400, order)))
        .flat_map(|(room, (events, pauses))| {
            pauses.iter().map(move |pause| (room, *events, *pause))
        });
    for (room, events, pause) in orders {
        for (number, word) in NO_MORE.into_iter().enumerate() {
            // Short parts are copied by what speaks HTTP/2, long ones are not, and many wait in front of it.
            for (count, length) in [(1, 500), (20, 100), (1, 5_000), (4, 15_000)] {
                for is_shutdown in [false, true] {
                    let case = format!(
                        "{room} {events:?} {pause:?} {number} {count} {length} {is_shutdown}"
                    );
                    let (stream, server, has_left) = unheard(room).await;
                    let (mut stream, mut server) = (Some(stream), Some(server));
                    let mut waiting = None;
                    for event in events {
                        match event {
                            Written => {
                                for _ in 0..count {
                                    let stream = stream.as_mut().expect(&case);
                                    stream.write_all(&vec![7; length]).await.expect(&case);
                                }
                            }
                            Refused => has_left.store(true, Ordering::Relaxed),
                            Said => {
                                (server.as_mut().expect(&case).write_all(word).await).expect(&case)
                            }
                            Gone => server = None,
                            Awaited => {
                                let mut stream = stream.take().expect(&case);
                                waiting = Some(tokio::spawn(async move {
                                    let sent = finished(&mut stream, is_shutdown).await;
                                    (stream, sent)
                                }));
                            }
                        }
                        match pause {
                            No => {}
                            Turns => {
                                for _ in 0..20 {
                                    tokio::task::yield_now().await;
                                }
                            }
                            Long => sleep(second).await,
                        }
                    }
                    let waiting = timeout(second, waiting.expect(&case)).await;
                    let (mut stream, sent) = waiting.expect(&case).expect(&case);
                    assert!(sent.is_err(), "{case}");
                    for is_shutdown in [false, true, false, true] {
                        let sent = timeout(second, finished(&mut stream, is_shutdown)).await;
                        assert!(sent.expect(&case).is_err(), "{case}");
                    }
                }
            }
        }
    }
}

/// What is on its way when the server wants no more may still get there. It counts once it did, and not before.
#[tokio::test(start_paused = true)]
async fn what_is_on_its_way_counts_once_it_went_though_the_server_wants_no_more() {
    let second = Duration::from_secs(1);
    for (number, word) in NO_MORE.into_iter().enumerate() {
        for (count, length) in [(1, 500), (20, 100), (1, 5_000)] {
            // Whether that is known before somebody waits, and how one waits.
            for way in 0..4 {
                let [is_known, is_shutdown] = [1, 2].map(|bit| way & bit != 0);
                let case = format!("{number} {count} {length} {is_known} {is_shutdown}");
                let (mut stream, mut server, _) = unheard(400).await;
                for _ in 0..count {
                    stream.write_all(&vec![7; length]).await.unwrap();
                }
                sleep(second).await;
                server.write_all(word).await.unwrap();
                if is_known {
                    sleep(second).await;
                }
                let early = timeout(second, finished(&mut stream, is_shutdown)).await;
                assert!(early.is_err(), "{case}: {early:?}");
                let listening = tokio::spawn(async move {
                    let (mut all, mut room) = (0, [0; 1000]);
                    while let Ok(read @ 1..) = server.read(&mut room).await {
                        all += room[..read].iter().filter(|byte| **byte == 7).count();
                    }
                    all
                });
                for is_shutdown in [is_shutdown, false, true] {
                    let sent = timeout(second, finished(&mut stream, is_shutdown)).await;
                    sent.expect(&case).expect(&case);
                }
                drop(stream);
                assert!(listening.await.unwrap() >= count * length, "{case}");
            }
        }
    }
}

/// Each piece takes longer than the shortest timer, and is known only after somebody asked for it in vain. What has arrived
/// is no less there for that. The clock is a real one, as a paused one stands still between the pieces.
#[tokio::test]
async fn an_answer_that_is_read_slowly_is_heard_whole() {
    let (near, mut far) = duplex(1 << 16);
    let mut near = Leaving::new(near, Refusal::Write, 20, true);
    near.pause = Duration::from_millis(2);
    let has_left = Arc::clone(&near.has_left);
    let options = Grpc::default();
    let mut stream = open(Box::new(near), "example.com", &options).await.unwrap();
    stream.write_all(b"abcde").await.unwrap();
    stream.flush().await.unwrap();
    has_left.store(true, Ordering::Relaxed);
    let mut said = bytes(&[GREETING, "00000101040000000188"].concat());
    for _ in 0..250 {
        said.extend(bytes(SAID[0]));
    }
    said.extend(bytes("000000000100000001"));
    far.write_all(&said).await.unwrap();
    drop(far);
    let mut read = Vec::new();
    let end = timeout(Duration::from_secs(20), stream.read_to_end(&mut read)).await;
    end.expect("an end").unwrap();
    assert!(read == b"abcde".repeat(250), "{}", read.len());
}

/// A server that closed its side and takes nothing more is gone, whatever it said before and whether it still holds the way.
#[tokio::test(start_paused = true)]
async fn nobody_waits_for_a_server_that_closed_and_takes_nothing() {
    let second = Duration::from_secs(1);
    let words: [&[u8]; 5] = [
        b"",
        b"\0\0\0\0\x01\0\0\0\x01",
        b"\0\0\x04\x03\0\0\0\0\x01\0\0\0\x08",
        NO_MORE[0],
        NO_MORE[1],
    ];
    for (number, word) in words.into_iter().enumerate() {
        for (count, length) in [(1, 500), (20, 100), (1, 5_000), (4, 15_000)] {
            for (is_kept, is_shutdown) in
                [(false, false), (false, true), (true, false), (true, true)]
            {
                let case = format!("{number} {count} {length} {is_kept} {is_shutdown}");
                let (mut stream, mut server, _) = unheard_over(400, is_kept).await;
                for _ in 0..count {
                    stream.write_all(&vec![7; length]).await.unwrap();
                }
                sleep(second).await;
                server.write_all(word).await.unwrap();
                server.shutdown().await.unwrap();
                for is_shutdown in [is_shutdown, false, true] {
                    let sent = timeout(second, finished(&mut stream, is_shutdown)).await;
                    assert!(sent.expect(&case).is_err(), "{case}");
                }
            }
        }
    }
}

/// The end is sent once all of it went, and not while some of it stands behind what nobody has read.
#[tokio::test(start_paused = true)]
async fn an_end_that_is_stuck_is_not_said_to_be_sent() {
    let second = Duration::from_secs(1);
    let mut stuck = 0;
    for length in 100..400 {
        let (mut stream, mut server, _) = unheard(400).await;
        stream.write_all(&vec![7; length]).await.unwrap();
        if timeout(second, stream.flush()).await.is_err() {
            break;
        }
        let sent = timeout(second, stream.shutdown()).await;
        let mut heard = [0; 1000];
        let count = server.read(&mut heard).await.unwrap();
        let has_end = heard[..count].ends_with(b"\0\0\0\0\x01\0\0\0\x01");
        assert_eq!(matches!(sent, Ok(Ok(()))), has_end, "{length}: {sent:?}");
        stuck += usize::from(!has_end);
        let sent = timeout(second, stream.shutdown()).await;
        sent.expect("an end").unwrap();
    }
    assert_eq!(stuck, 9, "as many as the frame has bytes");
}

/// The server waits for our end, which is the first that cannot go.
#[tokio::test(start_paused = true)]
async fn an_end_that_never_went_is_not_said_to_be_sent() {
    let second = Duration::from_secs(1);
    for refusal in [Refusal::Write, Refusal::TakesNothing, Refusal::Flush] {
        for stays in [false, true] {
            let case = format!("{refusal:?} {stays}");
            let (mut stream, far) = left(refusal, 1 << 16, false, &bytes(GREETING)).await;
            let _far = stays.then_some(far);
            for _ in 0..2 {
                let sent = timeout(second, stream.shutdown()).await.expect(&case);
                assert!(sent.is_err(), "{case}");
            }
        }
    }
}

/// What fails is the rest of a frame, of which some went. The connection had begun all the same, and what came is there.
#[tokio::test(start_paused = true)]
async fn an_answer_is_heard_though_a_frame_was_cut() {
    let (mut stream, mut far, has_left) = unheard(400).await;
    stream.write_all(&[7; 5_000]).await.unwrap();
    sleep(Duration::from_secs(1)).await;
    has_left.store(true, Ordering::Relaxed);
    // It wants an answer to its settings, which is the next that cannot go.
    let said = ["000000040000000000", SAID[0], "000000000100000001"].concat();
    far.write_all(&bytes(&said)).await.unwrap();
    let mut read = Vec::new();
    let end = timeout(Duration::from_secs(1), stream.read_to_end(&mut read)).await;
    end.expect("an end").unwrap();
    assert_eq!(read, b"abcde");
}

/// The server makes room for the rest and closes its side. All of it goes, though the connection ends right after it.
#[tokio::test(start_paused = true)]
async fn what_goes_out_last_is_sent() {
    let second = Duration::from_secs(1);
    for (number, word) in NO_MORE.into_iter().enumerate() {
        for (count, length) in [(1, 1_500), (15, 100)] {
            let case = format!("{number} {count} {length}");
            let (mut stream, mut server, _) = unheard(1000).await;
            for _ in 0..count {
                stream.write_all(&vec![7; length]).await.unwrap();
            }
            sleep(second).await;
            server.write_all(word).await.unwrap();
            server.shutdown().await.unwrap();
            let (mut heard, mut room) = (Vec::new(), [0; 2000]);
            while let Ok(read @ 1..) = server.read(&mut room).await {
                heard.extend_from_slice(&room[..read]);
            }
            let all = heard.iter().filter(|byte| **byte == 7).count();
            assert!(all >= count * length, "{case}: {all}");
            for is_shutdown in [false, true] {
                let sent = timeout(second, finished(&mut stream, is_shutdown)).await;
                sent.expect(&case).expect(&case);
            }
        }
    }
}
