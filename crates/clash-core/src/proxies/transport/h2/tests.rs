use std::collections::BTreeSet;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Wake};
use std::time::Duration;

use ::h2::server::{self, SendResponse};
use ::h2::{Reason, RecvStream};
use ::http::{Request, Response};
use bytes::{Buf, Bytes};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufWriter, DuplexStream, ReadBuf, duplex,
};
use tokio::sync::Notify;
use tokio::time::{sleep, timeout};

use super::{Part, Unsent, open};
use crate::config::proxy_options::H2;
use crate::stream::BoxStream;

fn options(hosts: &[&str], path: &str) -> H2 {
    H2 {
        host: hosts.iter().map(|host| (*host).to_owned()).collect(),
        path: path.to_owned(),
    }
}

type Asked = (Request<RecvStream>, SendResponse<Bytes>);

/// Takes one request, and keeps the connection going.
async fn accept(stream: DuplexStream) -> Asked {
    let mut connection = server::handshake(stream).await.unwrap();
    let asked = connection.accept().await.unwrap().unwrap();
    tokio::spawn(async move { while connection.accept().await.is_some() {} });
    asked
}

fn answer(status: u16) -> Response<()> {
    Response::builder().status(status).body(()).unwrap()
}

/// Everything that comes in a body.
async fn all(mut body: RecvStream) -> Result<Vec<u8>, ::h2::Error> {
    let mut all = Vec::new();
    while let Some(part) = body.data().await {
        let part = part?;
        all.extend_from_slice(&part);
        body.flow_control().release_capacity(part.len())?;
    }
    Ok(all)
}

/// Opens one to a server that says yes.
async fn opened(room: usize) -> (BoxStream, RecvStream, ::h2::SendStream<Bytes>) {
    let (client, server) = duplex(room);
    let options = options(&["a.test"], "/");
    let (stream, (body, sender)) = tokio::join!(open(Box::new(client), &options), async {
        let (request, mut respond) = accept(server).await;
        let sender = respond.send_response(answer(200), false).unwrap();
        (request.into_body(), sender)
    });
    (stream.unwrap(), body, sender)
}

/// Runs a test that would wait for good if something broke.
async fn soon(test: impl Future<Output = ()>) {
    let done = timeout(Duration::from_secs(20), test).await;
    done.expect("nobody waits for good");
}

/// What the reference asks, as its server sees it.
#[tokio::test]
async fn requests_are_those_of_mihomo() {
    soon(async {
        for (host, path, wanted) in [
            ("a.test", "", "/"),
            ("a.test", "/", "/"),
            ("a.test", "/a b?x=1", "/a%20b%3Fx=1"),
            ("a.test", "/a%2Fb/é", "/a%252Fb/%C3%A9"),
            ("a.test", "//x", "//x"),
            ("a.test:80", "/p", "/p"),
            ("A.test", "/p", "/p"),
        ] {
            let (client, server) = duplex(1 << 16);
            let options = options(&[host], path);
            let (_, (request, _)) = tokio::join!(
                timeout(Duration::from_millis(50), open(Box::new(client), &options)),
                accept(server)
            );
            assert_eq!(request.method(), "PUT");
            assert_eq!(request.uri().scheme_str(), Some("https"));
            assert_eq!(request.uri().authority().unwrap().as_str(), host);
            assert_eq!(request.uri().path_and_query().unwrap().as_str(), wanted);
            let mut headers: Vec<_> = (request.headers().iter())
                .map(|(name, value)| (name.as_str(), value.to_str().unwrap()))
                .collect();
            headers.sort_unstable();
            let wanted = [
                ("accept-encoding", "identity"),
                ("user-agent", "Go-http-client/2.0"),
            ];
            assert_eq!(headers, wanted);
            assert!(!request.body().is_end_stream());
        }
    })
    .await;
}

#[tokio::test]
async fn what_cannot_be_asked_is_refused() {
    soon(async {
        for (hosts, path, why) in [
            (&[][..], "/", "Clash Core: hosts is empty"),
            (&[""], "/", "Clash Core: http: no Host in request URL"),
            (&["a/b"], "/", "Clash Core: http2: invalid Host header"),
            (
                &["a.test"],
                "foo",
                "Clash Core: http2: invalid request :path \"foo\"",
            ),
            (
                &["b\u{fc}cher.test"],
                "/",
                "a host with letters beyond ASCII is not supported yet",
            ),
        ] {
            let (client, mut server) = duplex(1 << 16);
            let refused = open(Box::new(client), &options(hosts, path)).await.err();
            assert_eq!(refused.expect("an error").to_string(), why);
            assert_eq!(server.read(&mut [0; 1]).await.unwrap(), 0);
        }
    })
    .await;
}

#[tokio::test]
async fn each_of_several_hosts_comes_out() {
    soon(async {
        let several = options(&["a.test", "b.test", "c.test"], "/");
        let mut seen = BTreeSet::new();
        for _ in 0..200 {
            let (client, server) = duplex(1 << 16);
            let asking = async {
                let (request, mut respond) = accept(server).await;
                respond.send_response(answer(200), true).unwrap();
                request.uri().host().unwrap().to_owned()
            };
            let (stream, host) = tokio::join!(open(Box::new(client), &several), asking);
            stream.unwrap();
            seen.insert(host);
        }
        assert_eq!(seen.len(), 3);
    })
    .await;
}

#[tokio::test]
async fn both_ways_are_a_stream() {
    soon(async {
        // Also where little fits in, and far more than the window of either side.
        for room in [500, 1 << 20] {
            let (stream, body, mut sender) = opened(room).await;
            let sent: Vec<u8> = (0..2_000_000_u32).map(|at| (at % 251) as u8).collect();
            let (mut reader, mut writer) = tokio::io::split(stream);
            let back = sent.clone();
            let (written, heard, (), read) = tokio::join!(
                async {
                    writer.write_all(&sent).await?;
                    writer.shutdown().await
                },
                all(body),
                async {
                    for part in back.chunks(60_000) {
                        let mut part = Bytes::copy_from_slice(part);
                        while !part.is_empty() {
                            sender.reserve_capacity(part.len());
                            let room = std::future::poll_fn(|cx| sender.poll_capacity(cx));
                            let count = room.await.unwrap().unwrap().min(part.len());
                            sender.send_data(part.split_to(count), false).unwrap();
                        }
                    }
                    sender.send_data(Bytes::new(), true).unwrap();
                },
                async {
                    let mut read = Vec::new();
                    reader.read_to_end(&mut read).await.map(|_| read)
                }
            );
            written.unwrap();
            assert!(heard.unwrap() == sent);
            assert!(read.unwrap() == sent);
            let why = writer.write(b"x").await.unwrap_err();
            assert_eq!(why.kind(), io::ErrorKind::BrokenPipe);
            writer.shutdown().await.unwrap();
        }
    })
    .await;
}

#[tokio::test]
async fn what_was_flushed_arrives_though_nobody_holds_the_stream() {
    soon(async {
        let (mut stream, mut body, _sender) = opened(1000).await;
        stream.write_all(&[7; 50_000]).await.unwrap();
        stream.flush().await.unwrap();
        drop(stream);
        let mut heard = 0;
        // Behind it comes that nobody listens any more.
        while let Some(Ok(part)) = body.data().await {
            heard += part.len();
            body.flow_control().release_capacity(part.len()).unwrap();
        }
        assert_eq!(heard, 50_000);
    })
    .await;
}

#[tokio::test]
async fn who_waits_for_the_end_of_writing_hears_that_the_server_is_gone() {
    soon(async {
        for is_shutdown in [false, true] {
            let (client, mut server) = duplex(1000);
            let (gone, went) = tokio::sync::oneshot::channel::<()>();
            tokio::spawn(async move {
                // The answer may not come before the question.
                tokio::time::sleep(Duration::from_millis(1)).await;
                server.write_all(&SAID[..28]).await.unwrap();
                let _ = went.await;
            });
            let options = options(&["a.test"], "/");
            let mut stream = open(Box::new(client), &options).await.unwrap();
            // More than the server ever makes room for.
            let writing = stream.write_all(&[7; 1 << 20]);
            assert!(
                timeout(Duration::from_millis(50), writing).await.is_err(),
                "there is no room"
            );
            drop(gone);
            let end = async {
                if is_shutdown {
                    stream.shutdown().await
                } else {
                    stream.flush().await
                }
            };
            let end = timeout(Duration::from_secs(5), end).await.expect("an end");
            assert!(end.is_err());
        }
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_connection_ends_with_its_stream() {
    let (client, mut server) = duplex(1 << 16);
    let options = options(&["a.test"], "/");
    // Nobody answers, and who waits gives up.
    let opening = timeout(Duration::from_secs(1), open(Box::new(client), &options));
    assert!(opening.await.is_err());
    let end = async { while server.read(&mut [0; 1 << 10]).await.unwrap() > 0 {} };
    timeout(Duration::from_secs(10), end).await.expect("an end");
}

#[tokio::test]
async fn a_server_that_says_no_is_heard() {
    soon(async {
        for status in [300, 302, 404, 503] {
            let (client, server) = duplex(1 << 16);
            let options = options(&["a.test"], "/");
            let (stream, _asked) = tokio::join!(open(Box::new(client), &options), async {
                let (request, mut respond) = accept(server).await;
                respond.send_response(answer(status), true).unwrap();
                request
            });
            let why = stream.err().expect("an error").to_string();
            assert!(
                why.starts_with(&format!("Clash Core: unexpected status: {status}")),
                "{why}"
            );
        }
        // One that takes its yes back, and one that only wants to hear no more.
        for (reason, is_end) in [(Reason::CANCEL, false), (Reason::NO_ERROR, true)] {
            let (mut stream, _body, mut sender) = opened(1 << 16).await;
            sender.send_reset(reason);
            let read = stream.read(&mut [0; 4]).await;
            assert_eq!(read.is_ok_and(|count| count == 0), is_end, "{reason}");
        }
    })
    .await;
}

/// A server may want to hear no more without an error. What it got is no reason for one then.
#[tokio::test]
async fn who_wants_to_hear_no_more_got_what_was_sent() {
    soon(async {
        let (mut stream, _body, mut sender) = opened(1 << 16).await;
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        sender.send_reset(Reason::NO_ERROR);
        assert_eq!(stream.read(&mut [0; 4]).await.unwrap(), 0);
        stream.flush().await.unwrap();
        assert!(stream.write(b"more").await.is_err());
        stream.shutdown().await.unwrap();

        // So it is when all was said before, and nobody looked in between.
        let (mut stream, _body, mut sender) = opened(1 << 16).await;
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        sender.send_data(Bytes::from_static(b"back"), true).unwrap();
        sender.send_reset(Reason::NO_ERROR);
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        stream.shutdown().await.unwrap();
        stream.shutdown().await.unwrap();

        let (mut stream, _body, mut sender) = opened(1 << 16).await;
        sender.send_reset(Reason::CANCEL);
        assert!(stream.read(&mut [0; 4]).await.is_err());
        for _ in 0..2 {
            assert!(stream.shutdown().await.is_err());
        }
    })
    .await;
}

/// No more is taken than the server has room for.
#[tokio::test]
async fn a_write_keeps_to_the_window() {
    soon(async {
        let (client, server) = duplex(1 << 20);
        let options = options(&["a.test"], "/");
        let (stream, _server) = tokio::join!(open(Box::new(client), &options), async {
            let mut connection = (server::Builder::new().initial_window_size(10))
                .handshake::<_, Bytes>(server)
                .await
                .unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            let sender = respond.send_response(answer(200), false).unwrap();
            tokio::spawn(async move { while connection.accept().await.is_some() {} });
            (request, sender)
        });
        let mut stream = stream.unwrap();
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert_eq!(stream.write(&[7; 1000]).await.unwrap(), 10);
        let more = timeout(Duration::from_millis(20), stream.write(&[7; 1000])).await;
        assert!(more.is_err(), "{more:?}");
    })
    .await;
}

/// What the HTTP/2 of Go writes as a server: its settings, a yes, and two pieces.
const SAID: &[u8] = b"\0\0\0\x04\0\0\0\0\0\0\0\0\x04\x01\0\0\0\0\0\0\x01\x01\x04\0\0\0\x01\x88\0\0\x04\0\0\0\0\0\x01back\0\0\x01\0\x01\0\0\0\x01!";

/// Opens one to a server that says something by itself, and that can be stopped from listening.
async fn opened_raw(room: usize, said: &'static [u8]) -> (BoxStream, DuplexStream) {
    let (client, mut server) = duplex(room);
    let saying = async {
        // The answer may not come before the question.
        tokio::time::sleep(Duration::from_millis(1)).await;
        server.write_all(said).await.unwrap();
    };
    let options = options(&["a.test"], "/");
    let (stream, ()) = tokio::join!(open(Box::new(client), &options), saying);
    (stream.unwrap(), server)
}

/// A server that goes away breaks off what it was saying, even if it has no error to tell.
#[tokio::test]
async fn a_server_that_goes_away_is_no_end() {
    soon(async {
        const GONE: &[u8] = b"\0\0\x08\x07\0\0\0\0\0\0\0\0\0\0\0\0\0";
        let (mut stream, mut server) = opened_raw(1 << 16, &SAID[..41]).await;
        server.write_all(GONE).await.unwrap();
        let mut read = Vec::new();
        assert!(stream.read_to_end(&mut read).await.is_err());
        assert_eq!(read, b"back");
    })
    .await;
}

#[tokio::test]
async fn what_waits_anywhere_was_not_sent() {
    soon(async {
        let (mut stream, mut server) = opened_raw(1000, &SAID[..28]).await;
        // Short parts are copied by what speaks HTTP/2, and wait there.
        for _ in 0..20 {
            stream.write_all(&[7; 100]).await.unwrap();
        }
        let flushed = timeout(Duration::from_millis(50), stream.flush()).await;
        assert!(flushed.is_err(), "nobody listens: {flushed:?}");
        let listening = tokio::spawn(async move {
            let (mut all, mut room) = (0, [0; 1000]);
            while let Ok(count @ 1..) = server.read(&mut room).await {
                all += room[..count].iter().filter(|byte| **byte == 7).count();
            }
            all
        });
        stream.flush().await.unwrap();
        // It gets there though nobody holds the stream any more.
        drop(stream);
        assert!(listening.await.unwrap() >= 2000);
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn nobody_waits_for_good_for_a_server_that_does_not_listen() {
    let (mut stream, mut server) = opened_raw(1000, &SAID[..28]).await;
    for _ in 0..20 {
        stream.write_all(&[7; 100]).await.unwrap();
        // So that it goes as far as it can.
        tokio::task::yield_now().await;
    }
    drop(stream);
    tokio::time::sleep(Duration::from_secs(1)).await;
    server.write_all(b"\0").await.unwrap();
    tokio::time::sleep(Duration::from_secs(9)).await;
    assert!(server.write_all(b"\0").await.is_err(), "it is gone");
}

#[tokio::test]
async fn what_waits_has_a_limit_both_ways() {
    soon(async {
        // Nobody reads what the server says.
        let (_stream, _body, mut sender) = opened(1 << 22).await;
        let mut sent = 0;
        sender.reserve_capacity(1 << 22);
        while let Ok(Some(Ok(room))) = timeout(
            Duration::from_millis(50),
            std::future::poll_fn(|cx| sender.poll_capacity(cx)),
        )
        .await
        {
            sender.send_data(vec![7; room].into(), false).unwrap();
            sent += room;
        }
        assert_eq!(sent, 512 << 10);

        // The server has room, and the way to it has none.
        let (client, server) = duplex(1000);
        let options = options(&["a.test"], "/");
        let (stream, asked) = tokio::join!(open(Box::new(client), &options), async {
            let mut connection = (server::Builder::new().initial_window_size(1 << 24))
                .initial_connection_window_size(1 << 24)
                .handshake::<_, Bytes>(server)
                .await
                .unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            let sender = respond.send_response(answer(200), false).unwrap();
            let end = timeout(Duration::from_millis(20), connection.accept()).await;
            assert!(end.is_err());
            (connection, request, sender)
        });
        let mut stream = stream.unwrap();
        let mut taken = 0;
        while let Ok(count) = timeout(Duration::from_millis(50), stream.write(&[7; 1000])).await {
            taken += count.unwrap();
        }
        // What speaks HTTP/2 holds a frame by itself.
        assert!((60_000..90_000).contains(&taken), "{taken}");
        drop(asked);
    })
    .await;
}

/// What is read when the server breaks off after so many bytes, and whether that was the end.
async fn cut(length: usize, step: usize) -> (Vec<u8>, bool) {
    let (client, server) = duplex(1 << 16);
    let (mut reader, mut writer) = tokio::io::split(server);
    tokio::spawn(async move { while reader.read(&mut [0; 1 << 10]).await.unwrap() > 0 {} });
    tokio::spawn(async move {
        // The answer may not come before the question.
        tokio::time::sleep(Duration::from_millis(1)).await;
        for part in SAID[..length].chunks(step) {
            writer.write_all(part).await.unwrap();
            tokio::task::yield_now().await;
        }
        let _ = writer.shutdown().await;
    });
    let mut read = Vec::new();
    let options = options(&["a.test"], "/");
    let Ok(mut stream) = open(Box::new(client), &options).await else {
        return (read, false);
    };
    let end = stream.read_to_end(&mut read).await;
    (read, end.is_ok())
}

#[tokio::test]
async fn an_answer_that_breaks_off_is_no_end() {
    soon(async {
        for step in [1, 5, SAID.len()] {
            assert_eq!(cut(SAID.len(), step).await, (b"back!".to_vec(), true));
        }
        for length in 0..SAID.len() {
            let (read, is_end) = timeout(Duration::from_secs(5), cut(length, 64))
                .await
                .expect("an end");
            assert!(!is_end, "{length}");
            assert!(b"back!".starts_with(&read[..]), "{length}");
        }
    })
    .await;
}

#[tokio::test]
async fn a_stream_that_holds_bytes_back_is_told_to_send_them() {
    soon(async {
        let (client, server) = duplex(1 << 16);
        let client = Box::new(BufWriter::new(client));
        let options = options(&["a.test"], "/");
        let (stream, (mut body, _sender)) = tokio::join!(open(client, &options), async {
            let (request, mut respond) = accept(server).await;
            let sender = respond.send_response(answer(200), false).unwrap();
            (request.into_body(), sender)
        });
        let mut stream = stream.unwrap();
        // Writing nothing waits for nothing.
        assert_eq!(stream.write(b"").await.unwrap(), 0);
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        assert_eq!(body.data().await.unwrap().unwrap(), "hello");
    })
    .await;
}

/// A server must not push, as nobody takes what it does.
#[tokio::test]
async fn the_server_is_told_not_to_push() {
    soon(async {
        let (client, mut server) = duplex(1 << 16);
        let options = options(&["a.test"], "/");
        let opening = tokio::spawn(async move { open(Box::new(client), &options).await });
        let mut start = [0; 24 + 9];
        server.read_exact(&mut start).await.unwrap();
        let length = usize::from(start[24 + 2]);
        let mut settings = vec![0; length];
        server.read_exact(&mut settings).await.unwrap();
        let push = settings.chunks(6).find(|one| one[..2] == [0, 2]);
        assert_eq!(push, Some(&[0, 2, 0, 0, 0, 0][..]));
        opening.abort();
    })
    .await;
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
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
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
#[tokio::test]
async fn the_stream_below_hears_of_the_end() {
    soon(async {
        let (client, server) = duplex(1 << 16);
        let has_ended = Arc::new(Notify::new());
        let client = Box::new(Ending(client, Arc::clone(&has_ended)));
        let options = options(&["a.test"], "/");
        let (stream, _asked) = tokio::join!(open(client, &options), async {
            let (request, mut respond) = accept(server).await;
            let sender = respond.send_response(answer(200), false).unwrap();
            (request, sender)
        });
        drop(stream.unwrap());
        has_ended.notified().await;
    })
    .await;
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

/// The settings of a server, that ours are known, a yes, and a piece.
const BEGUN: &[u8] = SAID.split_at(41).0;

/// Opens one to a server that says something once it was asked, when nothing goes to it any more.
async fn left(
    refusal: Refusal,
    piece: usize,
    is_late: bool,
    said: &[u8],
) -> (io::Result<BoxStream>, DuplexStream) {
    let (client, mut server) = duplex(1 << 21);
    let client = Leaving::new(client, refusal, piece, is_late);
    let has_left = Arc::clone(&client.has_left);
    let options = options(&["a.test"], "/");
    let (stream, ()) = tokio::join!(open(Box::new(client), &options), async {
        sleep(Duration::from_secs(1)).await;
        has_left.store(true, Ordering::Relaxed);
        server.write_all(said).await.unwrap();
    });
    (stream, server)
}

/// The acknowledgement of the settings is the first that cannot go. What came behind them is there all the same.
#[tokio::test(start_paused = true)]
async fn what_a_server_said_before_it_left_is_heard() {
    let second = Duration::from_secs(1);
    // The end, trailers, a reset with and without an error, and nothing more.
    let words: [(&[u8], bool); 5] = [
        (b"\0\0\0\0\x01\0\0\0\x01", true),
        (b"\0\0\x05\x01\x05\0\0\0\x01\0\x01a\x01b", true),
        (b"\0\0\x04\x03\0\0\0\0\x01\0\0\0\0", true),
        (b"\0\0\x04\x03\0\0\0\0\x01\0\0\0\x08", false),
        (b"", false),
    ];
    for (number, (word, is_end)) in words.into_iter().enumerate() {
        for refusal in [Refusal::Write, Refusal::TakesNothing, Refusal::Flush] {
            for (piece, is_late) in [(1, true), (20, true), (1 << 16, true), (20, false)] {
                for (stays, more) in [(false, 0), (true, 0), (false, 5), (true, 5_000)] {
                    let case = format!("{number} {refusal:?} {piece} {is_late} {stays} {more}");
                    let said = [BEGUN, word].concat();
                    let (stream, server) = left(refusal, piece, is_late, &said).await;
                    let _server = stays.then_some(server);
                    let mut stream = stream.expect(&case);
                    // It may be an error here already.
                    let written = stream.write_all(&vec![7; more]).await;

                    let mut read = Vec::new();
                    let end = timeout(second, stream.read_to_end(&mut read)).await;
                    let end = end.expect(&case);
                    assert_eq!(read, b"back", "{case}");
                    assert_eq!(end.is_ok(), is_end, "{case}");
                    if word.is_empty() {
                        // It had no last word, so that what is told is why nothing could be written.
                        let kind = match refusal {
                            Refusal::TakesNothing => io::ErrorKind::WriteZero,
                            _ => io::ErrorKind::ConnectionReset,
                        };
                        assert_eq!(end.unwrap_err().kind(), kind, "{case}");
                    }
                    // Bytes that were taken are lost, and our end is if the server waited for it.
                    for _ in 0..2 {
                        let sent = timeout(second, stream.shutdown()).await.expect(&case);
                        let is_good = is_end && (more == 0 || written.is_err());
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
    let mut said = BEGUN.to_vec();
    for _ in 0..50 {
        said.extend_from_slice(b"\0\x27\x10\0\0\0\0\0\x01");
        said.extend_from_slice(&[7; 10_000]);
    }
    said.extend_from_slice(b"\0\0\0\0\x01\0\0\0\x01");
    for stays in [false, true] {
        let (stream, server) = left(Refusal::Write, 500, false, &said).await;
        let _server = stays.then_some(server);
        let mut read = Vec::new();
        let mut stream = stream.unwrap();
        let end = timeout(Duration::from_secs(1), stream.read_to_end(&mut read)).await;
        end.expect("an end").unwrap();
        assert!(read[4..] == vec![7; 500_000], "{}", read.len());
    }
}

/// The other side only stopped to listen, and says nothing either.
#[tokio::test(start_paused = true)]
async fn nobody_waits_for_a_last_word_that_does_not_come() {
    let second = Duration::from_secs(1);
    for is_late in [false, true] {
        for refusal in [Refusal::Write, Refusal::TakesNothing, Refusal::Flush] {
            let opening = left(refusal, 20, is_late, &BEGUN[..18]);
            let (stream, _server) = timeout(5 * second, opening).await.expect("an end");
            stream.err().expect("an error");

            for is_shutdown in [false, true] {
                let (stream, _server) = left(refusal, 20, is_late, BEGUN).await;
                let mut stream = stream.unwrap();
                let _ = stream.write_all(b"hello").await;
                let end = async {
                    match is_shutdown {
                        true => stream.shutdown().await,
                        false => stream.flush().await,
                    }
                };
                let end = timeout(second, end).await.expect("an end");
                end.unwrap_err();
            }

            // Nor does the connection, if nobody holds the stream any more.
            let (stream, mut server) = left(refusal, 20, is_late, BEGUN).await;
            drop(stream.unwrap());
            let mut rest = Vec::new();
            let gone = timeout(second, server.read_to_end(&mut rest));
            gone.await.expect("an end").unwrap();
        }
    }
}

/// The server has said all and is gone, and nobody asked for our end. Bytes that did not go are lost all the same, and it
/// makes no difference whether the connection first hears that nothing comes or that nothing goes.
#[tokio::test(start_paused = true)]
async fn bytes_that_a_server_did_not_wait_for_are_lost() {
    let second = Duration::from_secs(1);
    for count in [0, 5, 5_000, 60_000] {
        for is_refused in [false, true] {
            let case = format!("{count} {is_refused}");
            let (client, mut server) = duplex(1 << 16);
            let client = Leaving::new(client, Refusal::Write, 1 << 16, false);
            let has_left = Arc::clone(&client.has_left);
            let options = options(&["a.test"], "/");
            let (stream, ()) = tokio::join!(open(Box::new(client), &options), async {
                sleep(second).await;
                server.write_all(SAID).await.unwrap();
            });
            let mut stream = stream.unwrap();
            let mut read = Vec::new();
            stream.read_to_end(&mut read).await.unwrap();
            assert_eq!(read, b"back!", "{case}");
            sleep(second).await;

            has_left.store(is_refused, Ordering::Relaxed);
            drop(server);
            stream.write_all(&vec![7; count]).await.unwrap();
            for _ in 0..2 {
                let sent = timeout(second, stream.shutdown()).await.expect(&case);
                assert_eq!(sent.is_ok(), count == 0, "{case}");
            }
        }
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
    let (client, mut server) = duplex(room);
    let client = Leaving::new(client, Refusal::Write, 1 << 16, false);
    let has_left = Arc::clone(&client.has_left);
    let client: BoxStream = match is_kept {
        true => Box::new(BufWriter::with_capacity(1 << 17, client)),
        false => Box::new(client),
    };
    let options = options(&["a.test"], "/");
    let (stream, ()) = tokio::join!(open(client, &options), async {
        sleep(Duration::from_secs(1)).await;
        server.write_all(&SAID[..28]).await.unwrap();
    });
    sleep(Duration::from_secs(1)).await;
    (stream.unwrap(), server, has_left)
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

/// The server waits for our end, which is the first that cannot go, or stands behind what is stuck.
#[tokio::test(start_paused = true)]
async fn an_end_that_never_went_is_not_said_to_be_sent() {
    let second = Duration::from_secs(1);
    for refusal in [Refusal::Write, Refusal::TakesNothing, Refusal::Flush] {
        for stays in [false, true] {
            let case = format!("{refusal:?} {stays}");
            let (client, mut server) = duplex(1 << 16);
            let client = Leaving::new(client, refusal, 1 << 16, false);
            let has_left = Arc::clone(&client.has_left);
            let options = options(&["a.test"], "/");
            let (stream, ()) = tokio::join!(open(Box::new(client), &options), async {
                sleep(second).await;
                server.write_all(BEGUN).await.unwrap();
            });
            let mut stream = stream.unwrap();
            sleep(second).await;
            has_left.store(true, Ordering::Relaxed);
            let _server = stays.then_some(server);
            for _ in 0..2 {
                let sent = timeout(second, stream.shutdown()).await.expect(&case);
                assert!(sent.is_err(), "{case}");
            }
        }
    }
}

/// Each piece takes longer than the shortest timer, and is known only after somebody asked for it in vain. What has arrived
/// is no less there for that. The clock is a real one, as a paused one stands still between the pieces.
#[tokio::test]
async fn an_answer_that_is_read_slowly_is_heard_whole() {
    soon(async {
        let (client, mut server) = duplex(1 << 16);
        let mut client = Leaving::new(client, Refusal::Write, 20, true);
        client.pause = Duration::from_millis(2);
        let has_left = Arc::clone(&client.has_left);
        let options = options(&["a.test"], "/");
        let mut said = BEGUN.to_vec();
        said.extend_from_slice(b"\0\x0f\xa0\0\0\0\0\0\x01");
        said.extend_from_slice(&[7; 4_000]);
        said.extend_from_slice(b"\0\0\0\0\x01\0\0\0\x01");
        let (stream, ()) = tokio::join!(open(Box::new(client), &options), async {
            // The answer may not come before the question.
            sleep(Duration::from_millis(1)).await;
            has_left.store(true, Ordering::Relaxed);
            server.write_all(&said).await.unwrap();
        });
        drop(server);
        let mut read = Vec::new();
        stream.unwrap().read_to_end(&mut read).await.unwrap();
        assert_eq!(read[..4], *b"back");
        assert!(read[4..] == [7; 4_000], "{}", read.len());
    })
    .await;
}

/// Whoever waits hears of a loss at once, even if the connection does nothing more after it.
#[test]
fn who_waits_is_told_that_bytes_were_dropped() {
    struct Told(AtomicBool);
    impl Wake for Told {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let unsent = Arc::new(Unsent::default());
    let told = Arc::new(Told(AtomicBool::new(false)));
    let mut part = Part::of(b"hello", &unsent);
    part.advance(4);
    unsent.lock().waker = Some(Arc::clone(&told).into());
    drop(part);
    assert!(told.0.load(Ordering::Relaxed));
    let unsent = unsent.lock();
    assert_eq!((unsent.parts, unsent.is_lost), (0, true));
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

/// The server had ended the stream and left. All that was written had arrived, and nobody waits for our end. That holds
/// whether or not this is known yet, and whether or not the answer was read.
#[tokio::test(start_paused = true)]
async fn nothing_is_lost_if_the_server_had_ended_before_it_left() {
    let second = Duration::from_secs(1);
    let ends: [&[u8]; 2] = [
        b"\0\0\0\0\x01\0\0\0\x01",
        b"\0\0\x05\x01\x05\0\0\0\x01\0\x01a\x01b",
    ];
    for (number, end) in ends.into_iter().enumerate() {
        for way in 0..8 {
            let [is_known, is_read, is_shutdown] = [1, 2, 4].map(|bit| way & bit != 0);
            let case = format!("{number} {is_known} {is_read} {is_shutdown}");
            let (mut stream, mut server, _) = unheard(1 << 16).await;
            stream.write_all(b"hello").await.unwrap();
            stream.flush().await.unwrap();
            for word in [b"one", b"two", b"six"] {
                let said = [b"\0\0\x03\0\0\0\0\0\x01", &word[..]].concat();
                server.write_all(&said).await.unwrap();
            }
            server.write_all(end).await.unwrap();
            let mut read = Vec::new();
            if is_read {
                stream.read_to_end(&mut read).await.unwrap();
            }
            drop(server);
            if is_known {
                sleep(second).await;
            }
            for is_shutdown in [is_shutdown, false, true] {
                let sent = timeout(second, finished(&mut stream, is_shutdown)).await;
                sent.expect(&case).expect(&case);
            }
            stream.read_to_end(&mut read).await.expect(&case);
            assert_eq!(read, b"onetwosix", "{case}");
        }
    }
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
