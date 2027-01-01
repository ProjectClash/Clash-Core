//! HTTP/2: one request, whose body is what goes to the server, and the body of the answer is what comes back.
//!
//! What differs from the reference, on purpose: it takes an answer with any status for a yes. Here only one below 300 is.
//! A host with letters beyond ASCII is refused, which the reference writes as punycode.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use ::h2::client::Builder;
use ::h2::{Reason, RecvStream, SendStream};
use ::http::uri::{Authority, PathAndQuery, Scheme};
use ::http::{Request, Uri, Version};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;
use tokio::time::timeout;

use super::http::{escaped, is_host, only_ascii, pick};
use crate::config::proxy_options::H2;
use crate::proxies::wire::broken;
use crate::stream::BoxStream;

/// How much is sent at once.
const MOST: usize = 16 << 10;

/// How much the server may send before it is read. A quiet connection holds none of it.
const WINDOW: u32 = 512 << 10;

/// How much may wait to be sent.
const WAITING: usize = 64 << 10;

/// How long a connection may take to say goodbye, once nobody holds the stream.
const PATIENCE: Duration = Duration::from_secs(5);

/// Wraps a stream.
///
/// # Errors
/// Returns what the server said instead of yes.
pub async fn open(stream: BoxStream, options: &H2) -> io::Result<BoxStream> {
    let host = pick(&options.host).ok_or_else(|| broken("hosts is empty"))?;
    let request = request(host, &options.path)?;
    let (sender, connection) = Builder::new()
        .enable_push(false)
        .initial_window_size(WINDOW)
        .initial_connection_window_size(WINDOW)
        .max_send_buffer_size(WAITING)
        .handshake::<_, Bytes>(stream)
        .await
        .map_err(failed)?;
    let (held, gone) = oneshot::channel::<()>();
    tokio::spawn(async move {
        tokio::pin!(connection);
        tokio::select! {
            // Whoever holds the stream hears of it there.
            _ = &mut connection => return,
            _ = gone => {}
        }
        let _ = timeout(PATIENCE, connection).await;
    });
    let mut sender = sender.ready().await.map_err(failed)?;
    let (answer, body) = sender.send_request(request, false).map_err(failed)?;
    let mut stream = Tube {
        to: body,
        from: None,
        part: Bytes::new(),
        unsent: Arc::default(),
        is_closed: false,
        _held: held,
    };
    let answer = answer.await.map_err(failed)?;
    let status = answer.status();
    if status.as_u16() >= 300 {
        return Err(broken(format!("unexpected status: {status}")));
    }
    stream.from = Some(answer.into_body());
    Ok(Box::new(stream))
}

/// What the server is asked. Names the same errors as the reference.
fn request(host: &str, path: &str) -> io::Result<Request<()>> {
    only_ascii(host)?;
    if host.is_empty() {
        return Err(broken("http: no Host in request URL"));
    }
    let authority = is_host(host).then(|| Authority::try_from(host).ok());
    let Some(authority) = authority.flatten() else {
        return Err(broken("http2: invalid Host header"));
    };
    let path = escaped(path);
    let whole = (path == "*" || path.starts_with('/')).then(|| PathAndQuery::try_from(&*path).ok());
    let Some(whole) = whole.flatten() else {
        return Err(broken(format!("http2: invalid request :path {path:?}")));
    };
    let uri = Uri::builder()
        .scheme(Scheme::HTTPS)
        .authority(authority)
        .path_and_query(whole);
    Request::put(uri.build().map_err(broken)?)
        .version(Version::HTTP_2)
        .header("accept-encoding", "identity")
        .header("user-agent", "Go-http-client/2.0")
        .body(())
        .map_err(broken)
}

/// Says why a connection or a stream ended.
fn failed(why: ::h2::Error) -> io::Error {
    if why.is_io() {
        let shown = why.to_string();
        return why.into_io().unwrap_or_else(|| broken(shown));
    }
    broken(why)
}

/// How many parts were not sent yet, and who waits for that.
#[derive(Default)]
struct Unsent(Mutex<(usize, Option<Waker>)>);

impl Unsent {
    fn lock(&self) -> MutexGuard<'_, (usize, Option<Waker>)> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Bytes that tell when they are gone.
struct Part {
    bytes: Box<[u8]>,
    unsent: Arc<Unsent>,
}

impl Part {
    fn of(bytes: &[u8], unsent: &Arc<Unsent>) -> Bytes {
        unsent.lock().0 += 1;
        Bytes::from_owner(Self {
            bytes: bytes.into(),
            unsent: Arc::clone(unsent),
        })
    }
}

impl AsRef<[u8]> for Part {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for Part {
    fn drop(&mut self) {
        let mut unsent = self.unsent.lock();
        unsent.0 -= 1;
        let waker = (unsent.0 == 0).then(|| unsent.1.take()).flatten();
        drop(unsent);
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

struct Tube {
    to: SendStream<Bytes>,
    /// There once the server answered.
    from: Option<RecvStream>,
    /// What was received and not read.
    part: Bytes,
    /// What waits in the connection, which drops it if nobody holds the stream any more.
    unsent: Arc<Unsent>,
    /// Whether the server was told that nothing follows.
    is_closed: bool,
    /// Goes with the stream, so that the connection knows.
    _held: oneshot::Sender<()>,
}

impl Tube {
    /// Waits until everything was sent.
    fn poll_sent(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let is_sent = {
            let mut unsent = self.unsent.lock();
            if unsent.0 > 0 {
                unsent.1 = Some(cx.waker().clone());
            }
            unsent.0 == 0
        };
        // A connection that breaks keeps what waits in it, or drops it. Neither is sent.
        match self.to.poll_reset(cx) {
            Poll::Ready(Err(why)) => Poll::Ready(Err(failed(why))),
            Poll::Ready(Ok(Reason::NO_ERROR)) if is_sent => Poll::Ready(Ok(())),
            Poll::Ready(Ok(_)) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Poll::Pending if is_sent => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncRead for Tube {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let tube = &mut *self;
        let Some(from) = &mut tube.from else {
            return Poll::Ready(Ok(()));
        };
        if room.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while tube.part.is_empty() {
            match ready!(from.poll_data(cx)) {
                Some(Ok(part)) => tube.part = part,
                // It has said everything and wants to hear no more.
                Some(Err(why)) if why.reason() == Some(Reason::NO_ERROR) && why.is_reset() => {
                    return Poll::Ready(Ok(()));
                }
                Some(Err(why)) => return Poll::Ready(Err(failed(why))),
                None => return Poll::Ready(Ok(())),
            }
        }
        let count = tube.part.len().min(room.remaining());
        room.put_slice(&tube.part.split_to(count));
        if tube.part.is_empty() {
            tube.part = Bytes::new();
        }
        // Fails only if nothing more comes anyway.
        let _ = from.flow_control().release_capacity(count);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Tube {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.is_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.to.reserve_capacity(buf.len().min(MOST));
        while self.to.capacity() == 0 {
            match ready!(self.to.poll_capacity(cx)) {
                Some(Ok(_)) => {}
                Some(Err(why)) => return Poll::Ready(Err(failed(why))),
                None => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            }
        }
        let count = self.to.capacity().min(buf.len()).min(MOST);
        let part = Part::of(&buf[..count], &self.unsent);
        self.to.send_data(part, false).map_err(failed)?;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_sent(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.is_closed {
            self.is_closed = true;
            let end = Part::of(&[], &self.unsent);
            self.to.send_data(end, true).map_err(failed)?;
        }
        self.poll_sent(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::io;
    use std::time::Duration;

    use ::h2::server::{self, SendResponse};
    use ::h2::{Reason, RecvStream};
    use ::http::{Request, Response};
    use bytes::Bytes;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
    use tokio::time::timeout;

    use super::open;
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
            for status in [302, 404, 503] {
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
        })
        .await;
    }

    /// What the HTTP/2 of Go writes as a server: its settings, a yes, and two pieces.
    const SAID: &[u8] = b"\0\0\0\x04\0\0\0\0\0\0\0\0\x04\x01\0\0\0\0\0\0\x01\x01\x04\0\0\0\x01\x88\0\0\x04\0\0\0\0\0\x01back\0\0\x01\0\x01\0\0\0\x01!";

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
}
