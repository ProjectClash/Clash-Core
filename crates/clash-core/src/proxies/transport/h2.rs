//! HTTP/2: one request, whose body is what goes to the server, and the body of the answer is what comes back.
//!
//! What differs from the reference, on purpose: it takes an answer with any status for a yes. Here only one below 300 is.
//! A host with letters beyond ASCII is refused, which the reference writes as punycode, and so is one that no URL can have,
//! such as an address of IPv6 without brackets: the library for HTTP/2 takes no other.
//!
//! A server that breaks off without an error (`NO_ERROR`) has said everything, as RFC 9113 has it in 8.1. The library does
//! not tell whether the end came before, so that an answer that was cut in this way passes for a whole one. The reference
//! sees it.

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
    let unsent = Arc::new(Unsent::default());
    let (sender, connection) = Builder::new()
        .enable_push(false)
        .initial_window_size(WINDOW)
        .initial_connection_window_size(WINDOW)
        .max_send_buffer_size(WAITING)
        .handshake::<_, Bytes>(Below {
            stream,
            unsent: Arc::clone(&unsent),
        })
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
        unsent,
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

/// What was not sent yet.
#[derive(Default)]
struct Waiting {
    /// How many parts the connection holds.
    parts: usize,
    /// Whether it may have copied some that the stream below did not take yet.
    is_copied: bool,
    waker: Option<Waker>,
}

#[derive(Default)]
struct Unsent(Mutex<Waiting>);

impl Unsent {
    fn lock(&self) -> MutexGuard<'_, Waiting> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The stream below, which tells when everything went out.
struct Below {
    stream: BoxStream,
    unsent: Arc<Unsent>,
}

impl AsyncRead for Below {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, room)
    }
}

impl AsyncWrite for Below {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    /// The connection asks for this once it holds no copies any more.
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.stream).poll_flush(cx))?;
        let mut unsent = self.unsent.lock();
        unsent.is_copied = false;
        let waker = (unsent.parts == 0).then(|| unsent.waker.take()).flatten();
        drop(unsent);
        if let Some(waker) = waker {
            waker.wake();
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Bytes that tell when they are gone.
struct Part {
    bytes: Box<[u8]>,
    unsent: Arc<Unsent>,
}

impl Part {
    fn of(bytes: &[u8], unsent: &Arc<Unsent>) -> Bytes {
        unsent.lock().parts += 1;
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
        // It was sent, or copied to be. What comes next is that the stream below is told to send everything.
        let mut unsent = self.unsent.lock();
        unsent.parts -= 1;
        unsent.is_copied = true;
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
            let is_sent = unsent.parts == 0 && !unsent.is_copied;
            if !is_sent {
                unsent.waker = Some(cx.waker().clone());
            }
            is_sent
        };
        // A connection that breaks keeps what waits in it, or drops it. Neither is sent.
        match self.to.poll_reset(cx) {
            Poll::Ready(Err(why)) => Poll::Ready(Err(failed(why))),
            // It wants to hear no more, and had no trouble with what it heard.
            Poll::Ready(Ok(Reason::NO_ERROR)) => Poll::Ready(Ok(())),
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
            if let Err(why) = self.to.send_data(end, true) {
                // The server may have heard enough, which is no error.
                return match self.poll_sent(cx) {
                    Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
                    _ => Poll::Ready(Err(failed(why))),
                };
            }
        }
        self.poll_sent(cx)
    }
}

#[cfg(test)]
mod tests;
