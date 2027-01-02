//! HTTP/2: one request, whose body is what goes to the server, and the body of the answer is what comes back.
//!
//! What differs from the reference, on purpose: it takes an answer with any status for a yes. Here only one below 300 is.
//! A host with letters beyond ASCII is refused, which the reference writes as punycode, and so is one that no URL can have,
//! such as an address of IPv6 without brackets: the library for HTTP/2 takes no other.
//!
//! A server that breaks off without an error (`NO_ERROR`) has said everything, as RFC 9113 has it in 8.1. The library does
//! not tell whether the end came before, so that an answer that was cut in this way passes for a whole one. The reference
//! sees it.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use ::h2::client::Builder;
use ::h2::{Reason, RecvStream, SendStream};
use ::http::uri::{Authority, PathAndQuery, Scheme};
use ::http::{Request, Uri, Version};
use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;
use tokio::task::coop;
use tokio::time::{Sleep, sleep, timeout};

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
        .handshake::<_, Part>(Below {
            stream,
            unsent: Arc::clone(&unsent),
            has_ended: false,
            broken: None,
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
        rest: VecDeque::new(),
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

/// A stream that failed when something was written to it, or sent on its way.
///
/// `h2` looks at nothing that has arrived once a write failed. So it hears of that only where it reads, and not before all
/// that is there was read. What it writes until then goes nowhere, and whoever counts must not take it for sent.
pub(super) struct Broken {
    why: io::Error,
    /// Gives the runtime a turn to learn what has arrived.
    turn: Option<Pin<Box<Sleep>>>,
}

impl Broken {
    pub(super) fn new(why: io::Error, cx: &Context<'_>) -> Self {
        // The connection may have read already, and waits for what may never come.
        cx.waker().wake_by_ref();
        Self { why, turn: None }
    }

    /// Why it failed. That is told once, and only the kind of it after that.
    pub(super) fn why(&mut self) -> io::Error {
        let kind = self.why.kind();
        std::mem::replace(&mut self.why, kind.into())
    }

    /// Reads what is there, and then tells why it failed.
    pub(super) fn poll_read(
        &mut self,
        stream: &mut BoxStream,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = room.filled().len();
        loop {
            // Looked at first, so that what the runtime learned in this turn is seen below.
            let turn = self.turn.as_mut();
            let is_over = turn.is_some_and(|turn| turn.as_mut().poll(cx).is_ready());
            match Pin::new(&mut *stream).poll_read(cx, room) {
                Poll::Ready(Ok(())) if room.filled().len() > before => {
                    self.turn = None;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(_) => return Poll::Ready(Err(self.why())),
                // A socket says so as well when the runtime has not asked the system since something arrived, or when the
                // task has done enough for now. The runtime asks each time before a timer goes off, so that the shortest
                // there is will do. It is no wait for a server that may yet say something.
                Poll::Pending if self.turn.is_none() => {
                    self.turn = Some(Box::pin(sleep(Duration::from_millis(1))));
                }
                Poll::Pending if is_over && coop::has_budget_remaining() => {
                    return Poll::Ready(Err(self.why()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// Reads from a stream, and notes when the other side has closed its own.
pub(super) fn poll_heard(
    stream: &mut BoxStream,
    cx: &mut Context<'_>,
    room: &mut ReadBuf<'_>,
    has_ended: &mut bool,
) -> Poll<io::Result<()>> {
    let before = room.remaining();
    let read = ready!(Pin::new(stream).poll_read(cx, room));
    *has_ended |= read.is_ok() && before > 0 && room.remaining() == before;
    Poll::Ready(read)
}

/// What became of something written below. Once the other side has closed its own, `h2` only sends what it still holds. If there
/// is no room for that either, the other side is gone, and nobody would ever hear of it, as nothing more is read.
pub(super) fn unless_gone<T>(written: Poll<io::Result<T>>, has_ended: bool) -> Poll<io::Result<T>> {
    match written {
        Poll::Pending if has_ended => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        written => written,
    }
}

/// What was not sent yet, and what never will be.
#[derive(Default)]
struct Waiting {
    /// How many parts with bytes the connection holds, and whether it holds our end.
    parts: usize,
    is_end_held: bool,
    /// Whether it may have copied bytes that the stream below did not take yet, or our end.
    is_copied: bool,
    is_end_copied: bool,
    /// Whether it dropped bytes.
    is_lost: bool,
    /// Whether it is over, so that nothing more goes out.
    is_over: bool,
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
    /// Whether the server closed its side.
    has_ended: bool,
    /// There once something could not be written.
    broken: Option<Broken>,
}

impl Drop for Below {
    fn drop(&mut self) {
        let mut unsent = self.unsent.lock();
        unsent.is_over = true;
        let waker = unsent.waker.take();
        drop(unsent);
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl AsyncRead for Below {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let below = &mut *self;
        match &mut below.broken {
            None => poll_heard(&mut below.stream, cx, room, &mut below.has_ended),
            Some(broken) => broken.poll_read(&mut below.stream, cx, room),
        }
    }
}

impl AsyncWrite for Below {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.broken.is_none() {
            let written = Pin::new(&mut self.stream).poll_write(cx, buf);
            match ready!(unless_gone(written, self.has_ended)) {
                Ok(0) if !buf.is_empty() => {
                    self.broken = Some(Broken::new(io::ErrorKind::WriteZero.into(), cx));
                }
                Ok(count) => return Poll::Ready(Ok(count)),
                Err(why) => self.broken = Some(Broken::new(why, cx)),
            }
        }
        Poll::Ready(Ok(buf.len()))
    }

    /// The connection asks for this once it holds no copies any more.
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.broken.is_none() {
            let flushed = Pin::new(&mut self.stream).poll_flush(cx);
            if let Err(why) = ready!(unless_gone(flushed, self.has_ended)) {
                self.broken = Some(Broken::new(why, cx));
            }
        }
        if self.broken.is_some() {
            return Poll::Ready(Ok(()));
        }
        let mut unsent = self.unsent.lock();
        (unsent.is_copied, unsent.is_end_copied) = (false, false);
        let waker = (unsent.parts == 0).then(|| unsent.waker.take()).flatten();
        drop(unsent);
        if let Some(waker) = waker {
            waker.wake();
        }
        Poll::Ready(Ok(()))
    }

    /// Nothing is read after this.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(broken) = &mut self.broken {
            return Poll::Ready(Err(broken.why()));
        }
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Bytes that tell when they are gone, or the end if there are none.
struct Part {
    bytes: Bytes,
    is_end: bool,
    unsent: Arc<Unsent>,
}

impl Part {
    fn of(bytes: &[u8], unsent: &Arc<Unsent>) -> Self {
        let is_end = bytes.is_empty();
        let mut waiting = unsent.lock();
        waiting.parts += usize::from(!is_end);
        waiting.is_end_held |= is_end;
        drop(waiting);
        Self {
            bytes: Bytes::copy_from_slice(bytes),
            is_end,
            unsent: Arc::clone(unsent),
        }
    }
}

impl Buf for Part {
    fn remaining(&self) -> usize {
        self.bytes.remaining()
    }

    fn chunk(&self) -> &[u8] {
        self.bytes.chunk()
    }

    /// If nothing is left, it was sent, or copied to be. What comes next is that the stream below is told to send everything.
    /// The connection may keep the empty part for longer, even until it is over.
    fn advance(&mut self, count: usize) {
        self.bytes.advance(count);
        if count > 0 && self.bytes.is_empty() {
            let mut unsent = self.unsent.lock();
            unsent.parts -= 1;
            unsent.is_copied = true;
        }
    }
}

impl Drop for Part {
    fn drop(&mut self) {
        let mut unsent = self.unsent.lock();
        if self.is_end {
            (unsent.is_end_held, unsent.is_end_copied) = (false, true);
        } else if !self.bytes.is_empty() {
            unsent.parts -= 1;
            unsent.is_lost = true;
            // Nothing may go out for long after this.
            let waker = unsent.waker.take();
            drop(unsent);
            if let Some(waker) = waker {
                waker.wake();
            }
        }
    }
}

struct Tube {
    to: SendStream<Part>,
    /// There once the server answered.
    from: Option<RecvStream>,
    /// What was received and not read, and what comes behind it if it had to be taken out early.
    part: Bytes,
    rest: VecDeque<Bytes>,
    /// What waits in the connection, which drops it if nobody holds the stream any more.
    unsent: Arc<Unsent>,
    /// Whether the server was told that nothing follows.
    is_closed: bool,
    /// Goes with the stream, so that the connection knows.
    _held: oneshot::Sender<()>,
}

impl Tube {
    /// Whether the server has ended the stream, once nothing more can come. What lies in front of the end is taken out for that,
    /// which is never more than the window.
    fn has_server_ended(&mut self, cx: &mut Context<'_>) -> bool {
        let Some(from) = &mut self.from else {
            return false;
        };
        loop {
            match from.poll_data(cx) {
                Poll::Ready(Some(Ok(part))) => self.rest.push_back(part),
                end => return matches!(end, Poll::Ready(None)),
            }
        }
    }

    /// Waits until everything was sent, or it is known that it never will be. Bytes that did not go out are lost, whatever the
    /// server wanted. Our end is no loss if the server had ended the stream before, as it did not wait for it.
    fn poll_sent(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let (are_bytes_sent, is_sent, is_lost) = {
            let mut unsent = self.unsent.lock();
            let are_bytes_sent = unsent.parts == 0 && !unsent.is_copied;
            let is_sent = are_bytes_sent && !unsent.is_end_held && !unsent.is_end_copied;
            let is_lost = unsent.is_lost || unsent.is_over && !are_bytes_sent;
            if !is_sent {
                unsent.waker = Some(cx.waker().clone());
            }
            (are_bytes_sent, is_sent || unsent.is_over, is_lost)
        };
        // A connection that breaks keeps what waits in it, or drops it. Neither is sent.
        match self.to.poll_reset(cx) {
            Poll::Ready(Err(why)) if !self.has_server_ended(cx) => Poll::Ready(Err(failed(why))),
            Poll::Ready(Ok(why)) if why != Reason::NO_ERROR => {
                Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
            }
            _ if is_lost => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            // It wants to hear no more, not even our end, and had no trouble with what it heard. What is on its way goes on.
            Poll::Ready(_) if are_bytes_sent => Poll::Ready(Ok(())),
            Poll::Ready(_) => Poll::Pending,
            // A stream that is still open breaks with its connection, which is told above.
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
            if let Some(part) = tube.rest.pop_front() {
                tube.part = part;
                continue;
            }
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
                return match ready!(self.poll_sent(cx)) {
                    Ok(()) => Poll::Ready(Ok(())),
                    Err(_) => Poll::Ready(Err(failed(why))),
                };
            }
        }
        self.poll_sent(cx)
    }
}

#[cfg(test)]
mod tests;
