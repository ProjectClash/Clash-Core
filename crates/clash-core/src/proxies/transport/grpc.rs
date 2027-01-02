//! gRPC, which the reference also calls gun.
//!
//! A connection of HTTP/2 carries one request. What is written goes out as messages in its body, and what is read comes as
//! messages in that of the answer. Each has one field of bytes in the words of Protobuf: `message Hunk { bytes data = 1; }`.
//!
//! What differs from the reference on purpose:
//!
//! - It sends the name of a service whatever is in it. Here one with a space, `#` or the like is refused, as `http` takes no
//!   such path. It can be written with `%20` and the like.
//! - It takes up to 4 MiB that nobody has read yet, and this takes 1 MiB, as a phone has little memory.
//! - It takes any status and any field of a message, compressed or not, and hands out what is in it. Here the server has to
//!   answer 200 with messages as above, as all else is no answer to this.
//! - It takes any number of frames with nothing in them. Here one at the start and one behind each that has something in it
//!   are free, and the hundred and first of the others ends the connection, however slowly they come. `h2` counts them so and
//!   has no option for it.
//! - It sends the name of a server with letters beyond ASCII in Punycode. Here it is refused, as it is by `tls`, and can be
//!   written as `xn--` and so on.
//! - It sends pings without a pause if `ping-interval` is negative. Here that is none, as with 0.
//! - It passes over fields of HTTP/1.1 in an answer, such as `connection` or `transfer-encoding`. HTTP/2 forbids them, and
//!   `h2` refuses such an answer.
//! - It reads a length of up to ten bytes, even if it is a small one that was made longer. Here it ends after five, which are
//!   enough for any that is taken.
//! - It never looks at how the server says that it ended. Here an error in the trailers is one for whoever reads, and so is an
//!   end within the first bytes of a message.
//! - It sends an address of IPv6 without a port as the profile has it. Here it goes in brackets, as HTTP/2 wants it.
//! - It can share connections. This cannot yet, and refuses the options for it.

use std::future::poll_fn;
use std::io;
use std::net::Ipv6Addr;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use h2::client::{Connection, ResponseFuture};
use h2::{FlowControl, Ping, PingPong, SendStream};
use http::header::{CONTENT_TYPE, HeaderMap, HeaderValue, USER_AGENT};
use http::uri::{Authority, PathAndQuery, Scheme, Uri};
use http::{Method, Request, StatusCode, Version};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;
use tokio::time::{Instant, sleep, sleep_until, timeout, timeout_at};

use super::h2::{Broken, poll_heard, unless_gone};
use crate::Error;
use crate::config::proxy_options::Grpc;
use crate::proxies::wire::{broken, cut_short};
use crate::stream::BoxStream;

/// How much a server may send before someone reads it. The reference takes four times as much, which is more than a phone
/// has to give.
const WINDOW: u32 = 1 << 20;
/// What short frames may cost in the books of `h2` before they are taken out: 256 bytes each, less what is in them. With
/// more it ends the connection. They are taken out after every read, which brings a few thousand of them at most, so that
/// this is never used up. A window full of them would take 80 MiB.
const SHORT: usize = 4 << 20;
/// How much is read before the server is told that it may send as much again.
const SHARE: usize = 64 << 10;
/// How much is taken to be sent before the server has it.
const BEHIND: usize = 64 << 10;
/// How much goes into one message at most. What a server takes ends at 4 MiB, mostly.
const LARGEST: usize = 64 << 10;
/// The field of a message that holds bytes: it has the number 1, and is of the kind that says how long it is.
const DATA: u8 = 1 << 3 | 2;
/// What a message has in front of its bytes, at most.
const HEAD: usize = 9;
/// How long a server may take to answer a ping.
const PATIENCE: Duration = Duration::from_secs(15);
/// How long the rest may take to go out when nobody needs the stream any more.
const LEAVING: Duration = Duration::from_secs(5);

fn wrong(why: impl std::fmt::Display) -> io::Error {
    broken(format!("gRPC: {why}"))
}

fn failed(why: h2::Error) -> io::Error {
    if why.is_io() {
        why.into_io().unwrap_or_else(|| io::ErrorKind::Other.into())
    } else {
        io::Error::other(Error(format!("gRPC: {why}")))
    }
}

/// Wraps a stream. `host` is the server as the profile has it, with its port, or the name that TLS asked for. It is sent as
/// it is.
///
/// This does not wait for the server, as some say nothing before they have something to send. What it says instead of yes
/// comes when the stream is read.
///
/// # Errors
/// Returns what of the options is not done, or cannot be sent.
pub async fn open(stream: BoxStream, host: &str, options: &Grpc) -> io::Result<BoxStream> {
    for (name, value) in [
        ("max-connections", options.max_connections),
        ("min-streams", options.min_streams),
        ("max-streams", options.max_streams),
    ] {
        if value != 0 {
            return Err(wrong(format_args!("{name} is not supported yet")));
        }
    }
    // A negative one is none.
    let every = u64::try_from(options.ping_interval).unwrap_or(0);
    let request = request(host, options)?;

    let heard = Arc::new(Mutex::new(Instant::now()));
    let queue = Arc::<Mutex<Queue>>::default();
    let turn = Arc::<Turn>::default();
    let stream = Heard {
        stream,
        last: Arc::clone(&heard),
        queue: Arc::clone(&queue),
        turn: Arc::clone(&turn),
        frames: Frames::default(),
        has_ended: false,
        broken: None,
    };
    let (ends, unheard) = (Arc::clone(&queue), Arc::clone(&queue));
    let (mut sender, mut connection) = h2::client::Builder::new()
        .enable_push(false)
        .initial_window_size(WINDOW)
        .initial_connection_window_size(WINDOW)
        .data_frame_budget(SHORT)
        .max_send_buffer_size(BEHIND)
        .handshake(stream)
        .await
        .map_err(failed)?;
    let (answer, sending) = sender.send_request(request, false).map_err(failed)?;
    let pings = connection.ping_pong().filter(|_| every > 0);
    let pings = pings.map(|pings| (pings, Duration::from_secs(every), heard));
    let out = Arc::new(Mutex::new(Out {
        sending,
        bytes: Bytes::new(),
        queue,
    }));
    let rest = Arc::clone(&out);
    let inbox = Arc::<Mutex<Inbox>>::default();
    let (writes, writes_no_more) = oneshot::channel();
    let (reads, reads_no_more) = oneshot::channel();
    let received = receive(answer, Arc::clone(&inbox), ends);
    tokio::spawn(async move {
        let received = async {
            tokio::select! {
                () = received => {}
                // Nobody will ask what the server wanted, and nothing waits for it.
                _ = reads_no_more => change(&unheard, |queue| queue.is_end_wanted = Some(true)),
            }
        };
        let mut both = pin!(async {
            // What the server said last is known before it is known that it left.
            tokio::join!(biased; received, drive(connection, pings, rest, writes_no_more));
        });
        poll_fn(|cx| {
            loop {
                let done = both.as_mut().poll(cx);
                // It stopped only to let the other one take out what came.
                if done.is_ready() || !turn.is_given.swap(false, Ordering::Relaxed) {
                    return done;
                }
            }
        })
        .await;
    });
    Ok(Box::new(Gun {
        out,
        is_shut: false,
        inbox,
        part: Bytes::new(),
        owed: 0,
        place: Place::Head(0),
        message: 0,
        _held: [writes, reads],
    }))
}

fn request(host: &str, options: &Grpc) -> io::Result<Request<()>> {
    let (address, zone) = host.split_at(host.find('%').unwrap_or(host.len()));
    let host = match address.parse::<Ipv6Addr>() {
        Ok(address) => format!("[{address}{zone}]"),
        Err(_) => host.to_owned(),
    };
    // `http` takes a user in front of it, which HTTP/2 forbids.
    let authority = Authority::try_from(host.as_str()).ok();
    let authority = authority
        .filter(|_| !host.contains('@'))
        .ok_or_else(|| wrong(format_args!("{host} is not the name of a server")))?;
    let path = match options.grpc_service_name.as_str() {
        "" => "/GunService/Tun".to_owned(),
        path if path.starts_with('/') => path.to_owned(),
        service => format!("/{service}/Tun"),
    };
    // What follows a `#` would be left out.
    let sent = PathAndQuery::try_from(path.as_str()).ok();
    let sent = sent
        .filter(|sent| sent.as_str() == path)
        .ok_or_else(|| wrong("grpc-service-name cannot be sent"))?;
    let program = match options.grpc_user_agent.as_str() {
        "" => "grpc-go/1.36.0",
        program => program,
    };
    let program = HeaderValue::from_bytes(program.as_bytes())
        .map_err(|_| wrong("grpc-user-agent cannot be sent"))?;
    let uri = Uri::builder()
        .scheme(Scheme::HTTPS)
        .authority(authority)
        .path_and_query(sent);
    Request::builder()
        .method(Method::POST)
        .uri(uri.build().map_err(wrong)?)
        .version(Version::HTTP_2)
        .header(CONTENT_TYPE, "application/grpc")
        .header(USER_AGENT, program)
        .body(())
        .map_err(wrong)
}

/// Who reads from the connection, and who takes out what was read: after each read it is the turn of the other one.
#[derive(Default)]
struct Turn {
    /// Whether something was read since the last time.
    has_read: AtomicBool,
    is_given: AtomicBool,
}

/// A stream that notes when something came last, and when everything went out.
struct Heard {
    stream: BoxStream,
    last: Arc<Mutex<Instant>>,
    queue: Arc<Mutex<Queue>>,
    turn: Arc<Turn>,
    frames: Frames,
    /// Whether the server closed its side.
    has_ended: bool,
    /// There once something could not be written.
    broken: Option<Broken>,
}

impl Drop for Heard {
    fn drop(&mut self) {
        change(&self.queue, |queue| queue.settle(false, false));
    }
}

/// Follows the frames that are written, to see our end among them. `h2` does not tell whether it wrote an end or threw it
/// away.
struct Frames {
    head: [u8; 9],
    /// How much of the head is known.
    known: usize,
    /// How much comes before the next head.
    left: usize,
    has_end: bool,
}

impl Default for Frames {
    fn default() -> Self {
        Self {
            head: [0; 9],
            known: 0,
            // What every connection starts with.
            left: b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".len(),
            has_end: false,
        }
    }
}

impl Frames {
    /// Whether not even what every connection starts with went out, before which nobody reads.
    fn is_at_start(&self) -> bool {
        self.left > 0 && self.head == [0; 9]
    }

    fn follow(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let passed = self.left.min(bytes.len());
            self.left -= passed;
            bytes = &bytes[passed..];
            let count = (self.head.len() - self.known).min(bytes.len());
            self.head[self.known..][..count].copy_from_slice(&bytes[..count]);
            self.known += count;
            bytes = &bytes[count..];
            if self.known == self.head.len() {
                let [high, middle, low, kind, flags, ..] = self.head;
                self.left = u32::from_be_bytes([0, high, middle, low]) as usize;
                self.known = 0;
                // There is only one stream. The flag means something else on frames that are no data.
                self.has_end |= kind == 0 && flags & 1 != 0;
            }
        }
    }
}

impl AsyncRead for Heard {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // `h2` reads as long as there is something, and would hold all of it.
        if self.turn.has_read.swap(false, Ordering::Relaxed) {
            self.turn.is_given.store(true, Ordering::Relaxed);
            return Poll::Pending;
        }
        let heard = &mut *self;
        ready!(match &mut heard.broken {
            None => poll_heard(&mut heard.stream, cx, room, &mut heard.has_ended),
            Some(broken) => broken.poll_read(&mut heard.stream, cx, room),
        })?;
        self.turn.has_read.store(true, Ordering::Relaxed);
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Heard {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.broken.is_none() {
            let written = Pin::new(&mut self.stream).poll_write(cx, bytes);
            let why = match ready!(unless_gone(written, self.has_ended)) {
                Ok(0) if !bytes.is_empty() => io::ErrorKind::WriteZero.into(),
                Ok(count) => {
                    self.frames.follow(&bytes[..count]);
                    return Poll::Ready(Ok(count));
                }
                Err(why) => why,
            };
            if self.frames.is_at_start() {
                return Poll::Ready(Err(why));
            }
            self.broken = Some(Broken::new(why, cx));
        }
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.broken.is_none() {
            let flushed = Pin::new(&mut self.stream).poll_flush(cx);
            if let Err(why) = ready!(unless_gone(flushed, self.has_ended)) {
                self.broken = Some(Broken::new(why, cx));
            }
        }
        // `h2` asks for this when it has written all that it held.
        let is_sent = self.broken.is_none();
        let has_end = is_sent && self.frames.has_end;
        change(&self.queue, |queue| queue.settle(is_sent, has_end));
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

/// Works on a connection until it is over, the server is gone, or nobody needs it any more.
async fn drive(
    connection: Connection<Heard, Part>,
    pings: Option<(PingPong, Duration, Arc<Mutex<Instant>>)>,
    out: Arc<Mutex<Out>>,
    dropped: oneshot::Receiver<()>,
) {
    let lost = async {
        let Some((mut pings, every, heard)) = pings else {
            return std::future::pending().await;
        };
        loop {
            let last = *heard.lock().unwrap_or_else(PoisonError::into_inner);
            let left = every.saturating_sub(last.elapsed());
            if !left.is_zero() {
                sleep(left).await;
            } else if !matches!(
                timeout(PATIENCE, pings.ping(Ping::opaque())).await,
                Ok(Ok(_))
            ) {
                return;
            }
        }
    };
    let left = async {
        let _ = dropped.await;
        let end = Instant::now() + LEAVING;
        // Whether it went or not, nobody is there to be told.
        let _ = timeout_at(end, poll_fn(|cx| held(&out).poll_flush(cx))).await;
        drop(out);
        sleep_until(end).await;
    };
    // Whoever still reads or writes gets an error when the connection is dropped here.
    tokio::select! {
        _ = connection => {}
        () = lost => {}
        () = left => {}
    }
}

/// An error that is told more than once.
#[derive(Clone, Debug)]
struct Told(Arc<io::Error>);

impl std::fmt::Display for Told {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(out)
    }
}

impl std::error::Error for Told {}

/// What came and was not read yet. It is taken out of the frames at once, as many short ones take far more memory than
/// what is in them.
#[derive(Default)]
struct Inbox {
    held: BytesMut,
    /// It is there once the server has said yes.
    flow: Option<FlowControl>,
    /// How it ended.
    end: Option<Result<(), Told>>,
    waiting: Option<Waker>,
}

/// Changes what is shared with the stream, and wakes who waits for it.
fn tell(inbox: &Mutex<Inbox>, change: impl FnOnce(&mut Inbox)) {
    let mut inbox = inbox.lock().unwrap_or_else(PoisonError::into_inner);
    change(&mut inbox);
    let waiting = inbox.waiting.take();
    drop(inbox);
    if let Some(waiting) = waiting {
        waiting.wake();
    }
}

/// Takes what the server sends until the end. There is never more than the window, as only what is read makes room in it.
async fn receive(answer: ResponseFuture, inbox: Arc<Mutex<Inbox>>, queue: Arc<Mutex<Queue>>) {
    // Whatever the server says against us is its last word. Only what goes wrong without one leaves our end wanted.
    let mut is_end_wanted = false;
    let mut failed = |why: h2::Error| {
        is_end_wanted = !why.is_remote();
        failed(why)
    };
    let all = async {
        let (head, mut body) = answer.await.map_err(&mut failed)?.into_parts();
        if head.status != StatusCode::OK {
            let status = head.status;
            return Err(wrong(format_args!("the server answered {status}")));
        }
        refused(&head.headers)?;
        let flow = body.flow_control().clone();
        tell(&inbox, |inbox| inbox.flow = Some(flow));
        while let Some(part) = body.data().await {
            let part = part.map_err(&mut failed)?;
            tell(&inbox, |inbox| inbox.held.extend_from_slice(&part));
        }
        match body.trailers().await.map_err(&mut failed)? {
            Some(trailers) => refused(&trailers),
            None => Ok(()),
        }
    };
    let end = all.await.map_err(|why| Told(Arc::new(why)));
    change(&queue, |queue| queue.is_end_wanted = Some(is_end_wanted));
    tell(&inbox, |inbox| inbox.end = Some(end));
}

/// What the connection has still to send, and what became of the rest.
///
/// Bytes are lost if they did not go out, whatever the server wanted. The end is lost only if the server still waited for it:
/// not if it ended or reset the stream, or answered that it does not serve it.
#[derive(Default)]
struct Queue {
    /// How many parts wait for it.
    count: usize,
    /// Whether it has some, and whether it had the end, since everything last went out.
    is_held: bool,
    is_end_held: bool,
    /// Whether something was dropped before all of it was sent, and whether the end was.
    is_lost: bool,
    is_end_lost: bool,
    /// Whether the server still waited for our end when the stream was over for it. Until then nobody knows.
    is_end_wanted: Option<bool>,
    waiting: Option<Waker>,
}

impl Queue {
    /// Notes whether what the connection had went out, and whether the end is among all that did.
    fn settle(&mut self, is_sent: bool, has_end: bool) {
        self.is_lost |= self.is_held && !is_sent;
        self.is_end_lost |= self.is_end_held && !has_end;
        (self.is_held, self.is_end_held) = (false, false);
    }

    /// Waits until it is known whether anything was lost, and gives that.
    fn poll_lost(&self) -> Poll<bool> {
        if self.count > 0 || self.is_held || self.is_end_held {
            return Poll::Pending;
        }
        match self.is_end_wanted {
            _ if self.is_lost => Poll::Ready(true),
            _ if !self.is_end_lost => Poll::Ready(false),
            // The stream is over, so that this gets known.
            None => Poll::Pending,
            Some(is_end_wanted) => Poll::Ready(is_end_wanted),
        }
    }
}

/// Changes what is shared with the connection, and wakes who waits until everything is sent.
fn change(queue: &Mutex<Queue>, change: impl FnOnce(&mut Queue)) {
    let mut queue = queue.lock().unwrap_or_else(PoisonError::into_inner);
    change(&mut queue);
    let waiting = match queue.poll_lost() {
        Poll::Ready(_) => queue.waiting.take(),
        Poll::Pending => None,
    };
    drop(queue);
    if let Some(waiting) = waiting {
        waiting.wake();
    }
}

/// A part of a message that waits, or the end if there is nothing in it.
struct Part {
    bytes: Bytes,
    is_end: bool,
    queue: Arc<Mutex<Queue>>,
}

impl Part {
    fn new(bytes: Bytes, queue: &Arc<Mutex<Queue>>) -> Self {
        queue.lock().unwrap_or_else(PoisonError::into_inner).count += 1;
        Self {
            is_end: bytes.is_empty(),
            bytes,
            queue: Arc::clone(queue),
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

    fn advance(&mut self, count: usize) {
        self.bytes.advance(count);
        if count > 0 && self.bytes.is_empty() {
            change(&self.queue, |queue| queue.is_held = true);
        }
    }
}

impl Drop for Part {
    fn drop(&mut self) {
        change(&self.queue, |queue| {
            queue.count -= 1;
            queue.is_lost |= !self.bytes.is_empty();
            queue.is_end_held |= self.is_end;
        });
    }
}

/// Where in the messages of a server the next byte is.
#[derive(Clone, Copy)]
enum Place {
    /// In the five bytes in front of a message: whether it is compressed, and how long it is.
    Head(u32),
    /// At the number of a field.
    Field,
    /// In the length of a field, seven bits a byte, the lowest first. So many bits of it are known, and these.
    Length(u32, u64),
    /// In what we want. So much of it is left.
    Data(usize),
}

struct Gun {
    /// The one that works on the connection has it as well, to send the rest when this is dropped.
    out: Arc<Mutex<Out>>,
    is_shut: bool,
    inbox: Arc<Mutex<Inbox>>,
    /// What was taken from there and not read.
    part: Bytes,
    /// How much was read since the server was told so.
    owed: usize,
    place: Place,
    /// How much of the message is left.
    message: usize,
    /// Tells those that work on the connection when it is dropped.
    _held: [oneshot::Sender<()>; 2],
}

/// The way to the server, and what has to go there.
struct Out {
    sending: SendStream<Part>,
    bytes: Bytes,
    queue: Arc<Mutex<Queue>>,
}

/// The text of a field, where `%20` and the like stand for bytes.
fn decoded(field: &[u8]) -> String {
    let digit = |at: usize| char::from(*field.get(at)?).to_digit(16);
    let mut bytes = Vec::with_capacity(field.len());
    let mut at = 0;
    while let Some(&byte) = field.get(at) {
        let code = digit(at + 1).zip(digit(at + 2)).filter(|_| byte == b'%');
        let code = code.and_then(|(high, low)| u8::try_from(high << 4 | low).ok());
        bytes.push(code.unwrap_or(byte));
        at += if code.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Says what a server has against us, if that is in these fields.
fn refused(fields: &HeaderMap) -> io::Result<()> {
    let get = |name| {
        let value = fields.get(name).map(HeaderValue::as_bytes);
        decoded(value.unwrap_or_default())
    };
    match (&*get("grpc-status"), get("grpc-message")) {
        ("" | "0", _) => Ok(()),
        (status, why) => Err(wrong(format_args!(
            "the server ended with status {status}: {why}"
        ))),
    }
}

fn held(out: &Mutex<Out>) -> MutexGuard<'_, Out> {
    out.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Out {
    /// Sends everything, and waits until the connection has done so.
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_send(cx))?;
        self.poll_gone(cx)
    }

    /// Sends what is there to be sent, as far as the server has room for it.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.bytes.is_empty() {
            let room = self.sending.capacity();
            if room == 0 {
                self.sending.reserve_capacity(self.bytes.len());
                match ready!(self.sending.poll_capacity(cx)) {
                    Some(room) => room.map_err(failed)?,
                    None => return Poll::Ready(Err(self.why_not(cx))),
                };
                continue;
            }
            let now = self.bytes.split_to(room.min(self.bytes.len()));
            let now = Part::new(now, &self.queue);
            if self.sending.send_data(now, false).is_err() {
                return Poll::Ready(Err(self.why_not(cx)));
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Waits until the connection has sent everything.
    fn poll_gone(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        let Poll::Ready(is_lost) = queue.poll_lost() else {
            queue.waiting = Some(cx.waker().clone());
            return Poll::Pending;
        };
        if is_lost {
            let why = Error("gRPC: the stream ended before everything was sent".to_owned());
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, why)));
        }
        Poll::Ready(Ok(()))
    }

    /// Why the server takes nothing any more. What was there for it is dropped.
    fn why_not(&mut self, cx: &mut Context<'_>) -> io::Error {
        if !self.bytes.is_empty() {
            self.bytes = Bytes::new();
            change(&self.queue, |queue| queue.is_lost = true);
        }
        let why = match self.sending.poll_reset(cx) {
            Poll::Ready(Ok(reason)) => format!("gRPC: the server takes no more: {reason}"),
            Poll::Ready(Err(why)) => format!("gRPC: {why}"),
            Poll::Pending => "gRPC: the stream is closed".to_owned(),
        };
        io::Error::new(io::ErrorKind::BrokenPipe, Error(why))
    }
}

impl Gun {
    /// Tells the server that it may send as much as was read.
    fn make_room(&mut self, inbox: &Inbox) {
        if let Some(flow) = &inbox.flow {
            // It only fails for a stream that is gone. That is told elsewhere.
            let _ = flow
                .clone()
                .release_capacity(std::mem::take(&mut self.owed));
        }
    }

    /// Waits for more of the body. Gives whether there is any.
    fn poll_part(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        let inbox = Arc::clone(&self.inbox);
        let mut inbox = inbox.lock().unwrap_or_else(PoisonError::into_inner);
        self.make_room(&inbox);
        if !inbox.held.is_empty() {
            self.part = std::mem::take(&mut inbox.held).freeze();
            return Poll::Ready(Ok(true));
        }
        match &inbox.end {
            None => {
                inbox.waiting = Some(cx.waker().clone());
                Poll::Pending
            }
            Some(Err(why)) => Poll::Ready(Err(io::Error::new(why.0.kind(), why.clone()))),
            Some(Ok(())) if matches!(self.place, Place::Head(0)) => Poll::Ready(Ok(false)),
            Some(Ok(())) => Poll::Ready(Err(cut_short())),
        }
    }

    /// Takes a byte that is not data.
    fn step(&mut self, byte: u8) -> io::Result<()> {
        let invalid = || Err(wrong("invalid length"));
        if !matches!(self.place, Place::Head(_)) {
            self.message -= 1;
        }
        self.place = match self.place {
            Place::Head(0) if byte != 0 => return Err(wrong("a message is compressed")),
            Place::Head(0) => {
                self.message = 0;
                Place::Head(1)
            }
            Place::Head(count) => {
                self.message = self.message << 8 | usize::from(byte);
                match count {
                    4 => self.next_field(),
                    _ => Place::Head(count + 1),
                }
            }
            Place::Field if byte != DATA => return Err(wrong("a message has no data")),
            Place::Field => Place::Length(0, 0),
            Place::Length(bits, length) => {
                let length = length | u64::from(byte & 0x7f) << bits;
                if byte & 0x80 != 0 {
                    // A message is not longer than 32 bits can say.
                    if bits >= 28 {
                        return invalid();
                    }
                    Place::Length(bits + 7, length)
                } else {
                    match usize::try_from(length) {
                        Ok(0) => self.next_field(),
                        Ok(length) if length <= self.message => Place::Data(length),
                        _ => return invalid(),
                    }
                }
            }
            Place::Data(_) => unreachable!("data is read, not looked at"),
        };
        match self.place {
            Place::Length(..) if self.message == 0 => invalid(),
            _ => Ok(()),
        }
    }

    /// Where it goes on behind a field or the head of a message.
    fn next_field(&self) -> Place {
        match self.message {
            0 => Place::Head(0),
            _ => Place::Field,
        }
    }
}

impl AsyncRead for Gun {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let before = room.remaining();
        while room.remaining() > 0 {
            if this.part.is_empty() {
                // What is there already is not held back for more.
                if room.remaining() < before || !ready!(this.poll_part(cx))? {
                    break;
                }
                continue;
            }
            let Place::Data(left) = this.place else {
                let before_it = (this.place, this.message);
                if let Err(why) = this.step(this.part[0]) {
                    // It is told once what came before is read, and then every time.
                    (this.place, this.message) = before_it;
                    if room.remaining() < before {
                        break;
                    }
                    return Poll::Ready(Err(why));
                }
                this.part.advance(1);
                this.owed += 1;
                continue;
            };
            let count = left.min(this.part.len()).min(room.remaining());
            room.put_slice(&this.part.split_to(count));
            this.owed += count;
            this.message -= count;
            this.place = match left - count {
                0 => this.next_field(),
                left => Place::Data(left),
            };
        }
        if this.owed >= SHARE {
            let inbox = Arc::clone(&this.inbox);
            this.make_room(&inbox.lock().unwrap_or_else(PoisonError::into_inner));
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Gun {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.is_shut {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let mut held = held(&self.out);
        ready!(held.poll_send(cx))?;
        let bytes = &bytes[..bytes.len().min(LARGEST)];
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut out = Vec::with_capacity(HEAD + bytes.len());
        // How long it is gets known below.
        out.extend([0, 0, 0, 0, 0, DATA]);
        let mut length = bytes.len();
        while length > 0x7f {
            out.push(length as u8 | 0x80);
            length >>= 7;
        }
        out.push(length as u8);
        out.extend_from_slice(bytes);
        let whole = (out.len() - 5) as u32;
        out[1..5].copy_from_slice(&whole.to_be_bytes());
        held.bytes = out.into();
        // It is taken, whether all of it goes out now or not.
        if let Poll::Ready(sent) = held.poll_send(cx) {
            sent?;
        }
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        held(&self.out).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let out = Arc::clone(&self.out);
        let mut out = held(&out);
        ready!(out.poll_send(cx))?;
        if !self.is_shut {
            self.is_shut = true;
            let end = Part::new(Bytes::new(), &out.queue);
            if out.sending.send_data(end, true).is_err() {
                // The stream is closed, and the connection never had the end.
                change(&out.queue, |queue| {
                    (queue.is_end_held, queue.is_end_lost) = (false, true);
                });
            }
        }
        out.poll_gone(cx)
    }
}

#[cfg(test)]
mod tests;
