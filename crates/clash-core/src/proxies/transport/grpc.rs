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
    // As in the reference, a negative one is none.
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
    };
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
    let received = receive(answer, Arc::clone(&inbox));
    tokio::spawn(async move {
        let received = async {
            tokio::select! {
                () = received => {}
                _ = reads_no_more => {}
            }
        };
        let mut both = pin!(async {
            tokio::join!(drive(connection, pings, rest, writes_no_more), received);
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
    let host = match host.parse::<Ipv6Addr>() {
        Ok(address) => format!("[{address}]"),
        Err(_) => host.to_owned(),
    };
    let authority = Authority::try_from(host.as_str())
        .map_err(|_| wrong(format_args!("{host} is not the name of a server")))?;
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
}

impl Drop for Heard {
    fn drop(&mut self) {
        change(&self.queue, |queue| {
            queue.is_lost |= queue.is_held;
            queue.is_end_lost |= queue.is_end_held;
            queue.is_over = true;
        });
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
        ready!(Pin::new(&mut self.stream).poll_read(cx, room))?;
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
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.stream).poll_flush(cx))?;
        // `h2` asks for this when it has written all that it held.
        change(&self.queue, |queue| {
            (queue.is_held, queue.is_end_held) = (false, false);
        });
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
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
async fn receive(answer: ResponseFuture, inbox: Arc<Mutex<Inbox>>) {
    let all = async {
        let (head, mut body) = answer.await.map_err(failed)?.into_parts();
        if head.status != StatusCode::OK {
            let status = head.status;
            return Err(wrong(format_args!("the server answered {status}")));
        }
        refused(&head.headers)?;
        let flow = body.flow_control().clone();
        tell(&inbox, |inbox| inbox.flow = Some(flow));
        while let Some(part) = body.data().await {
            let part = part.map_err(failed)?;
            tell(&inbox, |inbox| inbox.held.extend_from_slice(&part));
        }
        match body.trailers().await.map_err(failed)? {
            Some(trailers) => refused(&trailers),
            None => Ok(()),
        }
    };
    let end = all.await.map_err(|why| Told(Arc::new(why)));
    tell(&inbox, |inbox| inbox.end = Some(end));
}

/// What the connection has still to send.
#[derive(Default)]
struct Queue {
    /// How many parts wait for it.
    count: usize,
    /// Whether it took some that may not have gone out yet, and whether it took the end.
    is_held: bool,
    is_end_held: bool,
    /// Whether something was dropped before all of it was sent, and whether the end was.
    is_lost: bool,
    is_end_lost: bool,
    /// Whether there is no connection any more.
    is_over: bool,
    waiting: Option<Waker>,
}

impl Queue {
    fn is_empty(&self) -> bool {
        self.count == 0 && (self.is_over || !(self.is_held || self.is_end_held))
    }
}

/// Changes what is shared with the connection, and wakes who waits until everything is sent.
fn change(queue: &Mutex<Queue>, change: impl FnOnce(&mut Queue)) {
    let mut queue = queue.lock().unwrap_or_else(PoisonError::into_inner);
    change(&mut queue);
    let waiting = if queue.is_empty() {
        queue.waiting.take()
    } else {
        None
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
    }
}

impl Drop for Part {
    fn drop(&mut self) {
        change(&self.queue, |queue| {
            queue.count -= 1;
            if self.is_end {
                queue.is_end_lost |= queue.is_over;
                queue.is_end_held = true;
            } else {
                queue.is_lost |= queue.is_over || self.bytes.has_remaining();
                queue.is_held = true;
            }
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
        if !queue.is_empty() {
            queue.waiting = Some(cx.waker().clone());
            return Poll::Pending;
        }
        if queue.is_lost || queue.is_end_lost {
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
                // Where the server takes no more, there is nothing to end, and nothing is lost by that.
                change(&out.queue, |queue| {
                    (queue.is_end_held, queue.is_end_lost) = (false, false);
                });
            }
        }
        out.poll_gone(cx)
    }
}

#[cfg(test)]
mod tests {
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
        AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufWriter, DuplexStream, ReadBuf,
        duplex,
    };
    use tokio::time::{Instant, sleep, timeout};

    use super::{WINDOW, decoded, open};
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
        tokio::spawn(
            async move { while far.read(&mut [0; 64]).await.is_ok_and(|count| count > 0) {} },
        );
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
}
