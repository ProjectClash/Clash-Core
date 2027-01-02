//! Packets over a connection, in one of three ways: a chunk for each, all to one target; the same with the target in
//! front; or frames, which several servers know as XUDP.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Wake, Waker, ready};

use tokio::io::ReadBuf;

use super::chunks::{LONGEST, Security};
use super::header::{Request, put_target, take_target};
use super::stream::{Connection, Core};
use crate::packets::Packets;
use crate::proxies::address::Address;
use crate::proxies::user::Client;
use crate::proxies::wire::{Wire, broken, cut_short};

/// Who is asked for if each packet has its target in front.
pub const ANYONE: Address<'_> = Address::Name("sp.packet-addr.v2fly.arpa", 443);

/// What puts packets on a connection and takes them off it again.
trait Packing: Send {
    fn wire(&mut self) -> &mut Wire;

    /// Writes a packet, unless it is one that is dropped. Gives whether it did.
    fn write(&mut self, packet: &[u8], to: SocketAddr) -> io::Result<bool>;

    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>>;
}

struct State<T> {
    packing: T,
    /// Whether something may be on its way to the stream still.
    is_sending: bool,
    /// Who waits for that to send the next one.
    senders: Vec<Waker>,
    /// Who waits for an answer. It gets out what a sender left.
    receiver: Option<Waker>,
    /// Whether the server said something that nothing can follow.
    is_over: bool,
}

/// Adds someone to those who wait, unless it is there.
fn note(waker: &Waker, all: &mut Vec<Waker>) {
    if !all.iter().any(|other| other.will_wake(waker)) {
        all.push(waker.clone());
    }
}

/// Wakes everyone who waits.
struct All(Vec<Waker>);

impl Wake for All {
    fn wake(self: Arc<Self>) {
        self.0.iter().for_each(Waker::wake_by_ref);
    }
}

/// A way out for packets that is a connection to the server.
pub struct Packed<T>(Mutex<State<T>>);

impl<T: Packing> State<T> {
    /// Gets what was written on its way, for whoever waits. Once that fails it always does.
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.is_sending {
            return Poll::Ready(Ok(()));
        }
        // A stream knows only of the last one who asked, and that one may be gone by the time it goes on.
        let mut all = self.senders.clone();
        if let Some(receiver) = &self.receiver {
            note(receiver, &mut all);
        }
        let waker = match &all[..] {
            [] => cx.waker().clone(),
            [one] => one.clone(),
            _ => Waker::from(Arc::new(All(all))),
        };
        let done = ready!(
            self.packing
                .wire()
                .poll_flush(&mut Context::from_waker(&waker))
        );
        self.is_sending = done.is_err();
        self.senders.drain(..).for_each(Waker::wake);
        Poll::Ready(done)
    }
}

impl<T> Packed<T> {
    fn over(packing: T) -> Self {
        Self(Mutex::new(State {
            packing,
            is_sending: false,
            senders: Vec::new(),
            receiver: None,
            is_over: false,
        }))
    }

    fn state(&self) -> MutexGuard<'_, State<T>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<T: Packing> Packets for Packed<T> {
    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        packet: &[u8],
        to: SocketAddr,
    ) -> Poll<io::Result<()>> {
        let state = &mut *self.state();
        if state.is_sending {
            note(cx.waker(), &mut state.senders);
            ready!(state.poll_flush(cx))?;
        }
        if !state.packing.write(packet, plain(to))? {
            return Poll::Ready(Ok(()));
        }
        state.is_sending = true;
        // It is taken. What does not go at once goes before the next one, or while an answer is waited for.
        Poll::Ready(match state.poll_flush(cx) {
            Poll::Ready(done) => done,
            Poll::Pending => Ok(()),
        })
    }

    fn poll_receive(
        &self,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        let state = &mut *self.state();
        if state.is_over {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        state.receiver = Some(cx.waker().clone());
        // What came can be read even if nothing can be sent any more. Whoever sends hears of that.
        let _ = state.poll_flush(cx);
        let read = state.packing.poll_read(cx, room);
        state.is_over = matches!(read, Poll::Ready(Err(_)));
        if read.is_ready() {
            state.receiver = None;
        }
        read
    }
}

fn plain(to: SocketAddr) -> SocketAddr {
    SocketAddr::new(to.ip().to_canonical(), to.port())
}

fn put(packet: &[u8], room: &mut ReadBuf<'_>) {
    room.put_slice(&packet[..packet.len().min(room.remaining())]);
}

/// A chunk for each packet.
pub struct Chunked {
    core: Core,
    user: [u8; 16],
    /// Not yet with its target.
    request: Request<'static>,
    security: Security,
    /// Whether each packet has its target in front.
    has_targets: bool,
    /// The first target, and the only one if packets have none in front.
    first: Option<SocketAddr>,
}

impl Packed<Chunked> {
    /// `request` needs no target: it is that of the first packet, or anyone.
    pub fn chunks(
        core: Core,
        user: [u8; 16],
        request: Request<'static>,
        security: Security,
        has_targets: bool,
    ) -> Self {
        Self::over(Chunked {
            core,
            user,
            request,
            security,
            has_targets,
            first: None,
        })
    }
}

/// Writes a target in front of a packet: the kind, the address and the port.
fn put_in_front(to: SocketAddr, out: &mut Vec<u8>) {
    match to.ip() {
        IpAddr::V4(ip) => {
            out.push(1);
            out.extend(ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(2);
            out.extend(ip.octets());
        }
    }
    out.extend(to.port().to_be_bytes());
}

/// Takes off who sent a packet, if that is there. Gives how long it is, too.
fn take_from_front(bytes: &[u8]) -> Option<(SocketAddr, usize)> {
    let (kind, rest) = bytes.split_first()?;
    let (ip, rest): (IpAddr, _) = match kind {
        1 => {
            let (ip, rest) = rest.split_first_chunk::<4>()?;
            ((*ip).into(), rest)
        }
        2 => {
            let (ip, rest) = rest.split_first_chunk::<16>()?;
            ((*ip).into(), rest)
        }
        _ => return None,
    };
    let (port, rest) = rest.split_first_chunk()?;
    let from = SocketAddr::new(ip, u16::from_be_bytes(*port));
    Some((plain(from), bytes.len() - rest.len()))
}

impl Packing for Chunked {
    fn wire(&mut self) -> &mut Wire {
        &mut self.core.wire
    }

    fn write(&mut self, packet: &[u8], to: SocketAddr) -> io::Result<bool> {
        let mut front = Vec::new();
        if self.has_targets {
            put_in_front(to, &mut front);
            // The longest packets there are have no room beside padding. On the way they would be lost, too.
            if front.len() + packet.len() > self.core.room() {
                return Ok(false);
            }
        } else if packet.is_empty() || *self.first.get_or_insert(to) != to {
            // Nothing at all is how a connection ends. And the server sends everything to the first target, so that what
            // is for another one would get to somebody else.
            return Ok(false);
        }
        if !self.core.has_begun() {
            let to = if self.has_targets {
                ANYONE
            } else {
                Address::Ip(to)
            };
            let request = Request {
                to: Some(to),
                ..self.request
            };
            self.core.begin(&self.user, request)?;
        }
        if self.has_targets || self.security == Security::None {
            self.core.write(&[&front, packet])?;
        } else {
            for part in packet.chunks(LONGEST) {
                self.core.write(&[part])?;
            }
        }
        Ok(true)
    }

    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        loop {
            let Some(length) = ready!(self.core.poll_chunk(cx))? else {
                return Poll::Ready(Err(cut_short()));
            };
            let packet = &self.core.wire.held()[..length];
            let taken = if self.has_targets {
                take_from_front(packet)
            } else {
                self.first.map(|first| (first, 0))
            };
            if let Some((_, front)) = taken {
                put(&packet[front..], room);
            }
            self.core.skip(length);
            // The reference cuts long packets in two, and the second part says nobody it is from.
            if let Some((from, _)) = taken {
                return Poll::Ready(Ok(from));
            }
        }
    }
}

/// How long the first part of a frame may be. Names are 255 bytes long at most.
const HEAD: usize = 512;

/// A frame for each packet.
pub struct Framed {
    wire: Wire,
    /// The first target. It is who sent a packet if the frame does not say so.
    first: Option<SocketAddr>,
    /// By what the server knows the client again.
    client: Option<Client>,
}

impl Packed<Framed> {
    pub fn frames(connection: Connection, client: Option<Client>) -> Self {
        Self::over(Framed {
            wire: Wire::new(Box::new(connection)),
            first: None,
            client,
        })
    }
}

/// How a frame goes on with its session, and what it has.
const NEW: u8 = 1;
const KEEP: u8 = 2;
const END: u8 = 3;
const ALIVE: u8 = 4;
const HAS_BYTES: u8 = 1;
const HAS_ERROR: u8 = 2;
const PACKETS: u8 = 2;

impl Framed {
    fn poll_need(&mut self, cx: &mut Context<'_>, count: usize) -> Poll<io::Result<()>> {
        let is_there = ready!(self.wire.poll_fill(cx, count))?;
        Poll::Ready(if is_there { Ok(()) } else { Err(cut_short()) })
    }

    /// Reads the first part of a frame: who sent the packet, if that is known.
    fn sender(&mut self, head: usize) -> io::Result<Option<SocketAddr>> {
        let held = self.wire.held();
        let from = match held[4] {
            NEW => return Err(broken("unexpected frame new")),
            KEEP if head == 4 => self.first,
            // The kind of network stands in front of the address.
            KEEP => take_target(held.get(7..2 + head).unwrap_or_default())?,
            END => return Err(io::ErrorKind::UnexpectedEof.into()),
            ALIVE => None,
            other => return Err(broken(format!("unexpected frame: {other}"))),
        };
        if held[5] & HAS_ERROR != 0 {
            return Err(broken("remote closed"));
        }
        Ok(from)
    }
}

impl Packing for Framed {
    fn wire(&mut self) -> &mut Wire {
        &mut self.wire
    }

    fn write(&mut self, packet: &[u8], to: SocketAddr) -> io::Result<bool> {
        let length = u16::try_from(packet.len()).map_err(|_| broken("the packet is too long"))?;
        let kind = if self.first.is_none() { NEW } else { KEEP };
        self.first.get_or_insert(to);
        let out = &mut self.wire.out;
        let start = out.len();
        out.extend([0, 0, 0, 0, kind, HAS_BYTES, PACKETS]);
        put_target(&Address::Ip(to), out)?;
        if kind == NEW {
            out.extend(self.client.into_iter().flatten());
        }
        let head = (out.len() - start - 2) as u16;
        out[start..start + 2].copy_from_slice(&head.to_be_bytes());
        out.extend(length.to_be_bytes());
        out.extend(packet);
        Ok(true)
    }

    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        loop {
            ready!(self.poll_need(cx, 6))?;
            let held = self.wire.held();
            let head = usize::from(u16::from_be_bytes([held[0], held[1]]));
            if !(4..=HEAD).contains(&head) {
                return Poll::Ready(Err(broken(format!("bad frame: {head} bytes"))));
            }
            ready!(self.poll_need(cx, 2 + head))?;
            let from = self.sender(head)?;
            let held = self.wire.held();
            if held[5] & HAS_BYTES == 0 {
                self.wire.skip(2 + head);
                continue;
            }
            let start = 2 + head + 2;
            ready!(self.poll_need(cx, start))?;
            let held = self.wire.held();
            let length = usize::from(u16::from_be_bytes([held[start - 2], held[start - 1]]));
            ready!(self.poll_need(cx, start + length))?;
            let Some(from) = from else {
                self.wire.skip(start + length);
                continue;
            };
            put(&self.wire.held()[start..start + length], room);
            self.wire.skip(start + length);
            return Poll::Ready(Ok(from));
        }
    }
}
