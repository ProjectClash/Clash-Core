//! Packets over a connection, in one of three ways: a chunk for each, all to one target; the same with the target in
//! front; or frames, which several servers know as XUDP.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker, ready};

use tokio::io::ReadBuf;

use super::chunks::{LONGEST, Security};
use super::header::{Request, TAG, put_target, take_target};
use super::stream::{Connection, Core};
use crate::packets::Packets;
use crate::proxies::address::Address;
use crate::proxies::wire::{Wire, broken, cut_short};

/// Who is asked for if each packet has its target in front.
pub const ANYONE: Address<'_> = Address::Name("sp.packet-addr.v2fly.arpa", 443);

/// Gets what was written on its way, whoever asks.
#[derive(Default)]
struct Outbox {
    is_sending: bool,
    /// Who waits to send the next packet.
    sender: Option<Waker>,
}

impl Outbox {
    fn poll_flush(&mut self, wire: &mut Wire, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.is_sending {
            ready!(wire.poll_flush(cx))?;
            self.is_sending = false;
            if let Some(sender) = self.sender.take() {
                sender.wake();
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Waits until there is room for a packet.
    fn poll_ready(&mut self, wire: &mut Wire, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let done = self.poll_flush(wire, cx);
        if done.is_pending() {
            self.sender = Some(cx.waker().clone());
        }
        done
    }

    /// Takes a packet that was written. What does not go at once goes before the next one, or while an answer is
    /// waited for.
    fn take(&mut self, wire: &mut Wire, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.is_sending = true;
        Poll::Ready(match self.poll_flush(wire, cx) {
            Poll::Ready(done) => done,
            Poll::Pending => Ok(()),
        })
    }
}

fn plain(to: SocketAddr) -> SocketAddr {
    SocketAddr::new(to.ip().to_canonical(), to.port())
}

fn put(packet: &[u8], room: &mut ReadBuf<'_>) {
    room.put_slice(&packet[..packet.len().min(room.remaining())]);
}

struct Chunked {
    core: Core,
    outbox: Outbox,
    user: [u8; 16],
    /// Not yet with its target.
    request: Request<'static>,
    security: Security,
    /// Whether each packet has its target in front.
    has_targets: bool,
    /// The first target, and the only one if packets have none in front.
    first: Option<SocketAddr>,
}

/// A way out with a chunk for each packet.
pub struct Chunks(Mutex<Chunked>);

impl Chunks {
    /// `request` needs no target: it is that of the first packet, or anyone.
    pub fn new(
        core: Core,
        user: [u8; 16],
        request: Request<'static>,
        security: Security,
        has_targets: bool,
    ) -> Self {
        Self(Mutex::new(Chunked {
            core,
            outbox: Outbox::default(),
            user,
            request,
            security,
            has_targets,
            first: None,
        }))
    }

    fn state(&self) -> MutexGuard<'_, Chunked> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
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

impl Packets for Chunks {
    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        packet: &[u8],
        to: SocketAddr,
    ) -> Poll<io::Result<()>> {
        let state = &mut *self.state();
        ready!(state.outbox.poll_ready(&mut state.core.wire, cx))?;
        let to = plain(to);
        let mut front = Vec::new();
        if state.has_targets {
            put_in_front(to, &mut front);
            // A chunk has room for a little less than the longest packet there is. On the way it would be lost, too.
            if front.len() + packet.len() + TAG + 64 > usize::from(u16::MAX) {
                return Poll::Ready(Ok(()));
            }
        } else if *state.first.get_or_insert(to) != to || packet.is_empty() {
            // The server sends all of them to the first target, so that this one would get to somebody else. And
            // nothing at all is how a connection ends.
            return Poll::Ready(Ok(()));
        }
        if !state.core.has_begun() {
            let to = if state.has_targets {
                ANYONE
            } else {
                Address::Ip(to)
            };
            let request = Request {
                to: Some(to),
                ..state.request
            };
            state.core.begin(&state.user, request)?;
        }
        if state.has_targets || state.security == Security::None {
            state.core.write(&[&front, packet])?;
        } else {
            for part in packet.chunks(LONGEST) {
                state.core.write(&[part])?;
            }
        }
        state.outbox.take(&mut state.core.wire, cx)
    }

    fn poll_receive(
        &self,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        let state = &mut *self.state();
        let _ = state.outbox.poll_flush(&mut state.core.wire, cx)?;
        loop {
            let Some(length) = ready!(state.core.poll_chunk(cx))? else {
                return Poll::Ready(Err(cut_short()));
            };
            let packet = &state.core.wire.held()[..length];
            let taken = if state.has_targets {
                take_from_front(packet)
            } else {
                state.first.map(|first| (first, 0))
            };
            if let Some((_, front)) = taken {
                put(&packet[front..], room);
            }
            state.core.skip(length);
            // The reference cuts long packets in two, and the second part says nobody it is from.
            if let Some((from, _)) = taken {
                return Poll::Ready(Ok(from));
            }
        }
    }
}

/// How long the first part of a frame may be. Names are 255 bytes long at most.
const HEAD: usize = 512;

struct Framed {
    wire: Wire,
    outbox: Outbox,
    /// The first target. It is who sent a packet if the frame does not say so.
    first: Option<SocketAddr>,
}

/// A way out with a frame for each packet.
pub struct Frames(Mutex<Framed>);

impl Frames {
    pub fn new(connection: Connection) -> Self {
        Self(Mutex::new(Framed {
            wire: Wire::new(Box::new(connection)),
            outbox: Outbox::default(),
            first: None,
        }))
    }

    fn state(&self) -> MutexGuard<'_, Framed> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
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

impl Packets for Frames {
    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        packet: &[u8],
        to: SocketAddr,
    ) -> Poll<io::Result<()>> {
        let state = &mut *self.state();
        ready!(state.outbox.poll_ready(&mut state.wire, cx))?;
        let to = plain(to);
        let kind = if state.first.is_none() { NEW } else { KEEP };
        state.first.get_or_insert(to);
        let out = &mut state.wire.out;
        let start = out.len();
        out.extend([0, 0, 0, 0, kind, HAS_BYTES, PACKETS]);
        put_target(&Address::Ip(to), out)?;
        let head = (out.len() - start - 2) as u16;
        out[start..start + 2].copy_from_slice(&head.to_be_bytes());
        let length = u16::try_from(packet.len()).map_err(|_| broken("the packet is too long"))?;
        out.extend(length.to_be_bytes());
        out.extend(packet);
        state.outbox.take(&mut state.wire, cx)
    }

    fn poll_receive(
        &self,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        let state = &mut *self.state();
        let _ = state.outbox.poll_flush(&mut state.wire, cx)?;
        loop {
            ready!(state.poll_need(cx, 6))?;
            let held = state.wire.held();
            let head = usize::from(u16::from_be_bytes([held[0], held[1]]));
            if !(4..=HEAD).contains(&head) {
                return Poll::Ready(Err(broken(format!("bad frame: {head} bytes"))));
            }
            ready!(state.poll_need(cx, 2 + head))?;
            let from = state.sender(head)?;
            let held = state.wire.held();
            if held[5] & HAS_BYTES == 0 {
                state.wire.skip(2 + head);
                continue;
            }
            let start = 2 + head + 2;
            ready!(state.poll_need(cx, start))?;
            let held = state.wire.held();
            let length = usize::from(u16::from_be_bytes([held[start - 2], held[start - 1]]));
            ready!(state.poll_need(cx, start + length))?;
            let Some(from) = from else {
                state.wire.skip(start + length);
                continue;
            };
            put(&state.wire.held()[start..start + length], room);
            state.wire.skip(start + length);
            return Poll::Ready(Ok(from));
        }
    }
}
