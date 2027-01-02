//! Packets over a connection: the target, the length and the packet, one after the other.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Wake, Waker, ready};

use tokio::io::ReadBuf;

use super::{Command, END, greet};
use crate::packets::Packets;
use crate::proxies::address::Address;
use crate::proxies::wire::{Wire, broken, cut_short};
use crate::stream::BoxStream;

/// A server takes no more in one piece. What is longer goes in several, as with the reference.
const LONGEST: usize = 8192;

struct State {
    wire: Wire,
    /// The password, as long as the server does not know who we are. It is told with the first packet, as it has to
    /// hear of a target then.
    password: Option<Box<str>>,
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
pub struct Packed(Mutex<State>);

impl State {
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
        let done = ready!(self.wire.poll_flush(&mut Context::from_waker(&waker)));
        self.is_sending = done.is_err();
        self.senders.drain(..).for_each(Waker::wake);
        Poll::Ready(done)
    }

    /// Waits until so many bytes are held.
    fn poll_need(&mut self, cx: &mut Context<'_>, count: usize) -> Poll<io::Result<()>> {
        let is_there = ready!(self.wire.poll_fill(cx, count))?;
        Poll::Ready(if is_there { Ok(()) } else { Err(cut_short()) })
    }

    fn poll_packet(
        &mut self,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        ready!(self.poll_need(cx, 1))?;
        // The kind, the address and the port.
        let head = match self.wire.held()[0] {
            1 => 1 + 4 + 2,
            4 => 1 + 16 + 2,
            // Packets come from addresses. The reference gives up here, too.
            3 => return Poll::Ready(Err(broken("parse addr error"))),
            _ => return Poll::Ready(Err(broken("read addr error"))),
        };
        let whole = head + 2 + END.len();
        ready!(self.poll_need(cx, whole))?;
        let held = self.wire.held();
        let Ok(Address::Ip(from)) = Address::read(&mut &held[..head]) else {
            return Poll::Ready(Err(broken("parse addr error")));
        };
        let length = usize::from(u16::from_be_bytes([held[head], held[head + 1]]));
        if length > LONGEST {
            return Poll::Ready(Err(broken("packet invalid")));
        }
        ready!(self.poll_need(cx, whole + length))?;
        let packet = &self.wire.held()[whole..whole + length];
        room.put_slice(&packet[..length.min(room.remaining())]);
        self.wire.skip(whole + length);
        Poll::Ready(Ok(from))
    }
}

impl Packed {
    pub fn new(stream: BoxStream, password: &str) -> Self {
        Self(Mutex::new(State {
            wire: Wire::new(stream),
            password: Some(password.into()),
            is_sending: false,
            senders: Vec::new(),
            receiver: None,
            is_over: false,
        }))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Packets for Packed {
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
        let to = Address::Ip(SocketAddr::new(to.ip().to_canonical(), to.port()));
        let out = &mut state.wire.out;
        if let Some(password) = state.password.take() {
            greet(&password, Command::Packets, to, out).map_err(broken)?;
        }
        let mut rest = packet;
        loop {
            let (part, more) = rest.split_at(rest.len().min(LONGEST));
            to.write_any(out).map_err(broken)?;
            out.extend((part.len() as u16).to_be_bytes());
            out.extend(END);
            out.extend(part);
            rest = more;
            if rest.is_empty() {
                break;
            }
        }
        state.is_sending = true;
        // It is taken. What does not go at once goes before the next one, or while we wait for an answer.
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
        let read = state.poll_packet(cx, room);
        state.is_over = matches!(read, Poll::Ready(Err(_)));
        if read.is_ready() {
            state.receiver = None;
        }
        read
    }
}
