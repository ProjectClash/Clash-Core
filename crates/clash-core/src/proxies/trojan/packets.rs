//! Packets over a connection: the target, the length and the packet, one after the other.

use std::io;
use std::net::SocketAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker, ready};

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
    /// Who waits for that.
    sender: Option<Waker>,
}

/// A way out for packets that is a connection to the server.
pub struct Packed(Mutex<State>);

impl State {
    /// Gets what was written on its way.
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.is_sending {
            ready!(self.wire.poll_flush(cx))?;
            self.is_sending = false;
            if let Some(sender) = self.sender.take() {
                sender.wake();
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Waits until so many bytes are held.
    fn poll_need(&mut self, cx: &mut Context<'_>, count: usize) -> Poll<io::Result<()>> {
        let is_there = ready!(self.wire.poll_fill(cx, count))?;
        Poll::Ready(if is_there { Ok(()) } else { Err(cut_short()) })
    }
}

impl Packed {
    pub fn new(stream: BoxStream, password: &str) -> Self {
        Self(Mutex::new(State {
            wire: Wire::new(stream),
            password: Some(password.into()),
            is_sending: false,
            sender: None,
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
        if state.poll_flush(cx)?.is_pending() {
            state.sender = Some(cx.waker().clone());
            return Poll::Pending;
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
        let _ = state.poll_flush(cx)?;
        ready!(state.poll_need(cx, 1))?;
        // The kind, the address and the port.
        let head = match state.wire.held()[0] {
            1 => 1 + 4 + 2,
            4 => 1 + 16 + 2,
            // Packets come from addresses. The reference gives up here, too.
            3 => return Poll::Ready(Err(broken("parse addr error"))),
            _ => return Poll::Ready(Err(broken("read addr error"))),
        };
        let whole = head + 2 + END.len();
        ready!(state.poll_need(cx, whole))?;
        let held = state.wire.held();
        let Ok(Address::Ip(from)) = Address::read(&mut &held[..head]) else {
            return Poll::Ready(Err(broken("parse addr error")));
        };
        let length = usize::from(u16::from_be_bytes([held[head], held[head + 1]]));
        if length > LONGEST {
            return Poll::Ready(Err(broken("packet invalid")));
        }
        ready!(state.poll_need(cx, whole + length))?;
        let packet = &state.wire.held()[whole..whole + length];
        room.put_slice(&packet[..length.min(room.remaining())]);
        state.wire.skip(whole + length);
        Poll::Ready(Ok(from))
    }
}
