//! What lies between a protocol and the bytes of its server. Memory is held for as long as there is something in it: most
//! connections of a phone are quiet most of the time.

use std::io;
use std::net::SocketAddr;
use std::ops::Range;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::Error;
use crate::packets::BoxPackets;
use crate::stream::BoxStream;

/// How much is read at once, if more is not asked for.
const ROOM: usize = 16 << 10;

/// Says in the name of this core why something is not taken.
pub fn broken(why: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, Error(why.to_string()))
}

/// Says that there has to be more.
pub fn cut_short() -> io::Error {
    let why = Error("unexpected EOF".to_owned());
    io::Error::new(io::ErrorKind::UnexpectedEof, why)
}

/// A connection to a server, with what was read and not used, and what has to be sent.
pub struct Wire {
    stream: BoxStream,
    /// What has to be sent. Protocols write behind what is there.
    pub out: Vec<u8>,
    sent: usize,
    room: Vec<u8>,
    start: usize,
    end: usize,
}

impl Wire {
    pub fn new(stream: BoxStream) -> Self {
        Self {
            stream,
            out: Vec::new(),
            sent: 0,
            room: Vec::new(),
            start: 0,
            end: 0,
        }
    }

    /// Sends what is there to be sent.
    pub fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.out.len() {
            let part = &self.out[self.sent..];
            let count = ready!(Pin::new(&mut self.stream).poll_write(cx, part))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += count;
        }
        self.out.clear();
        self.sent = 0;
        Poll::Ready(Ok(()))
    }

    /// Sends everything. Whoever asks for this has no more for now, so that the memory is given back.
    pub fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_send(cx))?;
        self.out = Vec::new();
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    /// Sends everything, and that there will be no more.
    pub fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_send(cx))?;
        self.out = Vec::new();
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }

    /// What was read and not used.
    pub fn held(&mut self) -> &mut [u8] {
        &mut self.room[self.start..self.end]
    }

    /// Passes over bytes that are held.
    pub fn skip(&mut self, count: usize) {
        self.start = (self.start + count).min(self.end);
    }

    /// Reads until so many bytes are held. Gives whether they are: if not, the stream was over before the first of them.
    /// One that ends in between is broken.
    pub fn poll_fill(&mut self, cx: &mut Context<'_>, count: usize) -> Poll<io::Result<bool>> {
        while self.end - self.start < count {
            if self.start == self.end {
                (self.start, self.end) = (0, 0);
            }
            if self.start + count > self.room.len() {
                self.room.copy_within(self.start..self.end, 0);
                (self.start, self.end) = (0, self.end - self.start);
                if self.room.len() < count {
                    let more = count.max(ROOM) - self.room.len();
                    self.room.reserve_exact(more);
                    self.room.resize(self.room.len() + more, 0);
                }
            }
            let mut free = ReadBuf::new(&mut self.room[self.end..]);
            let read = Pin::new(&mut self.stream).poll_read(cx, &mut free);
            let more = free.filled().len();
            if read.is_pending() {
                // It may be quiet for long.
                let held = self.room[self.start..self.end].to_vec();
                (self.start, self.end) = (0, held.len());
                self.room = held;
                return Poll::Pending;
            }
            ready!(read)?;
            match more {
                0 if self.start == self.end => return Poll::Ready(Ok(false)),
                0 => return Poll::Ready(Err(cut_short())),
                more => self.end += more,
            }
        }
        Poll::Ready(Ok(true))
    }
}

/// Waits for a packet that `open` takes. It opens one where it is, and gives who sent it and where in it what it holds is.
/// Others are dropped, as anyone can send packets to us.
pub fn poll_receive(
    inner: &BoxPackets,
    cx: &mut Context<'_>,
    room: &mut ReadBuf<'_>,
    open: impl Fn(&mut [u8]) -> Option<(SocketAddr, Range<usize>)>,
) -> Poll<io::Result<SocketAddr>> {
    if room.remaining() < usize::from(u16::MAX) {
        // Someone expects a short packet. On the way it is longer.
        let mut own = vec![0; usize::from(u16::MAX)];
        let mut own = ReadBuf::new(&mut own);
        let from = ready!(poll_receive(inner, cx, &mut own, open))?;
        let count = own.filled().len().min(room.remaining());
        room.put_slice(&own.filled()[..count]);
        return Poll::Ready(Ok(from));
    }
    let start = room.filled().len();
    loop {
        room.set_filled(start);
        ready!(inner.poll_receive(cx, room))?;
        let packet = &mut room.filled_mut()[start..];
        if let Some((from, held)) = open(packet) {
            let length = held.len();
            packet.copy_within(held, 0);
            room.set_filled(start + length);
            return Poll::Ready(Ok(from));
        }
    }
}

/// Where a part of some bytes is in them.
pub fn place(part: &[u8], whole: &Range<*const u8>) -> Range<usize> {
    let start = part.as_ptr() as usize - whole.start as usize;
    start..start + part.len()
}
