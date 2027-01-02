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
            if more == 0 && self.start == self.end {
                // Nobody reads any more, and the other direction may go on for long.
                (self.start, self.end) = (0, 0);
                self.room = Vec::new();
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

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::io;
    use std::net::Ipv4Addr;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Duration;

    use tokio::io::{
        AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufWriter, ReadBuf, duplex,
    };
    use tokio::net::UdpSocket;
    use tokio::time::timeout;

    use super::{ROOM, Wire, place, poll_receive};
    use crate::packets::{BoxPackets, Direct};

    #[tokio::test]
    async fn bytes_come_in_any_pieces_and_are_passed_over() {
        let sent: Vec<u8> = (0..3 * ROOM).map(|at| (at % 251) as u8).collect();
        for piece in [1000, ROOM, ROOM + 1] {
            let (near, mut far) = duplex(piece);
            let mut wire = Wire::new(Box::new(near));
            let all = sent.clone();
            let writer = tokio::spawn(async move { far.write_all(&all).await.unwrap() });
            let mut at = 0;
            for count in [1, 2, 700, ROOM + 5, 3, 0, ROOM].iter().cycle() {
                let count = (*count).min(sent.len() - at);
                if !poll_fn(|cx| wire.poll_fill(cx, count)).await.unwrap() {
                    break;
                }
                assert_eq!(wire.held()[..count], sent[at..at + count], "{at}");
                wire.skip(count);
                at += count;
                if at == sent.len() {
                    break;
                }
            }
            assert_eq!(at, sent.len());
            writer.await.unwrap();
            assert!(!poll_fn(|cx| wire.poll_fill(cx, 1)).await.unwrap());
        }
    }

    #[tokio::test]
    async fn an_end_in_between_is_no_end() {
        let (near, mut far) = duplex(64);
        let mut wire = Wire::new(Box::new(near));
        far.write_all(b"abc").await.unwrap();
        drop(far);
        assert!(poll_fn(|cx| wire.poll_fill(cx, 2)).await.unwrap());
        wire.skip(2);
        let why = poll_fn(|cx| wire.poll_fill(cx, 2)).await.unwrap_err();
        assert_eq!(why.kind(), std::io::ErrorKind::UnexpectedEof);
        // What is there can be had all the same.
        assert!(poll_fn(|cx| wire.poll_fill(cx, 1)).await.unwrap());
        assert_eq!(wire.held(), b"c");
        // No more than there is.
        wire.skip(9);
        assert!(!poll_fn(|cx| wire.poll_fill(cx, 1)).await.unwrap());
        // The other direction may go on for long.
        assert_eq!(wire.room.capacity(), 0);
    }

    /// Takes nothing, and has only an error to read.
    struct Broken;

    impl AsyncRead for Broken {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
        }
    }

    impl AsyncWrite for Broken {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(0))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn a_stream_that_is_broken_is_no_end_and_no_endless_loop() {
        let mut wire = Wire::new(Box::new(Broken));
        let why = poll_fn(|cx| wire.poll_fill(cx, 1)).await.unwrap_err();
        assert_eq!(why.kind(), io::ErrorKind::ConnectionReset);
        wire.out.push(1);
        let why = poll_fn(|cx| wire.poll_send(cx)).await.unwrap_err();
        assert_eq!(why.kind(), io::ErrorKind::WriteZero);
    }

    #[tokio::test]
    async fn who_waits_holds_no_more_than_was_read() {
        let (near, mut far) = duplex(64);
        let mut wire = Wire::new(Box::new(near));
        far.write_all(b"abc").await.unwrap();
        let waits = poll_fn(|cx| Poll::Ready(wire.poll_fill(cx, 9).is_pending())).await;
        assert!(waits);
        assert_eq!(
            (wire.held().to_vec(), wire.room.capacity()),
            (b"abc".to_vec(), 3)
        );
    }

    #[tokio::test]
    async fn what_has_to_be_sent_goes_out_once_and_in_order() {
        let (near, mut far) = duplex(5);
        let mut wire = Wire::new(Box::new(near));
        let reader = tokio::spawn(async move {
            let mut heard = String::new();
            far.read_to_string(&mut heard).await.unwrap();
            heard
        });
        wire.out.extend(b"first part, ");
        poll_fn(|cx| wire.poll_send(cx)).await.unwrap();
        wire.out.extend(b"second part, ");
        poll_fn(|cx| wire.poll_flush(cx)).await.unwrap();
        assert_eq!(wire.out.capacity(), 0);
        wire.out.extend(b"last");
        poll_fn(|cx| wire.poll_shutdown(cx)).await.unwrap();
        drop(wire);
        assert_eq!(reader.await.unwrap(), "first part, second part, last");
    }

    /// What is below may hold something back, as TLS does, until it is told.
    #[tokio::test]
    async fn the_stream_is_told_to_send_and_that_it_is_over() {
        let long = Duration::from_secs(20);
        let (near, mut far) = duplex(64);
        let mut wire = Wire::new(Box::new(BufWriter::new(near)));
        wire.out.extend(b"now");
        poll_fn(|cx| wire.poll_flush(cx)).await.unwrap();
        let mut heard = [0; 3];
        let read = timeout(long, far.read_exact(&mut heard)).await;
        read.expect("it was sent").unwrap();
        assert_eq!(&heard, b"now");
        poll_fn(|cx| wire.poll_shutdown(cx)).await.unwrap();
        let read = timeout(long, far.read(&mut heard)).await;
        assert_eq!(read.expect("it is over").unwrap(), 0);
        drop(wire);
    }

    #[tokio::test]
    async fn packets_are_opened_and_others_dropped() {
        let bind = || UdpSocket::bind((Ipv4Addr::LOCALHOST, 0));
        let (ours, server) = (bind().await.unwrap(), bind().await.unwrap());
        let at = ours.local_addr().unwrap();
        let inner: BoxPackets = Box::new(Direct(ours, ()));
        let from = "192.0.2.1:53".parse().unwrap();
        // Those that begin with a mark have it in front of what they hold, and a letter behind it.
        let open = |packet: &mut [u8]| {
            let whole = packet.as_ptr_range();
            let held = packet.strip_prefix(b"##")?.strip_suffix(b"$")?;
            Some((from, place(held, &whole)))
        };
        // Someone has room for all there can be, or for four bytes.
        // The third has room for what it holds, but not for all of it as it comes.
        for (length, expected) in [
            (1 << 16, b"=inside".as_slice()),
            (1 + 4, b"=insi"),
            (1 + 6, b"=inside"),
        ] {
            server.send_to(b"from someone else", at).await.unwrap();
            server.send_to(b"##inside$", at).await.unwrap();
            let mut room = vec![0; length];
            let mut room = ReadBuf::new(&mut room);
            // What is there already stays.
            room.put_slice(b"=");
            let read = poll_fn(|cx| poll_receive(&inner, cx, &mut room, open)).await;
            assert_eq!((read.unwrap(), room.filled()), (from, expected));
        }
    }
}
