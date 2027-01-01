//! Where a stream of TLS may end. A server has to say that it will send no more, and some just leave. As in Go, that is a good
//! end between two records, and an error inside of one.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::client::TlsStream;

use crate::stream::BoxStream;

/// What TLS reads from, with an eye on its records.
pub struct Records {
    stream: BoxStream,
    /// What is in front of a record: its kind, a version, and how long it is. So many bytes of it came.
    head: [u8; 5],
    known: usize,
    /// How much of the record is to come.
    left: usize,
}

impl Records {
    pub fn new(stream: BoxStream) -> Self {
        Self {
            stream,
            head: [0; 5],
            known: 0,
            left: 0,
        }
    }

    fn pass(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let count = if self.left > 0 {
                let count = self.left.min(bytes.len());
                self.left -= count;
                count
            } else {
                let count = (self.head.len() - self.known).min(bytes.len());
                self.head[self.known..self.known + count].copy_from_slice(&bytes[..count]);
                self.known += count;
                if self.known == self.head.len() {
                    self.known = 0;
                    self.left = u16::from_be_bytes([self.head[3], self.head[4]]).into();
                }
                count
            };
            bytes = &bytes[count..];
        }
    }

    fn is_between(&self) -> bool {
        self.known == 0 && self.left == 0
    }
}

impl AsyncRead for Records {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = room.filled().len();
        ready!(Pin::new(&mut self.stream).poll_read(cx, room))?;
        self.pass(&room.filled()[before..]);
        Poll::Ready(Ok(()))
    }
}

/// A stream that was greeted.
pub struct Greeted(pub TlsStream<Records>);

impl AsyncRead for Greeted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match ready!(Pin::new(&mut self.0).poll_read(cx, room)) {
            Err(why)
                if why.kind() == io::ErrorKind::UnexpectedEof
                    && self.0.get_ref().0.is_between() =>
            {
                Poll::Ready(Ok(()))
            }
            read => Poll::Ready(read),
        }
    }
}

/// Writes through to what is inside.
macro_rules! write_through {
    ($outer:ty, $inner:tt) => {
        impl AsyncWrite for $outer {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                bytes: &[u8],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.$inner).poll_write(cx, bytes)
            }

            fn poll_write_vectored(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                parts: &[io::IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.$inner).poll_write_vectored(cx, parts)
            }

            fn is_write_vectored(&self) -> bool {
                self.$inner.is_write_vectored()
            }

            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.$inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.$inner).poll_shutdown(cx)
            }
        }
    };
}

write_through!(Records, stream);
write_through!(Greeted, 0);

#[cfg(test)]
mod tests {
    use super::Records;

    #[test]
    fn records_are_told_apart_in_any_pieces() {
        // One with three bytes, an empty one, and one that is longer than a byte can say.
        let mut bytes = vec![23, 3, 3, 0, 3, 1, 2, 3, 23, 3, 3, 0, 0, 23, 3, 3, 1, 1];
        bytes.extend([7; 257]);
        let ends = [0, 8, 13, bytes.len()];
        for piece in [1, 2, 5, 9, bytes.len()] {
            let mut records = Records::new(Box::new(tokio::io::empty()));
            let mut at = 0;
            for part in bytes.chunks(piece) {
                records.pass(part);
                at += part.len();
                assert_eq!(records.is_between(), ends.contains(&at), "{piece} {at}");
            }
        }
    }
}
