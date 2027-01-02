//! Connections that bytes flow through.

use std::future::poll_fn;
use std::io;
use std::mem::MaybeUninit;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf, ReadHalf, WriteHalf};

/// Anything that bytes can be read from and written to.
pub trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

/// A stream of any kind.
pub type BoxStream = Box<dyn Stream>;

/// A stream whose next bytes can be looked at before they are taken.
pub struct Peekable<S> {
    inner: S,
    /// Takes no memory while it is empty: nobody may read from the stream again.
    held: Vec<u8>,
    /// How many of the held bytes were taken.
    taken: usize,
}

impl<S: AsyncRead + Unpin> Peekable<S> {
    /// Puts nothing in front of a stream yet.
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            held: Vec::new(),
            taken: 0,
        }
    }

    /// The bytes that are there already.
    pub fn held(&self) -> &[u8] {
        &self.held[self.taken..]
    }

    /// Takes bytes that are held.
    pub fn take_held(&mut self, count: usize) -> Vec<u8> {
        let count = count.min(self.held().len());
        if count == self.held.len() {
            return std::mem::take(&mut self.held);
        }
        let bytes = self.held()[..count].to_vec();
        self.pass_over(count);
        bytes
    }

    fn pass_over(&mut self, count: usize) {
        self.taken += count;
        if self.taken == self.held.len() {
            self.held = Vec::new();
            self.taken = 0;
        }
    }

    /// Waits for more bytes and holds them. Gives how many came: 0 at the end.
    pub async fn more(&mut self) -> io::Result<usize> {
        self.held.drain(..self.taken);
        self.taken = 0;
        poll_fn(|cx| {
            let mut room = [const { MaybeUninit::uninit() }; 2048];
            let mut room = ReadBuf::uninit(&mut room);
            ready!(Pin::new(&mut self.inner).poll_read(cx, &mut room))?;
            self.held.extend_from_slice(room.filled());
            Poll::Ready(Ok(room.filled().len()))
        })
        .await
    }

    /// Takes exactly so many bytes.
    pub async fn exactly<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        let mut bytes = [0; N];
        self.read_exact(&mut bytes).await?;
        Ok(bytes)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Peekable<S> {
    /// Parts it into two ends that can be used at the same time. [`rejoin`](Self::rejoin) has to get back what the one
    /// for reading holds in the end.
    pub fn split(&mut self) -> (Peekable<ReadHalf<&mut S>>, WriteHalf<&mut S>) {
        let held = self.take_held(usize::MAX);
        let (reader, writer) = tokio::io::split(&mut self.inner);
        let reader = Peekable {
            inner: reader,
            held,
            taken: 0,
        };
        (reader, writer)
    }

    /// Takes back what the end for reading held.
    pub fn rejoin(&mut self, held: Vec<u8>) {
        self.held = held;
        self.taken = 0;
    }
}

impl Peekable<BoxStream> {
    /// Gives the stream itself if nothing of it is held.
    pub fn into_box(self) -> BoxStream {
        if self.held().is_empty() {
            self.inner
        } else {
            Box::new(self)
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Peekable<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.held().is_empty() {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        let count = self.held().len().min(buf.remaining());
        buf.put_slice(&self.held()[..count]);
        self.pass_over(count);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Peekable<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// How many bytes went each way.
#[derive(Debug, Default)]
pub struct Traffic {
    /// From the client to its target.
    pub up: AtomicU64,
    /// Back to the client.
    pub down: AtomicU64,
}

/// Counts the bytes of a stream to a target.
pub struct Counted<S> {
    /// The stream itself.
    pub inner: S,
    /// Every one of these is told.
    pub counters: Vec<Arc<Traffic>>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        let count = (buf.filled().len() - before) as u64;
        for counter in &self.counters {
            counter.down.fetch_add(count, Ordering::Relaxed);
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let count = ready!(Pin::new(&mut self.inner).poll_write(cx, buf))?;
        for counter in &self.counters {
            counter.up.fetch_add(count as u64, Ordering::Relaxed);
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A stream with something that lasts as long as it does.
pub struct Holding<S, T>(
    pub S,
    #[allow(dead_code, reason = "it is there to be dropped")] pub T,
);

impl<S: AsyncRead + Unpin, T: Unpin> AsyncRead for Holding<S, T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin, T: Unpin> AsyncWrite for Holding<S, T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// Takes everything and says nothing, until its time is over.
pub struct Silent(pub Pin<Box<tokio::time::Sleep>>);

impl AsyncRead for Silent {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(self.0.as_mut().poll(cx));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Silent {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// What a refused connection is answered with: nothing, and the end.
pub struct Nothing;

impl AsyncRead for Nothing {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Nothing {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::{BoxStream, Peekable};
    use std::io::{self, ErrorKind};
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf, duplex, join, sink};

    #[tokio::test]
    async fn what_was_looked_at_is_read_first() {
        let (near, mut far) = duplex(100);
        let mut stream = Peekable::new(near);
        far.write_all(b"one two ").await.unwrap();
        assert_eq!(stream.more().await.unwrap(), 8);
        assert_eq!(stream.take_held(4), b"one ");
        far.write_all(b"three").await.unwrap();
        assert_eq!(stream.more().await.unwrap(), 5);
        assert_eq!(stream.held(), b"two three");
        assert_eq!(stream.exactly().await.unwrap(), *b"tw");
        // All that is left, and more than there is.
        assert_eq!(stream.take_held(100), b"o three");
        assert_eq!(stream.take_held(100), b"");
        far.write_all(b"four").await.unwrap();
        drop(far);
        assert_eq!(stream.more().await.unwrap(), 4);
        assert_eq!(stream.more().await.unwrap(), 0);
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"four");
    }

    #[tokio::test]
    async fn what_it_holds_stays_with_the_stream() {
        for first in ["", "one "] {
            let (near, mut far) = duplex(100);
            let mut stream = Peekable::new(Box::new(near) as BoxStream);
            far.write_all(format!("{first}.").as_bytes()).await.unwrap();
            stream.more().await.unwrap();
            stream.take_held(1);
            let held = stream.held().len();
            assert_eq!(held, first.len());
            let mut stream = stream.into_box();
            far.write_all(b"two").await.unwrap();
            drop(far);
            let mut read = String::new();
            stream.read_to_string(&mut read).await.unwrap();
            assert_eq!(read, format!("{}two", format!("{first}.").split_off(1)));
        }
    }

    #[tokio::test]
    async fn it_holds_nothing_while_it_waits() {
        for is_read in [true, false] {
            let (near, mut far) = duplex(3000);
            let mut stream = Peekable::new(near);
            far.write_all(&[7; 3000]).await.unwrap();
            assert_eq!(stream.more().await.unwrap(), 2048);
            stream.read_exact(&mut [0; 3000]).await.unwrap();
            let waits = async {
                if is_read {
                    stream.read_u8().await.map(usize::from)
                } else {
                    stream.more().await
                }
            };
            let waited = tokio::time::timeout(std::time::Duration::ZERO, waits).await;
            assert!(waited.is_err(), "nothing was sent");
            assert_eq!(stream.held.capacity(), 0);
        }
    }

    /// Has so many bytes, then fails once, and then ends.
    struct Breaks {
        left: usize,
        is_broken: bool,
    }

    impl AsyncRead for Breaks {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.left == 0 && !self.is_broken {
                self.is_broken = true;
                return Poll::Ready(Err(ErrorKind::ConnectionReset.into()));
            }
            let count = self.left.min(buf.remaining());
            buf.put_slice(&vec![7; count]);
            self.left -= count;
            Poll::Ready(Ok(()))
        }
    }

    /// Nobody may ever read from it again: it is at its end, or broken, or its receiver takes nothing.
    #[tokio::test]
    async fn memory_goes_with_the_last_byte_that_was_in_it() {
        for taken in [0, 1, 12_000] {
            for way in 0..5 {
                let mut stream = Peekable::new(join(
                    Breaks {
                        left: 12_000,
                        is_broken: false,
                    },
                    sink(),
                ));
                while stream.held().len() < 12_000 {
                    stream.more().await.unwrap();
                }
                let first = stream.take_held(taken);
                assert!(first.iter().all(|byte| *byte == 7) && first.len() == taken);
                let left = 12_000 - taken;
                match way {
                    0 => assert_eq!(stream.take_held(left).len(), left),
                    1 => assert_eq!(stream.take_held(usize::MAX).len(), left),
                    2 => drop(stream.read_exact(&mut vec![0; left]).await.unwrap()),
                    3 => {
                        for _ in 0..left {
                            assert_eq!(stream.exactly().await.unwrap(), [7]);
                        }
                    }
                    _ => {
                        let (mut reader, _) = stream.split();
                        reader.read_exact(&mut vec![0; left]).await.unwrap();
                        assert_eq!(reader.held.capacity(), 0, "{taken} {way}");
                        let held = reader.take_held(usize::MAX);
                        stream.rejoin(held);
                    }
                }
                assert_eq!(stream.held.capacity(), 0, "{taken} {way}");
                // It is broken, and after that at its end.
                assert!(stream.more().await.is_err());
                assert_eq!(stream.held.capacity(), 0, "{taken} {way}");
                assert_eq!(stream.more().await.unwrap(), 0);
                assert_eq!(stream.held.capacity(), 0, "{taken} {way}");
            }
        }
    }
}
