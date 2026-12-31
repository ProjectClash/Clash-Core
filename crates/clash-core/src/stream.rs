//! Connections that bytes flow through.

use std::io;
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
        let end = self.taken.saturating_add(count).min(self.held.len());
        let bytes = self.held[self.taken..end].to_vec();
        self.taken = end;
        if self.taken == self.held.len() {
            self.held.clear();
            self.taken = 0;
        }
        bytes
    }

    /// Waits for more bytes and holds them. Gives how many came: 0 at the end.
    pub async fn more(&mut self) -> io::Result<usize> {
        self.held.drain(..self.taken);
        self.taken = 0;
        let start = self.held.len();
        self.held.reserve(2048);
        let mut part = (&mut self.inner).take(2048);
        part.read_buf(&mut self.held).await?;
        Ok(self.held.len() - start)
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

impl<S: AsyncRead + Unpin> AsyncRead for Peekable<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.held().is_empty() {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        let bytes = self.take_held(buf.remaining());
        buf.put_slice(&bytes);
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
