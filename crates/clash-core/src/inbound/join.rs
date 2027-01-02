//! Joins a client with its target.

use std::future::poll_fn;
use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::timeout;

use crate::stream::Stream;

/// How long what is left of a connection may stand still once one of its ends is broken.
const STANDSTILL: Duration = Duration::from_secs(10);
/// How long a client may go on sending to a target that is gone.
const FAREWELL: Duration = Duration::from_secs(5);

/// How far the reading of a direction is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reading {
    Open,
    /// The sender is done.
    Ended,
    /// The sender is gone.
    Broken,
}

/// One direction of a connection.
struct Way {
    buffer: Box<[u8]>,
    /// Where in the buffer the bytes are that were read and not written yet.
    start: usize,
    end: usize,
    reading: Reading,
    is_flushed: bool,
    /// Whether the receiver takes no more.
    is_refused: bool,
    /// How many times bytes were read or written.
    moves: u64,
}

impl Way {
    fn new(size: usize) -> Self {
        Self {
            buffer: vec![0; size].into(),
            start: 0,
            end: 0,
            reading: Reading::Open,
            is_flushed: true,
            is_refused: false,
            moves: 0,
        }
    }

    /// Passes on what there is. Ready once nothing more can be: the sender is done or gone and the receiver has it all,
    /// or the receiver takes no more. Is not to be called after that.
    fn poll_pass(
        &mut self,
        cx: &mut Context<'_>,
        from: &mut (impl AsyncRead + Unpin),
        to: &mut (impl AsyncWrite + Unpin),
    ) -> Poll<()> {
        let passed = ready!(self.poll_all(cx, from, to));
        self.is_refused = passed.is_err();
        Poll::Ready(())
    }

    /// Fails if the receiver does.
    fn poll_all(
        &mut self,
        cx: &mut Context<'_>,
        from: &mut (impl AsyncRead + Unpin),
        to: &mut (impl AsyncWrite + Unpin),
    ) -> Poll<io::Result<()>> {
        loop {
            // Also while the receiver is slow: a sender that is gone shows only here.
            self.fill(cx, from);
            while self.start < self.end {
                match ready!(Pin::new(&mut *to).poll_write(cx, &self.buffer[self.start..self.end]))
                {
                    Ok(0) => return Poll::Ready(Err(ErrorKind::WriteZero.into())),
                    Ok(count) => self.start += count,
                    Err(why) if why.kind() == ErrorKind::Interrupted => continue,
                    Err(why) => return Poll::Ready(Err(why)),
                }
                self.is_flushed = false;
                self.moves += 1;
            }
            let was_full = self.end == self.buffer.len();
            (self.start, self.end) = (0, 0);
            if was_full && self.reading == Reading::Open {
                continue;
            }
            if !self.is_flushed {
                ready!(Pin::new(&mut *to).poll_flush(cx))?;
                self.is_flushed = true;
            }
            return match self.reading {
                Reading::Open => Poll::Pending,
                Reading::Ended => Pin::new(to).poll_shutdown(cx),
                Reading::Broken => Poll::Ready(Ok(())),
            };
        }
    }

    /// Reads until there is no more for now, or no room.
    fn fill(&mut self, cx: &mut Context<'_>, from: &mut (impl AsyncRead + Unpin)) {
        while self.reading == Reading::Open && self.end < self.buffer.len() {
            let mut room = ReadBuf::new(&mut self.buffer[self.end..]);
            match Pin::new(&mut *from).poll_read(cx, &mut room) {
                Poll::Ready(Ok(())) => match room.filled().len() {
                    0 => self.reading = Reading::Ended,
                    count => {
                        self.end += count;
                        self.moves += 1;
                    }
                },
                Poll::Ready(Err(why)) if why.kind() == ErrorKind::Interrupted => continue,
                Poll::Ready(Err(_)) => self.reading = Reading::Broken,
                Poll::Pending => return,
            }
        }
    }

    /// Passes on what is left now that one end is broken, unless it stands still. With `waste`, what the receiver itself
    /// says is read into it and is lost, until the receiver is gone.
    async fn finish(
        &mut self,
        from: &mut (impl AsyncRead + Unpin),
        to: &mut impl Stream,
        mut waste: Option<&mut [u8]>,
    ) {
        loop {
            let before = self.moves;
            let step = poll_fn(|cx| {
                if self.poll_pass(cx, from, to).is_ready() {
                    return Poll::Ready(true);
                }
                while let Some(buffer) = waste.as_deref_mut() {
                    let mut room = ReadBuf::new(buffer);
                    match Pin::new(&mut *to).poll_read(cx, &mut room) {
                        // It may still listen.
                        Poll::Ready(Ok(())) if room.filled().is_empty() => waste = None,
                        Poll::Ready(Ok(())) => {}
                        Poll::Ready(Err(_)) => return Poll::Ready(true),
                        Poll::Pending => break,
                    }
                }
                if self.moves == before {
                    Poll::Pending
                } else {
                    Poll::Ready(false)
                }
            });
            if !matches!(timeout(STANDSTILL, step).await, Ok(false)) {
                return;
            }
        }
    }
}

/// Passes bytes both ways until both ends are done. If one end breaks, the other one still gets what was sent to it. Each
/// direction holds at most `size` bytes.
pub async fn join(client: &mut impl Stream, mut target: impl Stream, size: usize) {
    let (mut up, mut down) = (Way::new(size), Way::new(size));
    let (mut is_up_over, mut is_down_over) = (false, false);
    let (is_client_gone, is_target_gone) = poll_fn(|cx| {
        is_up_over = is_up_over || up.poll_pass(cx, client, &mut target).is_ready();
        is_down_over = is_down_over || down.poll_pass(cx, &mut target, client).is_ready();
        let is_client_gone = up.reading == Reading::Broken || down.is_refused;
        let is_target_gone = down.reading == Reading::Broken || up.is_refused;
        if is_up_over && is_down_over || is_client_gone || is_target_gone {
            Poll::Ready((is_client_gone, is_target_gone))
        } else {
            Poll::Pending
        }
    })
    .await;
    if is_client_gone {
        // What else the target says is for nobody.
        if !is_target_gone && !is_up_over {
            up.finish(client, &mut target, None).await;
        }
        return;
    }
    if !is_target_gone {
        return;
    }
    if !is_down_over {
        // A client may not listen before it has sent all.
        let waste = Some(&mut up.buffer[..]);
        down.finish(&mut target, client, waste).await;
    }
    drop(target);
    // Nothing is lost where nothing was said.
    if down.moves > 0 && !down.is_refused {
        // The system would take the answer back if something came that nobody reads.
        let farewell = async {
            client.shutdown().await?;
            while client.read(&mut up.buffer).await? > 0 {}
            io::Result::Ok(())
        };
        let _ = timeout(FAREWELL, farewell).await;
    }
}

#[cfg(test)]
mod tests {
    use super::{FAREWELL, STANDSTILL, join};
    use std::io::{self, ErrorKind};
    use std::pin::Pin;
    use std::task::{Context, Poll, ready};
    use std::time::Duration;
    use tokio::io::{
        AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex,
    };
    use tokio::time::{Instant, sleep, timeout};

    const SIZE: usize = 16;
    const LONG: Duration = Duration::from_secs(3600);

    /// An end that fails where it is told to.
    struct Failing {
        inner: DuplexStream,
        takes_nothing: bool,
        /// Whether it is reset at its end, and not closed.
        is_reset: bool,
    }

    impl AsyncRead for Failing {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let before = buf.filled().len();
            ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
            if self.is_reset && buf.filled().len() == before {
                return Poll::Ready(Err(ErrorKind::ConnectionReset.into()));
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Failing {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.takes_nothing {
                return Poll::Ready(Err(ErrorKind::BrokenPipe.into()));
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.takes_nothing {
                return Poll::Ready(Err(ErrorKind::NotConnected.into()));
            }
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// An end for the core, and the other one of it.
    fn end(room: usize, takes_nothing: bool, is_reset: bool) -> (Failing, DuplexStream) {
        let (inner, other) = duplex(room);
        let end = Failing {
            inner,
            takes_nothing,
            is_reset,
        };
        (end, other)
    }

    /// Joins them, and gives how long it took. It may not take for ever.
    async fn time(mut client: Failing, target: Failing) -> Duration {
        let start = Instant::now();
        let joined = timeout(LONG, join(&mut client, target, SIZE)).await;
        assert!(joined.is_ok(), "it stays for ever");
        start.elapsed()
    }

    async fn rest(mut end: DuplexStream) -> Vec<u8> {
        let mut read = Vec::new();
        end.read_to_end(&mut read).await.unwrap();
        read
    }

    /// More than is held on the way, and than an end takes at once.
    fn much() -> Vec<u8> {
        (0..=255).cycle().take(1000).collect()
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_arrives_though_the_target_takes_no_more() {
        for is_reset in [false, true] {
            let (client, mut user) = end(SIZE, false, false);
            let (target, mut server) = end(2000, true, is_reset);
            server.write_all(&much()).await.unwrap();
            drop(server);
            user.write_all(b"more").await.unwrap();
            let (time, read) = tokio::join!(time(client, target), rest(user));
            assert!(read == much(), "{is_reset}: {} bytes", read.len());
            assert_eq!(time, Duration::ZERO, "{is_reset}");
        }
    }

    /// The client is done before the target fails, which shows only when it is told so.
    #[tokio::test(start_paused = true)]
    async fn an_answer_arrives_though_the_target_cannot_be_told_of_the_end() {
        let (client, mut user) = end(SIZE, false, false);
        let (target, mut server) = end(2000, true, false);
        server.write_all(&much()).await.unwrap();
        drop(server);
        user.shutdown().await.unwrap();
        let (time, read) = tokio::join!(time(client, target), rest(user));
        assert!(read == much(), "{} bytes", read.len());
        assert_eq!(time, Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_sends_all_before_it_listens_gets_the_answer() {
        let (client, mut user) = end(SIZE, false, false);
        let (target, mut server) = end(2000, true, false);
        server.write_all(&much()).await.unwrap();
        drop(server);
        let late = async {
            user.write_all(&much()).await.unwrap();
            rest(user).await
        };
        let (_, read) = tokio::join!(time(client, target), late);
        assert!(read == much(), "{} bytes", read.len());
    }

    #[tokio::test(start_paused = true)]
    async fn what_a_client_sent_arrives_though_it_is_gone() {
        for takes_nothing in [false, true] {
            let (client, mut user) = end(2000, takes_nothing, true);
            let (target, mut server) = end(SIZE, false, false);
            user.write_all(&much()).await.unwrap();
            drop(user);
            server.write_all(b"hello").await.unwrap();
            let (time, read) = tokio::join!(time(client, target), rest(server));
            assert!(read == much(), "{takes_nothing}: {} bytes", read.len());
            assert_eq!(time, Duration::ZERO, "{takes_nothing}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn nobody_stays_for_an_end_that_is_gone() {
        // The client is gone, and the target says and takes nothing.
        let (client, user) = end(SIZE, false, true);
        let (target, _server) = end(SIZE, false, false);
        drop(user);
        assert_eq!(time(client, target).await, Duration::ZERO);
        let (client, mut user) = end(100, false, true);
        let (target, _server) = end(1, false, false);
        user.write_all(b"hello").await.unwrap();
        drop(user);
        assert_eq!(time(client, target).await, STANDSTILL);

        // The target is gone, and the client says nothing.
        let (client, _user) = end(SIZE, false, false);
        let (target, server) = end(SIZE, false, true);
        drop(server);
        assert_eq!(time(client, target).await, Duration::ZERO);
        // There was an answer, which the client takes, or not.
        for (room, wanted) in [(SIZE, FAREWELL), (1, STANDSTILL + FAREWELL)] {
            let (client, _user) = end(room, false, false);
            let (target, mut server) = end(SIZE, false, true);
            server.write_all(b"hello").await.unwrap();
            drop(server);
            assert_eq!(time(client, target).await, wanted);
        }
        // It takes no more, but does not say that it is gone.
        let (client, mut user) = end(SIZE, false, false);
        let (target, _server) = end(SIZE, true, false);
        user.write_all(b"hello").await.unwrap();
        assert_eq!(time(client, target).await, STANDSTILL);
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_never_stops_sending_has_to_go() {
        let (client, mut user) = end(SIZE, false, false);
        let (target, mut server) = end(SIZE, true, false);
        server.write_all(b"hello").await.unwrap();
        drop(server);
        let sends = async {
            while user.write_all(b"more").await.is_ok() {
                sleep(Duration::from_millis(10)).await;
            }
        };
        let (time, ()) = tokio::join!(time(client, target), sends);
        assert_eq!(time, FAREWELL);
    }

    /// Only a broken end is a reason to hurry.
    #[tokio::test(start_paused = true)]
    async fn half_of_a_connection_may_last() {
        for is_client_done in [true, false] {
            let (client, user) = end(SIZE, false, false);
            let (target, server) = end(SIZE, false, false);
            let (done, mut slow) = if is_client_done {
                (user, server)
            } else {
                (server, user)
            };
            let (mut hears, mut asks) = tokio::io::split(done);
            let asks = async {
                asks.write_all(b"question").await.unwrap();
                asks.shutdown().await.unwrap();
                let mut read = Vec::new();
                hears.read_to_end(&mut read).await.unwrap();
                read
            };
            let answers = async {
                let mut asked = Vec::new();
                slow.read_to_end(&mut asked).await.unwrap();
                sleep(LONG / 2).await;
                slow.write_all(&much()).await.unwrap();
                drop(slow);
                asked
            };
            let (time, read, asked) = tokio::join!(time(client, target), asks, answers);
            assert_eq!(asked, b"question");
            assert!(read == much(), "{is_client_done}: {} bytes", read.len());
            assert_eq!(time, LONG / 2);
        }
    }
}
