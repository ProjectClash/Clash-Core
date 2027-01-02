//! Joins a client with its target.

use std::future::poll_fn;
use std::io::{self, ErrorKind};
use std::mem::MaybeUninit;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::task::yield_now;
use tokio::time::timeout;

use crate::stream::Stream;

/// How long what is left of a connection may stand still once one of its ends is broken.
const STANDSTILL: Duration = Duration::from_secs(10);
/// How long a client may go on sending to a target that is gone.
const FAREWELL: Duration = Duration::from_secs(5);
/// How much is read at once. It lies on the stack, and only for as long as it is passed on.
pub const ROOM: usize = 64 * 1024;
/// How much is read on while the receiver is slow, with what it did not take yet.
const AHEAD: usize = 16 * 1024;
/// How many times a direction reads and writes before others get their turn.
const TURN: u64 = 32;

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
    /// What was read and the receiver did not take yet. It takes no memory while there is nothing.
    held: Vec<u8>,
    /// How much of it was written since.
    written: usize,
    reading: Reading,
    is_flushed: bool,
    /// Whether the receiver takes no more.
    is_refused: bool,
    /// How many times bytes were read or written.
    moves: u64,
}

impl Way {
    fn new() -> Self {
        Self {
            held: Vec::new(),
            written: 0,
            reading: Reading::Open,
            is_flushed: true,
            is_refused: false,
            moves: 0,
        }
    }

    /// Passes on what there is, with at most `size` bytes on their way. Ready once nothing more can be: the sender is done
    /// or gone and the receiver has it all, or the receiver takes no more. Is not to be called after that.
    fn poll_pass(
        &mut self,
        cx: &mut Context<'_>,
        from: &mut (impl AsyncRead + Unpin),
        to: &mut (impl AsyncWrite + Unpin),
        size: usize,
    ) -> Poll<()> {
        let passed = ready!(self.poll_all(cx, from, to, size));
        self.is_refused = passed.is_err();
        self.held = Vec::new();
        Poll::Ready(())
    }

    /// Fails if the receiver does.
    #[inline(never)] // The room of both directions would be there at once.
    fn poll_all(
        &mut self,
        cx: &mut Context<'_>,
        from: &mut (impl AsyncRead + Unpin),
        to: &mut (impl AsyncWrite + Unpin),
        size: usize,
    ) -> Poll<io::Result<()>> {
        let mut room = [const { MaybeUninit::uninit() }; ROOM];
        let mut room = ReadBuf::uninit(&mut room[..size]);
        let end = self.moves + TURN;
        while self.moves < end {
            if !self.held.is_empty() {
                let held = std::mem::take(&mut self.held);
                let count = self.write(cx, to, &held[self.written..]);
                self.held = held;
                self.written += count?;
                let left = self.held.len() - self.written;
                if left > 0 {
                    // A sender that is gone shows only here.
                    let most = size.min(AHEAD);
                    if left < most {
                        let mut room = room.take(most - left);
                        self.fill(cx, from, &mut room, end);
                        self.hold(room.filled());
                    }
                    if self.moves < end {
                        return Poll::Pending;
                    }
                    continue;
                }
                (self.held, self.written) = (Vec::new(), 0);
            }
            room.clear();
            let is_all = self.fill(cx, from, &mut room, end);
            let bytes = room.filled();
            let count = self.write(cx, to, bytes)?;
            self.hold(&bytes[count..]);
            if count < bytes.len() || !is_all {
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
        // There may be more, for which nobody else would wake us.
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    /// Keeps what the receiver did not take, behind what is left of earlier.
    fn hold(&mut self, bytes: &[u8]) {
        if !bytes.is_empty() {
            self.held.drain(..self.written);
            self.written = 0;
            self.held.reserve_exact(bytes.len());
            self.held.extend_from_slice(bytes);
        }
    }

    /// Writes until the receiver takes no more for now. Gives how much it took.
    fn write(
        &mut self,
        cx: &mut Context<'_>,
        to: &mut (impl AsyncWrite + Unpin),
        bytes: &[u8],
    ) -> io::Result<usize> {
        let mut count = 0;
        while count < bytes.len() {
            match Pin::new(&mut *to).poll_write(cx, &bytes[count..]) {
                Poll::Ready(Ok(0)) => return Err(ErrorKind::WriteZero.into()),
                Poll::Ready(Ok(more)) => count += more,
                Poll::Ready(Err(why)) if why.kind() == ErrorKind::Interrupted => continue,
                Poll::Ready(Err(why)) => return Err(why),
                Poll::Pending => break,
            }
            self.is_flushed = false;
            self.moves += 1;
        }
        Ok(count)
    }

    /// Reads until there is no more for now, or no room, or others have to get their turn. Tells whether it was the first:
    /// then the sender wakes us, if it is not done.
    fn fill(
        &mut self,
        cx: &mut Context<'_>,
        from: &mut (impl AsyncRead + Unpin),
        room: &mut ReadBuf<'_>,
        end: u64,
    ) -> bool {
        while self.reading == Reading::Open {
            if room.remaining() == 0 || self.moves >= end {
                return false;
            }
            let before = room.filled().len();
            match Pin::new(&mut *from).poll_read(cx, room) {
                Poll::Ready(Ok(())) if room.filled().len() == before => {
                    self.reading = Reading::Ended;
                }
                Poll::Ready(Ok(())) => self.moves += 1,
                Poll::Ready(Err(why)) if why.kind() == ErrorKind::Interrupted => {}
                Poll::Ready(Err(_)) => self.reading = Reading::Broken,
                Poll::Pending => return true,
            }
        }
        true
    }

    /// Passes on what is left now that one end is broken, unless it stands still. With `is_wasted`, what the receiver itself
    /// says is read and lost, until the receiver is gone.
    async fn finish(
        &mut self,
        from: &mut (impl AsyncRead + Unpin),
        to: &mut impl Stream,
        size: usize,
        mut is_wasted: bool,
    ) {
        loop {
            let before = self.moves;
            let step = poll_fn(|cx| {
                if self.poll_pass(cx, from, to, size).is_ready() {
                    return Poll::Ready(true);
                }
                if is_wasted {
                    match poll_waste(cx, to) {
                        // It may still listen.
                        Poll::Ready(Ok(())) => is_wasted = false,
                        Poll::Ready(Err(_)) => return Poll::Ready(true),
                        Poll::Pending => {}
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
            yield_now().await;
        }
    }
}

/// Reads what nobody wants, until the sender is done.
#[inline(never)] // As with the room of a direction.
fn poll_waste(cx: &mut Context<'_>, from: &mut (impl AsyncRead + Unpin)) -> Poll<io::Result<()>> {
    let mut room = [const { MaybeUninit::uninit() }; ROOM];
    let mut room = ReadBuf::uninit(&mut room);
    for _ in 0..TURN {
        room.clear();
        match ready!(Pin::new(&mut *from).poll_read(cx, &mut room)) {
            Ok(()) if room.filled().is_empty() => return Poll::Ready(Ok(())),
            Err(why) if why.kind() != ErrorKind::Interrupted => return Poll::Ready(Err(why)),
            _ => {}
        }
    }
    cx.waker().wake_by_ref();
    Poll::Pending
}

/// Passes bytes both ways until both ends are done. If one end breaks, the other one still gets what was sent to it. Each
/// direction reads and holds at most `size` bytes, or [`ROOM`], and holds only what its receiver did not take yet.
///
/// An `async fn` would keep room for `target` twice.
pub fn join(
    client: &mut impl Stream,
    mut target: impl Stream,
    size: usize,
) -> impl Future<Output = ()> {
    let size = size.min(ROOM);
    async move {
        let (mut up, mut down) = (Way::new(), Way::new());
        let (mut is_up_over, mut is_down_over) = (false, false);
        let (is_client_gone, is_target_gone) = poll_fn(|cx| {
            is_up_over = is_up_over || up.poll_pass(cx, client, &mut target, size).is_ready();
            is_down_over = is_down_over || down.poll_pass(cx, &mut target, client, size).is_ready();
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
                // In a box, as are those below: a connection would keep the room for it from the start.
                Box::pin(up.finish(client, &mut target, size, false)).await;
            }
            return;
        }
        if !is_target_gone {
            return;
        }
        if !is_down_over {
            // A client may not listen before it has sent all.
            Box::pin(down.finish(&mut target, client, size, true)).await;
        }
        drop(target);
        // Nothing is lost where nothing was said.
        if down.moves > 0 && !down.is_refused {
            // The system would take the answer back if something came that nobody reads.
            let farewell = async {
                client.shutdown().await?;
                poll_fn(|cx| poll_waste(cx, client)).await
            };
            let _ = Box::pin(timeout(FAREWELL, farewell)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{FAREWELL, ROOM, STANDSTILL, TURN, join};
    use std::io::{self, ErrorKind};
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    use std::sync::{Arc, Mutex};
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
    async fn time(client: Failing, target: Failing) -> Duration {
        time_with(client, target, SIZE).await
    }

    async fn time_with(mut client: Failing, target: Failing, size: usize) -> Duration {
        let start = Instant::now();
        let joined = timeout(LONG, join(&mut client, target, size)).await;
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

    /// What an end of [`Rough`] got.
    #[derive(Default)]
    struct Got {
        written: Vec<u8>,
        /// How much of it was flushed.
        flushed: usize,
        is_shut: bool,
    }

    /// An end that reads and writes as much as chance has it, and is not always ready.
    struct Rough {
        chance: u32,
        sends: Vec<u8>,
        sent: usize,
        /// Whether it is reset after what it sends, and not closed.
        is_reset: bool,
        /// After how many bytes it takes no more.
        takes: usize,
        got: Arc<Mutex<Got>>,
    }

    impl Rough {
        fn new(seed: u32, sends: &[u8], is_reset: bool, takes: usize) -> Self {
            Self {
                chance: seed.wrapping_mul(2_654_435_761) | 1,
                sends: sends.to_vec(),
                sent: 0,
                is_reset,
                takes,
                got: Arc::default(),
            }
        }

        fn below(&mut self, most: usize) -> usize {
            self.chance ^= self.chance << 13;
            self.chance ^= self.chance >> 17;
            self.chance ^= self.chance << 5;
            self.chance as usize % most.max(1)
        }

        /// Gives how many bytes of `most` may go now, at least one if there is one.
        fn some(&mut self, cx: &mut Context<'_>, most: usize) -> Poll<io::Result<usize>> {
            match self.below(8) {
                0 | 1 => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                2 => Poll::Ready(Err(ErrorKind::Interrupted.into())),
                3 | 4 => Poll::Ready(Ok(most)),
                5 => Poll::Ready(Ok(most.min(1))),
                _ => Poll::Ready(Ok((1 + self.below(most)).min(most))),
            }
        }
    }

    impl AsyncRead for Rough {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            assert!(buf.remaining() > 0, "it asks for nothing");
            let most = buf.remaining().min(self.sends.len() - self.sent);
            let count = ready!(self.some(cx, most))?;
            if count == 0 && self.is_reset {
                return Poll::Ready(Err(ErrorKind::ConnectionReset.into()));
            }
            buf.put_slice(&self.sends[self.sent..][..count]);
            self.sent += count;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Rough {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let left = self.takes - self.got.lock().unwrap().written.len();
            let count = ready!(self.some(cx, buf.len().min(left)))?;
            if count == 0 {
                return Poll::Ready(Err(ErrorKind::BrokenPipe.into()));
            }
            let mut got = self.got.lock().unwrap();
            assert!(!got.is_shut, "it writes after the end");
            got.written.extend(&buf[..count]);
            Poll::Ready(Ok(count))
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.below(4) == 0 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let mut got = self.got.lock().unwrap();
            got.flushed = got.written.len();
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.got.lock().unwrap().is_shut = true;
            Poll::Ready(Ok(()))
        }
    }

    /// Bytes that differ from place to place.
    fn bytes(count: usize) -> Vec<u8> {
        (0..count)
            .map(|at| (at ^ (at >> 8) ^ (at >> 16)).to_le_bytes()[0])
            .collect()
    }

    /// Whatever is read and written at once, and wherever a stream ends.
    #[tokio::test(start_paused = true)]
    async fn all_arrives_in_order_however_it_is_cut() {
        for seed in 0..3000 {
            let lengths = [0, 1, 15, 16, 17, 400, 5000, 2 * ROOM + 1];
            let length = |at: u32| lengths[at as usize % lengths.len()];
            let size = [1, 16, 1000, ROOM][seed as usize / 64 % 4];
            // So that it does not take for ever.
            let most = size * 300;
            let (up, down) = (length(seed).min(most), length(seed / 8).min(most));
            let (up, down) = (bytes(up), bytes(down));
            let breaks = seed / 256 % 4;
            let mut client = Rough::new(seed, &up, breaks == 1, usize::MAX);
            let target = Rough::new(!seed, &down, breaks == 2, usize::MAX);
            let (to_client, to_target) = (Arc::clone(&client.got), Arc::clone(&target.got));
            let joined = timeout(LONG, join(&mut client, target, size)).await;
            assert!(joined.is_ok(), "{seed}: it stays for ever");
            let (to_client, to_target) = (to_client.lock().unwrap(), to_target.lock().unwrap());
            // Whoever is gone may miss what was on its way.
            assert!(up.starts_with(&to_target.written), "{seed}");
            assert!(down.starts_with(&to_client.written), "{seed}");
            if breaks != 2 {
                assert_eq!(to_target.written.len(), to_target.flushed, "{seed}");
                assert_eq!(to_target.written.len(), up.len(), "{seed}");
                assert_eq!(to_target.is_shut, breaks != 1, "{seed}");
            }
            if breaks != 1 {
                assert_eq!(to_client.written.len(), down.len(), "{seed}");
                assert_eq!(to_client.written.len(), to_client.flushed, "{seed}");
                assert!(to_client.is_shut || down.is_empty(), "{seed}");
            }
        }
    }

    /// The receiver goes after any number of bytes. The other direction gets its own all the same.
    #[tokio::test(start_paused = true)]
    async fn a_receiver_may_go_at_any_point() {
        for takes in 0..100 {
            let mut client = Rough::new(takes, &bytes(100), false, usize::MAX);
            let down = bytes(1000);
            let target = Rough::new(!takes, &down, false, takes as usize);
            let (to_client, to_target) = (Arc::clone(&client.got), Arc::clone(&target.got));
            let joined = timeout(LONG, join(&mut client, target, SIZE)).await;
            assert!(joined.is_ok(), "{takes}: it stays for ever");
            assert!(to_client.lock().unwrap().written == down, "{takes}");
            let to_target = to_target.lock().unwrap();
            assert!(
                to_target.written == bytes(takes as usize),
                "{takes}: {} bytes",
                to_target.written.len()
            );
        }
    }

    /// Both directions are full at once, and nobody reads for a while, more than once.
    #[tokio::test(start_paused = true)]
    async fn receivers_that_stop_and_go_on_get_everything() {
        let (client, user) = end(100, false, false);
        let (target, server) = end(100, false, false);
        let all = bytes(5 * ROOM);
        let sent = [AtomicUsize::new(0), AtomicUsize::new(0)];
        let side = async |side: DuplexStream, sent: &AtomicUsize, other: &AtomicUsize| {
            let (mut reader, mut writer) = tokio::io::split(side);
            let sends = async {
                for part in all.chunks(50) {
                    writer.write_all(part).await.unwrap();
                    sent.fetch_add(part.len(), Relaxed);
                }
                writer.shutdown().await.unwrap();
            };
            let reads = async {
                let mut read = Vec::new();
                while read.len() < all.len() {
                    sleep(Duration::from_secs(60)).await;
                    // What was sent and not read is in the two ends, which take 100 bytes each, or held.
                    let waits = other.load(Relaxed) - read.len();
                    assert!(waits <= ROOM + 200, "{waits} bytes are held");
                    let mut part = (&mut reader).take(ROOM as u64 / 2);
                    part.read_to_end(&mut read).await.unwrap();
                }
                assert_eq!(reader.read(&mut [0]).await.unwrap(), 0);
                read
            };
            tokio::join!(sends, reads).1
        };
        let (_, at_user, at_server) = tokio::join!(
            time_with(client, target, ROOM),
            side(user, &sent[0], &sent[1]),
            side(server, &sent[1], &sent[0])
        );
        assert!(at_user == all && at_server == all);
    }

    /// Always has more, and takes all. It counts what it takes.
    struct Endless(Arc<AtomicUsize>);

    impl AsyncRead for Endless {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            buf.put_slice(&[7; SIZE][..buf.remaining().min(SIZE)]);
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Endless {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0.fetch_add(buf.len(), Relaxed);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_busy_connection_lets_others_have_their_turn() {
        const TURNS: usize = 10;
        let (up, down) = (Arc::<AtomicUsize>::default(), Arc::<AtomicUsize>::default());
        let (mut client, target) = (Endless(Arc::clone(&down)), Endless(Arc::clone(&up)));
        tokio::select! {
            biased;
            () = join(&mut client, target, ROOM) => panic!("it has no end"),
            () = async {
                for _ in 0..TURNS {
                    tokio::task::yield_now().await;
                }
            } => {}
        }
        // And neither direction waits for the other.
        for count in [up, down] {
            let count = count.load(Relaxed);
            assert!(
                count > 0 && count <= (TURNS + 1) * TURN as usize * ROOM,
                "{count}"
            );
        }
    }

    /// As a stream of TLS does, one may gather what is written to it.
    #[tokio::test(start_paused = true)]
    async fn what_is_written_is_flushed_before_there_is_more() {
        let (mut client, mut user) = end(100, false, false);
        let (target, mut server) = end(100, false, false);
        let mut target = tokio::io::BufWriter::with_capacity(1000, target);
        user.write_all(b"question").await.unwrap();
        let mut read = [0; 8];
        tokio::select! {
            () = join(&mut client, &mut target, SIZE) => panic!("nobody is done"),
            read = timeout(LONG, server.read_exact(&mut read)) => read.unwrap().unwrap(),
        };
        assert_eq!(&read, b"question");
    }
}
