//! Joins a client with its target.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::io::{self, ErrorKind};
use std::mem::MaybeUninit;
use std::pin::{Pin, pin};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::task::yield_now;
use tokio::time::timeout;

use crate::stream::Stream;

/// How long what is left of a connection may stand still once one of its ends is broken.
const STANDSTILL: Duration = Duration::from_secs(10);
/// How long a client may go on sending to a target that is gone.
const FAREWELL: Duration = Duration::from_secs(5);
/// How much is read at once. It lies on the stack, and only for as long as it is passed on.
pub const ROOM: usize = 64 * 1024;
/// While bytes wait, their sender is listened to until it has filled up the piece of this size that the receiver is at.
const AHEAD: usize = 16 * 1024;
/// What a direction that has to wait may hold beyond twice what waits. Less is not worth a move.
const SPARE: usize = 256;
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

/// Where bytes can be read to.
trait Room {
    fn remaining(&self) -> usize;
    /// Gives how many bytes came: 0 at the end.
    fn poll_fill(
        &mut self,
        cx: &mut Context<'_>,
        from: &mut (impl AsyncRead + Unpin),
    ) -> Poll<io::Result<usize>>;
}

impl Room for ReadBuf<'_> {
    fn remaining(&self) -> usize {
        ReadBuf::remaining(self)
    }

    fn poll_fill(
        &mut self,
        cx: &mut Context<'_>,
        from: &mut (impl AsyncRead + Unpin),
    ) -> Poll<io::Result<usize>> {
        let before = self.filled().len();
        ready!(Pin::new(from).poll_read(cx, self))?;
        Poll::Ready(Ok(self.filled().len() - before))
    }
}

/// Only the memory that it has already.
impl Room for Vec<u8> {
    fn remaining(&self) -> usize {
        self.capacity() - self.len()
    }

    fn poll_fill(
        &mut self,
        cx: &mut Context<'_>,
        from: &mut (impl AsyncRead + Unpin),
    ) -> Poll<io::Result<usize>> {
        pin!(from.read_buf(self)).poll(cx)
    }
}

/// What was read and the receiver did not take yet.
struct Waiting {
    /// In the order in which they go, and never none. Only the last one may have room for more.
    pieces: VecDeque<Vec<u8>>,
    /// How much of the first piece was written since.
    written: usize,
    /// How much the receiver took since it last had everything.
    passed: usize,
}

impl Waiting {
    fn left(&self) -> usize {
        self.pieces.iter().map(Vec::len).sum::<usize>() - self.written
    }

    fn held(&self) -> usize {
        self.pieces.iter().map(Vec::capacity).sum()
    }

    /// What goes next: nothing only if nothing is left.
    fn first(&self) -> &[u8] {
        &self.pieces[0][self.written..]
    }

    /// Notes what the receiver took of the first piece. Its memory goes with the last byte, if there is another one.
    fn take(&mut self, count: usize) {
        self.written += count;
        self.passed += count;
        if self.written == self.pieces[0].len() && self.pieces.len() > 1 {
            self.pieces.pop_front();
            self.written = 0;
        }
    }

    /// Takes bytes in behind what is left of earlier, which stays where it is.
    fn add(&mut self, bytes: &[u8]) {
        let last = self.pieces.len() - 1;
        let last = &mut self.pieces[last];
        let (here, more) = bytes.split_at(bytes.len().min(last.capacity() - last.len()));
        last.extend_from_slice(here);
        if !more.is_empty() {
            // With room for what comes later, as much as may be held. So few pieces take many small reads.
            let most = most_for(self.left() + more.len());
            let size = most.saturating_sub(self.held()).max(more.len());
            let mut piece = Vec::with_capacity(size);
            piece.extend_from_slice(more);
            self.pieces.push_back(piece);
        }
    }

    /// Gives back memory that is not needed for what is left, before that has to wait.
    fn fit(&mut self) {
        let most = most_for(self.left());
        if self.held() <= most {
            return;
        }
        // Room at the end goes first, as the bytes can stay where they are.
        if let Some(last) = self.pieces.back_mut() {
            last.shrink_to_fit();
        }
        // Now more was written of the first piece than all that is left. So fewer bytes are moved than were written since
        // the last move, and each byte that passes pays for one at most.
        if self.held() > most {
            self.pieces[0] = self.first().to_vec();
            self.written = 0;
        }
    }

    /// Gives empty memory for `size` bytes, once nothing is left.
    fn empty(&mut self, size: usize) -> &mut Vec<u8> {
        (self.written, self.passed) = (0, 0);
        let piece = &mut self.pieces[0];
        piece.clear();
        if piece.capacity() < size {
            *piece = Vec::with_capacity(size);
        }
        piece
    }
}

/// How much may be held while so many bytes wait.
fn most_for(left: usize) -> usize {
    2 * left + SPARE
}

/// One direction of a connection.
struct Way {
    /// There is none while the receiver takes everything at once. An idle connection holds only the room for a pointer.
    waiting: Option<Box<Waiting>>,
    /// How much may be read at once.
    size: u32,
    reading: Reading,
    /// Whether nothing more can be passed on: the sender is done or gone and the receiver has it all, or the receiver
    /// takes no more.
    is_over: bool,
    is_flushed: bool,
    /// Whether the receiver takes no more.
    is_refused: bool,
    /// How many times bytes were read or written.
    moves: u64,
}

impl Way {
    fn new(size: usize) -> Self {
        Self {
            waiting: None,
            size: size.min(ROOM) as u32,
            reading: Reading::Open,
            is_over: false,
            is_flushed: true,
            is_refused: false,
            moves: 0,
        }
    }

    /// Passes on what there is, and is ready once it is over.
    fn poll_pass(
        &mut self,
        cx: &mut Context<'_>,
        from: &mut (impl AsyncRead + Unpin),
        to: &mut (impl AsyncWrite + Unpin),
    ) -> Poll<()> {
        if !self.is_over {
            let passed = ready!(self.poll_all(cx, from, to));
            self.is_refused = passed.is_err();
            self.is_over = true;
            self.waiting = None;
        }
        Poll::Ready(())
    }

    /// Fails if the receiver does.
    fn poll_all(
        &mut self,
        cx: &mut Context<'_>,
        from: &mut (impl AsyncRead + Unpin),
        to: &mut (impl AsyncWrite + Unpin),
    ) -> Poll<io::Result<()>> {
        let (size, end) = (self.size as usize, self.moves + TURN);
        while self.moves < end {
            let is_all = if let Some(mut waiting) = self.waiting.take() {
                self.write_waiting(cx, to, &mut waiting)?;
                let left = waiting.left();
                let is_all = if left == 0 {
                    // What comes next may have to wait as well, and is read to where it can stay.
                    self.fill(cx, from, waiting.empty(size), end)
                } else {
                    // A sender that is gone shows only here. Pieces that were taken do not count, or it would not be
                    // noticed behind the rest of a large burst.
                    let piece = size.min(AHEAD);
                    let most = piece - waiting.passed % piece;
                    if left < most {
                        self.read_ahead(cx, from, &mut waiting, most - left, end);
                    }
                    false
                };
                if waiting.left() > 0 {
                    // However it came to this: nobody knows when the receiver goes on.
                    if left > 0 || self.moves >= end {
                        waiting.fit();
                    }
                    self.waiting = Some(waiting);
                }
                if left > 0 && self.moves < end {
                    return Poll::Pending;
                }
                is_all
            } else {
                self.pass(cx, from, to, end)?
            };
            if !is_all || self.waiting.is_some() {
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

    /// Reads and writes, and keeps only what the receiver does not take. Tells what [`fill`](Self::fill) does.
    #[inline(never)] // The room is there for no longer than this.
    fn pass(
        &mut self,
        cx: &mut Context<'_>,
        from: &mut (impl AsyncRead + Unpin),
        to: &mut (impl AsyncWrite + Unpin),
        end: u64,
    ) -> io::Result<bool> {
        let mut room = [const { MaybeUninit::uninit() }; ROOM];
        let mut room = ReadBuf::uninit(&mut room[..self.size as usize]);
        let is_all = self.fill(cx, from, &mut room, end);
        let bytes = room.filled();
        let count = self.write(cx, to, bytes)?;
        if count < bytes.len() {
            self.waiting = Some(Box::new(Waiting {
                pieces: [bytes[count..].to_vec()].into(),
                written: 0,
                passed: count,
            }));
        }
        Ok(is_all)
    }

    /// Reads at most `most` bytes more though the receiver takes none.
    #[inline(never)] // As above.
    fn read_ahead(
        &mut self,
        cx: &mut Context<'_>,
        from: &mut (impl AsyncRead + Unpin),
        waiting: &mut Waiting,
        most: usize,
        end: u64,
    ) {
        let mut room = [const { MaybeUninit::uninit() }; AHEAD];
        let mut room = ReadBuf::uninit(&mut room[..most]);
        self.fill(cx, from, &mut room, end);
        waiting.add(room.filled());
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

    /// Writes what waits until the receiver takes no more for now.
    fn write_waiting(
        &mut self,
        cx: &mut Context<'_>,
        to: &mut (impl AsyncWrite + Unpin),
        waiting: &mut Waiting,
    ) -> io::Result<()> {
        loop {
            let size = waiting.first().len();
            let count = self.write(cx, to, waiting.first())?;
            waiting.take(count);
            if count < size || waiting.first().is_empty() {
                return Ok(());
            }
        }
    }

    /// Reads until there is no more for now, or no room, or others have to get their turn. Tells whether it was the first:
    /// then the sender wakes us, if it is not done.
    fn fill(
        &mut self,
        cx: &mut Context<'_>,
        from: &mut (impl AsyncRead + Unpin),
        room: &mut impl Room,
        end: u64,
    ) -> bool {
        while self.reading == Reading::Open {
            if room.remaining() == 0 || self.moves >= end {
                return false;
            }
            match room.poll_fill(cx, from) {
                Poll::Ready(Ok(0)) => self.reading = Reading::Ended,
                Poll::Ready(Ok(_)) => self.moves += 1,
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
        mut is_wasted: bool,
    ) {
        loop {
            let before = self.moves;
            let step = poll_fn(|cx| {
                if self.poll_pass(cx, from, to).is_ready() {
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

/// A connection while it is passed on. Everything is in one place, as a future would have room for each part again and
/// again.
struct Joint<'a, C, T> {
    client: &'a mut C,
    target: T,
    up: Way,
    down: Way,
}

impl<C: Stream, T: Stream> Joint<'_, C, T> {
    /// Ready once both directions are over or one end is gone. Tells whether that is the client, and the target.
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<(bool, bool)> {
        let (up, down) = (&mut self.up, &mut self.down);
        let (client, target) = (&mut *self.client, &mut self.target);
        let _ = up.poll_pass(cx, client, target);
        let _ = down.poll_pass(cx, target, client);
        let is_client_gone = up.reading == Reading::Broken || down.is_refused;
        let is_target_gone = down.reading == Reading::Broken || up.is_refused;
        // Nobody can take it any more.
        if is_client_gone {
            down.waiting = None;
        }
        if is_target_gone {
            up.waiting = None;
        }
        if up.is_over && down.is_over || is_client_gone || is_target_gone {
            Poll::Ready((is_client_gone, is_target_gone))
        } else {
            Poll::Pending
        }
    }
}

/// Passes bytes both ways until both ends are done. If one end breaks, the other one still gets what was sent to it. Each
/// direction reads and holds at most `size` bytes, or [`ROOM`], and holds only what its receiver did not take yet.
pub fn join(
    client: &mut impl Stream,
    target: impl Stream,
    size: usize,
) -> impl Future<Output = ()> {
    let mut joint = Joint {
        client,
        target,
        up: Way::new(size),
        down: Way::new(size),
    };
    async move {
        let (is_client_gone, is_target_gone) = poll_fn(|cx| joint.poll(cx)).await;
        if is_client_gone {
            // What else the target says is for nobody.
            if !is_target_gone && !joint.up.is_over {
                // In a box, as are those below: a connection would keep the room for it from the start.
                let (client, target) = (&mut *joint.client, &mut joint.target);
                Box::pin(joint.up.finish(client, target, false)).await;
            }
            return;
        }
        if !is_target_gone {
            return;
        }
        if !joint.down.is_over {
            // A client may not listen before it has sent all.
            let (client, target) = (&mut *joint.client, &mut joint.target);
            Box::pin(joint.down.finish(target, client, true)).await;
        }
        drop(joint.target);
        // Nothing is lost where nothing was said.
        if joint.down.moves > 0 && !joint.down.is_refused {
            // The system would take the answer back if something came that nobody reads.
            let client = joint.client;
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
    use super::{FAREWELL, Joint, ROOM, Reading, STANDSTILL, Way, join};
    use std::collections::VecDeque;
    use std::io::{self, ErrorKind};
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, ready};
    use std::time::Duration;
    use tokio::io::{
        AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex,
    };
    use tokio::time::{Instant, advance, sleep, timeout};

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

    /// What is left then is only between the core and the client.
    #[tokio::test(start_paused = true)]
    async fn a_target_that_is_gone_is_let_go_before_the_farewell() {
        for takes_nothing in [true, false] {
            let (client, mut user) = end(SIZE, false, false);
            let (target, mut server) = end(SIZE, takes_nothing, !takes_nothing);
            user.write_all(b"question").await.unwrap();
            server.write_all(b"answer").await.unwrap();
            server.shutdown().await.unwrap();
            let start = Instant::now();
            let sees = async {
                rest(server).await;
                start.elapsed()
            };
            // The user stays, and says nothing more.
            let (time, seen) = tokio::join!(time(client, target), sees);
            assert_eq!(seen, Duration::ZERO, "{takes_nothing}");
            assert_eq!(time, FAREWELL, "{takes_nothing}");
            let mut read = [0; 6];
            user.read_exact(&mut read).await.unwrap();
            assert_eq!(&read, b"answer", "{takes_nothing}");
        }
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

    /// What it takes counts as well, once there is nothing more to read.
    #[tokio::test(start_paused = true)]
    async fn a_receiver_that_is_slow_but_steady_gets_all_that_is_left() {
        const ALL: usize = 60_000;
        for is_client_gone in [true, false] {
            let (sender, mut goes) = end(ALL, false, true);
            let (receiver, mut slow) = end(1000, false, false);
            goes.write_all(&bytes(ALL)).await.unwrap();
            drop(goes);
            let (client, target) = if is_client_gone {
                (sender, receiver)
            } else {
                (receiver, sender)
            };
            let takes = async {
                let mut read = Vec::new();
                // Each pause alone is shorter than what may stand still, and all of them are far longer.
                while (&mut slow).take(1000).read_to_end(&mut read).await.unwrap() > 0 {
                    sleep(Duration::from_secs(9)).await;
                }
                read
            };
            let (_, read) = tokio::join!(time_with(client, target, ROOM), takes);
            assert!(read == bytes(ALL), "{is_client_gone}: {} bytes", read.len());
        }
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
            // Each of them gives [`SIZE`] bytes.
            let reads = count / SIZE;
            assert!(
                0 < reads && reads <= (TURNS + 1) * 32,
                "{reads} reads in {TURNS} turns"
            );
        }
    }

    /// What it took to pass bytes on.
    #[derive(Debug, Default)]
    struct Cost {
        reads: AtomicUsize,
        /// Bytes that were somewhere else when they were offered before.
        moved: AtomicUsize,
        /// Bytes of room that were set to something before anything was read to them.
        cleared: AtomicUsize,
    }

    /// Gives `each` bytes at a time until `left` are gone, and then ends.
    struct Source {
        left: usize,
        each: usize,
        cost: Arc<Cost>,
    }

    impl AsyncRead for Source {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let cleared = buf.initialized().len() - buf.filled().len();
            self.cost.cleared.fetch_add(cleared, Relaxed);
            let count = self.each.min(self.left).min(buf.remaining());
            buf.put_slice(&bytes(count));
            self.left -= count;
            self.cost.reads.fetch_add(1, Relaxed);
            Poll::Ready(Ok(()))
        }
    }

    /// Takes so many bytes each time, and none each second time. It says nothing.
    struct Slow {
        takes: usize,
        is_ready: bool,
        /// Where the bytes are that it was offered and did not take.
        offered: Option<(usize, usize)>,
        taken: Arc<AtomicUsize>,
        cost: Arc<Cost>,
    }

    impl AsyncRead for Slow {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Slow {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let at = buf.as_ptr().addr();
            if let Some((before, left)) = self.offered.take()
                && before != at
            {
                self.cost.moved.fetch_add(left, Relaxed);
            }
            self.is_ready = !self.is_ready;
            let count = if self.is_ready {
                self.takes.min(buf.len())
            } else {
                0
            };
            if count < buf.len() {
                self.offered = Some((at + count, buf.len() - count));
            }
            self.taken.fetch_add(count, Relaxed);
            if self.is_ready {
                return Poll::Ready(Ok(count));
            }
            cx.waker().wake_by_ref();
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// What it costs to pass so many bytes on, read and taken so many at a time.
    async fn cost(all: usize, each: usize, takes: usize) -> (usize, usize) {
        let (cost, taken) = (Arc::<Cost>::default(), Arc::<AtomicUsize>::default());
        let source = Source {
            left: all,
            each,
            cost: Arc::clone(&cost),
        };
        let mut client = tokio::io::join(source, tokio::io::sink());
        let target = Slow {
            takes,
            is_ready: false,
            offered: None,
            taken: Arc::clone(&taken),
            cost: Arc::clone(&cost),
        };
        join(&mut client, target, ROOM).await;
        assert_eq!(taken.load(Relaxed), all);
        assert_eq!(cost.cleared.load(Relaxed), 0, "room is cleared first");
        (cost.reads.load(Relaxed), cost.moved.load(Relaxed))
    }

    /// With a buffer of 16 KB that is written out before it is filled again, it is one read for each 16 KB.
    #[tokio::test(start_paused = true)]
    async fn a_receiver_that_takes_little_does_not_cost_more() {
        const ALL: usize = 1 << 20;
        for takes in [64, 1000, 1460, 4096, 10_000, 16_384, 50_000, 65_536] {
            let (reads, moved) = cost(ALL, usize::MAX, takes).await;
            assert!(
                reads <= ALL / 16_384 + 1,
                "{reads} reads, {takes} at a time"
            );
            // Once out of the room on the stack. After that only what is left of memory of which more than half is given back.
            let most = 65_536 + ALL;
            assert!(moved <= most, "{moved} bytes moved, {takes} at a time");
        }
    }

    /// What comes in small pieces while the receiver is slow is gathered, and not moved for each of them.
    #[tokio::test(start_paused = true)]
    async fn small_pieces_that_wait_are_not_moved_again_and_again() {
        const ALL: usize = 1 << 18;
        for each in [16, 100, 1000, 1460, 8300] {
            for takes in [1, 16, 1000, 8192] {
                let what = format!("{each} come and {takes} go at a time");
                let (reads, moved) = cost(ALL, each, takes).await;
                // The turn of a direction ends with some of them.
                assert!(reads <= ALL / each + 17, "{reads} reads, {what}");
                // As above, and not once more for what comes behind.
                let most = 65_536 + ALL;
                assert!(moved <= most, "{moved} bytes moved, {what}");
            }
        }
    }

    /// Each piece of memory costs a write of its own.
    #[test]
    fn small_pieces_that_wait_share_their_memory() {
        // Each time only so many come, and the receiver takes none, or as many, or half.
        for each in [1, 16, 100, 1000] {
            for takes in [0, each, each / 2] {
                let (mut from, mut to) = (Script::new(&[], &[]), Script::new(&[], &[]));
                let mut way = Way::new(ROOM);
                let mut cx = Context::from_waker(std::task::Waker::noop());
                let mut most = 0;
                for _ in 0..(20_000 / each) {
                    from.says.push_back(each);
                    to.takes.extend([takes, 0]);
                    assert!(way.poll_pass(&mut cx, &mut from, &mut to).is_pending());
                    most = most.max(way.waiting.as_ref().map_or(0, |it| it.pieces.len()));
                }
                assert!(0 < most && most <= 10, "{most} pieces, {each} and {takes}");
            }
        }
    }

    /// Memory goes with the bytes that were in it, also if the receiver takes none of the rest for long.
    #[tokio::test]
    async fn a_direction_holds_memory_only_for_what_is_left() {
        let mut source = Source {
            left: 2 * ROOM,
            each: usize::MAX,
            cost: Arc::default(),
        };
        let (mut near, mut far) = duplex(1000);
        let mut way = Way::new(ROOM);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let (mut passed, mut seen) = (0, 0);
        while !way.is_over {
            // Or what tokio lets a task do before others get their turn would be used up.
            tokio::task::yield_now().await;
            let _ = way.poll_pass(&mut cx, &mut source, &mut near);
            let (waits, holds) =
                (way.waiting.as_ref()).map_or((0, 0), |waiting| (waiting.left(), waiting.held()));
            assert!(holds <= 2 * waits + SPARE, "{holds} bytes for {waits}");
            seen = seen.max(holds);
            passed += far.read(&mut [0; 1000]).await.unwrap();
        }
        assert!(passed == 2 * ROOM && seen > 0, "{passed} {seen}");
    }

    /// What may be held beyond twice what waits. The number stands for itself, as it has to hold whatever the constants are.
    const SPARE: usize = 256;

    /// Gives these pieces, one for each read, and then nothing more. Takes so many bytes, then none until it is asked again,
    /// and so on, and in the end none at all.
    struct Script {
        says: VecDeque<usize>,
        takes: VecDeque<usize>,
        said: usize,
        taken: Vec<u8>,
    }

    impl Script {
        fn new(says: &[usize], takes: &[usize]) -> Self {
            Self {
                says: says.iter().copied().collect(),
                takes: takes.iter().copied().collect(),
                said: 0,
                taken: Vec::new(),
            }
        }
    }

    impl AsyncRead for Script {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let Some(piece) = self.says.pop_front() else {
                return Poll::Pending;
            };
            let count = piece.min(buf.remaining());
            if count < piece {
                self.says.push_front(piece - count);
            }
            buf.put_slice(&bytes(self.said + count)[self.said..]);
            self.said += count;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Script {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let count = match self.takes.front_mut() {
                None => return Poll::Pending,
                Some(0) => {
                    self.takes.pop_front();
                    return Poll::Pending;
                }
                Some(may) => {
                    let count = buf.len().min(*may);
                    *may -= count;
                    count
                }
            };
            self.taken.extend(&buf[..count]);
            Poll::Ready(Ok(count))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Passes on what one end says and the other one takes, until that stands still. What is held has to go with what waits
    /// all the time. Gives how much waits in the end.
    #[track_caller]
    fn stall(says: &[usize], takes: &[usize]) -> usize {
        let first =
            |steps: &[usize]| format!("{:?} of {}", &steps[..steps.len().min(4)], steps.len());
        let what = format!("{} to {}", first(says), first(takes));
        let (mut from, mut to) = (Script::new(says, &[]), Script::new(&[], takes));
        let mut way = Way::new(ROOM);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut left = 0;
        // Each time it does something, or the receiver is a step further, or nothing will change any more.
        for _ in 0..takes.len() + says.len() + 3 {
            assert!(way.poll_pass(&mut cx, &mut from, &mut to).is_pending());
            let holds;
            (left, holds) =
                (way.waiting.as_ref()).map_or((0, 0), |waiting| (waiting.left(), waiting.held()));
            assert_eq!(left, from.said - to.taken.len(), "{what}");
            let most = 2 * left + SPARE;
            assert!(holds <= most, "{what}: {holds} bytes for {left}");
        }
        assert!(to.takes.is_empty(), "{what}");
        // And all of it is still there.
        to.takes = [usize::MAX].into();
        while way.waiting.is_some() || !from.says.is_empty() {
            assert!(way.poll_pass(&mut cx, &mut from, &mut to).is_pending());
        }
        let said: usize = says.iter().sum();
        assert!(to.taken == bytes(said), "{what}: {}", to.taken.len());
        left
    }

    #[test]
    fn a_receiver_that_takes_most_and_stands_still_holds_only_the_rest() {
        for left in [
            1, 100, 1_000, 8_191, 8_192, 8_300, 16_384, 30_000, 32_700, 50_000, 65_535,
        ] {
            // At once, in two steps, and right away.
            let takes = ROOM - left;
            assert_eq!(stall(&[ROOM], &[0, takes]), left);
            assert_eq!(stall(&[ROOM], &[takes / 2, takes - takes / 2, 0]), left);
            assert_eq!(stall(&[ROOM], &[takes]), left);
            // And the same with memory that was there, and with what came in pieces.
            assert_eq!(stall(&[ROOM, ROOM], &[0, ROOM + takes]), left);
            assert_eq!(stall(&[ROOM / 4; 4], &[0, takes]), left);
        }
    }

    #[test]
    fn a_receiver_that_takes_bit_by_bit_holds_only_the_rest() {
        for each in [100, 1_000, 5_000, 20_000] {
            for left in [1, 700, 8_300] {
                let takes = ROOM - left;
                let mut steps = vec![each; takes / each];
                steps.push(takes % each);
                steps.insert(0, 0);
                assert_eq!(stall(&[ROOM], &steps), left);
            }
        }
    }

    /// It is read to where there is room for much more, and then the receiver takes nothing of it, or a part.
    #[test]
    fn a_small_piece_behind_a_burst_holds_only_itself() {
        for piece in [1, 500, 8_191, 8_300, 15_000, 16_384, 20_000, 32_000, 40_000] {
            assert_eq!(stall(&[ROOM, piece], &[0, ROOM]), piece);
            assert_eq!(stall(&[ROOM, piece, 100], &[0, ROOM]), piece + 100);
            let takes = piece / 3;
            assert_eq!(stall(&[ROOM, piece], &[0, ROOM + takes]), piece - takes);
            assert_eq!(stall(&[ROOM, piece], &[0, ROOM, takes]), piece - takes);
        }
    }

    /// The turn of a direction may end with any of the pieces, while the receiver has everything so far.
    #[test]
    fn many_small_pieces_behind_a_burst_hold_only_themselves() {
        for count in 1..100 {
            let mut says = vec![100; count];
            says.insert(0, ROOM);
            assert_eq!(stall(&says, &[0, ROOM]), 100 * count);
        }
    }

    /// How many bytes may wait while their sender is still listened to: everything below 16 KB. The numbers stand for
    /// themselves, as they have to hold whatever the constants are.
    const WAITS: [usize; 6] = [2, 5, 1_100, 5_000, 12_000, 16_383];

    /// It shows only when more is read than the receiver has taken.
    #[tokio::test(start_paused = true)]
    async fn a_sender_that_goes_while_its_bytes_wait_is_noticed() {
        for count in WAITS {
            let (client, mut user) = end(1 << 20, false, true);
            let (target, _server) = end(1, false, false);
            let goes = async {
                user.write_all(&bytes(count)).await.unwrap();
                sleep(LONG / 2).await;
                drop(user);
            };
            let (time, ()) = tokio::join!(time_with(client, target, ROOM), goes);
            assert_eq!(time, LONG / 2 + STANDSTILL, "{count} bytes");
        }
    }

    /// Gives at most [`SIZE`] bytes each time, and is reset at its end.
    struct Pieces(DuplexStream);

    impl AsyncRead for Pieces {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let mut piece = [0; SIZE];
            let mut piece = ReadBuf::new(&mut piece[..buf.remaining().min(SIZE)]);
            ready!(Pin::new(&mut self.0).poll_read(cx, &mut piece))?;
            if piece.filled().is_empty() {
                return Poll::Ready(Err(ErrorKind::ConnectionReset.into()));
            }
            buf.put_slice(piece.filled());
            Poll::Ready(Ok(()))
        }
    }

    /// A turn may end at any of its reads, and then the sender was not asked to wake anybody.
    #[tokio::test(start_paused = true)]
    async fn a_sender_of_many_pieces_that_goes_while_they_wait_is_noticed() {
        for pieces in 1..=200 {
            let (from, mut user) = duplex(1 << 20);
            let mut client = tokio::io::join(Pieces(from), tokio::io::sink());
            let (target, _server) = end(1, false, false);
            let goes = async {
                user.write_all(&bytes(pieces * SIZE)).await.unwrap();
                sleep(LONG / 2).await;
                drop(user);
            };
            let start = Instant::now();
            let joined = timeout(LONG, join(&mut client, target, ROOM));
            let (joined, ()) = tokio::join!(joined, goes);
            assert!(joined.is_ok(), "{pieces} pieces: it stays for ever");
            assert_eq!(start.elapsed(), LONG / 2 + STANDSTILL, "{pieces} pieces");
        }
    }

    /// At once, and not when the receiver goes on. That gets everything all the same, and the end as well.
    #[tokio::test]
    async fn an_end_behind_bytes_that_wait_is_seen() {
        for count in WAITS {
            for is_reset in [false, true] {
                let (mut from, mut user) = end(1 << 20, false, is_reset);
                let (mut to, server) = end(1, false, false);
                let mut way = Way::new(ROOM);
                let mut cx = Context::from_waker(std::task::Waker::noop());
                user.write_all(&bytes(count)).await.unwrap();
                for _ in 0..3 {
                    assert!(way.poll_pass(&mut cx, &mut from, &mut to).is_pending());
                    assert!(way.reading == Reading::Open, "{count} bytes, {is_reset}");
                }
                drop(user);
                assert!(way.poll_pass(&mut cx, &mut from, &mut to).is_pending());
                let wanted = if is_reset {
                    Reading::Broken
                } else {
                    Reading::Ended
                };
                assert!(way.reading == wanted, "{count} bytes, {is_reset}");
                let passes = async {
                    std::future::poll_fn(|cx| way.poll_pass(cx, &mut from, &mut to)).await;
                    assert!(!way.is_refused && way.waiting.is_none());
                    drop(to);
                };
                let ((), read) = tokio::join!(passes, rest(server));
                assert!(read == bytes(count), "{count} bytes, {is_reset}");
            }
        }
    }

    /// A burst, and how much of it the receiver takes before it stands still. With 16 KB read at a time, the last part of
    /// each leaves room for more, so that its sender is listened to.
    const STALLS: [(usize, usize); 6] = [
        (62_000, 60_000),
        (62_000, 50_000),
        (40_000, 33_000),
        (20_000, 16_384),
        (17_000, 16_999),
        (70_000, 69_000),
    ];

    /// However much of a burst was taken before.
    #[tokio::test(start_paused = true)]
    async fn a_sender_that_goes_while_the_rest_of_a_burst_waits_is_noticed() {
        for (count, takes) in STALLS {
            // It takes that at once, or bit by bit.
            for room in [takes, 1000] {
                let (client, mut user) = end(1 << 20, false, true);
                let (target, mut server) = end(room, false, false);
                let goes = async {
                    user.write_all(&bytes(count)).await.unwrap();
                    let mut read = vec![0; takes - room];
                    server.read_exact(&mut read).await.unwrap();
                    sleep(LONG / 2).await;
                    drop(user);
                };
                let (time, ()) = tokio::join!(time_with(client, target, ROOM), goes);
                assert_eq!(time, LONG / 2 + STANDSTILL, "{takes} of {count} bytes");
            }
        }
    }

    /// Nobody can take it any more, while the other direction may go on for long.
    #[tokio::test]
    async fn what_waits_for_an_end_that_is_gone_is_not_kept() {
        for is_client_gone in [true, false] {
            let (mut client, mut user) = end(1000, false, is_client_gone);
            let (target, mut server) = end(1000, false, !is_client_gone);
            let mut joint = Joint {
                client: &mut client,
                target,
                up: Way::new(ROOM),
                down: Way::new(ROOM),
            };
            let mut cx = Context::from_waker(std::task::Waker::noop());
            let mut sends = 0;
            while sends < 5 {
                for end in [&mut user, &mut server] {
                    let _ = Pin::new(end).poll_write(&mut cx, &[7; 1000]);
                }
                assert!(joint.poll(&mut cx).is_pending());
                sends += 1;
            }
            assert!(joint.up.waiting.is_some() && joint.down.waiting.is_some());
            // Only a read tells that it is reset.
            let mut goes = if is_client_gone { user } else { server };
            goes.shutdown().await.unwrap();
            assert!(joint.poll(&mut cx).is_ready());
            assert_eq!(joint.up.waiting.is_none(), !is_client_gone);
            assert_eq!(joint.down.waiting.is_none(), is_client_gone);
        }
    }

    /// Has very much ready to be read, and listens only after that.
    struct Talker {
        reads: usize,
        listens: Option<std::task::Waker>,
        heard: Arc<Mutex<Vec<u8>>>,
    }

    impl AsyncRead for Talker {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.reads == 0 {
                return Poll::Pending;
            }
            self.reads -= 1;
            buf.put_slice(b"more");
            if self.reads == 0
                && let Some(waker) = self.listens.take()
            {
                waker.wake();
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Talker {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.reads > 0 {
                self.listens = Some(cx.waker().clone());
                return Poll::Pending;
            }
            self.heard.lock().unwrap().extend(buf);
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
    async fn a_client_with_much_to_say_still_gets_the_answer() {
        let heard = Arc::<Mutex<Vec<u8>>>::default();
        let mut client = Talker {
            reads: 1000,
            listens: None,
            heard: Arc::clone(&heard),
        };
        let (target, mut server) = end(100, true, false);
        server.write_all(b"answer").await.unwrap();
        drop(server);
        join(&mut client, target, SIZE).await;
        assert_eq!(*heard.lock().unwrap(), b"answer");
    }

    /// What an end of [`Eager`] does with bytes.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Takes {
        All,
        /// It does not listen, and does not say so.
        Nothing,
        /// It is gone.
        Fails,
    }

    /// Always has more to be read, without ever waiting. It does not stand for it if others never get their turn.
    struct Eager {
        takes: Takes,
        /// How many reads there were since others had their turn.
        reads: Arc<AtomicUsize>,
    }

    impl AsyncRead for Eager {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            // A turn is 32. Both directions may have theirs, and right after them what is left and what is wasted.
            let reads = self.reads.fetch_add(1, Relaxed);
            assert!(reads < 4 * 32, "others do not get their turn");
            buf.put_slice(b"m");
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Eager {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            match self.takes {
                Takes::All => Poll::Ready(Ok(buf.len())),
                Takes::Nothing => Poll::Pending,
                Takes::Fails => Poll::Ready(Err(ErrorKind::BrokenPipe.into())),
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Others get their turn again and again, and time goes on by this much at each.
    async fn others(reads: &AtomicUsize, each: Duration, turns: usize) {
        for _ in 0..turns {
            reads.store(0, Relaxed);
            advance(each).await;
        }
    }

    /// Nothing that it says is wanted, and nothing but time can end it.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_always_has_more_has_to_go() {
        const EACH: Duration = Duration::from_millis(100);
        for (takes, wanted) in [
            (Takes::All, FAREWELL),
            (Takes::Nothing, STANDSTILL + FAREWELL),
        ] {
            let reads = Arc::<AtomicUsize>::default();
            let mut client = Eager {
                takes,
                reads: Arc::clone(&reads),
            };
            let (target, mut server) = end(100, true, true);
            server.write_all(b"answer").await.unwrap();
            drop(server);
            let start = Instant::now();
            tokio::select! {
                biased;
                () = join(&mut client, target, ROOM) => {}
                () = others(&reads, EACH, 1000) => panic!("no time ends it"),
            }
            let time = start.elapsed();
            // Each limit shows at the turn after it.
            assert!(wanted <= time && time <= wanted + 4 * EACH, "{time:?}");
        }
    }

    /// One end takes no more, and the other one still gets what it says, which has no end.
    #[tokio::test(start_paused = true)]
    async fn what_is_left_without_an_end_lets_others_have_their_turn() {
        for is_client_gone in [true, false] {
            let reads = Arc::<AtomicUsize>::default();
            let eager = |is_gone: bool| Eager {
                takes: if is_gone { Takes::Fails } else { Takes::All },
                reads: Arc::clone(&reads),
            };
            let (mut client, target) = (eager(is_client_gone), eager(!is_client_gone));
            tokio::select! {
                biased;
                () = join(&mut client, target, ROOM) => panic!("it has no end"),
                () = others(&reads, Duration::ZERO, 100) => {}
            }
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
