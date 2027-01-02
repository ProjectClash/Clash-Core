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
// Named, so that it is also found where a test takes this file in by its path.
#[path = "join/tests.rs"]
mod tests;
