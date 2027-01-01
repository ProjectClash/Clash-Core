//! A connection to a server, and the stream to a target that is inside of it.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::chunks::{Chunks, LONGEST, Security, Shape};
use super::header::{Chance, Request, Session, TAG};
use crate::proxies::wire::{Wire, broken, cut_short};
use crate::stream::BoxStream;

/// What comes next from the server.
enum Reads {
    /// How long the first part is.
    Length,
    First(usize),
    /// Bytes as they are.
    Plain,
    ChunkLength(Box<Chunks>),
    /// What a chunk holds, and its padding.
    Chunk(Box<Chunks>, usize, usize),
    Over,
    /// It went wrong before.
    Broken,
}

/// What there is once the server was asked for something.
struct Talk {
    request: Session,
    writes: Option<Box<Chunks>>,
    reads: Reads,
}

/// A connection to a server.
pub struct Core {
    pub wire: Wire,
    shape: Shape,
    chance: Chance,
    /// Nothing until the request is written.
    talk: Option<Talk>,
    /// How much is held behind what a chunk holds.
    behind: usize,
}

impl Core {
    pub fn new(stream: BoxStream, shape: Shape, chance: Chance) -> Self {
        Self {
            wire: Wire::new(stream),
            shape,
            chance,
            talk: None,
            behind: 0,
        }
    }

    /// How much fits into a chunk, whatever padding it gets.
    pub fn room(&self) -> usize {
        let is_sealed = self.shape.security != Security::None;
        let tag = if is_sealed { TAG } else { 0 };
        let padding = if is_sealed && self.shape.pads { 63 } else { 0 };
        usize::from(u16::MAX) - tag - padding
    }

    pub fn has_begun(&self) -> bool {
        self.talk.is_some()
    }

    /// Writes the request of a user. It goes with what comes behind it.
    pub fn begin(&mut self, user: &[u8; 16], request: Request<'_>) -> io::Result<()> {
        let session = request.write(user, self.chance, &mut self.wire.out)?;
        let writes = Chunks::new(self.shape, &session, &session);
        self.talk = Some(Talk {
            request: session,
            writes: self.shape.has_chunks.then(|| Box::new(writes)),
            reads: Reads::Length,
        });
        Ok(())
    }

    /// Writes a chunk that is made of these parts.
    pub fn write(&mut self, parts: &[&[u8]]) -> io::Result<()> {
        let talk = self.talk.as_mut().ok_or(io::ErrorKind::NotConnected)?;
        match &mut talk.writes {
            Some(chunks) => chunks.write(parts, self.chance.fill, &mut self.wire.out),
            None => {
                parts.iter().for_each(|part| self.wire.out.extend(*part));
                Ok(())
            }
        }
    }

    /// Waits for what the next chunk holds, and gives how long that is. It is what the wire holds first then, until
    /// [`skip`](Self::skip). Gives nothing at the end.
    pub fn poll_chunk(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<usize>>> {
        let Some(talk) = &mut self.talk else {
            // Nobody was asked for anything, so that this can only be the end.
            let has_more = ready!(self.wire.poll_fill(cx, 1))?;
            return Poll::Ready(if has_more {
                Err(broken("an answer without a request"))
            } else {
                Ok(None)
            });
        };
        loop {
            let need = match &talk.reads {
                Reads::Length => 2 + TAG,
                Reads::First(length) => length + TAG,
                Reads::Plain => 1,
                Reads::ChunkLength(chunks) => chunks.length(),
                Reads::Chunk(_, held, padding) => held + padding,
                Reads::Over => return Poll::Ready(Ok(None)),
                Reads::Broken => return Poll::Ready(Err(broken("the connection is broken"))),
            };
            if !ready!(self.wire.poll_fill(cx, need))? {
                return Poll::Ready(match talk.reads {
                    // Between two chunks is where it may end, and before the first byte, as a server does that does
                    // not reach the target.
                    Reads::Length | Reads::Plain | Reads::ChunkLength(_) => Ok(None),
                    _ => Err(cut_short()),
                });
            }
            let held = self.wire.held();
            let answer = || talk.request.answer();
            match std::mem::replace(&mut talk.reads, Reads::Broken) {
                Reads::Length => {
                    talk.reads = Reads::First(answer().open_length(&mut held[..need])?);
                    self.wire.skip(need);
                }
                Reads::First(_) => {
                    let answer = answer();
                    answer.open_first(&mut held[..need])?;
                    self.wire.skip(need);
                    talk.reads = if self.shape.has_chunks {
                        let chunks = Chunks::new(self.shape, &talk.request, &answer);
                        Reads::ChunkLength(Box::new(chunks))
                    } else {
                        Reads::Plain
                    };
                }
                Reads::ChunkLength(mut chunks) => {
                    let (length, padding) = chunks.read_length(&mut held[..need])?;
                    self.wire.skip(need);
                    talk.reads = match length {
                        0 => Reads::Over,
                        _ if length < chunks.tag() => {
                            return Poll::Ready(Err(broken(
                                "cipher: message authentication failed",
                            )));
                        }
                        _ => Reads::Chunk(chunks, length, padding),
                    };
                }
                Reads::Chunk(mut chunks, length, _) => {
                    let opened = chunks.open(&mut held[..length])?;
                    self.behind = need - opened;
                    talk.reads = Reads::ChunkLength(chunks);
                    return Poll::Ready(Ok(Some(opened)));
                }
                Reads::Plain => {
                    talk.reads = Reads::Plain;
                    self.behind = 0;
                    return Poll::Ready(Ok(Some(held.len())));
                }
                Reads::Over | Reads::Broken => unreachable!("it returned above"),
            }
        }
    }

    /// Passes over what a chunk holds, or what is left of that, and all that is behind it.
    pub fn skip(&mut self, left: usize) {
        self.wire.skip(left + self.behind);
    }

    fn end(&mut self) {
        if let Some(talk) = &mut self.talk {
            talk.reads = Reads::Over;
        }
    }
}

/// The stream to a target, or one of frames.
pub struct Connection {
    core: Core,
    /// How much of a chunk is held and was not read.
    open: usize,
}

impl Connection {
    pub fn new(core: Core) -> Self {
        Self { core, open: 0 }
    }
}

impl AsyncRead for Connection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Self { core, open } = &mut *self;
        if *open == 0 {
            match ready!(core.poll_chunk(cx))? {
                // A chunk that holds nothing is how some servers say that they are done.
                None | Some(0) => {
                    core.end();
                    return Poll::Ready(Ok(()));
                }
                Some(length) => *open = length,
            }
        }
        let count = buf.remaining().min(*open);
        buf.put_slice(&core.wire.held()[..count]);
        *open -= count;
        if *open == 0 {
            core.skip(count);
        } else {
            core.wire.skip(count);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Connection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let core = &mut self.core;
        ready!(core.wire.poll_send(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let count = buf.len().min(LONGEST);
        core.write(&[&buf[..count]])?;
        // What does not go now goes with the next bytes, or when all has to.
        if let Poll::Ready(Err(why)) = core.wire.poll_send(cx) {
            return Poll::Ready(Err(why));
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.core.wire.poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.core.wire.poll_shutdown(cx)
    }
}
