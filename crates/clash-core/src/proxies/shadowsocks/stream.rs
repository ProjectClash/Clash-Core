//! Connections.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::cipher::{NONCE, Sealing, TAG, Turning};
use super::header;
use super::keys::Block;
use super::method::{Kind, Method};
use crate::proxies::wire::{Wire, broken, cut_short};
use crate::stream::BoxStream;
use crate::tls::random;

/// How many bytes the length of a chunk takes, sealed.
const LENGTH: usize = 2 + TAG;
/// How much goes into one chunk at most, as with the reference. Before the edition of 2022 two bits of the length have to be
/// zero.
const LONGEST: usize = 0x3fff;
/// In the edition of 2022 it is what a buffer of mihomo holds.
const LONGEST_2022: usize = (32 << 10) - LENGTH - TAG;
/// How much is encrypted at once. Whoever writes more than fits into a chunk does not need a call of the system for each.
const AT_ONCE: usize = 2 * LONGEST;

/// What makes each request another one.
pub struct Chance {
    pub salt: Vec<u8>,
    /// How many bytes that mean nothing follow the address, in the edition of 2022.
    pub padding: u16,
}

impl Chance {
    pub fn new(method: &Method) -> Self {
        let mut salt = vec![0; method.salt];
        random(&mut salt);
        let mut padding = [0; 2];
        random(&mut padding);
        Self {
            salt,
            padding: 1 + u16::from_be_bytes(padding) % header::LONGEST_PADDING as u16,
        }
    }
}

/// A sealing cipher, and how often it was used.
struct Counting {
    cipher: Sealing,
    /// The nonce is this number. It would take a server centuries to get to its end.
    count: u64,
}

impl Counting {
    fn new(cipher: Sealing) -> Self {
        Self { cipher, count: 0 }
    }

    fn next(&mut self) -> [u8; NONCE] {
        let mut nonce = [0; NONCE];
        nonce[..8].copy_from_slice(&self.count.to_le_bytes());
        self.count += 1;
        nonce
    }

    /// Writes bytes sealed behind what is there.
    fn seal(&mut self, bytes: &[u8], out: &mut Vec<u8>) {
        let nonce = self.next();
        let start = out.len();
        out.extend(bytes);
        let tag = self.cipher.seal(&nonce, &mut out[start..]);
        out.extend(tag);
    }

    /// Opens bytes where they are. The tag is behind them.
    fn open(&mut self, sealed: &mut [u8]) -> io::Result<()> {
        let nonce = self.next();
        let opened = self.cipher.open(&nonce, sealed);
        opened.ok_or_else(|| broken(self.cipher.fails()))
    }
}

#[allow(
    clippy::large_enum_variant,
    reason = "every connection has one and most are sealed"
)]
enum Writes {
    /// With how much fits into a chunk.
    Sealed(Counting, usize),
    Turned(Turning),
}

const USED_UP: &str = "too much for one connection with this cipher";

impl Writes {
    /// Encrypts some of the bytes behind what is there. Gives how many.
    fn write(&mut self, bytes: &[u8], out: &mut Vec<u8>) -> io::Result<usize> {
        let count = bytes.len().min(match self {
            // Parts that are none of the reference would show on the way.
            Self::Sealed(_, longest) => AT_ONCE / *longest * *longest,
            Self::Turned(_) => AT_ONCE,
        });
        let bytes = &bytes[..count];
        match self {
            Self::Sealed(cipher, longest) => {
                let chunks = count.div_ceil(*longest);
                out.reserve_exact(count + chunks * (LENGTH + TAG));
                for chunk in bytes.chunks(*longest) {
                    cipher.seal(&(chunk.len() as u16).to_be_bytes(), out);
                    cipher.seal(chunk, out);
                }
            }
            Self::Turned(turning) => {
                let start = out.len();
                out.reserve_exact(count);
                out.extend(bytes);
                if turning.turn(&mut out[start..]).is_none() {
                    // It must not go as it is.
                    out.truncate(start);
                    return Err(broken(USED_UP));
                }
            }
        }
        Ok(count)
    }
}

/// What has to be known until the server answers.
struct Asked {
    method: Method,
    /// That of the request.
    salt: Vec<u8>,
    clock: fn() -> u64,
}

/// A connection that only lacks the stream.
pub struct Made(Writes, Box<Asked>);

/// Writes what goes in front: a salt, and where the connection goes. If nothing is encrypted that is all there is to do.
pub fn request(
    method: &Method,
    mut address: Vec<u8>,
    chance: Chance,
    clock: fn() -> u64,
) -> io::Result<(Vec<u8>, Option<Made>)> {
    let Chance { salt, padding } = chance;
    let mut out = salt.clone();
    let writes = match (method.kind, method.keys.last()) {
        (Kind::Sealed(seal), Some(key)) => {
            let cipher = Counting::new(Sealing::new(seal, &key.behind_salt(&salt)));
            let mut writes = Writes::Sealed(cipher, LONGEST);
            writes.write(&address, &mut out)?;
            writes
        }
        (Kind::Sealed2022(seal), Some(key)) => {
            for pair in method.keys.windows(2) {
                let mut name = pair[1].name();
                Block::new(&pair[0].of_identity(&salt)).encrypt(&mut name);
                out.extend(name);
            }
            address.extend(padding.to_be_bytes());
            address.resize(address.len() + usize::from(padding), 0);
            let mut cipher = Counting::new(Sealing::new(seal, &key.of_session(&salt)));
            cipher.seal(&header::request(clock(), address.len() as u16), &mut out);
            cipher.seal(&address, &mut out);
            Writes::Sealed(cipher, LONGEST_2022)
        }
        (Kind::Unchecked(flow), Some(key)) => {
            let mut writes = Writes::Turned(Turning::new(flow, key, &salt, true));
            writes.write(&address, &mut out)?;
            writes
        }
        _ => return Ok((address, None)),
    };
    let asked = Asked {
        method: method.clone(),
        salt,
        clock,
    };
    Ok((out, Some(Made(writes, Box::new(asked)))))
}

/// What comes next from the server.
#[allow(
    clippy::large_enum_variant,
    reason = "every connection has one and most are sealed"
)]
enum Reads {
    Salt(Box<Asked>),
    /// The first chunk of the edition of 2022, which says how long the next one is.
    First(Box<Asked>, Counting),
    Chunk {
        cipher: Counting,
        /// How long what says the length is. It stays in front of the chunk until that is opened, so that one after the other
        /// comes to lie in the same place and nothing has to be moved.
        front: usize,
        /// How much the chunk holds, once that is opened.
        length: Option<usize>,
    },
    Turned(Turning),
    /// It went wrong before.
    Broken,
}

impl Reads {
    /// What follows the salt of the server.
    fn begin(asked: Box<Asked>, salt: &[u8]) -> io::Result<Self> {
        if *salt == *asked.salt {
            return Err(broken("the answer is our own request"));
        }
        Ok(match (asked.method.kind, asked.method.keys.last()) {
            (Kind::Sealed(seal), Some(key)) => Self::Chunk {
                cipher: Counting::new(Sealing::new(seal, &key.behind_salt(salt))),
                front: LENGTH,
                length: None,
            },
            (Kind::Sealed2022(seal), Some(key)) => {
                let cipher = Counting::new(Sealing::new(seal, &key.of_session(salt)));
                Self::First(asked, cipher)
            }
            (Kind::Unchecked(flow), Some(key)) => {
                Self::Turned(Turning::new(flow, key, salt, false))
            }
            _ => return Err(broken("no such cipher")),
        })
    }
}

pub struct Connection {
    wire: Wire,
    writes: Writes,
    reads: Reads,
    /// How much of what is held is decrypted and was not read.
    open: usize,
    /// How much lies behind that and is of no use any more.
    behind: usize,
}

impl Made {
    pub fn over(self, stream: BoxStream) -> Connection {
        Connection {
            wire: Wire::new(stream),
            writes: self.0,
            reads: Reads::Salt(self.1),
            open: 0,
            behind: 0,
        }
    }
}

impl Connection {
    /// Waits until something is open, or for the end. Gives whether there is more.
    fn poll_open(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        let Self { wire, reads, .. } = self;
        while self.open == 0 {
            match reads {
                Reads::Salt(asked) => {
                    let count = asked.salt.len();
                    // A server ends here if it does not reach the target.
                    if !ready!(wire.poll_fill(cx, count))? {
                        return Poll::Ready(Ok(false));
                    }
                    let Reads::Salt(asked) = std::mem::replace(reads, Reads::Broken) else {
                        unreachable!("it was the salt")
                    };
                    *reads = Reads::begin(asked, &wire.held()[..count])?;
                    wire.skip(count);
                }
                Reads::First(asked, cipher) => {
                    let count = header::answer_length(asked.salt.len()) + TAG;
                    if !ready!(wire.poll_fill(cx, count))? {
                        return Poll::Ready(Err(cut_short()));
                    }
                    let held = &mut wire.held()[..count];
                    cipher.open(held)?;
                    let now = (asked.clock)();
                    let length = header::answer(&held[..count - TAG], now, &asked.salt);
                    let length = length.map_err(broken)?;
                    wire.skip(count);
                    let Reads::First(_, cipher) = std::mem::replace(reads, Reads::Broken) else {
                        unreachable!("it was the first chunk")
                    };
                    *reads = Reads::Chunk {
                        cipher,
                        front: 0,
                        length: Some(length.into()),
                    };
                }
                Reads::Chunk {
                    cipher,
                    front,
                    length: length @ None,
                } => {
                    if !ready!(wire.poll_fill(cx, *front))? {
                        return Poll::Ready(Ok(false));
                    }
                    let held = wire.held();
                    cipher.open(&mut held[..LENGTH])?;
                    *length = Some(u16::from_be_bytes([held[0], held[1]]).into());
                }
                Reads::Chunk {
                    cipher,
                    front,
                    length: length @ Some(_),
                } => {
                    let count = length.unwrap_or_default();
                    let all = *front + count + TAG;
                    if !ready!(wire.poll_fill(cx, all))? {
                        return Poll::Ready(Err(cut_short()));
                    }
                    cipher.open(&mut wire.held()[*front..all])?;
                    wire.skip(*front);
                    (*front, *length) = (LENGTH, None);
                    (self.open, self.behind) = (count, TAG);
                    if count == 0 {
                        wire.skip(TAG);
                    }
                }
                Reads::Turned(turning) => {
                    if !ready!(wire.poll_fill(cx, 1))? {
                        return Poll::Ready(Ok(false));
                    }
                    let held = wire.held();
                    turning.turn(held).ok_or_else(|| broken(USED_UP))?;
                    self.open = held.len();
                }
                Reads::Broken => return Poll::Ready(Err(broken("the connection is broken"))),
            }
        }
        Poll::Ready(Ok(true))
    }
}

impl AsyncRead for Connection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match ready!(this.poll_open(cx)) {
            Ok(true) => {}
            Ok(false) => return Poll::Ready(Ok(())),
            Err(why) => {
                this.reads = Reads::Broken;
                return Poll::Ready(Err(why));
            }
        }
        let count = this.open.min(buf.remaining());
        buf.put_slice(&this.wire.held()[..count]);
        this.open -= count;
        let done = if this.open == 0 { this.behind } else { 0 };
        this.wire.skip(count + done);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Connection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        ready!(this.wire.poll_send(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let count = this.writes.write(buf, &mut this.wire.out)?;
        // What does not go now goes with the next bytes, or when all has to.
        if let Poll::Ready(Err(why)) = this.wire.poll_send(cx) {
            return Poll::Ready(Err(why));
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.wire.poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.wire.poll_shutdown(cx)
    }
}

#[cfg(test)]
impl Connection {
    /// How many bytes it holds that were read, and for how many it has room that are to be written. How much room there is for
    /// the former only [`Wire`] knows; if there is none at all it is nowhere, and if there is some it is at least one.
    pub fn holds(&mut self) -> (usize, usize) {
        let held = self.wire.held();
        let is_nowhere = held.is_empty() && held.as_ptr().addr() < 16;
        let read = if is_nowhere { 0 } else { held.len().max(1) };
        (read, self.wire.out.capacity())
    }
}

#[cfg(test)]
mod tests {
    use chacha20::cipher::{KeyIvInit, StreamCipherSeek};

    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::{Connection, Reads, Turning, Wire, Writes};

    /// One that has so much left to give.
    fn almost_used_up(left: u64) -> Turning {
        let mut inner = chacha20::ChaCha20::new(&[1; 32].into(), &[2; 12].into());
        inner.seek((64_u64 << 32) - 64 - left);
        Turning::ChaCha20(inner)
    }

    #[tokio::test]
    async fn nothing_is_heard_without_a_keystream() {
        let (ours, mut theirs) = duplex(1000);
        let mut connection = Connection {
            wire: Wire::new(Box::new(ours)),
            writes: Writes::Turned(almost_used_up(0)),
            reads: Reads::Turned(almost_used_up(100)),
            open: 0,
            behind: 0,
        };
        theirs.write_all(&[7; 90]).await.expect("a wire");
        let mut room = [0; 200];
        let count = connection.read(&mut room).await.expect("a keystream");
        assert_eq!(count, 90);
        theirs.write_all(&[7; 90]).await.expect("a wire");
        let why = connection.read(&mut room).await.expect_err("none is left");
        assert!(why.to_string().contains("too much for one connection"));
        assert!(connection.read(&mut room).await.is_err());
    }

    /// To begin with the keystream again would give away what was encrypted with it, and so would it to go on without one.
    #[test]
    fn a_keystream_is_not_used_twice_and_nothing_goes_without_one() {
        let mut writes = Writes::Turned(almost_used_up(100));
        let mut out = Vec::new();
        assert_eq!(writes.write(&[7; 90], &mut out).expect("a keystream"), 90);
        let sealed = out.clone();
        for _ in 0..2 {
            let why = writes.write(&[7; 90], &mut out).expect_err("none is left");
            assert!(why.to_string().contains("too much for one connection"));
            assert_eq!(out, sealed);
        }
    }
}
