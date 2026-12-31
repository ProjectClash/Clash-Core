//! Connections.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::address::Address;
use super::cipher::{NONCE, Sealing, TAG, Turning};
use super::keys::{self, Block};
use super::method::Kind;
use super::{Server, broken, cut_short, header, now};
use crate::stream::BoxStream;

/// How many bytes the length of a chunk takes, sealed.
const LENGTH: usize = 2 + TAG;
/// How much is read at once at least, if there is that much.
const ROOM: usize = 16 << 10;

/// What makes each request another one.
pub struct Chance {
    pub salt: Vec<u8>,
    pub now: u64,
    /// How many bytes that mean nothing follow the address, in the edition of 2022.
    pub padding: u16,
}

impl Chance {
    fn new(server: &Server) -> io::Result<Self> {
        let mut salt = vec![0; server.method.salt];
        keys::random(&mut salt)?;
        let [high, low] = keys::some()?;
        Ok(Self {
            salt,
            now: now(),
            padding: 1 + u16::from_be_bytes([high, low]) % header::LONGEST_PADDING as u16,
        })
    }
}

/// A sealing cipher, and how often it was used.
struct Counting {
    cipher: Sealing,
    nonce: [u8; NONCE],
}

impl Counting {
    fn new(cipher: Sealing) -> Self {
        let nonce = [0; NONCE];
        Self { cipher, nonce }
    }

    fn count(&mut self) {
        for byte in &mut self.nonce {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                return;
            }
        }
    }

    /// Writes bytes sealed behind what is there.
    fn seal(&mut self, bytes: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let start = out.len();
        out.extend(bytes);
        let tag = self.cipher.seal(&self.nonce, &mut out[start..]);
        let tag = tag.ok_or_else(|| broken("the chunk is too long"))?;
        out.extend(tag);
        self.count();
        Ok(())
    }

    /// Writes a chunk: how long it is, and what it holds.
    fn chunk(&mut self, bytes: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        // Nobody asks for more than fits.
        self.seal(&(bytes.len() as u16).to_be_bytes(), out)?;
        self.seal(bytes, out)
    }

    fn open(&mut self, sealed: &mut [u8]) -> io::Result<()> {
        let opened = self.cipher.open(&self.nonce, sealed);
        opened.ok_or_else(|| broken(self.cipher.fails()))?;
        self.count();
        Ok(())
    }
}

#[allow(clippy::large_enum_variant, reason = "there is one for a connection")]
enum Writes {
    /// With how much fits in a chunk.
    Sealed(Counting, usize),
    Turned(Turning),
}

fn used_up() -> io::Error {
    broken("too much for one connection with this cipher")
}

impl Writes {
    /// Encrypts some of the bytes behind what is there. Gives how many.
    fn write(&mut self, bytes: &[u8], out: &mut Vec<u8>) -> io::Result<usize> {
        match self {
            Self::Sealed(cipher, longest) => {
                let count = bytes.len().min(*longest);
                cipher.chunk(&bytes[..count], out)?;
                Ok(count)
            }
            Self::Turned(turn) => {
                let count = bytes.len().min(ROOM);
                let start = out.len();
                out.extend(&bytes[..count]);
                turn.turn(&mut out[start..]).ok_or_else(used_up)?;
                Ok(count)
            }
        }
    }
}

/// Writes what goes in front: a salt, and where the connection goes. `None` if nothing is encrypted.
fn request(
    server: &Server,
    to: Address<'_>,
    chance: &Chance,
) -> io::Result<(Vec<u8>, Option<Writes>)> {
    let salt = &chance.salt;
    let mut out = salt.clone();
    let mut address = Vec::new();
    to.write(&mut address).map_err(broken)?;
    let writes = match server.method.kind {
        Kind::Plain => return Ok((address, None)),
        Kind::Unchecked => {
            let mut writes = Writes::Turned(server.turning(salt, true)?);
            writes.write(&address, &mut out)?;
            writes
        }
        Kind::Sealed => {
            let mut cipher = Counting::new(server.behind_salt(salt)?);
            cipher.chunk(&address, &mut out)?;
            Writes::Sealed(cipher, 0x3fff)
        }
        Kind::Sealed2022 { .. } => {
            for pair in server.keys.windows(2) {
                let mut name = keys::name(&pair[1]);
                Block::new(&pair[0].of_identity(salt))?.encrypt(&mut name);
                out.extend(name);
            }
            address.extend(chance.padding.to_be_bytes());
            address.resize(address.len() + usize::from(chance.padding), 0);
            let mut cipher = Counting::new(server.of_session(salt)?);
            let first = header::request(chance.now, address.len() as u16);
            cipher.seal(&first, &mut out)?;
            cipher.seal(&address, &mut out)?;
            // What a buffer of mihomo holds.
            Writes::Sealed(cipher, (32 << 10) - LENGTH - TAG)
        }
    };
    Ok((out, Some(writes)))
}

/// Asks a server for a connection to a target. Gives the stream of what goes to the target and comes from there.
///
/// `stream` is one that is connected to the server already, in whatever way.
///
/// # Errors
/// Returns why the server could not be asked, such as that the target is the name of no host.
pub async fn connect(server: &Server, stream: BoxStream, to: Address<'_>) -> io::Result<BoxStream> {
    begin(server, stream, to, Chance::new(server)?, now).await
}

pub async fn begin(
    server: &Server,
    mut stream: BoxStream,
    to: Address<'_>,
    chance: Chance,
    clock: fn() -> u64,
) -> io::Result<BoxStream> {
    let (out, writes) = request(server, to, &chance)?;
    stream.write_all(&out).await?;
    stream.flush().await?;
    let Some(writes) = writes else {
        return Ok(stream);
    };
    Ok(Box::new(Connection {
        stream,
        writes,
        out: Vec::new(),
        sent: 0,
        server: server.clone(),
        salt: chance.salt,
        clock,
        reads: Reads::Salt,
        room: Vec::new(),
        start: 0,
        end: 0,
        open: 0,
    }))
}

/// What comes next from the server.
#[allow(clippy::large_enum_variant, reason = "there is one for a connection")]
enum Reads {
    Salt,
    /// The first chunk of the edition of 2022.
    First(Counting),
    Length(Counting),
    Bytes(Counting, usize),
    Turned(Turning),
    /// It went wrong before.
    Broken,
}

impl Reads {
    /// How many bytes have to be there to go on.
    fn needs(&self, salt: usize) -> usize {
        match self {
            Self::Salt => salt,
            Self::First(_) => header::answer_length(salt) + TAG,
            Self::Length(_) => LENGTH,
            Self::Bytes(_, length) => length + TAG,
            Self::Turned(_) | Self::Broken => 1,
        }
    }
}

struct Connection {
    stream: BoxStream,
    writes: Writes,
    /// What is encrypted and not all sent.
    out: Vec<u8>,
    sent: usize,

    server: Server,
    /// That of the request.
    salt: Vec<u8>,
    clock: fn() -> u64,
    reads: Reads,
    room: Vec<u8>,
    /// Where what was read and not taken yet begins and ends.
    start: usize,
    end: usize,
    /// How much of it is decrypted. If any is, the tag behind it is already left out.
    open: usize,
}

impl Connection {
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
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

    /// Reads until so many bytes are there. Gives whether they are, or the stream is over before the first.
    fn poll_fill(&mut self, cx: &mut Context<'_>, count: usize) -> Poll<io::Result<bool>> {
        while self.end - self.start < count {
            if self.start == self.end {
                (self.start, self.end) = (0, 0);
            }
            if self.start + count > self.room.len() {
                self.room.copy_within(self.start..self.end, 0);
                (self.start, self.end) = (0, self.end - self.start);
                if self.room.len() < count {
                    self.room.resize(count.max(ROOM), 0);
                }
            }
            let mut free = ReadBuf::new(&mut self.room[self.end..]);
            ready!(Pin::new(&mut self.stream).poll_read(cx, &mut free))?;
            match free.filled().len() {
                0 if self.start == self.end => return Poll::Ready(Ok(false)),
                0 => return Poll::Ready(Err(cut_short())),
                more => self.end += more,
            }
        }
        Poll::Ready(Ok(true))
    }

    /// Goes on with what is there. It is as long as `needs` says.
    fn step(&mut self, reads: Reads, count: usize) -> io::Result<Reads> {
        let taken = self.start..self.start + count;
        Ok(match reads {
            Reads::Salt => {
                let salt = &self.room[taken.clone()];
                let reads = match self.server.method.kind {
                    Kind::Sealed => Reads::Length(Counting::new(self.server.behind_salt(salt)?)),
                    Kind::Sealed2022 { .. } => {
                        Reads::First(Counting::new(self.server.of_session(salt)?))
                    }
                    _ => Reads::Turned(self.server.turning(salt, false)?),
                };
                self.start = taken.end;
                reads
            }
            Reads::First(mut cipher) => {
                cipher.open(&mut self.room[taken.clone()])?;
                let opened = &self.room[taken.start..taken.end - TAG];
                let length = header::answer(opened, (self.clock)(), &self.salt).map_err(broken)?;
                self.start = taken.end;
                Reads::Bytes(cipher, length.into())
            }
            Reads::Length(mut cipher) => {
                cipher.open(&mut self.room[taken.clone()])?;
                let length =
                    u16::from_be_bytes([self.room[taken.start], self.room[taken.start + 1]]);
                self.start = taken.end;
                Reads::Bytes(cipher, length.into())
            }
            Reads::Bytes(mut cipher, length) => {
                cipher.open(&mut self.room[taken.clone()])?;
                self.open = length;
                if length == 0 {
                    self.start = taken.end;
                }
                Reads::Length(cipher)
            }
            Reads::Turned(mut turn) => {
                let bytes = &mut self.room[self.start..self.end];
                turn.turn(bytes).ok_or_else(used_up)?;
                self.open = self.end - self.start;
                Reads::Turned(turn)
            }
            Reads::Broken => return Err(broken("the connection is broken")),
        })
    }
}

impl AsyncRead for Connection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while this.open == 0 {
            let count = this.reads.needs(this.server.method.salt);
            if !ready!(this.poll_fill(cx, count))? {
                return Poll::Ready(match this.reads {
                    // Between two chunks is where it may end. So it may before the first byte, as a server does that
                    // does not reach the target.
                    Reads::Salt | Reads::Length(_) | Reads::Turned(_) => Ok(()),
                    _ => Err(cut_short()),
                });
            }
            let reads = std::mem::replace(&mut this.reads, Reads::Broken);
            this.reads = this.step(reads, count)?;
        }
        let count = this.open.min(buf.remaining());
        buf.put_slice(&this.room[this.start..this.start + count]);
        this.start += count;
        this.open -= count;
        if this.open == 0 && matches!(this.reads, Reads::Length(_)) {
            this.start += TAG;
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
        let this = &mut *self;
        ready!(this.poll_send(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let count = this.writes.write(buf, &mut this.out)?;
        // What does not go now goes with the next bytes, or when all has to.
        if let Poll::Ready(Err(why)) = this.poll_send(cx) {
            return Poll::Ready(Err(why));
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_send(cx))?;
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_send(cx))?;
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// How much memory a connection takes before anything comes.
#[cfg(test)]
pub const SIZE: usize = size_of::<Connection>();
