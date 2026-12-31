//! Packets.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::task::{Context, Poll, ready};

use tokio::io::ReadBuf;

use super::address::Address;
use super::cipher::{NONCE, Sealing, TAG};
use super::keys::{self, Block, Key};
use super::method::Kind;
use super::replay::Sessions;
use super::{Server, broken, header, now};
use crate::packets::{BoxPackets, Packets};

/// How long a nonce is that is made by chance.
const LONG_NONCE: usize = 24;
/// The port of DNS. How long a question is tells something about it, so that these are padded.
const DNS: u16 = 53;

/// What makes each packet another one.
pub struct Chance {
    /// The salt, or the nonce of a packet of the edition of 2022. It is as long as `Post::front` says.
    pub front: [u8; NONCE],
    pub now: u64,
    pub padding: u16,
}

/// What the packets of the edition of 2022 share.
struct Session {
    /// Ours.
    id: u64,
    next: AtomicU64,
    how: How,
}

#[allow(clippy::large_enum_variant, reason = "there is one for a way out")]
enum How {
    /// The head is AES by itself, and each session has a key.
    Aes {
        own: Sealing,
        first: Block,
        last: Block,
        /// What says who is meant: a key, and the name of the next one.
        path: Vec<(Block, [u8; 16])>,
        theirs: Mutex<Sessions<Sealing>>,
    },
    /// One key for all, with a nonce by chance.
    ChaCha {
        cipher: Sealing,
        theirs: Mutex<Sessions<()>>,
    },
}

impl Session {
    pub fn new(server: &Server, id: u64) -> io::Result<Self> {
        let keys = &server.keys;
        let ([first, ..], [.., last]) = (&keys[..], &keys[..]) else {
            return Err(broken("missing password"));
        };
        let how = if let Some(cipher) = Sealing::long(server.method.name, first) {
            How::ChaCha {
                cipher,
                theirs: Mutex::default(),
            }
        } else {
            let pair = |pair: &[Key]| Ok((Block::new(&pair[0])?, keys::name(&pair[1])));
            How::Aes {
                own: server.of_session(&id.to_be_bytes())?,
                first: Block::new(first)?,
                last: Block::new(last)?,
                path: keys.windows(2).map(pair).collect::<io::Result<_>>()?,
                theirs: Mutex::default(),
            }
        };
        Ok(Self {
            id,
            next: AtomicU64::new(0),
            how,
        })
    }

    /// Writes a packet into `out`, which is empty.
    fn write(
        &self,
        chance: &Chance,
        packet: &[u8],
        to: Address<'_>,
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        let mut head = [0; 16];
        head[..8].copy_from_slice(&self.id.to_be_bytes());
        head[8..].copy_from_slice(&self.next.fetch_add(1, Ordering::Relaxed).to_be_bytes());
        let (own, nonce, sealed) = match &self.how {
            How::Aes { own, path, .. } => {
                out.extend(head);
                for (key, name) in path {
                    let mut name = *name;
                    name.iter_mut().zip(head).for_each(|(a, b)| *a ^= b);
                    key.encrypt(&mut name);
                    out.extend(name);
                }
                (own, short_nonce(&head), out.len())
            }
            How::ChaCha { cipher, .. } => {
                out.extend(&chance.front[..LONG_NONCE]);
                out.extend(head);
                (cipher, chance.front, LONG_NONCE)
            }
        };
        header::write_packet(out, chance.now, chance.padding, to).map_err(broken)?;
        out.extend(packet);
        let tag = own.seal(&nonce, &mut out[sealed..]);
        out.extend(tag.ok_or_else(|| broken("the packet is too long"))?);
        if let How::Aes { first, .. } = &self.how {
            first.encrypt(&mut head);
            out[..16].copy_from_slice(&head);
        }
        Ok(())
    }

    /// Opens a packet where it is. Gives who sent it, and what it holds.
    fn read<'a>(
        &self,
        server: &Server,
        packet: &'a mut [u8],
        now: u64,
    ) -> io::Result<(Address<'a>, &'a [u8])> {
        fn short() -> io::Error {
            broken("packet too short")
        }
        fn failed(cipher: &Sealing) -> io::Error {
            broken(format!("decrypt packet: {}", cipher.fails()))
        }
        fn parts(head: &[u8; 16]) -> (u64, u64) {
            let number = |at: usize| {
                let mut bytes = [0; 8];
                bytes.copy_from_slice(&head[at..at + 8]);
                u64::from_be_bytes(bytes)
            };
            (number(0), number(8))
        }
        // The clock is far from where the sign matters.
        let seconds = i64::try_from(now).unwrap_or(i64::MAX);
        let opened = match &self.how {
            How::Aes { last, theirs, .. } => {
                let (head, sealed) = packet.split_first_chunk_mut::<16>().ok_or_else(short)?;
                let end = sealed.len().checked_sub(TAG).ok_or_else(short)?;
                last.decrypt(head);
                let (id, number) = parts(head);
                let mut theirs = theirs.lock().unwrap_or_else(PoisonError::into_inner);
                let known = theirs.key(id, number).map_err(|why| broken(why.words()))?;
                let mut new = None;
                let key = match known {
                    Some(key) => key,
                    None => &*new.insert(server.of_session(&head[..8])?),
                };
                key.open(&short_nonce(head), sealed)
                    .ok_or_else(|| failed(key))?;
                let opened = header::begin_packet(&sealed[..end], now).map_err(broken)?;
                let noted = theirs.note(id, number, seconds, new);
                noted.map_err(|why| broken(why.words()))?;
                opened
            }
            How::ChaCha { cipher, theirs } => {
                let split = packet.split_first_chunk_mut::<LONG_NONCE>();
                let (front, sealed) = split.ok_or_else(short)?;
                if sealed.len() < 16 + TAG {
                    return Err(short());
                }
                let mut nonce = [0; NONCE];
                nonce[..LONG_NONCE].copy_from_slice(front);
                cipher.open(&nonce, sealed).ok_or_else(|| failed(cipher))?;
                let end = sealed.len() - TAG;
                let (head, rest) = sealed[..end].split_first_chunk::<16>().ok_or_else(short)?;
                let (id, number) = parts(head);
                let mut theirs = theirs.lock().unwrap_or_else(PoisonError::into_inner);
                theirs.key(id, number).map_err(|why| broken(why.words()))?;
                let opened = header::begin_packet(rest, now).map_err(broken)?;
                let noted = theirs.note(id, number, seconds, Some(()));
                noted.map_err(|why| broken(why.words()))?;
                opened
            }
        };
        opened.finish(self.id).map_err(broken)
    }
}

/// A part of the head is the nonce of what follows.
fn short_nonce(head: &[u8; 16]) -> [u8; NONCE] {
    let mut nonce = [0; NONCE];
    nonce[..12].copy_from_slice(&head[4..]);
    nonce
}

/// Writes and reads packets.
pub struct Post {
    server: Server,
    /// There is one in the edition of 2022.
    session: Option<Session>,
}

impl Post {
    pub fn new(server: &Server, id: u64) -> io::Result<Self> {
        let is_2022 = matches!(server.method.kind, Kind::Sealed2022 { .. });
        let session = is_2022.then(|| Session::new(server, id)).transpose()?;
        Ok(Self {
            server: server.clone(),
            session,
        })
    }

    /// How many bytes by chance stand in front of a packet.
    fn front(&self) -> usize {
        match &self.session {
            None => self.server.method.salt,
            Some(session) if matches!(session.how, How::ChaCha { .. }) => LONG_NONCE,
            Some(_) => 0,
        }
    }

    fn chance(&self, packet: &[u8], to: SocketAddr) -> io::Result<Chance> {
        let mut front = [0; NONCE];
        keys::random(&mut front[..self.front()])?;
        let room = header::LONGEST_PADDING.saturating_sub(packet.len());
        let is_padded = self.session.is_some() && to.port() == DNS && room > 0;
        let padding = if is_padded {
            1 + u16::from_be_bytes(keys::some()?) % room as u16
        } else {
            0
        };
        Ok(Chance {
            front,
            now: now(),
            padding,
        })
    }

    /// Writes a packet into `out`, which is empty.
    pub fn write(
        &self,
        chance: &Chance,
        packet: &[u8],
        to: Address<'_>,
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        if let Some(session) = &self.session {
            return session.write(chance, packet, to, out);
        }
        let salt = &chance.front[..self.front()];
        out.extend(salt);
        to.write(out).map_err(broken)?;
        out.extend(packet);
        let bytes = &mut out[salt.len()..];
        match self.server.method.kind {
            Kind::Sealed => {
                let tag = self.server.behind_salt(salt)?.seal(&[0; NONCE], bytes);
                out.extend(tag.ok_or_else(|| broken("the packet is too long"))?);
            }
            Kind::Unchecked => {
                // No packet is as long as a keystream.
                let _ = self.server.turning(salt, true)?.turn(bytes);
            }
            Kind::Plain | Kind::Sealed2022 { .. } => {}
        }
        Ok(())
    }

    pub fn read<'a>(&self, packet: &'a mut [u8], now: u64) -> io::Result<(Address<'a>, &'a [u8])> {
        if let Some(session) = &self.session {
            return session.read(&self.server, packet, now);
        }
        let split = packet.split_at_mut_checked(self.server.method.salt);
        let (salt, bytes) = split.ok_or_else(|| broken("packet too short"))?;
        let mut opened = match self.server.method.kind {
            Kind::Sealed => {
                let cipher = self.server.behind_salt(salt)?;
                let opened = cipher.open(&[0; NONCE], bytes);
                opened.ok_or_else(|| broken(cipher.fails()))?;
                &bytes[..bytes.len() - TAG]
            }
            Kind::Unchecked => {
                let _ = self.server.turning(salt, false)?.turn(bytes);
                &*bytes
            }
            Kind::Plain | Kind::Sealed2022 { .. } => &*bytes,
        };
        let from = Address::read(&mut opened).map_err(broken)?;
        Ok((from, opened))
    }
}

struct Through {
    post: Post,
    inner: BoxPackets,
    server: SocketAddr,
    /// Where packets are written before they go out.
    out: Mutex<Vec<u8>>,
    /// Where packets come in. They are longer there than what they hold.
    room: Mutex<Vec<u8>>,
}

/// Sends packets through the server at an address. `inner` is what gets them there and back, in whatever way.
///
/// What is no packet of the server, or came before, is dropped.
///
/// # Errors
/// Returns why there are no random bytes.
pub fn packets(server: &Server, inner: BoxPackets, at: SocketAddr) -> io::Result<BoxPackets> {
    let id = u64::from_be_bytes(keys::some()?);
    Ok(Box::new(Through {
        post: Post::new(server, id)?,
        inner,
        server: at,
        out: Mutex::default(),
        room: Mutex::default(),
    }))
}

impl Packets for Through {
    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        packet: &[u8],
        to: SocketAddr,
    ) -> Poll<io::Result<()>> {
        // If the way is not free it is written once more, with a number of its own. Those left out harm nobody.
        let chance = self.post.chance(packet, to)?;
        let mut out = self.out.lock().unwrap_or_else(PoisonError::into_inner);
        out.clear();
        self.post
            .write(&chance, packet, Address::Ip(to), &mut out)?;
        self.inner.poll_send(cx, &out, self.server)
    }

    fn poll_receive(
        &self,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        let mut own = self.room.lock().unwrap_or_else(PoisonError::into_inner);
        own.resize(usize::from(u16::MAX), 0);
        loop {
            let mut packet = ReadBuf::new(&mut own);
            ready!(self.inner.poll_receive(cx, &mut packet))?;
            // One that is broken, came before or is from a name counts for nothing, and the next one may be right.
            if let Ok((Address::Ip(from), held)) = self.post.read(packet.filled_mut(), now()) {
                let count = held.len().min(room.remaining());
                room.put_slice(&held[..count]);
                return Poll::Ready(Ok(from));
            }
        }
    }
}
