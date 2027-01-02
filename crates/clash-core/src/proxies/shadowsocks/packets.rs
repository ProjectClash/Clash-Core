//! Packets.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::task::{Context, Poll, ready};

use tokio::io::ReadBuf;

use super::cipher::{NONCE, Sealing, TAG, Turning};
use super::keys::{Block, Key};
use super::method::{Kind, Method};
use super::replay::Sessions;
use super::{header, now};
use crate::packets::{BoxPackets, Packets};
use crate::proxies::address::Address;
use crate::proxies::wire::{self, broken};
use crate::tls::random;

/// How long the longest salt is.
const SALT: usize = 32;
/// The session and the number of a packet, which are in front of it in the edition of 2022.
const HEAD: usize = 16;
/// The longest address that is no name.
const ADDRESS: usize = 1 + 16 + 2;
/// The port of DNS. How long a question is tells something about it, so that these are padded.
const DNS: u16 = 53;

/// What makes each packet another one.
pub struct Chance {
    /// The salt, or the nonce of a packet of the edition of 2022. Only as much of it counts as [`Post::front`] says.
    pub front: [u8; SALT],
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

#[allow(
    clippy::large_enum_variant,
    reason = "there is one for a way out, and most are AES"
)]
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
    Long {
        cipher: Sealing,
        theirs: Mutex<Sessions<()>>,
    },
}

/// A part of the head is the nonce of what follows.
fn short_nonce(head: &[u8; HEAD]) -> [u8; NONCE] {
    let mut nonce = [0; NONCE];
    nonce[..12].copy_from_slice(&head[4..]);
    nonce
}

/// The session and the number in a head.
fn parts(head: &[u8; HEAD]) -> (u64, u64) {
    let head = u128::from_be_bytes(*head);
    ((head >> 64) as u64, head as u64)
}

fn too_short() -> io::Error {
    broken("packet too short")
}

fn not_opened(cipher: &Sealing) -> io::Error {
    broken(format!("decrypt packet: {}", cipher.fails()))
}

impl Session {
    /// Gives nothing if there is none for the packets of a cipher.
    fn new(method: &Method, id: u64) -> Option<Self> {
        let Kind::Sealed2022(seal) = method.kind else {
            return None;
        };
        let (first, last) = (method.keys.first()?, method.keys.last()?);
        let how = if let Some(long) = seal.long() {
            How::Long {
                cipher: Sealing::new(long, first),
                theirs: Mutex::default(),
            }
        } else {
            let pair = |pair: &[Key]| (Block::new(&pair[0]), pair[1].name());
            How::Aes {
                own: Sealing::new(seal, &last.of_session(&id.to_be_bytes())),
                first: Block::new(first),
                last: Block::new(last),
                path: method.keys.windows(2).map(pair).collect(),
                theirs: Mutex::default(),
            }
        };
        Some(Self {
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
        let mut head = [0; HEAD];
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
            How::Long { cipher, .. } => {
                let nonce = std::array::from_fn(|at| chance.front[at]);
                out.extend(nonce);
                out.extend(head);
                (cipher, nonce, NONCE)
            }
        };
        header::write_packet(out, chance.now, chance.padding, to).map_err(broken)?;
        out.extend(packet);
        let tag = own.seal(&nonce, &mut out[sealed..]);
        out.extend(tag);
        if let How::Aes { first, .. } = &self.how {
            first.encrypt(&mut head);
            out[..HEAD].copy_from_slice(&head);
        }
        Ok(())
    }

    /// Opens a packet where it is. Gives who sent it, and what it holds. Its number is noted only when it is a packet of the
    /// server for this session, and of now.
    fn read<'a>(
        &self,
        method: &Method,
        packet: &'a mut [u8],
        now: u64,
    ) -> io::Result<(Address<'a>, &'a [u8])> {
        match &self.how {
            How::Aes { last, theirs, .. } => {
                let (head, sealed) = packet.split_first_chunk_mut().ok_or_else(too_short)?;
                let end = sealed.len().checked_sub(TAG).ok_or_else(too_short)?;
                last.decrypt(head);
                let (id, number) = parts(head);
                let mut theirs = theirs.lock().unwrap_or_else(PoisonError::into_inner);
                let known = theirs.key(id, number).map_err(|why| broken(why.words()))?;
                let mut new = None;
                let cipher = match (known, method.kind, method.keys.last()) {
                    (Some(cipher), ..) => cipher,
                    (None, Kind::Sealed2022(seal), Some(key)) => {
                        &*new.insert(Sealing::new(seal, &key.of_session(&head[..8])))
                    }
                    _ => return Err(broken("no such cipher")),
                };
                let opened = cipher.open(&short_nonce(head), sealed);
                opened.ok_or_else(|| not_opened(cipher))?;
                let read = header::read_packet(&sealed[..end], now, self.id).map_err(broken)?;
                let noted = theirs.note(id, number, now, new);
                noted.map_err(|why| broken(why.words()))?;
                Ok(read)
            }
            How::Long { cipher, theirs } => {
                let (nonce, sealed) = packet.split_first_chunk_mut().ok_or_else(too_short)?;
                let end = sealed.len().checked_sub(TAG).ok_or_else(too_short)?;
                let opened = cipher.open(nonce, sealed);
                opened.ok_or_else(|| not_opened(cipher))?;
                let split = sealed[..end].split_first_chunk();
                let (head, rest) = split.ok_or_else(too_short)?;
                let (id, number) = parts(head);
                let mut theirs = theirs.lock().unwrap_or_else(PoisonError::into_inner);
                theirs.key(id, number).map_err(|why| broken(why.words()))?;
                let read = header::read_packet(rest, now, self.id).map_err(broken)?;
                let noted = theirs.note(id, number, now, Some(()));
                noted.map_err(|why| broken(why.words()))?;
                Ok(read)
            }
        }
    }
}

/// Makes the salts of our packets so that they can be told from others, as whoever sends one back to us has no need of the
/// password. The first block of each is a number, encrypted with a key that nobody else has: to others it looks like chance,
/// and none comes twice. Nothing has to be remembered for it.
struct Marks {
    key: Block,
    next: AtomicU64,
}

impl Marks {
    fn new() -> Self {
        let mut key = [0; 16];
        random(&mut key);
        Self {
            key: Block::new(&Key::new(&key).expect("it is short")),
            next: AtomicU64::new(0),
        }
    }

    fn put(&self, block: &mut [u8; 16]) {
        *block = u128::from(self.next.fetch_add(1, Ordering::Relaxed)).to_be_bytes();
        self.key.encrypt(block);
    }

    /// Whether one of ours is in front of a salt. One in 2^64 of others is taken for it.
    fn are_in(&self, salt: &[u8]) -> bool {
        salt.first_chunk().is_some_and(|block| {
            let mut block = *block;
            self.key.decrypt(&mut block);
            u128::from_be_bytes(block) >> 64 == 0
        })
    }
}

/// Writes and reads packets.
pub struct Post {
    method: Method,
    /// There is one in the edition of 2022.
    session: Option<Session>,
    /// There are some if packets are sealed and have no session, which tells them apart as well.
    marks: Option<Marks>,
}

impl Post {
    pub fn new(method: Method, id: u64) -> Self {
        let session = Session::new(&method, id);
        let marks = matches!(method.kind, Kind::Sealed(_)).then(Marks::new);
        Self {
            method,
            session,
            marks,
        }
    }

    /// How many bytes by chance stand in front of a packet.
    fn front(&self) -> usize {
        match &self.session {
            None => self.method.salt,
            Some(session) if matches!(session.how, How::Long { .. }) => NONCE,
            Some(_) => 0,
        }
    }

    fn chance(&self, packet: &[u8], to: SocketAddr) -> Chance {
        let mut front = [0; SALT];
        if self.front() > 0 {
            random(&mut front[..self.front()]);
        }
        if let (Some(marks), Some(block)) = (&self.marks, front.first_chunk_mut()) {
            marks.put(block);
        }
        let room = header::LONGEST_PADDING.saturating_sub(packet.len());
        let is_padded = self.session.is_some() && to.port() == DNS && room > 0;
        let padding = if is_padded {
            let mut bytes = [0; 2];
            random(&mut bytes);
            1 + u16::from_be_bytes(bytes) % room as u16
        } else {
            0
        };
        Chance {
            front,
            now: now(),
            padding,
        }
    }

    /// Writes a packet as it goes to the server.
    pub fn write(&self, chance: &Chance, packet: &[u8], to: Address<'_>) -> io::Result<Vec<u8>> {
        let heads = HEAD * self.method.keys.len() + header::PACKET + usize::from(chance.padding);
        let mut out = Vec::with_capacity(SALT + heads + ADDRESS + packet.len() + TAG);
        if let Some(session) = &self.session {
            session.write(chance, packet, to, &mut out)?;
            return Ok(out);
        }
        let salt = &chance.front[..self.method.salt];
        out.extend(salt);
        to.write(&mut out).map_err(broken)?;
        out.extend(packet);
        let bytes = &mut out[salt.len()..];
        match (self.method.kind, self.method.keys.last()) {
            (Kind::Sealed(seal), Some(key)) => {
                let cipher = Sealing::new(seal, &key.behind_salt(salt));
                let tag = cipher.seal(&[0; NONCE], bytes);
                out.extend(tag);
            }
            (Kind::Unchecked(flow), Some(key)) => {
                let turned = Turning::new(flow, key, salt, true).turn(bytes);
                turned.ok_or_else(|| broken("the packet is too long"))?;
            }
            _ => {}
        }
        Ok(out)
    }

    /// Opens a packet where it is. Gives who sent it, and what it holds.
    pub fn read<'a>(&self, packet: &'a mut [u8], now: u64) -> io::Result<(Address<'a>, &'a [u8])> {
        if let Some(session) = &self.session {
            return session.read(&self.method, packet, now);
        }
        let split = packet.split_at_mut_checked(self.method.salt);
        let (salt, bytes) = split.ok_or_else(too_short)?;
        if self.marks.as_ref().is_some_and(|marks| marks.are_in(salt)) {
            return Err(broken("the packet is our own"));
        }
        let mut opened = match (self.method.kind, self.method.keys.last()) {
            (Kind::Sealed(seal), Some(key)) => {
                let end = bytes.len().checked_sub(TAG).ok_or_else(too_short)?;
                let cipher = Sealing::new(seal, &key.behind_salt(salt));
                let opened = cipher.open(&[0; NONCE], bytes);
                opened.ok_or_else(|| broken(cipher.fails()))?;
                &bytes[..end]
            }
            (Kind::Unchecked(flow), Some(key)) => {
                let turned = Turning::new(flow, key, salt, false).turn(bytes);
                turned.ok_or_else(|| broken("the packet is too long"))?;
                &*bytes
            }
            _ => &*bytes,
        };
        let from = Address::read(&mut opened).map_err(broken)?;
        Ok((from, opened))
    }
}

/// Hears only one address.
struct Only(BoxPackets, SocketAddr);

impl Packets for Only {
    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        packet: &[u8],
        to: SocketAddr,
    ) -> Poll<io::Result<()>> {
        self.0.poll_send(cx, packet, to)
    }

    fn poll_receive(
        &self,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        let start = room.filled().len();
        loop {
            let from = ready!(self.0.poll_receive(cx, room))?;
            if (from.ip().to_canonical(), from.port())
                == (self.1.ip().to_canonical(), self.1.port())
            {
                return Poll::Ready(Ok(from));
            }
            room.set_filled(start);
        }
    }
}

/// A way out for packets through a server. What the server did not seal is dropped, and so is what came before in the edition
/// of 2022. If nothing is sealed, all that can be told is which address it comes from.
pub struct Through {
    post: Post,
    inner: BoxPackets,
    server: SocketAddr,
}

impl Through {
    /// `inner` is what gets packets to the server and back, in whatever way.
    pub fn new(method: Method, inner: BoxPackets, server: SocketAddr) -> Self {
        let mut id = [0; 8];
        random(&mut id);
        // A seal says more than an address, and a server may have several of these.
        let inner = match method.kind {
            Kind::Sealed(_) | Kind::Sealed2022(_) => inner,
            _ => Box::new(Only(inner, server)),
        };
        Self {
            post: Post::new(method, u64::from_be_bytes(id)),
            inner,
            server,
        }
    }
}

impl Packets for Through {
    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        packet: &[u8],
        to: SocketAddr,
    ) -> Poll<io::Result<()>> {
        let to = SocketAddr::new(to.ip().to_canonical(), to.port());
        // If the way is not free it is written once more, with a number of its own. Those left out harm nobody.
        let chance = self.post.chance(packet, to);
        let out = self.post.write(&chance, packet, Address::Ip(to))?;
        self.inner.poll_send(cx, &out, self.server)
    }

    fn poll_receive(
        &self,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        wire::poll_receive(&self.inner, cx, room, |packet| {
            let whole = packet.as_ptr_range();
            match self.post.read(packet, now()) {
                Ok((Address::Ip(from), held)) => Some((from, wire::place(held, &whole))),
                // We can only tell of addresses. What is broken or came before counts for nothing.
                Ok(_) | Err(_) => None,
            }
        })
    }
}
