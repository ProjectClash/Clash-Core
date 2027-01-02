//! The chunks that everything behind the header is cut into: how long one is, what it holds, and padding.

use std::io;

use md5::{Digest, Md5};
use ring::aead::{AES_128_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use shake::{ExtendableOutput, Shake128, Shake128Reader, Update, XofReader};

use super::header::{Session, TAG, derive};
use crate::proxies::wire::broken;

/// How much goes into one chunk, as with the reference.
pub const LONGEST: usize = 15_000;

/// How chunks are made.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Security {
    Aes,
    ChaCha,
    None,
}

/// What a connection is made of.
#[derive(Clone, Copy)]
pub struct Shape {
    pub security: Security,
    /// Whether there are chunks at all.
    pub has_chunks: bool,
    pub pads: bool,
    /// Whether the lengths are sealed. Else they are only hidden.
    pub seals_lengths: bool,
}

impl Shape {
    /// The number of the security and the options, as a request has them.
    pub fn numbers(&self) -> (u8, u8) {
        let security = match self.security {
            Security::Aes => 3,
            Security::ChaCha => 4,
            Security::None => 5,
        };
        let is_sealed = self.security != Security::None;
        let option = u8::from(self.has_chunks)
            | u8::from(is_sealed) << 2
            | u8::from(is_sealed && self.pads) << 3
            | u8::from(is_sealed && self.seals_lengths) << 4;
        (security, option)
    }
}

/// A key that counts what it was used for.
struct Cipher {
    key: LessSafeKey,
    nonce: [u8; 12],
    /// It starts again at 0 after 65,536 chunks. The protocol has no more room, and no other key to go on with.
    count: u16,
}

impl Cipher {
    fn new(security: Security, key: &[u8; 16], nonce: &[u8; 16]) -> Self {
        let key = if security == Security::ChaCha {
            let first = Md5::digest(key);
            let second = Md5::digest(first);
            UnboundKey::new(&CHACHA20_POLY1305, &[first, second].concat())
        } else {
            UnboundKey::new(&AES_128_GCM, key)
        };
        Self {
            key: LessSafeKey::new(key.expect("the key has its length")),
            nonce: std::array::from_fn(|at| nonce[at]),
            count: 0,
        }
    }

    fn next(&mut self) -> Nonce {
        self.nonce[..2].copy_from_slice(&self.count.to_be_bytes());
        self.count = self.count.wrapping_add(1);
        Nonce::assume_unique_for_key(self.nonce)
    }

    /// Seals all that is in `out` from there on.
    fn seal(&mut self, out: &mut Vec<u8>, start: usize) {
        let nonce = self.next();
        let place = &mut out[start..];
        let tag = (self.key).seal_in_place_separate_tag(nonce, Aad::empty(), place);
        out.extend(tag.expect("it is short").as_ref());
    }

    fn open(&mut self, bytes: &mut [u8]) -> io::Result<()> {
        let nonce = self.next();
        let opened = self.key.open_in_place(nonce, Aad::empty(), bytes);
        opened.map(drop).map_err(|_| {
            broken(if self.key.algorithm() == &CHACHA20_POLY1305 {
                "chacha20poly1305: message authentication failed"
            } else {
                "cipher: message authentication failed"
            })
        })
    }
}

/// Chunks of one direction.
pub struct Chunks {
    /// Nobody but the two ends knows what it gives. It hides lengths, and says how long padding is.
    mask: Option<Shake128Reader>,
    hides: bool,
    pads: bool,
    lengths: Option<Cipher>,
    bytes: Option<Cipher>,
}

impl Chunks {
    /// Makes those of one direction. The lengths are sealed with the key of the request in both.
    pub fn new(shape: Shape, request: &Session, own: &Session) -> Self {
        let Shape {
            security,
            pads,
            seals_lengths,
            ..
        } = shape;
        let is_sealed = security != Security::None;
        let pads = is_sealed && pads;
        let lengths = (is_sealed && seals_lengths).then(|| {
            let key = derive(&request.key, &[b"auth_len"]);
            Cipher::new(security, &key, &request.nonce)
        });
        let hides = is_sealed && lengths.is_none();
        let mask = (hides || pads).then(|| {
            let mut mask = Shake128::default();
            mask.update(&own.nonce);
            mask.finalize_xof()
        });
        Self {
            mask,
            hides,
            pads,
            lengths,
            bytes: is_sealed.then(|| Cipher::new(security, &own.key, &own.nonce)),
        }
    }

    fn mask(&mut self) -> u16 {
        let mut bytes = [0; 2];
        if let Some(mask) = &mut self.mask {
            mask.read(&mut bytes);
        }
        u16::from_be_bytes(bytes)
    }

    fn padding(&mut self) -> usize {
        if self.pads {
            usize::from(self.mask() % 64)
        } else {
            0
        }
    }

    /// How many bytes say how long a chunk is.
    pub fn length(&self) -> usize {
        if self.lengths.is_some() { 2 + TAG } else { 2 }
    }

    /// How many bytes are behind what a chunk holds, padding aside.
    pub fn tag(&self) -> usize {
        if self.bytes.is_some() { TAG } else { 0 }
    }

    /// Writes a chunk. It is made of `parts`, one behind the other, and not longer than 65,535 bytes with all else that is
    /// in it.
    pub fn write(
        &mut self,
        parts: &[&[u8]],
        fill: fn(&mut [u8]),
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        let held: usize = parts.iter().map(|part| part.len()).sum();
        let padding = self.padding();
        let whole = held + self.tag() + padding;
        let whole = u16::try_from(whole).map_err(|_| broken("the chunk is too long"))?;
        out.reserve_exact(self.length() + usize::from(whole));
        if self.hides {
            let mask = self.mask();
            out.extend((whole ^ mask).to_be_bytes());
        } else if let Some(lengths) = &mut self.lengths {
            let start = out.len();
            // The tag is always there, and so it is not counted.
            out.extend((whole - TAG as u16).to_be_bytes());
            lengths.seal(out, start);
        } else {
            out.extend(whole.to_be_bytes());
        }
        let start = out.len();
        parts.iter().for_each(|part| out.extend(*part));
        if let Some(bytes) = &mut self.bytes {
            bytes.seal(out, start);
        }
        let start = out.len();
        out.resize(start + padding, 0);
        fill(&mut out[start..]);
        Ok(())
    }

    /// Reads how long a chunk is: what it holds with its tag, and its padding. Nothing at all is the end.
    pub fn read_length(&mut self, bytes: &mut [u8]) -> io::Result<(usize, usize)> {
        if let Some(lengths) = &mut self.lengths {
            lengths.open(bytes)?;
        }
        let mut whole = u16::from_be_bytes([bytes[0], bytes[1]]);
        if self.lengths.is_some() {
            whole = whole.wrapping_add(TAG as u16);
        }
        let padding = self.padding();
        if self.hides {
            whole ^= self.mask();
        }
        let held = usize::from(whole).checked_sub(padding);
        let held = held.ok_or_else(|| {
            broken(format!(
                "bad length chunk: length={whole}, padding={padding}"
            ))
        })?;
        Ok((held, padding))
    }

    /// Opens what a chunk holds. Gives how long that is without its tag.
    pub fn open(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if let Some(cipher) = &mut self.bytes {
            cipher.open(bytes)?;
        }
        Ok(bytes.len() - self.tag())
    }
}
