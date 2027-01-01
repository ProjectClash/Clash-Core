//! What comes first on a connection, either way: who we are and what we want, and that the server heard it.

use std::io;
use std::net::{IpAddr, SocketAddr};

use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use md5::Md5;
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use sha2::{Digest, Sha256};

use crate::proxies::address::Address;
use crate::proxies::user::Id;
use crate::proxies::wire::broken;

pub const TAG: usize = 16;

/// How long a target can be: the port, the kind, and the longest name.
const TARGET: usize = 2 + 1 + 1 + 255;

/// Where bytes and numbers come from that nobody can guess, and the time.
#[derive(Clone, Copy)]
pub struct Chance {
    pub fill: fn(&mut [u8]),
    /// How many bytes are put behind a request, which is less than 16.
    pub padding: fn() -> u8,
    /// Seconds since 1970. It is asked when a request is written, as that may be long after the way was opened.
    pub clock: fn() -> u64,
}

impl Chance {
    pub fn bytes<const N: usize>(&self) -> [u8; N] {
        let mut bytes = [0; N];
        (self.fill)(&mut bytes);
        bytes
    }
}

/// HMAC around the hash that the other keys make, each of them around the one before it. The first is around SHA-256.
fn nested(keys: &[&[u8]], parts: &[&[u8]]) -> [u8; 32] {
    let Some((key, others)) = keys.split_last() else {
        let mut hash = Sha256::new();
        parts.iter().for_each(|part| hash.update(part));
        return hash.finalize().into();
    };
    // No key is longer than a block.
    let (mut inner, mut outer) = ([0x36; 64], [0x5c; 64]);
    for (at, byte) in key.iter().enumerate() {
        inner[at] ^= byte;
        outer[at] ^= byte;
    }
    let parts: Vec<_> = std::iter::once(&inner[..])
        .chain(parts.iter().copied())
        .collect();
    let held = nested(others, &parts);
    nested(others, &[&outer, &held])
}

/// Makes a key or a nonce of a key, for one use.
pub fn derive<const N: usize>(key: &[u8], path: &[&[u8]]) -> [u8; N] {
    let keys = [&[&b"VMess AEAD KDF"[..]], path].concat();
    let whole = nested(&keys, &[key]);
    std::array::from_fn(|at| whole[at])
}

/// The key that stands for a user.
pub fn key(user: &Id) -> Id {
    let hash = Md5::new().chain_update(user);
    hash.chain_update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21")
        .finalize()
        .into()
}

fn cipher(key: &[u8; 16]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&AES_128_GCM, key).expect("the key has its length"))
}

/// Seals something that is sealed only once.
fn seal(key: &[u8; 16], nonce: [u8; 12], with: &[u8], bytes: &[u8], out: &mut Vec<u8>) {
    let start = out.len();
    out.extend(bytes);
    let nonce = Nonce::assume_unique_for_key(nonce);
    let tag = cipher(key).seal_in_place_separate_tag(nonce, Aad::from(with), &mut out[start..]);
    out.extend(tag.expect("it is short").as_ref());
}

fn open(key: &[u8; 16], nonce: [u8; 12], bytes: &mut [u8]) -> io::Result<()> {
    let nonce = Nonce::assume_unique_for_key(nonce);
    let opened = cipher(key).open_in_place(nonce, Aad::empty(), bytes);
    let opened = opened.map(drop);
    opened.map_err(|_| broken("cipher: message authentication failed"))
}

/// CRC-32 as Ethernet has it. What is summed up here is 12 bytes long.
fn crc32(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(!0, |sum, byte| {
        (0..8).fold(sum ^ u32::from(*byte), |sum, _| {
            (sum >> 1) ^ (0xedb8_8320 * (sum & 1))
        })
    })
}

/// FNV-1a.
fn fnv(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0x811c_9dc5, |sum, byte| {
        (sum ^ u32::from(*byte)).wrapping_mul(0x0100_0193)
    })
}

/// Writes a target: the port comes first, and the kinds have numbers of their own.
pub fn put_target(to: &Address<'_>, out: &mut Vec<u8>) -> io::Result<()> {
    match to {
        Address::Ip(to) => {
            out.extend(to.port().to_be_bytes());
            match to.ip().to_canonical() {
                IpAddr::V4(ip) => {
                    out.push(1);
                    out.extend(ip.octets());
                }
                IpAddr::V6(ip) => {
                    out.push(3);
                    out.extend(ip.octets());
                }
            }
        }
        Address::Name(name, port) => {
            let length = u8::try_from(name.len()).map_err(|_| broken("fqdn too long"))?;
            out.extend(port.to_be_bytes());
            out.extend([2, length]);
            out.extend(name.as_bytes());
        }
    }
    Ok(())
}

/// Reads who sent a packet. A name is nobody that a packet comes from.
pub fn take_target(bytes: &[u8]) -> io::Result<Option<SocketAddr>> {
    let short = || broken("unexpected EOF");
    let (port, rest) = bytes.split_first_chunk().ok_or_else(short)?;
    let (kind, rest) = rest.split_first().ok_or_else(short)?;
    let ip: IpAddr = match kind {
        1 => (*rest.first_chunk::<4>().ok_or_else(short)?).into(),
        2 => return Ok(None),
        3 => (*rest.first_chunk::<16>().ok_or_else(short)?).into(),
        other => return Err(broken(format!("unknown address family: {other}"))),
    };
    let port = u16::from_be_bytes(*port);
    Ok(Some(SocketAddr::new(ip.to_canonical(), port)))
}

/// What a server is asked for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Connect = 1,
    Packets = 2,
    /// Frames, of which each holds a packet.
    Frames = 3,
}

/// What both ends know of a connection.
#[derive(Clone, Copy)]
pub struct Session {
    pub key: [u8; 16],
    pub nonce: [u8; 16],
    /// What the server has to say first.
    pub sign: u8,
}

/// What a request says, besides who asks.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub command: Command,
    /// Frames say it themselves.
    pub to: Option<Address<'a>>,
    pub security: u8,
    pub option: u8,
}

impl Request<'_> {
    /// Writes it for the key of a user.
    pub fn write(self, user: &[u8; 16], chance: Chance, out: &mut Vec<u8>) -> io::Result<Session> {
        let (key, nonce) = (chance.bytes(), chance.bytes());
        let mut who = [0; 16];
        who[..8].copy_from_slice(&(chance.clock)().to_be_bytes());
        who[8..12].copy_from_slice(&chance.bytes::<4>());
        let sum = crc32(&who[..12]);
        who[12..].copy_from_slice(&sum.to_be_bytes());
        let block = Aes128::new(&derive::<16>(user, &[b"AES Auth ID Encryption"]).into());
        let mut sealed = who.into();
        block.encrypt_block(&mut sealed);
        who = sealed.into();
        let once = chance.bytes::<8>();
        let [sign] = chance.bytes::<1>();
        let padding = (chance.padding)();

        let mut held = Vec::with_capacity(38 + TARGET + 15 + 4);
        held.push(1);
        held.extend(nonce);
        held.extend(key);
        held.extend([sign, self.option, padding << 4 | self.security, 0]);
        held.push(self.command as u8);
        if let Some(to) = &self.to {
            put_target(to, &mut held)?;
        }
        held.resize(held.len() + usize::from(padding), 0);
        held.extend(fnv(&held).to_be_bytes());

        out.reserve_exact(16 + 2 + TAG + 8 + held.len() + TAG);
        out.extend(who);
        let length = (held.len() as u16).to_be_bytes();
        let parts = |name: &'static [u8]| [name, &who, &once];
        let (names, nonces) = (
            parts(b"VMess Header AEAD Key_Length"),
            parts(b"VMess Header AEAD Nonce_Length"),
        );
        seal(
            &derive(user, &names),
            derive(user, &nonces),
            &who,
            &length,
            out,
        );
        out.extend(once);
        let (names, nonces) = (
            parts(b"VMess Header AEAD Key"),
            parts(b"VMess Header AEAD Nonce"),
        );
        seal(
            &derive(user, &names),
            derive(user, &nonces),
            &who,
            &held,
            out,
        );
        Ok(Session { key, nonce, sign })
    }
}

impl Session {
    /// The key and the nonce of what comes back.
    pub fn answer(&self) -> Self {
        let half = |bytes: &[u8; 16]| {
            let whole = Sha256::digest(bytes);
            std::array::from_fn(|at| whole[at])
        };
        Self {
            key: half(&self.key),
            nonce: half(&self.nonce),
            sign: self.sign,
        }
    }

    /// Opens how long the first part of an answer is. This is that of the answer.
    pub fn open_length(&self, bytes: &mut [u8]) -> io::Result<usize> {
        let key = derive(&self.key, &[b"AEAD Resp Header Len Key"]);
        let nonce = derive(&self.nonce, &[b"AEAD Resp Header Len IV"]);
        open(&key, nonce, bytes)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]).into())
    }

    /// Opens the first part of an answer. What it asks us to do is left out, as in the reference.
    pub fn open_first(&self, bytes: &mut [u8]) -> io::Result<()> {
        let key = derive(&self.key, &[b"AEAD Resp Header Key"]);
        let nonce = derive(&self.nonce, &[b"AEAD Resp Header IV"]);
        open(&key, nonce, bytes)?;
        if bytes.len() == TAG || bytes[0] != self.sign {
            return Err(broken("bad response header"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{crc32, derive, fnv, key};
    use crate::proxies::user;

    /// The first two were written by `Key` and `KDF` of the reference.
    #[test]
    fn keys_and_sums_are_the_usual_ones() {
        let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
        let user = user::id("00010203-0405-0607-0809-0a0b0c0d0e0f");
        assert_eq!(hex(&key(&user)), "8e12bc156ecaf05b7f0a83a21aa77742");
        assert_eq!(
            hex(&derive::<32>(b"key", &[b"salt", b"a", b"b"])),
            "0e98d4b6394c6612e5dd3a34f9368fbf5cc5f0784b4497dae773fc902c0a3682"
        );
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(fnv(b"foobar"), 0xbf9c_f968);
    }
}
