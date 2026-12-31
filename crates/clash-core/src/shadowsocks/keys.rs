//! How keys are made from others.

use std::io;

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use hkdf::Hkdf;
use md5::{Digest, Md5};
use ring::rand::{SecureRandom, SystemRandom};
use sha1::Sha1;

/// Fills bytes by chance.
pub fn random(bytes: &mut [u8]) -> io::Result<()> {
    let filled = SystemRandom::new().fill(bytes);
    filled.map_err(|_| io::Error::other("the system gives no random bytes"))
}

/// Bytes by chance.
pub fn some<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    random(&mut bytes)?;
    Ok(bytes)
}

/// A key of up to 32 bytes.
#[derive(Clone)]
pub struct Key([u8; 32], usize);

impl std::ops::Deref for Key {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0[..self.1]
    }
}

impl Key {
    /// `None` if it is longer than any cipher takes.
    pub fn new(bytes: &[u8]) -> Option<Self> {
        let mut key = [0; 32];
        key.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(Self(key, bytes.len()))
    }

    /// The key that a password stands for.
    pub fn of_password(password: &[u8], length: usize) -> Self {
        let first = md5(&[password]);
        let mut key = [0; 32];
        key[..16].copy_from_slice(&first);
        key[16..].copy_from_slice(&md5(&[&first, password]));
        Self(key, length.min(32))
    }

    /// The key for what stands behind a salt.
    pub fn behind_salt(&self, salt: &[u8]) -> Self {
        let mut own = [0; 32];
        // It fails for more than 5100 bytes.
        let _ = Hkdf::<Sha1>::new(Some(salt), self).expand(b"ss-subkey", &mut own[..self.1]);
        Self(own, self.1)
    }

    fn derived(&self, what: &str, salt: &[u8]) -> Self {
        let mut hash = blake3::Hasher::new_derive_key(what);
        hash.update(self).update(salt);
        Self(hash.finalize().into(), self.1)
    }

    /// The key of the edition of 2022 for what stands behind a salt, or for a session.
    pub fn of_session(&self, salt: &[u8]) -> Self {
        self.derived("shadowsocks 2022 session subkey", salt)
    }

    /// The key that hides who is meant behind a salt.
    pub fn of_identity(&self, salt: &[u8]) -> Self {
        self.derived("shadowsocks 2022 identity subkey", salt)
    }
}

pub fn md5(parts: &[&[u8]]) -> [u8; 16] {
    let mut hash = Md5::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

/// What stands for a key where it must not be seen.
pub fn name(key: &[u8]) -> [u8; 16] {
    let mut name = [0; 16];
    name.copy_from_slice(&blake3::hash(key).as_bytes()[..16]);
    name
}

/// AES for one block, with a key of 16 or 32 bytes.
pub enum Block {
    Short(Aes128),
    Long(Aes256),
}

impl Block {
    pub fn new(key: &[u8]) -> io::Result<Self> {
        let short = Aes128::new_from_slice(key).map(Self::Short);
        short
            .or_else(|_| Aes256::new_from_slice(key).map(Self::Long))
            .map_err(io::Error::other)
    }

    pub fn encrypt(&self, block: &mut [u8; 16]) {
        match self {
            Self::Short(aes) => aes.encrypt_block(block.into()),
            Self::Long(aes) => aes.encrypt_block(block.into()),
        }
    }

    pub fn decrypt(&self, block: &mut [u8; 16]) {
        match self {
            Self::Short(aes) => aes.decrypt_block(block.into()),
            Self::Long(aes) => aes.decrypt_block(block.into()),
        }
    }
}
