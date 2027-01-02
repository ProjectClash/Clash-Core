//! How keys are made from others.

use std::ops::Deref;

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use hkdf::Hkdf;
use md5::{Digest, Md5};
use sha1::Sha1;

/// How long the longest key is.
const LONGEST: usize = 32;

/// A key of up to 32 bytes.
#[derive(Clone)]
pub struct Key([u8; LONGEST], usize);

impl Deref for Key {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0[..self.1]
    }
}

impl Key {
    /// `None` if it is longer than any cipher takes.
    pub fn new(bytes: &[u8]) -> Option<Self> {
        let mut key = [0; LONGEST];
        key.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(Self(key, bytes.len()))
    }

    /// The key that a password stands for.
    pub fn of_password(password: &[u8], length: usize) -> Self {
        let first = md5(&[password]);
        let mut key = [0; LONGEST];
        key[..16].copy_from_slice(&first);
        key[16..].copy_from_slice(&md5(&[&first, password]));
        Self(key, length.min(LONGEST))
    }

    /// The key for what stands behind a salt.
    pub fn behind_salt(&self, salt: &[u8]) -> Self {
        let mut own = [0; LONGEST];
        Hkdf::<Sha1>::new(Some(salt), self)
            .expand(b"ss-subkey", &mut own[..self.1])
            .expect("it is no longer than 5100 bytes");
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

    /// What stands for a key where it must not be seen.
    pub fn name(&self) -> [u8; 16] {
        let hash = blake3::hash(self);
        std::array::from_fn(|at| hash.as_bytes()[at])
    }
}

pub fn md5(parts: &[&[u8]]) -> [u8; 16] {
    let mut hash = Md5::new();
    parts.iter().for_each(|part| hash.update(part));
    hash.finalize().into()
}

/// AES for one block. Keys of 16 bytes are for the short one, and those of 32 for the long one.
pub enum Block {
    Short(Aes128),
    Long(Aes256),
}

impl Block {
    pub fn new(key: &Key) -> Self {
        match Aes128::new_from_slice(key) {
            Ok(aes) => Self::Short(aes),
            Err(_) => Self::Long(Aes256::new(&key.0.into())),
        }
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
