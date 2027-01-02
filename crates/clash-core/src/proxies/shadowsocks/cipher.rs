//! What encrypts. The ciphers themselves come from other crates: from ring where it has them, as it is by far the fastest of
//! those that are here, and from crates in Rust alone for the others.
//!
//! None of this asks for memory: packets have a key each, so that a cipher is made for every one of them.

use aes::{Aes128, Aes192, Aes256};
use aes_gcm::AesGcm;
use aes_gcm::aead::array::Array;
use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{AeadInOut, KeyInit};
use cfb_mode::cipher::{InnerIvInit, KeyIvInit, StreamCipher};
use chacha20::{R20, hchacha};
use chacha20poly1305::ChaCha8Poly1305;
use ring::aead::{
    AES_128_GCM, AES_256_GCM, Aad, Algorithm, CHACHA20_POLY1305, LessSafeKey, UnboundKey,
};

use super::keys::{Key, md5};

/// How many bytes show that nothing was changed. They are the same for every cipher.
pub const TAG: usize = 16;
/// How long the longest nonce is. The others take as much of it as they need.
pub const NONCE: usize = 24;

type Tag = [u8; TAG];

/// A cipher that seals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seal {
    Aes128,
    Aes192,
    Aes256,
    ChaCha20,
    XChaCha20,
    ChaCha8,
    XChaCha8,
}

impl Seal {
    /// The same with a nonce that is long enough to be made by chance. AES has none.
    pub fn long(self) -> Option<Self> {
        match self {
            Self::ChaCha20 => Some(Self::XChaCha20),
            Self::ChaCha8 => Some(Self::XChaCha8),
            _ => None,
        }
    }
}

/// Seals bytes, so that nobody can read or change them.
#[allow(
    clippy::large_enum_variant,
    reason = "a box would be memory asked for with every packet"
)]
pub enum Sealing {
    Quick(LessSafeKey),
    Aes192(AesGcm<Aes192, U12>),
    ChaCha8(ChaCha8Poly1305),
    /// Each nonce has a key of its own, for the cipher that is named here.
    Long(chacha20::Key, Seal),
}

fn quick(kind: &'static Algorithm, key: &[u8]) -> Sealing {
    let key = UnboundKey::new(kind, key).expect("the key has its length");
    Sealing::Quick(LessSafeKey::new(key))
}

/// None of these ciphers takes more than 64 GiB at once.
const SHORT: &str = "no chunk and no packet is that long";

/// The first bytes.
fn front<const N: usize>(bytes: &[u8]) -> [u8; N] {
    std::array::from_fn(|at| bytes[at])
}

fn seal_plain(cipher: &impl AeadInOut, nonce: &[u8; NONCE], bytes: &mut [u8]) -> Tag {
    let nonce = Array::from_fn(|at| nonce[at]);
    let tag = cipher.encrypt_inout_detached(&nonce, b"", bytes.into());
    front(&tag.expect(SHORT))
}

fn open_plain(cipher: &impl AeadInOut, nonce: &[u8; NONCE], sealed: &mut [u8]) -> Option<()> {
    let nonce = Array::from_fn(|at| nonce[at]);
    let (bytes, tag) = sealed.split_last_chunk_mut::<TAG>()?;
    let tag = Array::from_fn(|at| tag[at]);
    let opened = cipher.decrypt_inout_detached(&nonce, b"", bytes.into(), &tag);
    opened.ok()
}

/// The cipher and the nonce that stand for a key with a long nonce. That key is made with all 20 rounds, also for ChaCha8.
fn short(key: &chacha20::Key, seal: Seal, nonce: &[u8; NONCE]) -> (Sealing, [u8; NONCE]) {
    let key = hchacha::<R20>(key, &front::<16>(nonce).into());
    let cipher = if seal == Seal::ChaCha8 {
        Sealing::ChaCha8(ChaCha8Poly1305::new(&key))
    } else {
        quick(&CHACHA20_POLY1305, &key)
    };
    let mut rest = [0; NONCE];
    rest[4..12].copy_from_slice(&nonce[16..]);
    (cipher, rest)
}

impl Sealing {
    /// `key` is as long as [`METHODS`](super::method::METHODS) says.
    pub fn new(seal: Seal, key: &Key) -> Self {
        let whole = || front::<32>(key).into();
        match seal {
            Seal::Aes128 => quick(&AES_128_GCM, key),
            Seal::Aes192 => Self::Aes192(AesGcm::new(&front::<24>(key).into())),
            Seal::Aes256 => quick(&AES_256_GCM, key),
            Seal::ChaCha20 => quick(&CHACHA20_POLY1305, key),
            Seal::ChaCha8 => Self::ChaCha8(ChaCha8Poly1305::new(&whole())),
            Seal::XChaCha20 => Self::Long(whole(), Seal::ChaCha20),
            Seal::XChaCha8 => Self::Long(whole(), Seal::ChaCha8),
        }
    }

    /// Encrypts bytes where they are, and gives what shows that nobody changed them.
    pub fn seal(&self, nonce: &[u8; NONCE], bytes: &mut [u8]) -> Tag {
        match self {
            Self::Quick(key) => {
                let nonce = ring::aead::Nonce::assume_unique_for_key(front(nonce));
                let tag = key.seal_in_place_separate_tag(nonce, Aad::empty(), bytes);
                front(tag.expect(SHORT).as_ref())
            }
            Self::Aes192(cipher) => seal_plain(cipher, nonce, bytes),
            Self::ChaCha8(cipher) => seal_plain(cipher, nonce, bytes),
            Self::Long(key, seal) => {
                let (cipher, nonce) = short(key, *seal, nonce);
                cipher.seal(&nonce, bytes)
            }
        }
    }

    /// Decrypts bytes where they are. The tag is behind them. `None` if they are not as they were sealed.
    pub fn open(&self, nonce: &[u8; NONCE], sealed: &mut [u8]) -> Option<()> {
        match self {
            Self::Quick(key) => {
                let nonce = ring::aead::Nonce::assume_unique_for_key(front(nonce));
                let opened = key.open_in_place(nonce, Aad::empty(), sealed);
                opened.ok().map(drop)
            }
            Self::Aes192(cipher) => open_plain(cipher, nonce, sealed),
            Self::ChaCha8(cipher) => open_plain(cipher, nonce, sealed),
            Self::Long(key, seal) => {
                let (cipher, nonce) = short(key, *seal, nonce);
                cipher.open(&nonce, sealed)
            }
        }
    }

    /// How mihomo says that bytes were changed, or the key is another one.
    pub fn fails(&self) -> &'static str {
        match self {
            Self::Quick(key) if key.algorithm() != &CHACHA20_POLY1305 => {
                "cipher: message authentication failed"
            }
            Self::Aes192(_) => "cipher: message authentication failed",
            _ => "chacha20poly1305: message authentication failed",
        }
    }
}

/// A cipher that only encrypts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    Aes128Ctr,
    Aes192Ctr,
    Aes256Ctr,
    Aes128Cfb,
    Aes192Cfb,
    Aes256Cfb,
    Rc4Md5,
    ChaCha20,
    XChaCha20,
    /// With a nonce of 8 bytes, as it was before it became a standard.
    OldChaCha20,
}

/// Encrypts or decrypts the bytes that come next, without any check.
#[allow(
    clippy::large_enum_variant,
    reason = "a box would be memory asked for with every packet"
)]
pub enum Turning {
    Aes128Ctr(ctr::Ctr128BE<Aes128>),
    Aes192Ctr(ctr::Ctr128BE<Aes192>),
    Aes256Ctr(ctr::Ctr128BE<Aes256>),
    Encrypts128(cfb_mode::BufEncryptor<Aes128>),
    Encrypts192(cfb_mode::BufEncryptor<Aes192>),
    Encrypts256(cfb_mode::BufEncryptor<Aes256>),
    Decrypts128(cfb_mode::BufDecryptor<Aes128>),
    Decrypts192(cfb_mode::BufDecryptor<Aes192>),
    Decrypts256(cfb_mode::BufDecryptor<Aes256>),
    Rc4(rc4::Rc4),
    ChaCha20(chacha20::ChaCha20),
    XChaCha20(chacha20::XChaCha20),
    OldChaCha20(chacha20::ChaCha20Legacy),
}

const FITS: &str = "the key and the salt have their length";

fn counting<C: KeyIvInit>(key: &[u8], salt: &[u8]) -> C {
    C::new_from_slices(key, salt).expect(FITS)
}

fn feedback<M: InnerIvInit<Inner: KeyInit>>(key: &[u8], salt: &[u8]) -> M {
    let inner = KeyInit::new_from_slice(key).expect(FITS);
    M::inner_iv_slice_init(inner, salt).expect(FITS)
}

impl Turning {
    /// `key` and `salt` are as long as [`METHODS`](super::method::METHODS) says.
    pub fn new(flow: Flow, key: &Key, salt: &[u8], encrypts: bool) -> Self {
        match (flow, encrypts) {
            (Flow::Aes128Ctr, _) => Self::Aes128Ctr(counting(key, salt)),
            (Flow::Aes192Ctr, _) => Self::Aes192Ctr(counting(key, salt)),
            (Flow::Aes256Ctr, _) => Self::Aes256Ctr(counting(key, salt)),
            (Flow::Aes128Cfb, true) => Self::Encrypts128(feedback(key, salt)),
            (Flow::Aes192Cfb, true) => Self::Encrypts192(feedback(key, salt)),
            (Flow::Aes256Cfb, true) => Self::Encrypts256(feedback(key, salt)),
            (Flow::Aes128Cfb, false) => Self::Decrypts128(feedback(key, salt)),
            (Flow::Aes192Cfb, false) => Self::Decrypts192(feedback(key, salt)),
            (Flow::Aes256Cfb, false) => Self::Decrypts256(feedback(key, salt)),
            (Flow::Rc4Md5, _) => {
                Self::Rc4(KeyInit::new_from_slice(&md5(&[key, salt])).expect(FITS))
            }
            (Flow::ChaCha20, _) => Self::ChaCha20(counting(key, salt)),
            (Flow::XChaCha20, _) => Self::XChaCha20(counting(key, salt)),
            (Flow::OldChaCha20, _) => Self::OldChaCha20(counting(key, salt)),
        }
    }

    /// Goes on where it was, over bytes where they are. `None` once its keystream is used up: to begin again from the start
    /// of it, as mihomo does, would give away what is encrypted.
    pub fn turn(&mut self, bytes: &mut [u8]) -> Option<()> {
        let turned = match self {
            Self::Aes128Ctr(cipher) => cipher.try_apply_keystream(bytes),
            Self::Aes192Ctr(cipher) => cipher.try_apply_keystream(bytes),
            Self::Aes256Ctr(cipher) => cipher.try_apply_keystream(bytes),
            Self::Encrypts128(cipher) => {
                cipher.encrypt(bytes);
                Ok(())
            }
            Self::Encrypts192(cipher) => {
                cipher.encrypt(bytes);
                Ok(())
            }
            Self::Encrypts256(cipher) => {
                cipher.encrypt(bytes);
                Ok(())
            }
            Self::Decrypts128(cipher) => {
                cipher.decrypt(bytes);
                Ok(())
            }
            Self::Decrypts192(cipher) => {
                cipher.decrypt(bytes);
                Ok(())
            }
            Self::Decrypts256(cipher) => {
                cipher.decrypt(bytes);
                Ok(())
            }
            Self::Rc4(cipher) => cipher.try_apply_keystream(bytes),
            Self::ChaCha20(cipher) => cipher.try_apply_keystream(bytes),
            Self::XChaCha20(cipher) => cipher.try_apply_keystream(bytes),
            Self::OldChaCha20(cipher) => cipher.try_apply_keystream(bytes),
        };
        turned.ok()
    }
}
