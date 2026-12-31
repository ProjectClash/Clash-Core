//! What encrypts. The ciphers themselves come from other crates.
//!
//! None of this asks for memory: packets have a key each, so that a cipher is made for every one of them.

use aes::{Aes128, Aes192, Aes256};
use cfb_mode::cipher::{InnerIvInit, KeyIvInit, StreamCipher};
use chacha20poly1305::ChaCha8Poly1305;
use chacha20poly1305::aead::array::Array;
use chacha20poly1305::aead::common::KeySizeUser;
use chacha20poly1305::aead::consts::{U12, U16, U24, U32};
use chacha20poly1305::aead::inout::InOutBuf;
use chacha20poly1305::aead::{self, AeadCore, AeadInOut, KeyInit, TagPosition};
use ring::aead::{AES_128_GCM, AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, UnboundKey};

/// How many bytes show that nothing was changed. They are the same for every cipher.
pub const TAG: usize = 16;
/// How long the longest nonce is.
pub const NONCE: usize = 32;

type Tag = [u8; TAG];

fn seal_plain<C: AeadInOut<TagSize = U16>>(
    cipher: &C,
    nonce: &[u8; NONCE],
    bytes: &mut [u8],
) -> Option<Tag> {
    let nonce = Array::try_from(nonce.get(..Array::<u8, C::NonceSize>::default().len())?).ok()?;
    let tag = cipher.encrypt_inout_detached(&nonce, b"", bytes.into());
    Some(tag.ok()?.into())
}

fn open_plain<C: AeadInOut<TagSize = U16>>(
    cipher: &C,
    nonce: &[u8; NONCE],
    sealed: &mut [u8],
) -> Option<()> {
    let nonce = Array::try_from(nonce.get(..Array::<u8, C::NonceSize>::default().len())?).ok()?;
    let (bytes, tag) = sealed.split_last_chunk_mut::<TAG>()?;
    let tag = Array::from(*tag);
    let opened = cipher.decrypt_inout_detached(&nonce, b"", bytes.into(), &tag);
    opened.ok()
}

/// ChaCha8 with a long nonce, as mihomo has it: the key for the rest of the nonce is made with all 20 rounds. The crate
/// makes it with 8.
pub struct XChaCha8(chacha20::Key);

impl KeySizeUser for XChaCha8 {
    type KeySize = U32;
}

impl KeyInit for XChaCha8 {
    fn new(key: &chacha20::Key) -> Self {
        Self(*key)
    }
}

impl AeadCore for XChaCha8 {
    type NonceSize = U24;
    type TagSize = U16;
    const TAG_POSITION: TagPosition = TagPosition::Postfix;
}

impl XChaCha8 {
    fn with(&self, nonce: &Array<u8, U24>) -> (ChaCha8Poly1305, Array<u8, U12>) {
        let (mut front, mut rest) = (Array::default(), Array::default());
        front.copy_from_slice(&nonce[..16]);
        rest[4..].copy_from_slice(&nonce[16..]);
        let key = chacha20::hchacha::<chacha20::R20>(&self.0, &front);
        (ChaCha8Poly1305::new(&key), rest)
    }
}

impl AeadInOut for XChaCha8 {
    fn encrypt_inout_detached(
        &self,
        nonce: &Array<u8, U24>,
        more: &[u8],
        bytes: InOutBuf<'_, '_, u8>,
    ) -> aead::Result<Array<u8, U16>> {
        let (cipher, nonce) = self.with(nonce);
        cipher.encrypt_inout_detached(&nonce, more, bytes)
    }

    fn decrypt_inout_detached(
        &self,
        nonce: &Array<u8, U24>,
        more: &[u8],
        bytes: InOutBuf<'_, '_, u8>,
        tag: &Array<u8, U16>,
    ) -> aead::Result<()> {
        let (cipher, nonce) = self.with(nonce);
        cipher.decrypt_inout_detached(&nonce, more, bytes, tag)
    }
}

fn quick_nonce(nonce: &[u8; NONCE]) -> Option<ring::aead::Nonce> {
    ring::aead::Nonce::try_assume_unique_for_key(&nonce[..12]).ok()
}

/// Ciphers of ring where it has them, as it is by far the fastest, and of crates in Rust alone for the others.
macro_rules! sealing {
    ($($kind:ident($cipher:ty) = $($name:literal)|+, $fails:literal;)+) => {
        /// Seals bytes, so that nobody can read or change them.
        #[allow(clippy::large_enum_variant, reason = "a box would be memory asked for with every packet")]
        pub enum Sealing {
            Quick(LessSafeKey, &'static str),
            $($kind($cipher),)+
        }

        impl Sealing {
            fn plain(name: &str, key: &[u8]) -> Option<Self> {
                match name {
                    $($($name)|+ => Some(Self::$kind(KeyInit::new_from_slice(key).ok()?)),)+
                    _ => None,
                }
            }

            /// Encrypts bytes where they are, and gives what shows that nobody changed them. The nonce takes as much of
            /// the bytes given as it needs. `None` if there are too many bytes.
            pub fn seal(&self, nonce: &[u8; NONCE], bytes: &mut [u8]) -> Option<Tag> {
                match self {
                    Self::Quick(key, _) => {
                        let nonce = quick_nonce(nonce)?;
                        let tag = key.seal_in_place_separate_tag(nonce, Aad::empty(), bytes);
                        tag.ok()?.as_ref().try_into().ok()
                    }
                    $(Self::$kind(cipher) => seal_plain(cipher, nonce, bytes),)+
                }
            }

            /// Decrypts bytes where they are. The tag is behind them. `None` if they are not as they were sealed.
            pub fn open(&self, nonce: &[u8; NONCE], sealed: &mut [u8]) -> Option<()> {
                match self {
                    Self::Quick(key, _) => {
                        let nonce = quick_nonce(nonce)?;
                        key.open_in_place(nonce, Aad::empty(), sealed).ok()?;
                        Some(())
                    }
                    $(Self::$kind(cipher) => open_plain(cipher, nonce, sealed),)+
                }
            }

            /// How mihomo says that bytes were changed, or the key is another one.
            pub fn fails(&self) -> &'static str {
                match self {
                    Self::Quick(_, fails) => fails,
                    $(Self::$kind(_) => $fails,)+
                }
            }
        }
    };
}

sealing! {
    Aes192Gcm(aes_gcm::AesGcm<Aes192, U12>) = "aes-192-gcm", "cipher: message authentication failed";
    XChaCha20(chacha20poly1305::XChaCha20Poly1305) = "xchacha20-ietf-poly1305", "chacha20poly1305: message authentication failed";
    ChaCha8(chacha20poly1305::ChaCha8Poly1305) = "chacha8-ietf-poly1305" | "chacha8-poly1305", "chacha20poly1305: message authentication failed";
    XChaCha8(XChaCha8) = "xchacha8-ietf-poly1305", "chacha20poly1305: message authentication failed";
    Aes128Ccm(ccm::Ccm<Aes128, U16, U12>) = "aes-128-ccm", "ccm: message authentication failed";
    Aes192Ccm(ccm::Ccm<Aes192, U16, U12>) = "aes-192-ccm", "ccm: message authentication failed";
    Aes256Ccm(ccm::Ccm<Aes256, U16, U12>) = "aes-256-ccm", "ccm: message authentication failed";
    Aes128GcmSiv(aes_gcm_siv::Aes128GcmSiv) = "aes-128-gcm-siv", "siv: message authentication failure";
    Aes256GcmSiv(aes_gcm_siv::Aes256GcmSiv) = "aes-256-gcm-siv", "siv: message authentication failure";
    Aegis128L(aegis::compat::rustcrypto_traits_06::Aegis128L<TAG>) = "aegis-128l", "aegis: message authentication failure";
    Aegis256(aegis::compat::rustcrypto_traits_06::Aegis256<TAG>) = "aegis-256", "aegis: message authentication failure";
    DeoxysII(deoxys::DeoxysII256) = "deoxys-ii-256-128", "deoxysii: message authentication failure";
}

impl Sealing {
    /// Makes the sealing cipher of a name with its key. `None` if there is none here.
    ///
    /// What mihomo has beyond these has no crate that is looked after and under a license that fits: `aez-384`,
    /// `lea-*-gcm`, `rabbit128-poly1305`, and `ascon128` and `ascon128a`, which are older than the standard.
    pub fn new(name: &str, key: &[u8]) -> Option<Self> {
        let name = name.strip_prefix("2022-blake3-").unwrap_or(name);
        let (kind, fails) = match name {
            "aes-128-gcm" => (&AES_128_GCM, "cipher: message authentication failed"),
            "aes-256-gcm" => (&AES_256_GCM, "cipher: message authentication failed"),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => (
                &CHACHA20_POLY1305,
                "chacha20poly1305: message authentication failed",
            ),
            _ => return Self::plain(name, key),
        };
        let key = UnboundKey::new(kind, key).ok()?;
        Some(Self::Quick(LessSafeKey::new(key), fails))
    }

    /// The cipher for the packets of the edition of 2022 that share one key, with a long nonce by chance.
    pub fn long(name: &str, key: &[u8]) -> Option<Self> {
        match name {
            "2022-blake3-chacha20-poly1305" => Self::plain("xchacha20-ietf-poly1305", key),
            "2022-blake3-chacha8-poly1305" => Self::plain("xchacha8-ietf-poly1305", key),
            _ => None,
        }
    }
}

macro_rules! turning {
    ($($kind:ident($cipher:ty) = $name:literal;)+) => {
        /// Encrypts or decrypts the bytes that come next, without any check.
        #[allow(clippy::large_enum_variant, reason = "a box would be memory asked for with every packet")]
        pub enum Turning {
            $($kind($cipher),)+
            Rc4(rc4::Rc4),
            Encrypts128(cfb_mode::BufEncryptor<Aes128>),
            Encrypts192(cfb_mode::BufEncryptor<Aes192>),
            Encrypts256(cfb_mode::BufEncryptor<Aes256>),
            Decrypts128(cfb_mode::BufDecryptor<Aes128>),
            Decrypts192(cfb_mode::BufDecryptor<Aes192>),
            Decrypts256(cfb_mode::BufDecryptor<Aes256>),
        }

        impl Turning {
            /// Makes the cipher of a name. `None` if there is none here.
            pub fn new(name: &str, key: &[u8], salt: &[u8], encrypts: bool) -> Option<Self> {
                Some(match (name, encrypts) {
                    $(($name, _) => Self::$kind(KeyIvInit::new_from_slices(key, salt).ok()?),)+
                    ("rc4-md5", _) => {
                        Self::Rc4(KeyInit::new_from_slice(&super::keys::md5(&[key, salt])).ok()?)
                    }
                    ("aes-128-cfb", true) => Self::Encrypts128(feedback(key, salt)?),
                    ("aes-192-cfb", true) => Self::Encrypts192(feedback(key, salt)?),
                    ("aes-256-cfb", true) => Self::Encrypts256(feedback(key, salt)?),
                    ("aes-128-cfb", false) => Self::Decrypts128(feedback(key, salt)?),
                    ("aes-192-cfb", false) => Self::Decrypts192(feedback(key, salt)?),
                    ("aes-256-cfb", false) => Self::Decrypts256(feedback(key, salt)?),
                    _ => return None,
                })
            }

            /// Goes on where it was, over bytes where they are. `None` once its keystream is used up: to begin again from
            /// the start of it, as mihomo does, would give away what is encrypted.
            pub fn turn(&mut self, bytes: &mut [u8]) -> Option<()> {
                match self {
                    $(Self::$kind(cipher) => cipher.try_apply_keystream(bytes).ok()?,)+
                    Self::Rc4(cipher) => cipher.try_apply_keystream(bytes).ok()?,
                    Self::Encrypts128(cipher) => cipher.encrypt(bytes),
                    Self::Encrypts192(cipher) => cipher.encrypt(bytes),
                    Self::Encrypts256(cipher) => cipher.encrypt(bytes),
                    Self::Decrypts128(cipher) => cipher.decrypt(bytes),
                    Self::Decrypts192(cipher) => cipher.decrypt(bytes),
                    Self::Decrypts256(cipher) => cipher.decrypt(bytes),
                }
                Some(())
            }
        }
    };
}

fn feedback<M: InnerIvInit<Inner: KeyInit>>(key: &[u8], salt: &[u8]) -> Option<M> {
    M::inner_iv_slice_init(KeyInit::new_from_slice(key).ok()?, salt).ok()
}

turning! {
    Aes128Ctr(ctr::Ctr128BE<Aes128>) = "aes-128-ctr";
    Aes192Ctr(ctr::Ctr128BE<Aes192>) = "aes-192-ctr";
    Aes256Ctr(ctr::Ctr128BE<Aes256>) = "aes-256-ctr";
    ChaCha20(chacha20::ChaCha20) = "chacha20-ietf";
    XChaCha20(chacha20::XChaCha20) = "xchacha20";
    OldChaCha20(chacha20::ChaCha20Legacy) = "chacha20";
}
