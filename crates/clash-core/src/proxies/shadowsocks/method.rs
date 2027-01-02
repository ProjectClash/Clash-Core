//! The ciphers there are, and their keys.

use super::cipher::{Flow, Seal};
use super::keys::Key;
use crate::base64::{self, Letters};

/// How a cipher is used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Nothing is encrypted.
    Plain,
    /// Sealed chunks, with a key made from the password.
    Sealed(Seal),
    /// The edition of 2022, with keys that are written out.
    Sealed2022(Seal),
    /// Encrypted without any check, as in the beginning.
    Unchecked(Flow),
    /// The reference has it, and this core has not.
    Unspoken { is_2022: bool },
}

/// A cipher, with the keys of a server.
#[derive(Clone)]
pub struct Method {
    pub kind: Kind,
    /// None if nothing is encrypted, and one if a password stands for it. In the edition of 2022 the last is the user's, and
    /// those before it lead there.
    pub keys: Vec<Key>,
    /// How many bytes of chance stand in front.
    pub salt: usize,
}

/// All that mihomo v1.19.36 knows, with the bytes of a key and of a salt.
pub const METHODS: [(&str, Kind, usize, usize); 39] = {
    use Kind::{Plain, Sealed, Sealed2022, Unchecked, Unspoken};
    const OTHER: Kind = Unspoken { is_2022: false };
    const OTHER_2022: Kind = Unspoken { is_2022: true };
    [
        ("none", Plain, 0, 0),
        ("aes-128-gcm", Sealed(Seal::Aes128), 16, 16),
        ("aes-192-gcm", Sealed(Seal::Aes192), 24, 24),
        ("aes-256-gcm", Sealed(Seal::Aes256), 32, 32),
        ("chacha20-ietf-poly1305", Sealed(Seal::ChaCha20), 32, 32),
        ("xchacha20-ietf-poly1305", Sealed(Seal::XChaCha20), 32, 32),
        ("chacha8-ietf-poly1305", Sealed(Seal::ChaCha8), 32, 32),
        ("xchacha8-ietf-poly1305", Sealed(Seal::XChaCha8), 32, 32),
        ("2022-blake3-aes-128-gcm", Sealed2022(Seal::Aes128), 16, 16),
        ("2022-blake3-aes-256-gcm", Sealed2022(Seal::Aes256), 32, 32),
        (
            "2022-blake3-chacha20-poly1305",
            Sealed2022(Seal::ChaCha20),
            32,
            32,
        ),
        (
            "2022-blake3-chacha8-poly1305",
            Sealed2022(Seal::ChaCha8),
            32,
            32,
        ),
        ("aes-128-ctr", Unchecked(Flow::Aes128Ctr), 16, 16),
        ("aes-192-ctr", Unchecked(Flow::Aes192Ctr), 24, 16),
        ("aes-256-ctr", Unchecked(Flow::Aes256Ctr), 32, 16),
        ("aes-128-cfb", Unchecked(Flow::Aes128Cfb), 16, 16),
        ("aes-192-cfb", Unchecked(Flow::Aes192Cfb), 24, 16),
        ("aes-256-cfb", Unchecked(Flow::Aes256Cfb), 32, 16),
        ("rc4-md5", Unchecked(Flow::Rc4Md5), 16, 16),
        ("chacha20-ietf", Unchecked(Flow::ChaCha20), 32, 12),
        ("xchacha20", Unchecked(Flow::XChaCha20), 32, 24),
        ("chacha20", Unchecked(Flow::OldChaCha20), 32, 8),
        ("aes-128-ccm", OTHER, 16, 16),
        ("aes-192-ccm", OTHER, 24, 24),
        ("aes-256-ccm", OTHER, 32, 32),
        ("2022-blake3-aes-128-ccm", OTHER_2022, 16, 16),
        ("2022-blake3-aes-256-ccm", OTHER_2022, 32, 32),
        ("aes-128-gcm-siv", OTHER, 16, 16),
        ("aes-256-gcm-siv", OTHER, 32, 32),
        ("aegis-128l", OTHER, 16, 16),
        ("aegis-256", OTHER, 32, 32),
        ("deoxys-ii-256-128", OTHER, 32, 32),
        ("aez-384", OTHER, 48, 48),
        ("rabbit128-poly1305", OTHER, 16, 16),
        ("lea-128-gcm", OTHER, 16, 16),
        ("lea-192-gcm", OTHER, 24, 24),
        ("lea-256-gcm", OTHER, 32, 32),
        ("ascon128", OTHER, 16, 16),
        ("ascon128a", OTHER, 16, 16),
    ]
};

/// Finds a cipher and makes its keys, or says what is wrong in the words of mihomo. `None` is for one that is not spoken.
pub fn find(cipher: &str, password: &str) -> Result<Option<Method>, String> {
    let found = METHODS.iter().find(|(name, ..)| *name == cipher);
    let Some(&(_, kind, key, salt)) = found else {
        return Err(format!("unknown method: {cipher}"));
    };
    let keys = match kind {
        Kind::Plain => Vec::new(),
        _ if password.is_empty() => return Err("missing password".to_owned()),
        Kind::Sealed2022(_) | Kind::Unspoken { is_2022: true } => {
            // Those that are not spoken take several, too.
            let has_users = !matches!(kind, Kind::Sealed2022(Seal::ChaCha20 | Seal::ChaCha8));
            written_keys(password, key, has_users)?
        }
        Kind::Unspoken { .. } => return Ok(None),
        Kind::Sealed(_) | Kind::Unchecked(_) => vec![Key::of_password(password.as_bytes(), key)],
    };
    let is_spoken = !matches!(kind, Kind::Unspoken { .. });
    Ok(is_spoken.then_some(Method { kind, keys, salt }))
}

/// Reads the keys of the edition of 2022, each of which has to have so many bytes.
fn written_keys(password: &str, length: usize, has_users: bool) -> Result<Vec<Key>, String> {
    let read = password.split(':').map(|key| {
        base64::decode(key.as_bytes(), Letters::Standard, true).map_err(|broken| {
            let at = broken.at;
            format!("decode key: illegal base64 data at input byte {at}")
        })
    });
    let read = read.collect::<Result<Vec<_>, _>>()?;
    if read.len() > 1 && !has_users {
        return Err("Shadowsocks 2022 EIH support only available in AES ciphers".to_owned());
    }
    let keys = read.iter().map(|key| {
        let got = key.len();
        (Key::new(key).filter(|_| got == length))
            .ok_or_else(|| format!("bad key length, required {length}, got {got}"))
    });
    keys.collect()
}
