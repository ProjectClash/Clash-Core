//! Who a user is to a server, as `uuid` says, and who a client is.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::SocketAddr;
use std::sync::LazyLock;

/// The bytes of a UUID.
pub type Id = [u8; 16];

/// Reads a UUID: with dashes or without, also in braces or behind `urn:uuid:`.
pub fn read(text: &str) -> Option<Id> {
    let bytes = text.as_bytes();
    let bytes = match bytes.len() {
        32 | 36 => bytes,
        34 | 38 => bytes.strip_prefix(b"{")?.strip_suffix(b"}")?,
        41 | 45 => bytes.strip_prefix(b"urn:uuid:")?,
        _ => return None,
    };
    let has_dashes = bytes.len() == 36;
    let mut digits = Vec::with_capacity(32);
    for (at, byte) in bytes.iter().enumerate() {
        if has_dashes && matches!(at, 8 | 13 | 18 | 23) {
            if *byte != b'-' {
                return None;
            }
        } else {
            digits.push(char::from(*byte).to_digit(16)? as u8);
        }
    }
    let mut id = Id::default();
    for (byte, pair) in id.iter_mut().zip(digits.chunks(2)) {
        *byte = pair[0] << 4 | pair[1];
    }
    Some(id)
}

/// Reads a UUID, or makes one of any other text, as VMess and VLESS do.
pub fn id(text: &str) -> Id {
    read(text).unwrap_or_else(|| {
        // Version 5, in the space of the UUID that is all zeros.
        let mut hash = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
        hash.update(&Id::default());
        hash.update(text.as_bytes());
        let mut id = Id::default();
        id.copy_from_slice(&hash.finish().as_ref()[..16]);
        id[6] = id[6] & 0x0f | 0x50;
        id[8] = id[8] & 0x3f | 0x80;
        id
    })
}

/// A number for a client, by which a server finds what it had for it on another connection.
pub type Client = [u8; 8];

/// Makes the number of a client, if it is known where that is. It is another one each time the core starts, and nobody can
/// tell from it where the client is.
pub fn client(at: Option<SocketAddr>) -> Option<Client> {
    static SECRET: LazyLock<RandomState> = LazyLock::new(RandomState::new);
    Some(numbered(&SECRET, at.filter(|at| at.port() != 0)?))
}

/// An address of one link may be there on another as well, where it is somebody else.
fn numbered(secret: &RandomState, at: SocketAddr) -> Client {
    let link = match at {
        SocketAddr::V6(at) => at.scope_id(),
        SocketAddr::V4(_) => 0,
    };
    let who = (at.ip().to_canonical(), at.port(), link);
    secret.hash_one(who).to_be_bytes()
}

#[cfg(test)]
mod tests {
    use std::collections::hash_map::RandomState;

    use super::{client, id, numbered, read};

    #[test]
    fn a_client_keeps_its_number() {
        let number = |at: &str| client(Some(at.parse().unwrap()));
        let first = number("192.0.2.1:5000");
        assert!(first.is_some());
        assert_eq!(number("192.0.2.1:5000"), first);
        assert_eq!(number("[::ffff:192.0.2.1]:5000"), first);
        for other in ["192.0.2.1:5001", "192.0.2.2:5000", "[2001:db8::1]:5000"] {
            assert_ne!(number(other), first, "{other}");
        }
        // Two links may have the same address on them.
        let on_a_link = |link: u32| number(&format!("[fe80::1%{link}]:5000"));
        assert_eq!(on_a_link(1), on_a_link(1));
        assert_ne!(on_a_link(1), on_a_link(2));
        // Nobody knows who that is.
        assert_eq!((number("192.0.2.1:0"), client(None)), (None, None));
    }

    /// Who knows how it is made could try out all addresses, if it did not depend on a secret.
    #[test]
    fn nobody_can_tell_who_has_a_number() {
        let at = "192.0.2.1:5000".parse().unwrap();
        let [one, other] = [RandomState::new(), RandomState::new()];
        assert_eq!(numbered(&one, at), numbered(&one, at));
        assert_ne!(numbered(&one, at), numbered(&other, at));
    }

    /// What `UUIDMap` of mihomo v1.19.36 makes of them.
    #[test]
    fn any_text_is_a_user_as_in_mihomo() {
        let shown = |text| id(text).map(|byte| format!("{byte:02x}")).concat();
        for text in [
            "00112233-4455-6677-8899-aabbccddeeff",
            "00112233445566778899AABBCCDDEEFF",
            "{00112233-4455-6677-8899-aabbccddeeff}",
            "{00112233445566778899aabbccddeeff}",
            "urn:uuid:00112233-4455-6677-8899-aabbccddeeff",
            "urn:uuid:00112233445566778899aabbccddeeff",
        ] {
            assert_eq!(shown(text), "00112233445566778899aabbccddeeff", "{text}");
        }
        for (text, made) in [
            ("", "e129f27c51035c5c844bcdf0a15e160d"),
            ("made up", "461b4653d47e54cbb2953230aff01320"),
            ("名字", "fbbc8e2cab0357f9b325d015f46961e7"),
            (
                "00112233-4455-6677-8899-aabbccddeefg",
                "fdd1c5da4cc05d959f0b88417c927570",
            ),
            (
                "0011223-34455-6677-8899-aabbccddeeff",
                "a0ab888550155fbc989328c1ade2d963",
            ),
            (
                "001122334455-6677-8899-aabbccddeeff",
                "bc9c06bdcf295c259ccf2f3a1e7967c5",
            ),
            (
                "00112233x4455-6677-8899-aabbccddeeff",
                "fb4de193d0ec5fddbad9905cb7427ab4",
            ),
            (
                "00112233-4455x6677-8899-aabbccddeeff",
                "b3a8f93a0600546eb643ae773ad6cfc0",
            ),
            (
                "00112233-4455-6677x8899-aabbccddeeff",
                "f172d8c7a3045e86bf361611bd87cc10",
            ),
            (
                "00112233-4455-6677-8899xaabbccddeeff",
                "96a6d2ba207a509f86301027c9897a02",
            ),
            (
                "[00112233-4455-6677-8899-aabbccddeeff}",
                "7c07ae47d9eb58158e4289a7a91415eb",
            ),
            (
                "URN:UUID:00112233-4455-6677-8899-aabbccddeeff",
                "458ad9fe440b5b74ac7ab0ef5416bafa",
            ),
        ] {
            assert_eq!(read(text), None, "{text}");
            assert_eq!(shown(text), made, "{text}");
        }
    }
}
