//! What the edition of 2022 says in front of the bytes themselves.

use std::fmt;

use crate::proxies::address::{Address, Broken};

const FROM_CLIENT: u8 = 0;
const FROM_SERVER: u8 = 1;
/// How far the clocks of both ends may be apart, in seconds.
const APART: u64 = 30;
/// How long the padding in front of short bytes can be.
pub const LONGEST_PADDING: usize = 900;

/// Why what the server says is not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wrong {
    Kind(u8),
    Time { said: u64, apart: u64 },
    Salt,
    Session,
    Padding,
    Short,
    Address(Broken),
}

impl fmt::Display for Wrong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Kind(kind) => write!(f, "bad header type: expected {FROM_SERVER}, got {kind}"),
            Self::Time { said, apart } => {
                write!(f, "bad timestamp: received {said}, diff {apart}s")
            }
            Self::Salt => f.write_str("bad request salt"),
            Self::Session => f.write_str("bad client session id"),
            Self::Padding => f.write_str("padding is longer than the packet"),
            Self::Short => f.write_str("unexpected EOF"),
            Self::Address(why) => why.fmt(f),
        }
    }
}

fn number<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], Wrong> {
    let (number, rest) = bytes.split_first_chunk().ok_or(Wrong::Short)?;
    *bytes = rest;
    Ok(*number)
}

/// Reads who speaks and when. It has to be the server, about now.
fn begin(bytes: &mut &[u8], now: u64) -> Result<(), Wrong> {
    let [kind] = number(bytes)?;
    if kind != FROM_SERVER {
        return Err(Wrong::Kind(kind));
    }
    let said = u64::from_be_bytes(number(bytes)?);
    let apart = now.abs_diff(said);
    if apart > APART {
        return Err(Wrong::Time { said, apart });
    }
    Ok(())
}

/// How long the first chunk of a request is. How long the second one is stands in it.
pub const REQUEST: usize = 1 + 8 + 2;

/// The first chunk of a request.
pub fn request(now: u64, next: u16) -> [u8; REQUEST] {
    let mut chunk = [FROM_CLIENT; REQUEST];
    chunk[1..9].copy_from_slice(&now.to_be_bytes());
    chunk[9..].copy_from_slice(&next.to_be_bytes());
    chunk
}

/// How long the first chunk of an answer is.
pub const fn answer_length(salt: usize) -> usize {
    1 + 8 + salt + 2
}

/// Reads the first chunk of an answer to the request with this salt. Gives how long the next one is.
pub fn answer(mut chunk: &[u8], now: u64, salt: &[u8]) -> Result<u16, Wrong> {
    begin(&mut chunk, now)?;
    let (said, mut rest) = chunk.split_at_checked(salt.len()).ok_or(Wrong::Short)?;
    if said != salt {
        return Err(Wrong::Salt);
    }
    Ok(u16::from_be_bytes(number(&mut rest)?))
}

/// Writes what stands in front of a packet, inside of what is sealed.
pub fn write_packet(
    out: &mut Vec<u8>,
    now: u64,
    padding: u16,
    to: Address<'_>,
) -> Result<(), Broken> {
    let start = out.len();
    out.push(FROM_CLIENT);
    out.extend(now.to_be_bytes());
    out.extend(padding.to_be_bytes());
    out.resize(out.len() + usize::from(padding), 0);
    to.write(out).inspect_err(|_| out.truncate(start))
}

/// Checks who sent a packet and when. This comes before its number is noted, and the rest after it.
pub fn begin_packet<'a>(mut opened: &'a [u8], now: u64) -> Result<Opened<'a>, Wrong> {
    begin(&mut opened, now)?;
    Ok(Opened(opened))
}

/// A packet that is from the server and of the right time.
#[derive(Debug, PartialEq, Eq)]
pub struct Opened<'a>(&'a [u8]);

impl<'a> Opened<'a> {
    /// Gives where the packet comes from, and what it holds. It has to be for this session of ours.
    pub fn finish(self, session: u64) -> Result<(Address<'a>, &'a [u8]), Wrong> {
        let mut bytes = self.0;
        if u64::from_be_bytes(number(&mut bytes)?) != session {
            return Err(Wrong::Session);
        }
        let padding = u16::from_be_bytes(number(&mut bytes)?);
        let mut bytes = bytes.get(usize::from(padding)..).ok_or(Wrong::Padding)?;
        let from = Address::read(&mut bytes).map_err(Wrong::Address)?;
        Ok((from, bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Address, Broken, Wrong, answer, answer_length, begin_packet, request, write_packet,
    };

    const NOW: u64 = 1_800_000_000;

    fn chunk(kind: u8, now: u64, salt: &[u8]) -> Vec<u8> {
        [&[kind][..], &now.to_be_bytes(), salt, &[1, 2]].concat()
    }

    /// A packet from the server, with three bytes of padding.
    fn packet(session: u64, padding: u16) -> Vec<u8> {
        let mut bytes = vec![1];
        bytes.extend(NOW.to_be_bytes());
        bytes.extend(session.to_be_bytes());
        bytes.extend(padding.to_be_bytes());
        bytes.extend([9, 9, 9]);
        let from = Address::Ip("192.0.2.1:53".parse().unwrap());
        from.write(&mut bytes).unwrap();
        bytes.extend(b"held");
        bytes
    }

    #[test]
    fn a_request_says_when_and_how_long() {
        let expected = [0, 0, 0, 0, 0, 0x6b, 0x49, 0xd2, 0, 1, 2];
        assert_eq!(request(NOW, 0x0102), expected);
    }

    #[test]
    fn an_answer_is_for_our_request_and_of_now() {
        let salt = [7; 16];
        assert_eq!(chunk(1, NOW, &salt).len(), answer_length(16));
        for time in [NOW - 30, NOW, NOW + 30] {
            assert_eq!(answer(&chunk(1, time, &salt), NOW, &salt), Ok(0x0102));
        }
        let why = |kind, time, said: &[u8]| {
            answer(&chunk(kind, time, said), NOW, &salt)
                .unwrap_err()
                .to_string()
        };
        assert_eq!(why(0, NOW, &salt), "bad header type: expected 1, got 0");
        assert_eq!(
            why(1, NOW - 31, &salt),
            "bad timestamp: received 1799999969, diff 31s"
        );
        assert_eq!(
            why(1, NOW + 31, &salt),
            "bad timestamp: received 1800000031, diff 31s"
        );
        assert_eq!(why(1, NOW, &[8; 16]), "bad request salt");
        assert!(answer(&chunk(1, u64::MAX, &salt), NOW, &salt).is_err());
    }

    #[test]
    fn a_packet_is_taken_apart() {
        let bytes = packet(5, 3);
        let (from, held) = begin_packet(&bytes, NOW).unwrap().finish(5).unwrap();
        assert_eq!(from, Address::Ip("192.0.2.1:53".parse().unwrap()));
        assert_eq!(held, b"held");
        let why = |session, padding| {
            let bytes = packet(5, padding);
            begin_packet(&bytes, NOW)
                .unwrap()
                .finish(session)
                .unwrap_err()
        };
        assert_eq!(why(6, 3).to_string(), "bad client session id");
        assert_eq!(why(5, u16::MAX), Wrong::Padding);
        assert_eq!(why(5, 0), Wrong::Address(Broken::Family(9)));
        assert!(begin_packet(&bytes, NOW + 31).is_err());
    }

    #[test]
    fn every_cut_is_an_error_and_never_a_panic() {
        let bytes = packet(5, 3);
        for end in 0..bytes.len() - 4 {
            let read = begin_packet(&bytes[..end], NOW).and_then(|opened| opened.finish(5));
            assert!(read.is_err(), "{end}");
        }
        let chunk = chunk(1, NOW, &[7; 16]);
        for end in 0..chunk.len() {
            assert!(answer(&chunk[..end], NOW, &[7; 16]).is_err(), "{end}");
        }
    }

    #[test]
    fn a_packet_of_ours_is_written_as_agreed() {
        let mut out = b"front".to_vec();
        write_packet(&mut out, NOW, 2, Address::Name("a.test", 53)).unwrap();
        let expected = [
            &b"front\x00"[..],
            &NOW.to_be_bytes(),
            &[0, 2, 0, 0],
            b"\x03\x06a.test\x00\x35",
        ];
        assert_eq!(out, expected.concat());
        // What cannot be written leaves nothing behind.
        assert!(write_packet(&mut out, NOW, 2, Address::Name("", 53)).is_err());
        assert_eq!(out, expected.concat());
    }
}
