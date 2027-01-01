//! How records are shown.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, UNIX_EPOCH};

use super::message::{Piece, Record};

/// The kinds of records that have a name.
const KINDS: &[(u16, &str)] = &[
    (0, "None"),
    (1, "A"),
    (2, "NS"),
    (3, "MD"),
    (4, "MF"),
    (5, "CNAME"),
    (6, "SOA"),
    (7, "MB"),
    (8, "MG"),
    (9, "MR"),
    (10, "NULL"),
    (12, "PTR"),
    (13, "HINFO"),
    (14, "MINFO"),
    (15, "MX"),
    (16, "TXT"),
    (17, "RP"),
    (18, "AFSDB"),
    (19, "X25"),
    (20, "ISDN"),
    (21, "RT"),
    (23, "NSAP-PTR"),
    (24, "SIG"),
    (25, "KEY"),
    (26, "PX"),
    (27, "GPOS"),
    (28, "AAAA"),
    (29, "LOC"),
    (30, "NXT"),
    (31, "EID"),
    (32, "NIMLOC"),
    (33, "SRV"),
    (34, "ATMA"),
    (35, "NAPTR"),
    (36, "KX"),
    (37, "CERT"),
    (39, "DNAME"),
    (41, "OPT"),
    (42, "APL"),
    (43, "DS"),
    (44, "SSHFP"),
    (45, "IPSECKEY"),
    (46, "RRSIG"),
    (47, "NSEC"),
    (48, "DNSKEY"),
    (49, "DHCID"),
    (50, "NSEC3"),
    (51, "NSEC3PARAM"),
    (52, "TLSA"),
    (53, "SMIMEA"),
    (55, "HIP"),
    (56, "NINFO"),
    (57, "RKEY"),
    (58, "TALINK"),
    (59, "CDS"),
    (60, "CDNSKEY"),
    (61, "OPENPGPKEY"),
    (62, "CSYNC"),
    (63, "ZONEMD"),
    (64, "SVCB"),
    (65, "HTTPS"),
    (99, "SPF"),
    (100, "UINFO"),
    (101, "UID"),
    (102, "GID"),
    (103, "UNSPEC"),
    (104, "NID"),
    (105, "L32"),
    (106, "L64"),
    (107, "LP"),
    (108, "EUI48"),
    (109, "EUI64"),
    (128, "NXNAME"),
    (249, "TKEY"),
    (250, "TSIG"),
    (251, "IXFR"),
    (252, "AXFR"),
    (253, "MAILB"),
    (254, "MAILA"),
    (255, "ANY"),
    (256, "URI"),
    (257, "CAA"),
    (258, "AVC"),
    (260, "AMTRELAY"),
    (32768, "TA"),
    (32769, "DLV"),
    (65535, "Reserved"),
];

/// Kinds that can be asked for, but are none of a record.
const ONLY_ASKED: [u16; 8] = [0, 34, 103, 251, 252, 253, 254, 65535];

/// The name of a kind of record.
pub fn kind(number: u16) -> String {
    match KINDS.binary_search_by_key(&number, |known| known.0) {
        Ok(at) => KINDS[at].1.to_owned(),
        Err(_) => format!("TYPE{number}"),
    }
}

/// Finds a kind of record by its name.
pub fn kind_of(name: &str) -> Option<u16> {
    KINDS
        .iter()
        .find(|known| known.1 == name)
        .map(|known| known.0)
}

/// Whether records of a kind can be told apart.
pub fn is_known(kind: u16) -> bool {
    !ONLY_ASKED.contains(&kind) && KINDS.binary_search_by_key(&kind, |known| known.0).is_ok()
}

/// The name of what became of a question.
pub fn code(number: u8) -> &'static str {
    const CODES: [&str; 11] = [
        "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "YXDOMAIN", "YXRRSET",
        "NXRRSET", "NOTAUTH", "NOTZONE",
    ];
    CODES.get(usize::from(number)).copied().unwrap_or("")
}

/// Writes a byte that is no printable letter as `\123`.
fn push(byte: u8, escaped: &[u8], out: &mut String) {
    match byte {
        b' '..=b'~' => {
            if escaped.contains(&byte) {
                out.push('\\');
            }
            out.push(char::from(byte));
        }
        _ => out.push_str(&format!("\\{byte:03}")),
    }
}

fn quoted(bytes: &[u8]) -> String {
    let mut out = "\"".to_owned();
    bytes.iter().for_each(|byte| push(*byte, b"\"\\", &mut out));
    out + "\""
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02X}")).collect()
}

/// The data of a record, taken from the front.
struct Data<'r> {
    pieces: std::slice::Iter<'r, Piece>,
    bytes: &'r [u8],
}

impl<'r> Data<'r> {
    fn take(&mut self, count: usize) -> Option<&'r [u8]> {
        if self.bytes.is_empty()
            && count > 0
            && let Piece::Bytes(bytes) = self.pieces.next()?
        {
            self.bytes = bytes;
        }
        let (taken, rest) = self.bytes.split_at_checked(count)?;
        self.bytes = rest;
        Some(taken)
    }

    /// A number of so many bytes.
    fn number(&mut self, bytes: usize) -> Option<u64> {
        let bytes = self.take(bytes)?;
        Some(
            bytes
                .iter()
                .fold(0, |all, byte| all << 8 | u64::from(*byte)),
        )
    }

    fn numbers(&mut self, sizes: &[usize]) -> Option<String> {
        let all = sizes
            .iter()
            .map(|size| Some(self.number(*size)?.to_string()));
        Some(all.collect::<Option<Vec<_>>>()?.join(" "))
    }

    fn name(&mut self) -> Option<&'r str> {
        match self.pieces.next()? {
            Piece::Name(name) if self.bytes.is_empty() => Some(name),
            _ => None,
        }
    }

    /// Bytes with their count in front.
    fn counted(&mut self) -> Option<&'r [u8]> {
        let count = self.number(1)?;
        self.take(count as usize)
    }

    fn rest(&mut self) -> &'r [u8] {
        if self.bytes.is_empty()
            && let Some(Piece::Bytes(bytes)) = self.pieces.next()
        {
            self.bytes = bytes;
        }
        std::mem::take(&mut self.bytes)
    }

    /// All strings that are left, each in quotes.
    fn strings(&mut self) -> Option<String> {
        let (mut rest, mut all) = (self.rest(), Vec::new());
        while let Some((count, behind)) = rest.split_first() {
            let (text, behind) = behind.split_at_checked(usize::from(*count))?;
            all.push(quoted(text));
            rest = behind;
        }
        Some(all.join(" "))
    }

    /// The kinds of records that a map has.
    fn kinds(&mut self) -> Option<String> {
        let (mut rest, mut all) = (self.rest(), String::new());
        while let [window, length, behind @ ..] = rest {
            let (bits, behind) = behind.split_at_checked(usize::from(*length))?;
            for (at, byte) in bits.iter().enumerate() {
                for bit in (0..8).filter(|bit| byte & 0x80 >> bit != 0) {
                    let number = usize::from(*window) << 8 | at << 3 | bit;
                    all.push(' ');
                    all.push_str(&kind(number as u16));
                }
            }
            rest = behind;
        }
        Some(all)
    }
}

/// One of the parameters of `HTTPS` and `SVCB`.
fn parameter(key: u64, value: &[u8]) -> Option<String> {
    const KEYS: [&str; 9] = [
        "mandatory",
        "alpn",
        "no-default-alpn",
        "port",
        "ipv4hint",
        "ech",
        "ipv6hint",
        "dohpath",
        "ohttp",
    ];
    let name = |key: u64| {
        let known = KEYS.get(key as usize).map(|name| (*name).to_owned());
        known.unwrap_or_else(|| format!("key{key}"))
    };
    let shown = match key {
        0 => {
            let keys = value
                .chunks(2)
                .map(|key| name(key.iter().fold(0, |all, byte| all << 8 | u64::from(*byte))));
            keys.collect::<Vec<_>>().join(",")
        }
        1 => {
            let (mut rest, mut all) = (value, Vec::new());
            while let Some((count, behind)) = rest.split_first() {
                let (one, behind) = behind.split_at_checked(usize::from(*count))?;
                let mut text = String::new();
                for byte in one {
                    match byte {
                        // These mean something in the list itself, so that they are escaped twice.
                        b',' => text.push_str("\\\\\\044"),
                        b'\\' => text.push_str("\\\\\\092"),
                        _ => push(*byte, b"\"; ", &mut text),
                    }
                }
                all.push(text);
                rest = behind;
            }
            all.join(",")
        }
        3 => u16::from_be_bytes(value.try_into().ok()?).to_string(),
        4 => {
            let all = value.chunks(4).map(|ip| {
                <[u8; 4]>::try_from(ip)
                    .ok()
                    .map(|ip| Ipv4Addr::from(ip).to_string())
            });
            all.collect::<Option<Vec<_>>>()?.join(",")
        }
        5 => crate::base64::encode(value),
        6 => {
            let all = value.chunks(16).map(|ip| {
                <[u8; 16]>::try_from(ip)
                    .ok()
                    .map(|ip| Ipv6Addr::from(ip).to_string())
            });
            all.collect::<Option<Vec<_>>>()?.join(",")
        }
        _ => {
            let mut text = String::new();
            value
                .iter()
                .for_each(|byte| push(*byte, b"\"; \\", &mut text));
            text
        }
    };
    Some(format!("{}=\"{shown}\"", name(key)))
}

/// A moment in a signature: `20060102150405`.
fn moment(seconds: u64) -> String {
    let written = crate::time::written(UNIX_EPOCH + Duration::from_secs(seconds));
    written[..19].chars().filter(char::is_ascii_digit).collect()
}

/// The letters of base 32 in the order of the values, as signatures use it.
fn base32(bytes: &[u8]) -> String {
    const LETTERS: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
    let (mut out, mut held, mut bits) = (String::new(), 0_u32, 0);
    for byte in bytes {
        held = held << 8 | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(LETTERS[(held >> bits & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(LETTERS[(held << (5 - bits) & 31) as usize]));
    }
    out
}

fn known_text(record: &Record) -> Option<String> {
    let mut data = Data {
        pieces: record.data.iter(),
        bytes: &[],
    };
    Some(match record.kind {
        1 => Ipv4Addr::from(<[u8; 4]>::try_from(data.rest()).ok()?).to_string(),
        28 => Ipv6Addr::from(<[u8; 16]>::try_from(data.rest()).ok()?).to_string(),
        2..=5 | 7..=9 | 12 | 23 | 39 => data.name()?.to_owned(),
        6 => format!(
            "{} {} {}",
            data.name()?,
            data.name()?,
            data.numbers(&[4; 5])?
        ),
        14 | 17 => format!("{} {}", data.name()?, data.name()?),
        15 | 18 | 21 | 36 => format!("{} {}", data.number(2)?, data.name()?),
        13 | 16 | 56 | 99 | 258 => data.strings()?,
        24 | 46 => {
            let covered = kind(data.number(2)? as u16);
            let head = data.numbers(&[1, 1, 4])?;
            let (end, start) = (moment(data.number(4)?), moment(data.number(4)?));
            let (tag, signer) = (data.number(2)?, data.name()?);
            let signature = crate::base64::encode(data.rest());
            format!("{covered} {head} {end} {start} {tag} {signer} {signature}")
        }
        25 | 48 | 57 | 60 => {
            let head = data.numbers(&[2, 1, 1])?;
            format!("{head} {}", crate::base64::encode(data.rest()))
        }
        30 | 47 => format!("{}{}", data.name()?, data.kinds()?),
        33 => format!("{} {}", data.numbers(&[2; 3])?, data.name()?),
        35 => {
            let head = data.numbers(&[2; 2])?;
            let mut text = || {
                let bytes = data.counted()?;
                let mut out = String::new();
                bytes.iter().for_each(|byte| push(*byte, b"\"\\", &mut out));
                Some(format!("\"{out}\""))
            };
            format!(
                "{head} {} {} {} {}",
                text()?,
                text()?,
                text()?,
                data.name()?
            )
        }
        43 | 59 | 32768 | 32769 => {
            format!("{} {}", data.numbers(&[2, 1, 1])?, hex(data.rest()))
        }
        44 => format!("{} {}", data.numbers(&[1; 2])?, hex(data.rest())),
        49 | 61 => crate::base64::encode(data.rest()),
        50 => {
            let head = data.numbers(&[1, 1, 2])?;
            let salt = Some(hex(data.counted()?)).filter(|salt| !salt.is_empty());
            let (salt, next) = (
                salt.unwrap_or_else(|| "-".to_owned()),
                base32(data.counted()?),
            );
            format!("{head} {salt} {next}{}", data.kinds()?)
        }
        52 | 53 => format!(
            "{} {}",
            data.numbers(&[1; 3])?,
            hex(data.rest()).to_lowercase()
        ),
        64 | 65 => {
            let mut text = format!("{} {}", data.number(2)?, data.name()?);
            let mut rest = data.rest();
            while let [key @ .., _, _] = rest.get(..4).unwrap_or_default() {
                let key = u64::from(key[0]) << 8 | u64::from(key[1]);
                let length = usize::from(rest[2]) << 8 | usize::from(rest[3]);
                let value = rest[4..].get(..length)?;
                text = format!("{text} {}", parameter(key, value)?);
                rest = &rest[4 + length..];
            }
            text
        }
        256 => format!("{} {}", data.numbers(&[2; 2])?, quoted(data.rest())),
        257 => {
            let flag = data.number(1)?;
            let tag = String::from_utf8_lossy(data.counted()?).into_owned();
            format!("{flag} {tag} {}", quoted(data.rest()))
        }
        _ => return None,
    })
}

/// What a record says. Rare kinds are shown byte by byte.
pub fn text(record: &Record) -> String {
    known_text(record).unwrap_or_else(|| {
        let bytes = record.data.iter().flat_map(|piece| match piece {
            Piece::Bytes(bytes) => bytes.clone(),
            Piece::Name(name) => name.clone().into_bytes(),
        });
        let bytes: Vec<_> = bytes.collect();
        format!("\\# {} {}", bytes.len(), hex(&bytes).to_lowercase())
    })
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::{KINDS, is_known, kind, kind_of, text};
    use crate::base64::{self, Letters};
    use crate::dns::message::{Message, Piece, Record};

    #[test]
    fn kinds_have_names() {
        assert!(KINDS.is_sorted_by_key(|known| known.0));
        let names = (kind(28), kind(65), kind(1234));
        assert_eq!(names, ("AAAA".into(), "HTTPS".into(), "TYPE1234".into()));
        assert!(is_known(28) && !is_known(252) && !is_known(1234));
        assert_eq!((kind_of("HTTPS"), kind_of("https")), (Some(65), None));
    }

    #[derive(Deserialize)]
    struct Answers {
        records: Vec<Answer>,
    }

    #[derive(Deserialize)]
    struct Answer {
        record: String,
        message: String,
        data: String,
    }

    #[test]
    fn records_say_what_the_reference_reads() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../parity/records/answers/records.json"
        );
        let answers = std::fs::read(path).expect(path);
        let answers: Answers = serde_json::from_slice(&answers).expect("answers");
        let mut wrong = Vec::new();
        for answer in &answers.records {
            let bytes =
                base64::decode(answer.message.as_bytes(), Letters::Standard, true).expect("base64");
            let message = Message::read(&bytes).expect("a message");
            let got = text(&message.answers[0]);
            if got != answer.data {
                wrong.push(format!(
                    "{}\n  got  {got}\n  want {}",
                    answer.record, answer.data
                ));
            }
        }
        assert!(answers.records.len() > 50);
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn broken_records_are_shown_byte_by_byte() {
        let record = |kind, data: &[u8]| {
            text(&Record {
                kind,
                data: vec![Piece::Bytes(data.to_vec())],
                ..Record::default()
            })
        };
        assert_eq!(record(1234, &[1, 0xff]), "\\# 2 01ff");
        for kind in 0..=300 {
            // Whatever comes, there is an answer.
            for data in [
                &[][..],
                &[1],
                &[0, 1, 200],
                &[0, 1, 0, 3, 0, 9, 1],
                &[0xff; 40],
            ] {
                drop(record(kind, data));
            }
        }
    }
}
