//! Files encrypted with [age](https://age-encryption.org/v1), as text between two marked lines.
//!
//! There are two kinds of keys: X25519, and one that adds ML-KEM-768 to it, against computers yet to come.

use std::borrow::Cow;
use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Nonce};
use chacha20poly1305::{ChaCha20Poly1305, Key as CipherKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::kem::Decapsulate;
use ml_kem::ml_kem_768::DecapsulationKey;
use sha2::Sha256;
use sha3::{Digest, Sha3_256};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};

use crate::Error;
use crate::base64::decode_strictly;
use crate::rules::text::{lower, quote, quote_bytes, upper};

const FIRST_LINE: &[u8] = b"-----BEGIN AGE ENCRYPTED FILE-----";
const LAST_LINE: &[u8] = b"-----END AGE ENCRYPTED FILE-----";
/// How many bytes a line holds, but for the last.
const LINE: usize = 48;
/// How much blank space may stand before and behind the text.
const MAX_BLANK: usize = 1024;
/// How many bytes are sealed together, and what the seal adds.
const CHUNK: usize = 64 * 1024;
const SEAL: usize = 16;
const FILE_KEY: usize = 16;
/// The key of a cipher, or of X25519.
type Secret = [u8; 32];

/// Why a key does not open a file: it is not for it, which another may be, or the file is broken.
enum Failure {
    NotForMe,
    Broken(String),
}

fn broken<T>(why: impl Into<String>) -> Result<T, Failure> {
    Err(Failure::Broken(why.into()))
}

/// Keys that open files.
#[derive(Clone, Default)]
pub struct Keys(Vec<Key>);

#[derive(Clone)]
enum Key {
    X25519(Secret),
    Hybrid(Secret),
}

impl fmt::Debug for Keys {
    /// Tells how many there are, and nothing else about them.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Keys({})", self.0.len())
    }
}

impl Keys {
    /// Reads keys, one a line. Lines that start with `#` are comments.
    ///
    /// # Errors
    /// Returns what is wrong with one of them, or that there is none.
    pub fn read(text: &str) -> Result<Self, Error> {
        let mut keys = Vec::new();
        for (at, line) in text.split_terminator('\n').enumerate() {
            let line = line.strip_suffix('\r').unwrap_or(line);
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let key =
                Key::read(line).map_err(|why| Error(format!("error at line {}: {why}", at + 1)))?;
            keys.push(key);
        }
        if keys.is_empty() {
            return Err(Error("no identities found".to_owned()));
        }
        Ok(Self(keys))
    }

    /// These keys, and others behind them.
    #[must_use]
    pub fn and(mut self, others: &Self) -> Self {
        self.0.extend(others.0.iter().cloned());
        self
    }
}

impl Key {
    fn read(line: &str) -> Result<Self, String> {
        let (kind, name): (fn(Secret) -> Self, _) = if line.starts_with("AGE-SECRET-KEY-1") {
            (Self::X25519, "X25519")
        } else if line.starts_with("AGE-SECRET-KEY-PQ-1") {
            (Self::Hybrid, "MLKEM768-X25519")
        } else {
            return Err(format!("unknown identity type: {}", quote(line)));
        };
        let malformed = |why| format!("malformed secret key: {why}");
        let (label, bytes) = bech32(line).map_err(malformed)?;
        if label != "AGE-SECRET-KEY-" && label != "AGE-SECRET-KEY-PQ-" {
            return Err(malformed(format!("unknown type {}", quote(label))));
        }
        let secret = Secret::try_from(bytes);
        secret
            .map(kind)
            .map_err(|_| malformed(format!("invalid {name} secret key")))
    }

    /// Finds the key of a file among what its header holds for all who may open it.
    fn unwrap(&self, stanzas: &[Stanza<'_>]) -> Result<Vec<u8>, Failure> {
        for stanza in stanzas {
            let unwrapped = match self {
                Self::X25519(secret) if stanza.kind == "X25519" => x25519_unwrap(secret, stanza),
                Self::Hybrid(seed) if stanza.kind == "mlkem768x25519" => {
                    hybrid_unwrap(seed, stanza)
                }
                _ => continue,
            };
            match unwrapped {
                Err(Failure::NotForMe) => {}
                found => return found,
            }
        }
        Err(Failure::NotForMe)
    }
}

/// Reads bech32: a label, `1`, and bytes with a checksum.
fn bech32(text: &str) -> Result<(&str, Vec<u8>), String> {
    const LETTERS: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    const GENERATOR: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let small = lower(text);
    if small != text && upper(text) != text {
        return Err("mixed case".to_owned());
    }
    // The caller has seen a `1` already.
    let place = text.rfind('1').unwrap_or_default();
    if place < 1 || place + 7 > text.len() {
        let length = text.len();
        return Err(format!(
            "separator '1' at invalid position: pos={place}, len={length}"
        ));
    }
    let label = &text[..place];
    if let Some((at, c)) = label.char_indices().find(|(_, c)| !('!'..='~').contains(c)) {
        let code = u32::from(c);
        return Err(format!(
            "invalid character human-readable part: s[{at}]={code}"
        ));
    }
    let mut data = Vec::new();
    for (at, c) in small[place + 1..].char_indices() {
        let digit = LETTERS
            .find(c)
            .ok_or_else(|| format!("invalid character data part: s[{at}]={}", u32::from(c)))?;
        data.push(digit as u8);
    }
    let small = &small.as_bytes()[..place];
    let high = small.iter().map(|byte| byte >> 5);
    let low = small.iter().map(|byte| byte & 31);
    let mut sum = 1_u32;
    for value in high.chain([0]).chain(low).chain(data.iter().copied()) {
        let top = sum >> 25;
        sum = (sum & 0x01ff_ffff) << 5 ^ u32::from(value);
        for (bit, generator) in GENERATOR.iter().enumerate() {
            if top >> bit & 1 == 1 {
                sum ^= generator;
            }
        }
    }
    if sum != 1 {
        return Err("invalid checksum".to_owned());
    }
    let (mut held, mut bits) = (0_u32, 0);
    let mut bytes = Vec::new();
    for digit in &data[..data.len() - 6] {
        held = (held & 0xff) << 5 | u32::from(*digit);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push((held >> bits) as u8);
        }
    }
    if bits >= 5 {
        return Err("illegal zero padding".to_owned());
    }
    if held & ((1 << bits) - 1) != 0 {
        return Err("non-zero padding".to_owned());
    }
    Ok((label, bytes))
}

fn x25519_unwrap(secret: &Secret, stanza: &Stanza<'_>) -> Result<Vec<u8>, Failure> {
    let [theirs] = stanza.arguments[..] else {
        return broken("invalid X25519 recipient block");
    };
    let theirs = match decode_unpadded(theirs.as_bytes()) {
        Ok(bytes) => Secret::try_from(bytes),
        Err(why) => return broken(format!("failed to parse X25519 recipient: {why}")),
    };
    let Ok(theirs) = theirs else {
        return broken("invalid X25519 recipient block");
    };
    let shared = match shared_secret(secret, &theirs) {
        Ok(shared) => shared,
        Err(why) => return broken(format!("invalid X25519 recipient: {why}")),
    };
    let ours = x25519(*secret, X25519_BASEPOINT_BYTES);
    let key = derive(
        &shared,
        &[theirs, ours].concat(),
        b"age-encryption.org/v1/X25519",
    );
    if stanza.body.len() != FILE_KEY + SEAL {
        return broken("invalid X25519 recipient block: incorrect file key size");
    }
    open(&key, &[0; 12], &stanza.body).ok_or(Failure::NotForMe)
}

/// The secret that both sides come to. Some points give the same to everyone, which is refused.
fn shared_secret(secret: &Secret, theirs: &Secret) -> Result<Secret, &'static str> {
    let shared = x25519(*secret, *theirs);
    if shared == [0; 32] {
        return Err("crypto/ecdh: bad X25519 remote ECDH input: low order point");
    }
    Ok(shared)
}

fn hybrid_unwrap(seed: &Secret, stanza: &Stanza<'_>) -> Result<Vec<u8>, Failure> {
    let [sent] = stanza.arguments[..] else {
        return broken("invalid mlkem768x25519 recipient block");
    };
    let sent = match decode_unpadded(sent.as_bytes()) {
        Ok(sent) => sent,
        Err(why) => return broken(format!("failed to parse mlkem768x25519 recipient: {why}")),
    };
    if stanza.body.len() != FILE_KEY + SEAL {
        return broken("encrypted value has unexpected length");
    }
    let invalid = |why| broken(format!("invalid mlkem768x25519 recipient: {why}"));
    let shared = match hybrid_secret(seed, &sent) {
        Ok(shared) => shared,
        Err(why) => return invalid(why),
    };
    let (key, nonce) = hybrid_cipher(&shared);
    open(&key, &nonce, &stanza.body).ok_or(Failure::NotForMe)
}

/// Takes the secret out of what was sent, as X-Wing has it.
fn hybrid_secret(seed: &Secret, sent: &[u8]) -> Result<Secret, &'static str> {
    const SIZE: &str = "invalid encapsulated key size";
    let mut seeds = Shake256::default();
    seeds.update(seed);
    let mut seeds = seeds.finalize_xof();
    let (mut lattice, mut curve) = ([0; 64], [0; 32]);
    seeds.read(&mut lattice);
    seeds.read(&mut curve);
    let (sent, theirs) = sent.split_last_chunk::<32>().ok_or(SIZE)?;
    let sent = sent.try_into().map_err(|_| SIZE)?;
    let from_lattice = DecapsulationKey::from_seed(lattice.into()).decapsulate(sent);
    let from_curve = shared_secret(&curve, theirs)?;
    let mut all = Sha3_256::new();
    for part in [
        &from_lattice[..],
        &from_curve,
        theirs,
        &x25519(curve, X25519_BASEPOINT_BYTES),
    ] {
        Digest::update(&mut all, part);
    }
    Digest::update(&mut all, br"\.//^\");
    Ok(all.finalize().into())
}

/// The key and the nonce that HPKE (RFC 9180) makes of a secret.
fn hybrid_cipher(shared: &Secret) -> (Secret, [u8; 12]) {
    // ML-KEM-768 with X25519, HKDF-SHA256, ChaCha20Poly1305.
    const SUITE: &[u8] = b"HPKE-v1HPKE\x64\x7a\x00\x01\x00\x03";
    let extract = |salt: &[u8], label: &[u8], from: &[u8]| {
        Hkdf::<Sha256>::extract(Some(salt), &[SUITE, label, from].concat())
    };
    let (no_id, _) = extract(b"", b"psk_id_hash", b"");
    let (info, _) = extract(b"", b"info_hash", b"age-encryption.org/mlkem768x25519");
    let context = [&[0], &no_id[..], &info[..]].concat();
    let (_, secret) = extract(shared, b"secret", b"");
    let (mut key, mut nonce) = ([0; 32], [0; 12]);
    fill(
        &secret,
        &[&[0, 32], SUITE, b"key", &context].concat(),
        &mut key,
    );
    fill(
        &secret,
        &[&[0, 12], SUITE, b"base_nonce", &context].concat(),
        &mut nonce,
    );
    (key, nonce)
}

fn derive(secret: &[u8], salt: &[u8], label: &[u8]) -> Secret {
    let mut key = [0; 32];
    fill(&Hkdf::new(Some(salt), secret), label, &mut key);
    key
}

fn fill(secret: &Hkdf<Sha256>, label: &[u8], out: &mut [u8]) {
    // It fails only for more than 8,160 bytes.
    let _ = secret.expand(label, out);
}

/// Opens something sealed, if the key is right and nothing was changed.
fn open(key: &Secret, nonce: &[u8; 12], sealed: &[u8]) -> Option<Vec<u8>> {
    let nonce: &Nonce<ChaCha20Poly1305> = nonce.into();
    ChaCha20Poly1305::new(<&CipherKey>::from(key))
        .decrypt(nonce, sealed)
        .ok()
}

/// Reads base64 without padding, in which no line may break.
fn decode_unpadded(text: &[u8]) -> Result<Vec<u8>, String> {
    if text.contains(&b'\r') || text.contains(&b'\n') {
        return Err("unexpected newline character".to_owned());
    }
    decode_strictly(text, false)
}

/// What the header of a file holds for one who may open it.
struct Stanza<'a> {
    kind: &'a str,
    arguments: Vec<&'a str>,
    body: Vec<u8>,
}

/// The bytes between the marked lines, and why there are no more: nothing for a proper end.
struct Bytes {
    all: Vec<u8>,
    at: usize,
    end: Option<String>,
}

/// Reads the lines. What is wrong with one of them matters once all before it is used up.
fn unarmor(text: &[u8]) -> Bytes {
    let mut all = Vec::with_capacity(text.len() / 65 * LINE);
    let end = read_lines(text, &mut all).err();
    Bytes {
        all,
        at: 0,
        end: end.map(|why| format!("invalid armor: {why}")),
    }
}

fn read_lines(text: &[u8], out: &mut Vec<u8>) -> Result<(), String> {
    let mut rest = text;
    let mut line = || {
        if rest.is_empty() {
            return Err("unexpected EOF".to_owned());
        }
        let end = rest.iter().position(|byte| *byte == b'\n');
        let line = &rest[..end.unwrap_or(rest.len())];
        rest = end.map_or(&[][..], |end| &rest[end + 1..]);
        Ok((line.strip_suffix(b"\r").unwrap_or(line), rest))
    };
    // The caller has seen the first line, if nothing else on it.
    let (first, _) = line()?;
    if first != FIRST_LINE {
        return Err(format!("invalid first line: {}", quote_bytes(first)));
    }
    let behind = loop {
        let (next, behind) = line()?;
        if next == LAST_LINE {
            break behind;
        }
        if next.is_empty() {
            return Err("empty line in armored data".to_owned());
        }
        if next.len() > LINE / 3 * 4 {
            return Err("column limit exceeded".to_owned());
        }
        let bytes = decode_strictly(next, true)?;
        if bytes.len() == LINE {
            out.extend(&bytes);
        } else {
            let (last, behind) = line()?;
            if last != LAST_LINE {
                return Err(format!("invalid closing line: {}", quote_bytes(last)));
            }
            out.extend(&bytes);
            break behind;
        }
    };
    let behind = &behind[..behind.len().min(MAX_BLANK)];
    if !is_blank(behind) {
        return Err("trailing data after armored file".to_owned());
    }
    if behind.len() == MAX_BLANK {
        return Err("too much trailing whitespace".to_owned());
    }
    Ok(())
}

fn is_blank(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|text| text.trim().is_empty())
}

impl Bytes {
    fn rest(&self) -> &[u8] {
        &self.all[self.at..]
    }

    /// Why there is nothing more to read.
    fn why(&self) -> String {
        self.end.clone().unwrap_or_else(|| "EOF".to_owned())
    }

    /// Reads a line. Its end belongs to it.
    fn line(&mut self) -> Result<std::ops::Range<usize>, String> {
        let end = self
            .rest()
            .iter()
            .position(|byte| *byte == b'\n')
            .ok_or_else(|| self.why())?;
        let line = self.at..self.at + end + 1;
        self.at = line.end;
        Ok(line)
    }
}

/// Reads the header of a file, up to its last line. Gives what it holds for those who may open it, and its checksum.
fn read_header(bytes: &mut Bytes) -> Result<(Vec<Parts>, usize, Vec<u8>), String> {
    let parsing = |why: String| format!("parsing age header: {why}");
    match bytes.line() {
        Ok(line) if bytes.all[line.clone()] == *b"age-encryption.org/v1\n" => {}
        Ok(line) => {
            let line = quote_bytes(&bytes.all[line]);
            return Err(parsing(format!("unexpected intro: {line}")));
        }
        Err(_) if bytes.end.is_none() => return Err(parsing("file is empty".to_owned())),
        Err(why) => return Err(parsing(format!("failed to read intro: {why}"))),
    }
    let mut stanzas = Vec::new();
    loop {
        if bytes.rest().len() < 3 {
            return Err(parsing(format!("failed to read header: {}", bytes.why())));
        }
        if !bytes.rest().starts_with(b"---") {
            let stanza =
                read_stanza(bytes).map_err(|why| format!("failed to parse header: {why}"))?;
            stanzas.push(stanza);
            continue;
        }
        let end = bytes.at + 3;
        let line = bytes
            .line()
            .map_err(|why| format!("failed to read header: {why}"))?;
        let line = &bytes.all[line];
        let parts: Vec<_> = line[..line.len() - 1].split(|byte| *byte == b' ').collect();
        let [b"---", sum] = parts[..] else {
            return Err(parsing(format!(
                "malformed closing line: {}",
                quote_bytes(line)
            )));
        };
        return match decode_unpadded(sum) {
            Ok(sum) if sum.len() == 32 => Ok((stanzas, end, sum)),
            wrong => {
                let why = wrong.err().unwrap_or_else(|| "<nil>".to_owned());
                let line = quote_bytes(line);
                Err(parsing(format!("malformed closing line {line}: {why}")))
            }
        };
    }
}

/// The words of a stanza and its body.
type Parts = (Vec<String>, Vec<u8>);

fn read_stanza(bytes: &mut Bytes) -> Result<Parts, String> {
    let unread = |why| format!("failed to read line: {why}");
    let line = bytes.line().map_err(unread)?;
    let line = &bytes.all[line];
    let malformed = |what| Err(format!("malformed stanza{what}: {}", quote_bytes(line)));
    if !line.starts_with(b"->") {
        return malformed(" opening line");
    }
    let mut words = Vec::new();
    for (at, word) in line[..line.len() - 1]
        .split(|byte| *byte == b' ')
        .enumerate()
    {
        match std::str::from_utf8(word) {
            Ok("->") if at == 0 => {}
            Ok(word)
                if at > 0
                    && !word.is_empty()
                    && word.bytes().all(|byte| byte.is_ascii_graphic()) =>
            {
                words.push(word.to_owned());
            }
            _ => return malformed(""),
        }
    }
    if words.is_empty() {
        return malformed("");
    }
    let mut body = Vec::new();
    loop {
        let line = bytes.line().map_err(unread)?;
        let line = &bytes.all[line];
        let wrong = |why: &str| Err(format!("malformed body line {}: {why}", quote_bytes(line)));
        let part = match decode_unpadded(&line[..line.len() - 1]) {
            Ok(part) => part,
            Err(_) if line.starts_with(b"---") || line.starts_with(b"->") => {
                return wrong(
                    "stanza ended without a short line\nnote: this might be a file encrypted with an old beta version \
                     of age or rage; use age v1.0.0-beta6 or rage to decrypt it",
                );
            }
            Err(why) => return wrong(&why).map_err(|why| format!("parsing age header: {why}")),
        };
        if part.len() > LINE {
            return wrong("too long").map_err(|why| format!("parsing age header: {why}"));
        }
        body.extend(&part);
        // The last line is a short one, if need be an empty one.
        if part.len() < LINE {
            return Ok((words, body));
        }
    }
}

/// Opens a file, unless it is not encrypted at all.
///
/// # Errors
/// Returns why none of the keys opens it, or what is broken in it.
pub fn decrypt<'a>(text: &'a [u8], keys: &Keys) -> Result<Cow<'a, [u8]>, Error> {
    if !text.starts_with(FIRST_LINE) {
        return Ok(Cow::Borrowed(text));
    }
    let bytes = open_file(unarmor(text), keys);
    bytes
        .map(Cow::Owned)
        .map_err(|why| Error(format!("decrypt config error: {why}")))
}

fn open_file(mut bytes: Bytes, keys: &Keys) -> Result<Vec<u8>, String> {
    let (stanzas, end, sum) =
        read_header(&mut bytes).map_err(|why| format!("failed to read header: {why}"))?;
    let file_key = find_file_key(&stanzas, keys)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(&derive(&file_key, b"", b"header"))
        .map_err(|why| why.to_string())?;
    Mac::update(&mut mac, &bytes.all[..end]);
    if mac.verify_slice(&sum).is_err() {
        return Err("bad header MAC".to_owned());
    }
    let rest = bytes.rest();
    let Some((nonce, mut rest)) = rest.split_first_chunk::<16>() else {
        let why = match bytes.end {
            Some(why) => why,
            None if rest.is_empty() => "EOF".to_owned(),
            None => "unexpected EOF".to_owned(),
        };
        return Err(format!("failed to read nonce: {why}"));
    };
    let key = derive(&file_key, nonce, b"payload");
    let mut out = Vec::with_capacity(rest.len());
    let mut count = 0_u64;
    loop {
        let is_whole = rest.len() >= CHUNK + SEAL;
        let (chunk, behind) = rest.split_at(rest.len().min(CHUNK + SEAL));
        if !is_whole {
            if let Some(why) = bytes.end {
                return Err(why);
            }
            if chunk.is_empty() {
                return Err("unexpected EOF".to_owned());
            }
            if count > 0 && chunk.len() == SEAL {
                let why = "last chunk is empty, try age v1.0.0, and please consider reporting this";
                return Err(why.to_owned());
            }
        }
        let mut nonce = [0; 12];
        nonce[3..11].copy_from_slice(&count.to_be_bytes());
        let mut opened = is_whole.then(|| open(&key, &nonce, chunk)).flatten();
        let is_last = opened.is_none();
        if is_last {
            nonce[11] = 1;
            opened = open(&key, &nonce, chunk);
        }
        let Some(opened) = opened else {
            let why = "failed to decrypt and authenticate payload chunk, file may be corrupted or tampered with";
            return Err(why.to_owned());
        };
        out.extend(opened);
        if is_last {
            return match bytes.end {
                _ if !behind.is_empty() => {
                    Err("trailing data after end of encrypted file".to_owned())
                }
                Some(why) => Err(format!(
                    "non-EOF error reading after end of encrypted file: {why}"
                )),
                None => Ok(out),
            };
        }
        rest = behind;
        count += 1;
    }
}

fn find_file_key(stanzas: &[Parts], keys: &Keys) -> Result<Vec<u8>, String> {
    let stanzas: Vec<_> = (stanzas.iter())
        .filter_map(|(words, body)| {
            let (kind, arguments) = words.split_first()?;
            Some(Stanza {
                kind,
                arguments: arguments.iter().map(String::as_str).collect(),
                body: body.clone(),
            })
        })
        .collect();
    if keys.0.is_empty() {
        return Err("no identities specified".to_owned());
    }
    for key in &keys.0 {
        match key.unwrap(&stanzas) {
            Ok(key) => return Ok(key),
            Err(Failure::Broken(why)) => return Err(why),
            Err(Failure::NotForMe) => {}
        }
    }
    Err(match keys.0.len() {
        1 => "identity did not match any of the recipients: incorrect identity for recipient block",
        _ => "no identity matched any of the recipients",
    }
    .to_owned())
}
