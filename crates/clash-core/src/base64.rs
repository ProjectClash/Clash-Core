//! Base64 as Go's `encoding/base64` reads it. Line breaks count for nothing.

/// Which letters stand for 62 and 63.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Letters {
    /// `+` and `/`.
    Standard,
    /// `-` and `_`, which mean nothing in a URL.
    Url,
}

/// Why a text is none.
#[derive(Debug, PartialEq, Eq)]
pub struct Broken {
    /// The byte that is wrong, as Go counts.
    pub at: usize,
    /// What the groups before it hold.
    pub before: Vec<u8>,
}

/// Reads a text that has to be padded with `=`, or must not be. Bits that are left over count for nothing.
pub fn decode(text: &[u8], letters: Letters, padded: bool) -> Result<Vec<u8>, Broken> {
    read(text, letters, padded, false)
}

/// Reads a text in standard letters. Bits that are left over have to be zero. The error is in Go's words.
pub fn decode_strictly(text: &[u8], padded: bool) -> Result<Vec<u8>, String> {
    read(text, Letters::Standard, padded, true)
        .map_err(|broken| format!("illegal base64 data at input byte {}", broken.at))
}

fn read(text: &[u8], letters: Letters, padded: bool, strict: bool) -> Result<Vec<u8>, Broken> {
    let digit = |byte: u8| {
        Some(match (byte, letters) {
            (b'A'..=b'Z', _) => byte - b'A',
            (b'a'..=b'z', _) => byte - b'a' + 26,
            (b'0'..=b'9', _) => byte - b'0' + 52,
            (b'+', Letters::Standard) | (b'-', Letters::Url) => 62,
            (b'/', Letters::Standard) | (b'_', Letters::Url) => 63,
            _ => return None,
        })
    };
    let is_text = |(_, byte): &(usize, u8)| !b"\r\n".contains(byte);
    let mut rest = text.iter().copied().enumerate().filter(is_text);
    let mut bytes = Vec::with_capacity(text.len() / 4 * 3 + 3);
    loop {
        let (mut held, mut place) = (0_u32, 0);
        let mut wrong = None;
        while place < 4 {
            match rest.next() {
                None if place == 0 => return Ok(bytes),
                None if place == 1 || padded => {
                    let at = text.len() - place;
                    return Err(Broken { at, before: bytes });
                }
                None => break,
                Some((at, byte)) => {
                    if let Some(digit) = digit(byte) {
                        held = held << 6 | u32::from(digit);
                        place += 1;
                        continue;
                    }
                    let is_end = padded && byte == b'=' && place >= 2;
                    // One more has to follow the first of two, and nothing the last.
                    let at = match (is_end && place == 2).then(|| rest.next()) {
                        _ if !is_end => at,
                        Some(None) => text.len(),
                        Some(Some((next, byte))) if byte != b'=' => next - 1,
                        _ => {
                            wrong = rest.next().map(|(next, _)| next);
                            break;
                        }
                    };
                    return Err(Broken { at, before: bytes });
                }
            }
        }
        let group = (held << (6 * (4 - place))).to_be_bytes();
        bytes.extend(&group[1..place]);
        if strict && group[place..].iter().any(|left| *left != 0) {
            let at = wrong.unwrap_or(text.len()) - (4 - place);
            return Err(Broken { at, before: bytes });
        }
        match wrong {
            Some(at) => return Err(Broken { at, before: bytes }),
            None if place < 4 => return Ok(bytes),
            None => {}
        }
    }
}

/// Takes bytes for text. Each that belongs to no letter becomes a `\u{fffd}`, as Go writes it.
pub fn to_text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap_or_else(|why| {
        let mut out = String::with_capacity(why.as_bytes().len());
        for chunk in why.as_bytes().utf8_chunks() {
            out.push_str(chunk.valid());
            let broken = chunk.invalid().len();
            out.extend(std::iter::repeat_n(char::REPLACEMENT_CHARACTER, broken));
        }
        out
    })
}
