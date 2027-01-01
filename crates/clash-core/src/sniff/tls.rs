//! The greeting of TLS, which has the name in the clear.

use std::borrow::Cow;

use super::Found;

/// What is in front of a record: its kind, the version and the length.
const RECORD: usize = 5;
/// The longest record before anything is encrypted.
const LONGEST: usize = 1 << 14;
const HANDSHAKE: u8 = 22;
const CLIENT_HELLO: u8 = 1;
const SERVER_NAME: usize = 0;

/// Why there is no name yet.
enum Stop {
    /// There never will be one.
    Nothing,
    /// The greeting has to be as long as this.
    More(usize),
}

/// A greeting of which the first part is there.
struct Greeting<'a> {
    bytes: &'a [u8],
    /// How long all of it is, by its own account.
    whole: usize,
    at: usize,
}

impl<'a> Greeting<'a> {
    /// Takes the next bytes. Those that are beyond the end will never come.
    fn take(&mut self, count: usize) -> Result<&'a [u8], Stop> {
        let end = self.at + count;
        if end > self.whole {
            return Err(Stop::Nothing);
        }
        let taken = self.bytes.get(self.at..end).ok_or(Stop::More(end))?;
        self.at = end;
        Ok(taken)
    }

    /// Takes a number that is so many bytes long.
    fn number(&mut self, count: usize) -> Result<usize, Stop> {
        let bytes = self.take(count)?;
        let add = |number, byte: &u8| number << 8 | usize::from(*byte);
        Ok(bytes.iter().fold(0, add))
    }
}

/// Finds the name in the first part of a greeting, as soon as all of it is there.
fn find(bytes: &[u8]) -> Result<&[u8], Stop> {
    let first = bytes.first().ok_or(Stop::More(1))?;
    if *first != CLIENT_HELLO {
        return Err(Stop::Nothing);
    }
    let mut greeting = Greeting {
        bytes,
        whole: 4,
        at: 1,
    };
    greeting.whole += greeting.number(3)?;
    // What is behind the greeting is not part of it.
    greeting.bytes = &bytes[..bytes.len().min(greeting.whole)];

    // The version, chance, and the number of the session with its length.
    let length = greeting.take(2 + 32 + 1)?[2 + 32];
    if length > 32 {
        return Err(Stop::Nothing);
    }
    greeting.take(length.into())?;
    let ciphers = greeting.number(2)?;
    if ciphers % 2 == 1 {
        return Err(Stop::Nothing);
    }
    greeting.take(ciphers)?;
    let compressions = greeting.number(1)?;
    greeting.take(compressions)?;
    let length = greeting.number(2)?;
    if greeting.at + length != greeting.whole {
        return Err(Stop::Nothing);
    }

    while greeting.at < greeting.whole {
        let extension = greeting.take(4)?;
        let (kind, length) = extension.split_at(2);
        let number = |pair: &[u8]| usize::from(pair[0]) << 8 | usize::from(pair[1]);
        let (kind, length) = (number(kind), number(length));
        let end = greeting.at + length;
        if end > greeting.whole {
            return Err(Stop::Nothing);
        }
        if kind != SERVER_NAME {
            if end == greeting.whole {
                // It was the last one. Nobody has to wait for what it holds.
                return Err(Stop::Nothing);
            }
            greeting.take(length)?;
            continue;
        }
        if length < 2 || greeting.number(2)? != length - 2 {
            return Err(Stop::Nothing);
        }
        while greeting.at < end {
            let entry = greeting.take(3)?;
            let (is_host, length) = (entry[0] == 0, number(&entry[1..]));
            if greeting.at + length > end {
                return Err(Stop::Nothing);
            }
            let name = greeting.take(length)?;
            if is_host {
                return Ok(name);
            }
        }
    }
    Err(Stop::Nothing)
}

/// Looks for a name in the greeting of TLS, which may be cut into records in any way.
#[must_use]
pub fn tls(bytes: &[u8]) -> Found {
    let mut greeting = Cow::Borrowed(&bytes[..0]);
    let mut at = 0;
    // Collects what is there of the greeting. Gives where the record ends that it stops in, if it does in one.
    let stopped = loop {
        let Some(header) = bytes.get(at..at + RECORD) else {
            break Ok(None);
        };
        let length = usize::from(header[3]) << 8 | usize::from(header[4]);
        if header[0] != HANDSHAKE || header[1] != 3 || length == 0 || length > LONGEST {
            break Err(());
        }
        let (start, end) = (at + RECORD, at + RECORD + length);
        let part = &bytes[start..end.min(bytes.len())];
        if at == 0 {
            greeting = Cow::Borrowed(part);
        } else {
            greeting.to_mut().extend(part);
        }
        if end > bytes.len() {
            break Ok(Some(end));
        }
        at = end;
    };
    match (find(&greeting), stopped) {
        (Ok(name), _) => match std::str::from_utf8(name) {
            Ok(name) if !name.ends_with('.') => Found::name(name),
            _ => Found::Nothing,
        },
        (Err(Stop::Nothing), _) | (_, Err(())) => Found::Nothing,
        // The next record is not there yet.
        (Err(Stop::More(_)), Ok(None)) => Found::More(at + RECORD),
        // No more than the rest of this record: what is behind it has another header in front.
        (Err(Stop::More(wanted)), Ok(Some(end))) => {
            Found::More((bytes.len() + wanted - greeting.len()).min(end))
        }
    }
}
