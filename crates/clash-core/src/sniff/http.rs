//! Requests of HTTP/1. The name is in the address that is asked for, or else in the field `Host`.
//!
//! The reference looks into HTTP/2 without TLS as well. That is not done yet: its first bytes say that there is nothing.

use std::net::{IpAddr, Ipv6Addr};

use super::Found;

const METHODS: [&str; 9] = [
    "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "CONNECT", "PATCH", "TRACE",
];

/// Whether both are the same but for upper and lower case. One letter that is not of ASCII counts as an `s`, as in Go. So
/// does another as a `k`, which is in no word that is looked for.
fn is_same(bytes: &[u8], word: &str) -> bool {
    let plain = |letter| match letter {
        '\u{17f}' => 's',
        _ => letter.to_ascii_lowercase(),
    };
    std::str::from_utf8(bytes).is_ok_and(|text| text.chars().map(plain).eq(word.chars().map(plain)))
}

/// Cuts bytes in front of a part and behind it.
fn cut<'a>(bytes: &'a [u8], part: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    let at = bytes.windows(part.len()).position(|here| here == part)?;
    Some((&bytes[..at], &bytes[at + part.len()..]))
}

/// Takes the port off, if what is left is a host and not just a part of one.
fn without_port(text: &str) -> Option<&str> {
    let (front, _) = text.rsplit_once(':')?;
    let (host, rest) = match text.strip_prefix('[') {
        // The bracket is right in front of the last colon.
        Some(inside) => (inside.split_once(']')?.0, 2),
        None => (front, 0),
    };
    let is_whole = if rest == 0 {
        !host.contains(':') && !text.contains(['[', ']'])
    } else {
        host.len() + rest == front.len()
            && !text[1..].contains('[')
            && !text[front.len()..].contains(']')
    };
    is_whole.then_some(host)
}

fn is_address(text: &str) -> bool {
    match text.split_once('%') {
        Some((ip, zone)) => !zone.is_empty() && ip.parse::<Ipv6Addr>().is_ok(),
        None => text.parse::<IpAddr>().is_ok(),
    }
}

/// Writes a text in small letters, each of which stays one, as in Go: an `I` with a dot is no more than an `i` then.
fn lower(text: &str) -> String {
    let letters = text
        .chars()
        .filter_map(|letter| letter.to_lowercase().next());
    letters.collect()
}

/// Reads the name out of a host that may have a port. Gives none if there is an address, or nothing.
fn host(bytes: &[u8]) -> Option<Found> {
    let text = String::from_utf8_lossy(bytes);
    let host = without_port(&text).unwrap_or(&text);
    let inside = host.strip_prefix('[');
    let inside = inside.and_then(|host| host.strip_suffix(']'));
    let host = lower(inside.unwrap_or(host).trim_end_matches('.'));
    (!host.is_empty() && !is_address(&host)).then(|| Found::name(&host))
}

/// Looks for the field `Host`. It is enough, whatever comes behind it.
fn field(bytes: &[u8]) -> Found {
    let mut rest = bytes;
    while let Some((line, more)) = cut(rest, b"\r\n") {
        if line.is_empty() {
            return Found::Nothing;
        }
        rest = more;
        if let Some((name, value)) = cut(line, b":")
            && is_same(name, "host")
        {
            let value = String::from_utf8_lossy(value);
            return host(value.trim().as_bytes()).unwrap_or(Found::Nothing);
        }
    }
    Found::More(bytes.len() + 1)
}

/// Looks for a name in a request of HTTP/1.
#[must_use]
pub fn http(bytes: &[u8]) -> Found {
    let more = Found::More(bytes.len() + 1);
    let Some((method, _)) = cut(bytes, b" ") else {
        let may_be =
            |method: &&str| (method.get(..bytes.len())).is_some_and(|start| is_same(bytes, start));
        return if METHODS.iter().any(may_be) {
            more
        } else {
            Found::Nothing
        };
    };
    if !METHODS.iter().any(|one| is_same(method, one)) {
        return Found::Nothing;
    }
    let Some((line, _)) = cut(bytes, b"\r\n") else {
        return more;
    };
    // `GET / HTTP/1.1` is the shortest.
    if line.len() < 14 {
        return Found::Nothing;
    }
    let target = cut(line, b" ").and_then(|(_, rest)| cut(rest, b" "));
    let Some((target, _)) = target else {
        return Found::Nothing;
    };
    match target.first() {
        None => Found::Nothing,
        Some(b'/' | b'*') => field(bytes),
        Some(_) => {
            let target = cut(target, b"://").map_or(target, |(_, rest)| rest);
            let end = target.iter().position(|byte| b"/?#".contains(byte));
            let target = &target[..end.unwrap_or(target.len())];
            let target = cut(target, b"@").map_or(target, |(_, rest)| rest);
            host(target).unwrap_or_else(|| field(bytes))
        }
    }
}
