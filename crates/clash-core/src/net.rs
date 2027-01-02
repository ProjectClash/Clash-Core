//! Addresses as Go's `net` and `netip` read them, and refuse them: apps show the words.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::rules::text::quote;

#[cfg(test)]
mod tests;

/// An address, which for IPv6 may name the interface it belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub ip: IpAddr,
    pub zone: Option<Box<str>>,
}

/// Reads an address as `netip.ParseAddr`.
pub fn address(text: &str) -> Result<Address, String> {
    let read = match text.bytes().find(|byte| b".:%".contains(byte)) {
        Some(b'.') => v4(text).map(|ip| (IpAddr::V4(ip.into()), None)),
        Some(b':') => match text.split_once('%') {
            Some((_, "")) => Err(("zone must be a non-empty string", "")),
            Some((ip, zone)) => v6(ip).map(|ip| (IpAddr::V6(ip.into()), Some(zone.into()))),
            None => v6(text).map(|ip| (IpAddr::V6(ip.into()), None)),
        },
        Some(_) => Err(("missing IPv6 address", "")),
        None => Err(("unable to parse IP", "")),
    };
    read.map(|(ip, zone)| Address { ip, zone })
        .map_err(|(why, at)| {
            let text = quote(text);
            match at {
                "" => format!("ParseAddr({text}): {why}"),
                _ => format!("ParseAddr({text}): {why} (at {})", quote(at)),
            }
        })
}

/// What is wrong, and from where on.
type Wrong<'a> = (&'static str, &'a str);

fn v4(text: &str) -> Result<[u8; 4], Wrong<'_>> {
    let (mut fields, mut field) = ([0; 4], 0);
    let (mut value, mut digits) = (0_u16, 0);
    for (at, byte) in text.bytes().enumerate() {
        match byte {
            b'0'..=b'9' => {
                if digits == 1 && value == 0 {
                    return Err(("IPv4 field has octet with leading zero", ""));
                }
                value = value * 10 + u16::from(byte - b'0');
                digits += 1;
                if value > 255 {
                    return Err(("IPv4 field has value >255", ""));
                }
            }
            b'.' => {
                if digits == 0 || at == text.len() - 1 {
                    return Err(("IPv4 field must have at least one digit", &text[at..]));
                }
                if field == 3 {
                    return Err(("IPv4 address too long", ""));
                }
                fields[field] = value as u8;
                field += 1;
                (value, digits) = (0, 0);
            }
            _ => return Err(("unexpected character", &text[at..])),
        }
    }
    if field < 3 {
        return Err(("IPv4 address too short", ""));
    }
    fields[3] = value as u8;
    Ok(fields)
}

fn v6(text: &str) -> Result<[u16; 8], Wrong<'_>> {
    let mut rest = text;
    let mut groups = Vec::with_capacity(8);
    // Before which group `::` stands.
    let mut gap = None;
    if let Some(after) = rest.strip_prefix("::") {
        gap = Some(0);
        rest = after;
    }
    while !rest.is_empty() && groups.len() < 8 {
        let length = rest.bytes().take_while(u8::is_ascii_hexdigit).count();
        if length > 4 {
            return Err(("each group must have 4 or less digits", rest));
        }
        if length == 0 {
            return Err((
                "each colon-separated field must have at least one digit",
                rest,
            ));
        }
        if rest[length..].starts_with('.') {
            if gap.is_none() && groups.len() != 6 {
                let why = "embedded IPv4 address must replace the final 2 fields of the address";
                return Err((why, rest));
            }
            if groups.len() > 6 {
                let why = "too many hex fields to fit an embedded IPv4 at the end of the address";
                return Err((why, rest));
            }
            let [a, b, c, d] = v4(rest)?;
            groups.extend([u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d])]);
            rest = "";
            break;
        }
        groups.push(u16::from_str_radix(&rest[..length], 16).unwrap_or_default());
        rest = &rest[length..];
        if rest.is_empty() {
            break;
        }
        match rest.strip_prefix(':') {
            None => return Err(("unexpected character, want colon", rest)),
            Some("") => return Err(("colon must be followed by more characters", rest)),
            Some(after) => rest = after,
        }
        if let Some(after) = rest.strip_prefix(':') {
            if gap.is_some() {
                return Err(("multiple :: in address", rest));
            }
            gap = Some(groups.len());
            rest = after;
        }
    }
    if !rest.is_empty() {
        return Err(("trailing garbage after address", rest));
    }
    match gap {
        None if groups.len() < 8 => return Err(("address string too short", "")),
        Some(_) if groups.len() == 8 => {
            return Err(("the :: must expand to at least one field of zeros", ""));
        }
        Some(at) => {
            let zeros = 8 - groups.len();
            groups.splice(at..at, std::iter::repeat_n(0, zeros));
        }
        None => {}
    }
    let mut all = [0; 8];
    all.copy_from_slice(&groups);
    Ok(all)
}

/// Reads a network as `netip.ParsePrefix`. The address keeps the bits behind the prefix.
pub fn prefix(text: &str) -> Result<(IpAddr, u8), String> {
    let wrong = |why: String| format!("netip.ParsePrefix({}): {why}", quote(text));
    let Some((ip, bits)) = text.rsplit_once('/') else {
        return Err(wrong("no '/'".to_owned()));
    };
    let ip = address(ip).map_err(wrong)?;
    if ip.zone.is_some() {
        return Err(wrong("IPv6 zones cannot be present in a prefix".to_owned()));
    }
    let digits = bits.bytes().all(|b| b.is_ascii_digit());
    let bad = || wrong(format!("bad bits after slash: {}", quote(bits)));
    if bits.is_empty() || !digits || (bits.len() > 1 && bits.starts_with('0')) {
        return Err(bad());
    }
    let width = if ip.ip.is_ipv4() { 32 } else { 128 };
    match bits.parse::<i64>() {
        Err(_) => Err(bad()),
        Ok(bits) if bits > width => Err(wrong("prefix length out of range".to_owned())),
        Ok(bits) => Ok((ip.ip, bits as u8)),
    }
}

/// Parts `host:port` as `net.SplitHostPort`.
pub fn split_host_port(text: &str) -> Result<(&str, &str), String> {
    let wrong = |why: &str| Err(format!("address {text}: {why}"));
    let Some(colon) = text.rfind(':') else {
        return wrong("missing port in address");
    };
    // Where to look for brackets that do not belong there.
    let (host, open, close);
    if text.starts_with('[') {
        let Some(end) = text.find(']') else {
            return wrong("missing ']' in address");
        };
        match end + 1 {
            after if after == text.len() => return wrong("missing port in address"),
            after if after == colon => {}
            after if text[after..].starts_with(':') => return wrong("too many colons in address"),
            _ => return wrong("missing port in address"),
        }
        (host, open, close) = (&text[1..end], 1, end + 1);
    } else {
        host = &text[..colon];
        if host.contains(':') {
            return wrong("too many colons in address");
        }
        (open, close) = (0, 0);
    }
    if text[open..].contains('[') {
        return wrong("unexpected '[' in address");
    }
    if text[close..].contains(']') {
        return wrong("unexpected ']' in address");
    }
    Ok((host, &text[colon + 1..]))
}

/// The IPv4 address or network everything starts from.
pub const ANY_V4: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
/// The same for IPv6.
pub const ANY_V6: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
