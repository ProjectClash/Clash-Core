//! Where something goes or comes from, as SOCKS5 writes it, and most protocols after it.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// A target, or who sent a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Address<'a> {
    Ip(SocketAddr),
    Name(&'a str, u16),
}

/// Why an address could not be read or written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Broken {
    /// It is neither an address nor the name of a host.
    Unsupported,
    Family(u8),
    /// It ends too early: what was being read, and whether some of it was there.
    Short(&'static str, bool),
}

impl fmt::Display for Broken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported => f.write_str("unsupported address"),
            Self::Family(family) => write!(f, "unknown address family: {family}"),
            Self::Short(what, some) => {
                let what = if what.is_empty() {
                    String::new()
                } else {
                    format!("read {what}: ")
                };
                let end = if *some { "unexpected EOF" } else { "EOF" };
                write!(f, "{what}{end}")
            }
        }
    }
}

/// The address of a server as errors show it. The port is as a profile has it.
pub fn shown(host: &str, port: isize) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Whether Go takes a text for the name of a host.
fn is_name(text: &str) -> bool {
    if text == "." {
        return true;
    }
    let longest = if text.ends_with('.') { 254 } else { 253 };
    if text.is_empty() || text.len() > longest {
        return false;
    }
    let labels = text.strip_suffix('.').unwrap_or(text);
    let is_label = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
    };
    labels.split('.').all(is_label) && labels.bytes().any(|b| !b.is_ascii_digit() && b != b'.')
}

/// Takes so many bytes off the front.
fn take<'a>(bytes: &mut &'a [u8], count: usize, what: &'static str) -> Result<&'a [u8], Broken> {
    let (taken, rest) = bytes
        .split_at_checked(count)
        .ok_or(Broken::Short(what, !bytes.is_empty()))?;
    *bytes = rest;
    Ok(taken)
}

impl fmt::Display for Address<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(to) => to.fmt(f),
            Self::Name(name, port) => f.write_str(&shown(name, i32::from(*port) as isize)),
        }
    }
}

impl<'a> Address<'a> {
    /// Writes it behind what is there, if it is an address or the name of a host.
    pub fn write(&self, out: &mut Vec<u8>) -> Result<(), Broken> {
        match self {
            Self::Name(name, _) if !is_name(name) => Err(Broken::Unsupported),
            _ => self.write_any(out),
        }
    }

    /// Writes it behind what is there, and leaves it to the server whether a name is one.
    pub fn write_any(&self, out: &mut Vec<u8>) -> Result<(), Broken> {
        let port = match self {
            Self::Ip(to) => {
                match to.ip() {
                    IpAddr::V4(ip) => {
                        out.push(1);
                        out.extend(ip.octets());
                    }
                    IpAddr::V6(ip) => {
                        out.push(4);
                        out.extend(ip.octets());
                    }
                }
                to.port()
            }
            Self::Name(name, port) => {
                let length = u8::try_from(name.len()).map_err(|_| Broken::Unsupported)?;
                out.extend([3, length]);
                out.extend(name.as_bytes());
                *port
            }
        };
        out.extend(port.to_be_bytes());
        Ok(())
    }

    /// Reads one and takes it off the front. An address of IPv4 inside of IPv6 comes out as the former.
    pub fn read(bytes: &mut &'a [u8]) -> Result<Self, Broken> {
        let ip = match take(bytes, 1, "")?[0] {
            1 => {
                let mut ip = [0; 4];
                ip.copy_from_slice(take(bytes, 4, "ipv4 address")?);
                IpAddr::V4(Ipv4Addr::from(ip))
            }
            4 => {
                let mut ip = [0; 16];
                ip.copy_from_slice(take(bytes, 16, "ipv6 address")?);
                IpAddr::V6(Ipv6Addr::from(ip)).to_canonical()
            }
            3 => {
                let length = take(bytes, 1, "fqdn")?[0];
                let name = take(bytes, length.into(), "fqdn")?;
                let name = std::str::from_utf8(name).map_err(|_| Broken::Unsupported)?;
                let inside = name
                    .strip_prefix('[')
                    .and_then(|name| name.strip_suffix(']'));
                match read_ip(inside.unwrap_or(name)) {
                    Some(ip) => ip.to_canonical(),
                    None if is_name(name) => return Ok(Self::Name(name, port(bytes)?)),
                    None => return Err(Broken::Unsupported),
                }
            }
            family => return Err(Broken::Family(family)),
        };
        Ok(Self::Ip(SocketAddr::new(ip, port(bytes)?)))
    }
}

/// Reads an address that is text. One of IPv6 may say where it is good, which tells nothing to others.
fn read_ip(text: &str) -> Option<IpAddr> {
    match text.split_once('%') {
        Some((ip, zone)) if !zone.is_empty() => ip.parse().ok().map(IpAddr::V6),
        _ => text.parse().ok(),
    }
}

fn port(bytes: &mut &[u8]) -> Result<u16, Broken> {
    let port = take(bytes, 2, "port")?;
    Ok(u16::from_be_bytes([port[0], port[1]]))
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::{Address, Broken, is_name, shown};

    fn written(address: Address<'_>) -> Vec<u8> {
        let mut out = Vec::new();
        address.write(&mut out).unwrap();
        out
    }

    #[test]
    fn a_port_can_be_told_from_an_address() {
        for (host, text) in [
            ("a.test", "a.test:443"),
            ("192.0.2.1", "192.0.2.1:443"),
            ("2001:db8::1", "[2001:db8::1]:443"),
            ("fe80::1%en0", "[fe80::1%en0]:443"),
            // Only a colon counts.
            ("a%b", "a%b:443"),
        ] {
            assert_eq!(shown(host, 443), text);
        }
    }

    #[test]
    fn addresses_come_back_as_they_were_written() {
        let longest = format!("{}.example.com", ["a".repeat(60).as_str(); 3].join("."));
        for address in [
            Address::Ip("192.0.2.1:80".parse().unwrap()),
            Address::Ip("[2001:db8::1]:65535".parse().unwrap()),
            Address::Name("example.com", 443),
            Address::Name(&longest, 0),
        ] {
            let mut bytes = written(address);
            bytes.extend(b"rest");
            let mut left = &*bytes;
            assert_eq!(Address::read(&mut left), Ok(address));
            assert_eq!(left, b"rest");
        }
    }

    #[test]
    fn the_bytes_are_those_of_socks() {
        let ip = Address::Ip("192.0.2.1:258".parse().unwrap());
        assert_eq!(written(ip), [1, 192, 0, 2, 1, 1, 2]);
        assert_eq!(
            written(Address::Name("a.test", 53)),
            b"\x03\x06a.test\x00\x35"
        );
    }

    #[test]
    fn ipv4_inside_ipv6_is_ipv4() {
        let bytes = written(Address::Ip("[::ffff:192.0.2.1]:1".parse().unwrap()));
        assert_eq!(bytes.len(), 19);
        let plain = Address::Ip("192.0.2.1:1".parse().unwrap());
        assert_eq!(Address::read(&mut &*bytes), Ok(plain));
    }

    #[test]
    fn an_ip_written_as_a_name_is_an_ip() {
        let mut bytes = b"\x03\x09192.0.2.1\x00\x01".as_slice();
        let plain = Address::Ip("192.0.2.1:1".parse().unwrap());
        assert_eq!(Address::read(&mut bytes), Ok(plain));
        // Where an address is good at the other end says nothing here.
        for (name, ip) in [
            ("fe80::1%en0", Some("fe80::1")),
            ("[fe80::1%en0]", Some("fe80::1")),
            ("::ffff:192.0.2.1", Some("192.0.2.1")),
            ("fe80::1%", None),
            ("192.0.2.1%en0", None),
            ("a.test%en0", None),
        ] {
            let bytes = [&[3, name.len() as u8], name.as_bytes(), &[0, 1]].concat();
            let read = Address::read(&mut &*bytes);
            let expected = ip.map(|ip| Address::Ip(SocketAddr::new(ip.parse().unwrap(), 1)));
            assert_eq!(read.ok(), expected, "{name}");
        }
        let mut bytes = b"\x03\x0d[2001:db8::1]\x00\x01".as_slice();
        let plain = Address::Ip("[2001:db8::1]:1".parse().unwrap());
        assert_eq!(Address::read(&mut bytes), Ok(plain));
        for broken in [
            b"\x03\x02[]\x00\x01".as_slice(),
            b"\x03\x03[a]\x00\x01",
            // Not UTF-8.
            b"\x03\x01\xff\x00\x01",
            b"\x03\x03a\xc3.\x00\x01",
        ] {
            assert_eq!(Address::read(&mut &*broken), Err(Broken::Unsupported));
        }
    }

    #[test]
    fn every_cut_is_an_error_and_never_a_panic() {
        for address in [
            Address::Ip("192.0.2.1:80".parse().unwrap()),
            Address::Ip("[2001:db8::1]:80".parse().unwrap()),
            Address::Name("example.com", 443),
        ] {
            let bytes = written(address);
            for end in 0..bytes.len() {
                let read = Address::read(&mut &bytes[..end]);
                assert!(matches!(read, Err(Broken::Short(..))), "{end}: {read:?}");
            }
        }
    }

    #[test]
    fn errors_are_worded_as_in_mihomo() {
        let why = |mut bytes: &[u8]| Address::read(&mut bytes).unwrap_err().to_string();
        assert_eq!(why(b""), "EOF");
        assert_eq!(why(b"\x02"), "unknown address family: 2");
        assert_eq!(why(b"\x01"), "read ipv4 address: EOF");
        assert_eq!(why(b"\x04\x20"), "read ipv6 address: unexpected EOF");
        assert_eq!(why(b"\x03\x05a"), "read fqdn: unexpected EOF");
        assert_eq!(
            why(b"\x01\x01\x01\x01\x01\x01"),
            "read port: unexpected EOF"
        );
        let mut out = Vec::new();
        let why = Address::Name("not a name", 1).write(&mut out).unwrap_err();
        assert_eq!(why.to_string(), "unsupported address");
        assert!(out.is_empty());
    }

    /// A server may know names that are none for us, but how long one is has to fit into a byte.
    #[test]
    fn any_name_can_be_left_to_the_server() {
        let mut out = b"before".to_vec();
        Address::Name("not a name", 258)
            .write_any(&mut out)
            .unwrap();
        assert_eq!(out, b"before\x03\x0anot a name\x01\x02");
        let ip = Address::Ip("192.0.2.1:258".parse().unwrap());
        let mut out = Vec::new();
        ip.write_any(&mut out).unwrap();
        assert_eq!(out, written(ip));
        for (length, is_good) in [(255, true), (256, false), (300, false)] {
            let name = "a".repeat(length);
            let mut out = Vec::new();
            let wrote = Address::Name(&name, 1).write_any(&mut out);
            let expected = if is_good {
                Ok(())
            } else {
                Err(Broken::Unsupported)
            };
            assert_eq!(wrote, expected);
            assert_eq!(out.len(), if is_good { 2 + length + 2 } else { 0 });
        }
    }

    #[test]
    fn names_are_what_go_takes_for_one() {
        let label = "a".repeat(63);
        for (text, is) in [
            ("example.com", true),
            ("example.com.", true),
            (".", true),
            ("_dns.example.com", true),
            ("1a", true),
            ("", false),
            ("..", false),
            ("a..b", false),
            (".a", false),
            ("-a.b", false),
            ("a-.b", false),
            ("a.b-", false),
            ("123.456", false),
            ("a b", false),
            ("b\u{fc}cher.example", false),
            (&label, true),
            (&format!("{label}a"), false),
            (&format!("{label}.{label}.{label}.{}", &label[..61]), true),
            (&format!("{label}.{label}.{label}.{}", &label[..62]), false),
            (&format!("{label}.{label}.{label}.{}.", &label[..61]), true),
        ] {
            assert_eq!(is_name(text), is, "{text}");
        }
    }
}
