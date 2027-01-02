//! Packets of IP as they come in. Nothing is copied, and bytes that are no packet are refused.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::checksum::Sum;

/// The number of TCP.
pub const TCP: u8 = 6;
/// The number of UDP.
pub const UDP: u8 = 17;
/// The number of ICMP for IPv4.
pub const ICMP_V4: u8 = 1;
/// The number of ICMP for IPv6.
pub const ICMP_V6: u8 = 58;

/// Why a packet goes nowhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// It is cut short, or says things that cannot be.
    Broken,
    /// Its checksum is for something else.
    Damaged,
    /// It is a part of a packet that was too large.
    Fragment,
    /// It is of a protocol that nobody takes here.
    Protocol(u8),
}

/// A packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet<'a> {
    /// Who sent it.
    pub source: IpAddr,
    /// Who it is for.
    pub target: IpAddr,
    /// What it carries.
    pub body: Body<'a>,
}

/// What a packet carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Body<'a> {
    /// A part of a stream.
    Tcp(Segment<'a>),
    /// A datagram.
    Udp(Datagram<'a>),
    /// A question whether someone is there.
    Echo(Echo<'a>),
}

/// A datagram of UDP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Datagram<'a> {
    /// The port it comes from.
    pub source: u16,
    /// The port it is for.
    pub target: u16,
    /// What it says.
    pub payload: &'a [u8],
}

/// A question of ICMP, which wants all of it back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Echo<'a> {
    /// A number that the program chose for itself, and one that counts up.
    pub numbers: [u8; 4],
    /// Whatever else there is.
    pub payload: &'a [u8],
}

/// What a segment does besides carrying bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Flags {
    /// It opens a connection.
    pub syn: bool,
    /// It says what has arrived.
    pub ack: bool,
    /// Nothing follows it.
    pub fin: bool,
    /// The connection is broken off.
    pub rst: bool,
    /// The other end should not wait for more before it hands on what it has.
    pub psh: bool,
}

/// What an end says of itself when it opens a connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// The most bytes it takes in one segment.
    pub largest: Option<u16>,
    /// How many bits the windows in all later segments are short of. At most 14.
    pub scale: Option<u8>,
}

/// A segment of TCP.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Segment<'a> {
    /// The port it comes from.
    pub source: u16,
    /// The port it is for.
    pub target: u16,
    /// The place of its first byte.
    pub sequence: u32,
    /// The place of the byte that is waited for, if it has the flag for it.
    pub acknowledged: u32,
    /// What else it does.
    pub flags: Flags,
    /// How much may be sent, as it is written.
    pub window: u16,
    /// What it says if it opens a connection.
    pub options: Options,
    /// The bytes it carries.
    pub payload: &'a [u8],
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(*bytes.get(at..)?.first_chunk()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(*bytes.get(at..)?.first_chunk()?))
}

impl<'a> Packet<'a> {
    /// Reads a packet. The checksums inside are looked at only if `is_checked`: a system that hands packets to a program
    /// on the same machine has no need to have them right.
    ///
    /// # Errors
    /// Returns why nothing can be done with it.
    pub fn read(bytes: &'a [u8], is_checked: bool) -> Result<Self, Refused> {
        match bytes.first().ok_or(Refused::Broken)? >> 4 {
            4 => Self::read_v4(bytes, is_checked),
            6 => Self::read_v6(bytes, is_checked),
            _ => Err(Refused::Broken),
        }
    }

    fn read_v4(bytes: &'a [u8], is_checked: bool) -> Result<Self, Refused> {
        let fixed: &[u8; 20] = bytes.first_chunk().ok_or(Refused::Broken)?;
        let head = usize::from(fixed[0] & 15) * 4;
        let length = usize::from(u16::from_be_bytes([fixed[2], fixed[3]]));
        if head < fixed.len() || length < head {
            return Err(Refused::Broken);
        }
        // What is behind the end is no part of it.
        let bytes = bytes.get(..length).ok_or(Refused::Broken)?;
        let (head, rest) = bytes.split_at(head);
        if is_checked && Sum::default().with(head).finish() != 0 {
            return Err(Refused::Damaged);
        }
        let place = u16::from_be_bytes([fixed[6], fixed[7]]);
        // The highest bits say that it must not be cut, and that more follows.
        if place & 0x3fff != 0 {
            return Err(Refused::Fragment);
        }
        let [.., a, b, c, d, e, f, g, h] = *fixed;
        let source = Ipv4Addr::new(a, b, c, d).into();
        let target = Ipv4Addr::new(e, f, g, h).into();
        Self::read_body(source, target, fixed[9], rest, is_checked)
    }

    fn read_v6(bytes: &'a [u8], is_checked: bool) -> Result<Self, Refused> {
        let (fixed, rest) = bytes.split_first_chunk::<40>().ok_or(Refused::Broken)?;
        let length = usize::from(u16::from_be_bytes([fixed[4], fixed[5]]));
        let mut rest = rest.get(..length).ok_or(Refused::Broken)?;
        let ip = |at: usize| {
            let octets = fixed.get(at..).and_then(|bytes| bytes.first_chunk::<16>());
            octets.map_or(Ipv6Addr::UNSPECIFIED, |octets| (*octets).into())
        };
        let (source, target) = (ip(8), ip(24));
        // The rules would judge one address, and another one would be reached.
        if source
            .to_ipv4_mapped()
            .or(target.to_ipv4_mapped())
            .is_some()
        {
            return Err(Refused::Broken);
        }
        let mut protocol = fixed[6];
        // Heads that only routers and the last station look at. Each is at least eight bytes long, so this ends.
        while let [next, size, ..] = *rest {
            let size = match protocol {
                // A route with stations to come is for someone else.
                43 if rest.get(3) != Some(&0) => return Err(Refused::Broken),
                0 | 43 | 60 => (usize::from(size) + 1) * 8,
                44 => {
                    // One that is the whole packet may say so, which means nothing.
                    if u16_at(rest, 2).ok_or(Refused::Broken)? & 0xfff9 != 0 {
                        return Err(Refused::Fragment);
                    }
                    8
                }
                _ => break,
            };
            (protocol, rest) = (next, rest.get(size..).ok_or(Refused::Broken)?);
        }
        Self::read_body(source.into(), target.into(), protocol, rest, is_checked)
    }

    fn read_body(
        source: IpAddr,
        target: IpAddr,
        protocol: u8,
        bytes: &'a [u8],
        is_checked: bool,
    ) -> Result<Self, Refused> {
        // A datagram has a length of its own. What is behind its end belongs to nobody.
        let bytes = if protocol == UDP {
            let length = u16_at(bytes, 4).ok_or(Refused::Broken)?;
            bytes.get(..length.into()).ok_or(Refused::Broken)?
        } else {
            bytes
        };
        // The sum for it may be left out, but only in IPv4.
        let is_bare = protocol == UDP && source.is_ipv4() && u16_at(bytes, 6) == Some(0);
        let sum = match protocol {
            ICMP_V4 => Sum::default(),
            _ => Sum::default().with_around(source, target, protocol, bytes.len()),
        };
        let body = match protocol {
            TCP => Body::Tcp(Segment::read(bytes).ok_or(Refused::Broken)?),
            UDP => Body::Udp(Datagram::read(bytes).ok_or(Refused::Broken)?),
            ICMP_V4 if source.is_ipv4() => Body::Echo(Echo::read(bytes, 8, protocol)?),
            ICMP_V6 if source.is_ipv6() => Body::Echo(Echo::read(bytes, 128, protocol)?),
            other => return Err(Refused::Protocol(other)),
        };
        if is_checked && !is_bare && sum.with(bytes).finish() != 0 {
            return Err(Refused::Damaged);
        }
        Ok(Self {
            source,
            target,
            body,
        })
    }

    /// Who sent it, with the port. An echo has none, so it is 0.
    #[must_use]
    pub fn from(&self) -> SocketAddr {
        SocketAddr::new(self.source, self.ports().0)
    }

    /// Who it is for, with the port. An echo has none, so it is 0.
    #[must_use]
    pub fn to(&self) -> SocketAddr {
        SocketAddr::new(self.target, self.ports().1)
    }

    fn ports(&self) -> (u16, u16) {
        match &self.body {
            Body::Tcp(segment) => (segment.source, segment.target),
            Body::Udp(datagram) => (datagram.source, datagram.target),
            Body::Echo(_) => (0, 0),
        }
    }
}

impl<'a> Datagram<'a> {
    fn read(bytes: &'a [u8]) -> Option<Self> {
        let (head, payload) = bytes.split_first_chunk::<8>()?;
        Some(Self {
            source: u16::from_be_bytes([head[0], head[1]]),
            target: u16::from_be_bytes([head[2], head[3]]),
            payload,
        })
    }
}

impl<'a> Echo<'a> {
    fn read(bytes: &'a [u8], wanted: u8, protocol: u8) -> Result<Self, Refused> {
        let (head, payload) = bytes.split_first_chunk::<8>().ok_or(Refused::Broken)?;
        let [kind, code, _, _, numbers @ ..] = *head;
        if kind != wanted || code != 0 {
            return Err(Refused::Protocol(protocol));
        }
        Ok(Self { numbers, payload })
    }
}

impl<'a> Segment<'a> {
    fn read(bytes: &'a [u8]) -> Option<Self> {
        let fixed: &[u8; 20] = bytes.first_chunk()?;
        let head = usize::from(fixed[12] >> 4) * 4;
        let options = bytes.get(fixed.len()..head)?;
        let has = |bit: u8| fixed[13] & bit != 0;
        let flags = Flags {
            fin: has(1),
            syn: has(2),
            rst: has(4),
            psh: has(8),
            ack: has(16),
        };
        Some(Self {
            source: u16_at(bytes, 0)?,
            target: u16_at(bytes, 2)?,
            sequence: u32_at(bytes, 4)?,
            acknowledged: u32_at(bytes, 8)?,
            flags,
            window: u16_at(bytes, 14)?,
            options: if flags.syn {
                Options::read(options)
            } else {
                Options::default()
            },
            payload: bytes.get(head..)?,
        })
    }

    /// How many places it takes: those of its bytes, and one for the start and one for the end of a stream.
    #[must_use]
    pub fn length(&self) -> u32 {
        let marks = u32::from(self.flags.syn) + u32::from(self.flags.fin);
        u32::try_from(self.payload.len()).unwrap_or(u32::MAX) + marks
    }
}

impl Options {
    /// Reads what is known, up to the first thing that makes no sense. The rest of the segment is good without it.
    fn read(mut bytes: &[u8]) -> Self {
        let mut read = Self::default();
        loop {
            let size = match *bytes {
                [] | [0, ..] => return read,
                [1, ..] => 1,
                [_, size, ..] if size >= 2 => usize::from(size),
                _ => return read,
            };
            let Some((option, rest)) = bytes.split_at_checked(size) else {
                return read;
            };
            match *option {
                // Nobody means 0.
                [2, 4, high, low] if high | low != 0 => {
                    read.largest = Some(u16::from_be_bytes([high, low]));
                }
                [3, 3, scale] => read.scale = Some(scale.min(14)),
                _ => {}
            }
            bytes = rest;
        }
    }
}
