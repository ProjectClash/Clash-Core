//! Packets of IP as they go out.

use std::net::{IpAddr, SocketAddr};

use super::checksum::Sum;
use super::packet::{Datagram, Echo, ICMP_V4, ICMP_V6, Segment, TCP, UDP};

/// How many stations a packet may pass.
const HOPS: u8 = 64;
/// How long an answer about another packet may be: no way is too narrow for this.
const LONGEST_REPORT: [usize; 2] = [576, 1280];
/// The longest head is that of IPv6 with one of TCP and its options.
const LONGEST: usize = 40 + 28;

/// The head of a packet. What the packet carries comes right behind it. It lies somewhere already, so it is not copied
/// only to have both in one piece.
#[derive(Clone, Copy, Debug)]
pub struct Head {
    bytes: [u8; LONGEST],
    length: usize,
}

impl Head {
    /// The head as it goes out.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.length]
    }

    /// The whole packet, with what it was made for.
    #[must_use]
    pub fn with(&self, body: &[u8]) -> Vec<u8> {
        [self.bytes(), body].concat()
    }
}

/// Makes the head of a packet that carries `body` behind a head of its own, which has its sum at `place`. There is none if
/// it would be longer than a packet can be.
fn head(
    (source, target): (IpAddr, IpAddr),
    protocol: u8,
    inner: &[u8],
    place: usize,
    body: &[u8],
) -> Option<Head> {
    let size = inner.len() + body.len();
    let mut bytes = [0; LONGEST];
    let outer = match (source, target) {
        (IpAddr::V4(source), IpAddr::V4(target)) => {
            let [high, low] = u16::try_from(20 + size).ok()?.to_be_bytes();
            // Never cut on the way. So the number that parts would share may be 0.
            bytes[..10].copy_from_slice(&[0x45, 0, high, low, 0, 0, 0x40, 0, HOPS, protocol]);
            bytes[12..16].copy_from_slice(&source.octets());
            bytes[16..20].copy_from_slice(&target.octets());
            let sum = Sum::default().with(&bytes[..20]).finish();
            bytes[10..12].copy_from_slice(&sum.to_be_bytes());
            20
        }
        (IpAddr::V6(source), IpAddr::V6(target)) => {
            let [high, low] = u16::try_from(size).ok()?.to_be_bytes();
            bytes[..8].copy_from_slice(&[0x60, 0, 0, 0, high, low, protocol, HOPS]);
            bytes[8..24].copy_from_slice(&source.octets());
            bytes[24..40].copy_from_slice(&target.octets());
            40
        }
        _ => return None,
    };
    let sum = match protocol {
        ICMP_V4 => Sum::default(),
        _ => Sum::default().with_around(source, target, protocol, size),
    };
    let sum = match sum.with(inner).with(body).finish() {
        // In a datagram 0 means that there is no sum. The other way to write it is as good.
        0 if protocol == UDP => 0xffff,
        sum => sum,
    };
    let length = outer + inner.len();
    bytes[outer..length].copy_from_slice(inner);
    bytes[outer + place..outer + place + 2].copy_from_slice(&sum.to_be_bytes());
    Some(Head { bytes, length })
}

/// Makes the head for a segment between two addresses, whose payload comes behind it. The ports are those in the segment.
#[must_use]
pub fn tcp(source: IpAddr, target: IpAddr, segment: &Segment<'_>) -> Option<Head> {
    let (flags, options) = (segment.flags, segment.options);
    let bits = [flags.fin, flags.syn, flags.rst, flags.psh, flags.ack];
    let bits =
        (bits.iter().enumerate()).fold(0, |bits, (at, is_set)| bits | u8::from(*is_set) << at);
    let mut inner = [0; 28];
    inner[..2].copy_from_slice(&segment.source.to_be_bytes());
    inner[2..4].copy_from_slice(&segment.target.to_be_bytes());
    inner[4..8].copy_from_slice(&segment.sequence.to_be_bytes());
    inner[8..12].copy_from_slice(&segment.acknowledged.to_be_bytes());
    inner[13] = bits;
    inner[14..16].copy_from_slice(&segment.window.to_be_bytes());
    let mut size = 20;
    if let Some(largest) = options.largest {
        let [high, low] = largest.to_be_bytes();
        inner[size..size + 4].copy_from_slice(&[2, 4, high, low]);
        size += 4;
    }
    if let Some(scale) = options.scale {
        inner[size..size + 4].copy_from_slice(&[1, 3, 3, scale]);
        size += 4;
    }
    inner[12] = (size as u8 / 4) << 4;
    head((source, target), TCP, &inner[..size], 16, segment.payload)
}

/// Makes the head for a datagram, whose payload comes behind it.
#[must_use]
pub fn udp(source: SocketAddr, target: SocketAddr, payload: &[u8]) -> Option<Head> {
    let mut inner = [0; 8];
    inner[..2].copy_from_slice(&source.port().to_be_bytes());
    inner[2..4].copy_from_slice(&target.port().to_be_bytes());
    // There is no head if it is too long.
    inner[4..6].copy_from_slice(&((payload.len() + 8) as u16).to_be_bytes());
    head((source.ip(), target.ip()), UDP, &inner, 6, payload)
}

/// Writes the answer to an echo that `source` asked `target` for, if there is such a packet.
#[must_use]
pub fn echo_reply(source: IpAddr, target: IpAddr, asked: &Echo<'_>) -> Option<Vec<u8>> {
    let (protocol, kind) = if source.is_ipv4() {
        (ICMP_V4, 0)
    } else {
        (ICMP_V6, 129)
    };
    let [a, b, c, d] = asked.numbers;
    let inner = [kind, 0, 0, 0, a, b, c, d];
    let head = head((target, source), protocol, &inner, 2, asked.payload)?;
    Some(head.with(asked.payload))
}

/// Tells the sender of a datagram that nobody takes it, as if the port had been closed. Programs then give up at once and
/// do not wait. Writes that if there is such a packet.
#[must_use]
pub fn unreachable(
    source: SocketAddr,
    target: SocketAddr,
    asked: &Datagram<'_>,
) -> Option<Vec<u8>> {
    // It has to hold the start of the datagram, by which the system finds who sent it.
    let mut about = udp(source, target, asked.payload)?.with(asked.payload);
    let is_v4 = source.is_ipv4();
    let (protocol, size, [kind, code]) = if is_v4 {
        (ICMP_V4, 20, [3, 3])
    } else {
        (ICMP_V6, 40, [1, 4])
    };
    about.truncate(LONGEST_REPORT[usize::from(!is_v4)] - size - 8);
    let inner = [kind, code, 0, 0, 0, 0, 0, 0];
    let head = head((target.ip(), source.ip()), protocol, &inner, 2, &about)?;
    Some(head.with(&about))
}
