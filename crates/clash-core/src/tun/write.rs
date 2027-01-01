//! Packets of IP as they go out.

use std::net::{IpAddr, SocketAddr};

use super::checksum::Sum;
use super::packet::{Datagram, Echo, ICMP_V4, ICMP_V6, Segment, TCP, UDP};

/// How many stations a packet may pass.
const HOPS: u8 = 64;
/// How long the head of an answer about another packet may make it: no way is too narrow for this.
const LONGEST_REPORT: [usize; 2] = [576, 1280];

/// Writes one packet into `out`, which is emptied first. `write` adds what it carries, and tells where in there the sum
/// belongs. Nothing is written if it would be longer than a packet can be.
fn packet(
    out: &mut Vec<u8>,
    (source, target): (IpAddr, IpAddr),
    protocol: u8,
    write: impl FnOnce(&mut Vec<u8>) -> usize,
) -> bool {
    out.clear();
    match (source, target) {
        (IpAddr::V4(source), IpAddr::V4(target)) => {
            // Never cut on the way. So the number that parts would share may be 0.
            out.extend([0x45, 0, 0, 0, 0, 0, 0x40, 0, HOPS, protocol, 0, 0]);
            out.extend(source.octets());
            out.extend(target.octets());
        }
        (IpAddr::V6(source), IpAddr::V6(target)) => {
            out.extend([0x60, 0, 0, 0, 0, 0, protocol, HOPS]);
            out.extend(source.octets());
            out.extend(target.octets());
        }
        _ => return false,
    }
    let head = out.len();
    let place = head + write(out);
    let length = if source.is_ipv4() {
        out.len()
    } else {
        out.len() - head
    };
    let Ok(length) = u16::try_from(length) else {
        out.clear();
        return false;
    };
    let size = out.len() - head;
    let sum = match protocol {
        ICMP_V4 => Sum::default(),
        _ => Sum::default().with_around(source, target, protocol, size),
    };
    let sum = match sum.with(&out[head..]).finish() {
        // In a datagram 0 means that there is no sum. The other way to write it is as good.
        0 if protocol == UDP => 0xffff,
        sum => sum,
    };
    out[place..place + 2].copy_from_slice(&sum.to_be_bytes());
    if source.is_ipv4() {
        out[2..4].copy_from_slice(&length.to_be_bytes());
        let sum = Sum::default().with(&out[..head]).finish();
        out[10..12].copy_from_slice(&sum.to_be_bytes());
    } else {
        out[4..6].copy_from_slice(&length.to_be_bytes());
    }
    true
}

/// Writes a segment between two addresses. The ports are those in the segment. Tells whether there is such a packet.
pub fn tcp(out: &mut Vec<u8>, source: IpAddr, target: IpAddr, segment: &Segment<'_>) -> bool {
    packet(out, (source, target), TCP, |out| {
        let (flags, options) = (segment.flags, segment.options);
        let size = 20
            + 4 * usize::from(options.largest.is_some())
            + 4 * usize::from(options.scale.is_some());
        let bits = [flags.fin, flags.syn, flags.rst, flags.psh, flags.ack];
        let bits =
            (bits.iter().enumerate()).fold(0, |bits, (at, is_set)| bits | u8::from(*is_set) << at);
        out.extend(segment.source.to_be_bytes());
        out.extend(segment.target.to_be_bytes());
        out.extend(segment.sequence.to_be_bytes());
        out.extend(segment.acknowledged.to_be_bytes());
        out.extend([(size as u8 / 4) << 4, bits]);
        out.extend(segment.window.to_be_bytes());
        out.extend([0; 4]);
        if let Some(largest) = options.largest {
            out.extend([2, 4]);
            out.extend(largest.to_be_bytes());
        }
        if let Some(scale) = options.scale {
            out.extend([1, 3, 3, scale]);
        }
        out.extend(segment.payload);
        16
    })
}

/// Writes a datagram. Tells whether there is such a packet.
pub fn udp(out: &mut Vec<u8>, source: SocketAddr, target: SocketAddr, payload: &[u8]) -> bool {
    packet(out, (source.ip(), target.ip()), UDP, |out| {
        out.extend(source.port().to_be_bytes());
        out.extend(target.port().to_be_bytes());
        // One that is too long is given up as a whole.
        out.extend(((payload.len() + 8) as u16).to_be_bytes());
        out.extend([0; 2]);
        out.extend(payload);
        6
    })
}

/// Writes the answer to an echo that `source` asked `target` for. Tells whether there is such a packet.
pub fn echo_reply(out: &mut Vec<u8>, source: IpAddr, target: IpAddr, asked: &Echo<'_>) -> bool {
    let (protocol, kind) = if source.is_ipv4() {
        (ICMP_V4, 0)
    } else {
        (ICMP_V6, 129)
    };
    packet(out, (target, source), protocol, |out| {
        out.extend([kind, 0, 0, 0]);
        out.extend(asked.numbers);
        out.extend(asked.payload);
        2
    })
}

/// Tells the sender of a datagram that nobody takes it, as if the port had been closed. Programs then give up at once and
/// do not wait. Tells whether there is such a packet.
pub fn unreachable(
    out: &mut Vec<u8>,
    source: SocketAddr,
    target: SocketAddr,
    asked: &Datagram<'_>,
) -> bool {
    out.clear();
    // It has to hold the start of the datagram, by which the system finds who sent it.
    let mut about = Vec::new();
    if !udp(&mut about, source, target, asked.payload) {
        return false;
    }
    let is_v4 = source.is_ipv4();
    let (protocol, head, kind) = if is_v4 {
        (ICMP_V4, 20, [3, 3])
    } else {
        (ICMP_V6, 40, [1, 4])
    };
    about.truncate(LONGEST_REPORT[usize::from(!is_v4)] - head - 8);
    packet(out, (target.ip(), source.ip()), protocol, |out| {
        out.extend(kind);
        out.extend([0; 6]);
        out.extend(&about);
        2
    })
}
