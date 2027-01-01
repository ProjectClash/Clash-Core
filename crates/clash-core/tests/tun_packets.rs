//! Packets of IP are read and written as others write and read them.

use std::net::{IpAddr, SocketAddr};

use clash_core::tun::packet::{Body, Datagram, Echo, Flags, Options, Packet, Refused, Segment};
use clash_core::tun::write;

// Put together by a program that shares nothing with this core.
const UDP_V4: &str = "450000210000400040114e95c0000201c633640213880035000dbc0d68656c6c6f";
const UDP_V6: &str = "60000000000d114020010db800000000000000000000000120010db800010000000000000000000213880035000d4ccf68656c6c6f";
const SYN_V4: &str = "450000300000400040064e91c0000201c63364029c4001bbfffffff0000000007002fffff9f40000020405b401030307";
const DATA_V6: &str = "600000000017064020010db800000000000000000000000120010db80001000000000000000000029c4001bb00000001800000005018020060f200006f6464";
const ECHO_V4: &str = "450000200000400040014ea6c0000201c6336402080015290102030470696e67";
const REPLY_V4: &str = "450000200000400040014ea6c6336402c000020100001d290102030470696e67";
const ECHO_V6: &str = "60000000000c3a4020010db800000000000000000000000120010db80001000000000000000000028000416c0102030470696e67";
const REPLY_V6: &str = "60000000000c3a4020010db800010000000000000000000220010db80000000000000000000000018100406c0102030470696e67";
const REPORT_V4: &str = "4500003d0000400040014e89c6336402c00002010303e95200000000450000210000400040114e95c0000201c633640213880035000dbc0d68656c6c6f";
const REPORT_V6: &str = "60000000003d3a4020010db800010000000000000000000220010db8000000000000000000000001010431df0000000060000000000d114020010db800000000000000000000000120010db800010000000000000000000213880035000d4ccf68656c6c6f";
const ZERO_SUM: &str = "4500001e0000400040114e98c0000201c633640213880035000affffffe5";

fn bytes(text: &str) -> Vec<u8> {
    let digit = |at: usize| u8::from_str_radix(&text[at..at + 2], 16).expect("two digits");
    (0..text.len()).step_by(2).map(digit).collect()
}

fn ip(text: &str) -> IpAddr {
    text.parse().expect("an address")
}

/// The two ends, for each kind of address.
fn ends(is_v4: bool) -> (IpAddr, IpAddr) {
    if is_v4 {
        (ip("192.0.2.1"), ip("198.51.100.2"))
    } else {
        (ip("2001:db8::1"), ip("2001:db8:1::2"))
    }
}

const HELLO: Datagram<'_> = Datagram {
    source: 5000,
    target: 53,
    payload: b"hello",
};
const PING: Echo<'_> = Echo {
    numbers: [1, 2, 3, 4],
    payload: b"ping",
};

/// The segments in `SYN_V4` and `DATA_V6`.
fn segments() -> [Segment<'static>; 2] {
    let opens = Segment {
        source: 40000,
        target: 443,
        sequence: 0xffff_fff0,
        flags: Flags {
            syn: true,
            ..Flags::default()
        },
        window: 65535,
        options: Options {
            largest: Some(1460),
            scale: Some(7),
        },
        ..Segment::default()
    };
    let carries = Segment {
        source: 40000,
        target: 443,
        sequence: 1,
        acknowledged: 0x8000_0000,
        flags: Flags {
            ack: true,
            psh: true,
            ..Flags::default()
        },
        window: 512,
        payload: b"odd",
        ..Segment::default()
    };
    [opens, carries]
}

#[test]
fn packets_are_read() {
    let [opens, carries] = segments();
    for (text, is_v4, body) in [
        (UDP_V4, true, Body::Udp(HELLO)),
        (UDP_V6, false, Body::Udp(HELLO)),
        (SYN_V4, true, Body::Tcp(opens)),
        (DATA_V6, false, Body::Tcp(carries)),
        (ECHO_V4, true, Body::Echo(PING)),
        (ECHO_V6, false, Body::Echo(PING)),
    ] {
        let mut bytes = bytes(text);
        let (source, target) = ends(is_v4);
        let wanted = Packet {
            source,
            target,
            body,
        };
        assert_eq!(Packet::read(&bytes, true), Ok(wanted), "{text}");
        // What a system puts behind the end is no part of it.
        bytes.extend([7; 9]);
        assert_eq!(Packet::read(&bytes, true), Ok(wanted), "{text}");
    }
    let bytes = bytes(UDP_V6);
    let read = Packet::read(&bytes, true).expect("a packet");
    assert_eq!(read.from().to_string(), "[2001:db8::1]:5000");
    assert_eq!(read.to().to_string(), "[2001:db8:1::2]:53");
}

#[test]
fn packets_are_written() {
    let mut out = vec![9; 99];
    for (is_v4, text) in [(true, UDP_V4), (false, UDP_V6)] {
        let (source, target) = ends(is_v4);
        let (source, target) = (SocketAddr::new(source, 5000), SocketAddr::new(target, 53));
        assert!(write::udp(&mut out, source, target, b"hello"));
        assert_eq!(out, bytes(text));
        assert!(write::unreachable(&mut out, source, target, &HELLO));
        assert_eq!(out, bytes(if is_v4 { REPORT_V4 } else { REPORT_V6 }));
    }
    let [opens, carries] = segments();
    for (is_v4, segment, text) in [(true, opens, SYN_V4), (false, carries, DATA_V6)] {
        let (source, target) = ends(is_v4);
        assert!(write::tcp(&mut out, source, target, &segment));
        assert_eq!(out, bytes(text));
    }
    for (is_v4, text) in [(true, REPLY_V4), (false, REPLY_V6)] {
        let (source, target) = ends(is_v4);
        assert!(write::echo_reply(&mut out, source, target, &PING));
        assert_eq!(out, bytes(text));
    }
}

/// In a datagram 0 means that there is no sum, so that one that comes out as 0 is written in another way.
#[test]
fn a_datagram_never_has_the_sum_zero() {
    let (wanted, mut out) = (bytes(ZERO_SUM), Vec::new());
    assert_eq!(wanted[26..28], [0xff, 0xff]);
    let (source, target) = ends(true);
    let (source, target) = (SocketAddr::new(source, 5000), SocketAddr::new(target, 53));
    assert!(write::udp(&mut out, source, target, &wanted[28..]));
    assert_eq!(out, wanted);
    assert!(Packet::read(&out, true).is_ok());
}

#[test]
fn what_cannot_be_a_packet_is_not_written() {
    let (mut out, big) = (Vec::new(), vec![0; 65536]);
    let (v4, v6) = (ends(true).0, ends(false).0);
    let at = |ip| SocketAddr::new(ip, 1);
    assert!(!write::udp(&mut out, at(v4), at(v6), b""));
    for (ip, most) in [(v4, 65535 - 28), (v6, 65535 - 8)] {
        assert!(write::udp(&mut out, at(ip), at(ip), &big[..most]));
        assert!(Packet::read(&out, true).is_ok());
        assert!(!write::udp(&mut out, at(ip), at(ip), &big[..=most]));
        assert!(out.is_empty());
    }
}

/// An answer about a large datagram has only its start, as no way is too narrow for that.
#[test]
fn a_report_is_short() {
    for (is_v4, most) in [(true, 576), (false, 1280)] {
        let (source, target) = ends(is_v4);
        let asked = Datagram {
            payload: &[1; 9000],
            ..HELLO
        };
        let (source, target) = (SocketAddr::new(source, 5000), SocketAddr::new(target, 53));
        let mut out = Vec::new();
        assert!(write::unreachable(&mut out, source, target, &asked));
        assert_eq!(out.len(), most);
    }
}

#[test]
fn what_is_not_taken_is_told_apart() {
    let read = |bytes: &[u8]| Packet::read(bytes, false).map(|_| ());
    let changed = |text: &str, change: &dyn Fn(&mut Vec<u8>)| {
        let mut bytes = bytes(text);
        change(&mut bytes);
        read(&bytes)
    };
    for (text, at, value, wanted) in [
        // The version, the length of the head, and the length of all.
        (UDP_V4, 0, 0x55, Refused::Broken),
        (UDP_V4, 0, 0x44, Refused::Broken),
        (UDP_V4, 0, 0x4f, Refused::Broken),
        (UDP_V4, 3, 0x13, Refused::Broken),
        (UDP_V4, 3, 0xff, Refused::Broken),
        (UDP_V6, 5, 0xff, Refused::Broken),
        // The length of a datagram: longer than there is, and shorter than its head.
        (UDP_V4, 25, 14, Refused::Broken),
        (UDP_V4, 25, 7, Refused::Broken),
        // The head of a segment: too short, and longer than there is.
        (DATA_V6, 52, 0x40, Refused::Broken),
        (DATA_V6, 52, 0x60, Refused::Broken),
        // A first part, and a later one.
        (UDP_V4, 6, 0x20, Refused::Fragment),
        (UDP_V4, 6, 0x10, Refused::Fragment),
        (UDP_V4, 7, 1, Refused::Fragment),
        (UDP_V4, 7, 0x80, Refused::Fragment),
        // Other protocols, and other questions.
        (UDP_V4, 9, 47, Refused::Protocol(47)),
        (UDP_V4, 9, 58, Refused::Protocol(58)),
        (UDP_V6, 6, 1, Refused::Protocol(1)),
        (UDP_V6, 6, 59, Refused::Protocol(59)),
        (ECHO_V4, 20, 0, Refused::Protocol(1)),
        (ECHO_V4, 21, 1, Refused::Protocol(1)),
        (ECHO_V6, 40, 135, Refused::Protocol(58)),
    ] {
        let read = changed(text, &|bytes| bytes[at] = value);
        assert_eq!(read, Err(wanted), "{text} {at} {value}");
    }
    assert_eq!(read(&[]), Err(Refused::Broken));
}

/// Which flag stands where is known to everyone.
#[test]
fn flags_have_their_places() {
    let plain = bytes(DATA_V6);
    for (bits, text) in [(1, "F"), (2, "S"), (4, "R"), (8, "P"), (16, "A")] {
        let mut bytes = plain.clone();
        bytes[53] = bits;
        let read = Packet::read(&bytes, false).expect("a packet");
        let Body::Tcp(segment) = read.body else {
            panic!("no segment")
        };
        let flags = Flags {
            fin: text == "F",
            syn: text == "S",
            rst: text == "R",
            psh: text == "P",
            ack: text == "A",
        };
        assert_eq!(segment.flags, flags);
        // The start and the end of a stream take a place each.
        let marks = u32::from(flags.syn || flags.fin);
        assert_eq!(segment.length(), 3 + marks);
        let mut out = Vec::new();
        assert!(write::tcp(&mut out, read.source, read.target, &segment));
        assert_eq!(out[53], bits);
    }
}

/// Only a datagram of IPv4 may have no sum, and no segment.
#[test]
fn a_segment_needs_its_sum() {
    for (text, at) in [(SYN_V4, 36), (DATA_V6, 56), (ECHO_V4, 22), (ECHO_V6, 42)] {
        let mut bytes = bytes(text);
        bytes[at..at + 2].fill(0);
        assert_eq!(Packet::read(&bytes, true), Err(Refused::Damaged), "{text}");
    }
}

/// Each kind of addresses has an ICMP of its own.
#[test]
fn an_echo_belongs_to_its_kind() {
    let (mut v4, mut v6) = (bytes(ECHO_V4), bytes(ECHO_V6));
    (v4[9], v4[20]) = (58, 128);
    (v6[6], v6[40]) = (1, 8);
    assert_eq!(Packet::read(&v4, false), Err(Refused::Protocol(58)));
    assert_eq!(Packet::read(&v6, false), Err(Refused::Protocol(1)));
}

/// An address of IPv4 in the head of IPv6 would be judged by one kind of rules and reached by the other.
#[test]
fn kinds_of_addresses_do_not_mix() {
    for at in [8, 24] {
        let mut bytes = bytes(UDP_V6);
        bytes[at..at + 16].fill(0);
        bytes[at + 10..at + 16].copy_from_slice(&[0xff, 0xff, 192, 0, 2, 1]);
        assert_eq!(Packet::read(&bytes, false), Err(Refused::Broken), "{at}");
    }
}

/// Nothing of a packet that could not be written is left, and nothing of the one before it.
#[test]
fn what_was_there_before_is_gone() {
    let (mut out, (v4, _), (v6, _)) = (vec![1; 9], ends(true), ends(false));
    let at = |ip| SocketAddr::new(ip, 1);
    assert!(!write::unreachable(&mut out, at(v4), at(v6), &HELLO));
    assert!(out.is_empty());
}

/// Each bit counts, and only if someone asked for that.
#[test]
fn damage_is_noticed() {
    for text in [UDP_V4, UDP_V6, SYN_V4, DATA_V6, ECHO_V4, ECHO_V6] {
        let whole = bytes(text);
        for at in 0..whole.len() {
            for bit in 0..8 {
                // The head of IPv6 has no sum. Of it only the addresses are in the one inside.
                if whole[0] >> 4 == 6 && at < 8 {
                    continue;
                }
                let mut bytes = whole.clone();
                bytes[at] ^= 1 << bit;
                assert!(Packet::read(&bytes, true).is_err(), "{text} {at} {bit}");
            }
        }
        let last = whole.len() - 1;
        let mut bytes = whole;
        bytes[last] ^= 1;
        assert_eq!(Packet::read(&bytes, true), Err(Refused::Damaged));
        assert!(Packet::read(&bytes, false).is_ok());
    }
}

/// In IPv4 a datagram may come without a sum. In IPv6 that is a mistake.
#[test]
fn a_datagram_may_have_no_sum() {
    for (text, at, wanted) in [(UDP_V4, 26, Ok(())), (UDP_V6, 46, Err(Refused::Damaged))] {
        let mut bytes = bytes(text);
        bytes[at..at + 2].fill(0);
        assert_eq!(Packet::read(&bytes, true).map(|_| ()), wanted, "{text}");
    }
}

/// A datagram may be shorter than what the packet has room for.
#[test]
fn a_datagram_has_a_length_of_its_own() {
    let mut bytes = bytes(UDP_V6);
    bytes.extend([1, 2, 3]);
    bytes[5] += 3;
    let read = Packet::read(&bytes, true).expect("a packet");
    assert_eq!(read.body, Body::Udp(HELLO));
}

#[test]
fn heads_between_are_passed() {
    let plain = bytes(UDP_V6);
    let with = |between: &[u8]| {
        let mut bytes = plain.clone();
        bytes[5] += u8::try_from(between.len()).expect("a short one");
        bytes[6] = 0;
        bytes.splice(40..40, between.iter().copied());
        bytes
    };
    let read = |bytes: &[u8]| Packet::read(bytes, true).map(|read| read.body == Body::Udp(HELLO));
    // For each station, then for the last one, which is longer, then a route.
    let mut heads = vec![60, 0, 1, 4, 0, 0, 0, 0, 43, 1];
    heads.extend([0; 14]);
    heads.extend([44, 0, 0, 0, 0, 0, 0, 0]);
    // The number of the parts of a packet that was never cut.
    let whole = [&heads[..], &[17, 0, 0, 0, 1, 2, 3, 4]].concat();
    assert_eq!(read(&with(&whole)), Ok(true));
    for place in [[0, 1], [0, 8], [1, 0], [0x80, 0]] {
        let part = [&heads[..], &[17, 0], &place, &[1, 2, 3, 4]].concat();
        assert_eq!(read(&with(&part)), Err(Refused::Fragment));
    }
    // A route that has not come to its end: the packet is for someone else.
    let route = [17, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut bytes = with(&route);
    bytes[6] = 43;
    assert_eq!(read(&bytes), Err(Refused::Broken));
    bytes[43] = 0;
    assert_eq!(read(&bytes), Ok(true));
    // One that is longer than the packet.
    assert_eq!(
        read(&with(&[17, 9, 0, 0, 0, 0, 0, 0])),
        Err(Refused::Broken)
    );
    assert_eq!(read(&with(&[])[..41]), Err(Refused::Broken));
}

#[test]
fn options_are_read_as_far_as_they_make_sense() {
    let (source, target) = ends(true);
    let read = |options: &[u8], syn: bool| {
        let segment = Segment {
            flags: Flags {
                syn,
                ..Flags::default()
            },
            payload: options,
            ..Segment::default()
        };
        let mut out = Vec::new();
        assert!(write::tcp(&mut out, source, target, &segment));
        // What was written as bytes of the stream belongs to the head now.
        out[32] = (5 + u8::try_from(options.len() / 4).expect("a few")) << 4;
        let read = Packet::read(&out, false).expect("a packet");
        let Body::Tcp(segment) = read.body else {
            panic!("no segment")
        };
        assert!(segment.payload.is_empty());
        (segment.options.largest, segment.options.scale)
    };
    let all = [
        1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0, 2, 4, 5, 0xb4, 4, 2, 3, 3, 8, 0, 0, 0,
    ];
    assert_eq!(read(&all, true), (Some(1460), Some(8)));
    assert_eq!(read(&all, false), (None, None));
    // More than can be is as much as can be.
    assert_eq!(read(&[3, 3, 200, 0], true), (None, Some(14)));
    // No segment at all would be too little.
    assert_eq!(read(&[2, 4, 0, 0], true), (None, None));
    // Behind the end, a length that leads nowhere, and one that is too long.
    assert_eq!(read(&[0, 3, 3, 1], true), (None, None));
    assert_eq!(read(&[2, 4, 1, 0, 9, 0, 3, 3], true), (Some(256), None));
    assert_eq!(read(&[2, 4, 1, 0, 9, 1, 3, 3], true), (Some(256), None));
    assert_eq!(read(&[2, 4, 1, 0, 9, 5, 3, 3], true), (Some(256), None));
}

/// Nothing that comes in may end the core.
#[test]
fn bytes_that_are_no_packets_never_panic() {
    // The same numbers in each run.
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut random = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let known = [UDP_V4, UDP_V6, SYN_V4, DATA_V6, ECHO_V4, ECHO_V6].map(bytes);
    for round in 0..200_000 {
        let mut bytes = known[round % known.len()].clone();
        for _ in 0..random() % 6 {
            let at = random() as usize % bytes.len();
            bytes[at] = random() as u8;
        }
        bytes.truncate(random() as usize % (bytes.len() * 2));
        if round % 4 == 0 {
            bytes
                .iter_mut()
                .skip(1)
                .for_each(|byte| *byte = random() as u8);
        }
        let checked = Packet::read(&bytes, true);
        let trusted = Packet::read(&bytes, false);
        // To look closer never lets more in.
        assert!(checked.is_err() || checked == trusted);
    }
}
