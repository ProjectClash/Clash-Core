//! How much memory connections take that are open and do nothing. All of it is counted, whoever asks for it.

#![allow(unsafe_code, reason = "nobody else can count what is allocated")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Instant;

use clash_core::tun::Device;
use clash_core::tun::packet::{Body, Flags, Options as Said, Packet, Segment};
use clash_core::tun::stack::{Event, Options, Stack};
use clash_core::tun::tcp::Read;
use clash_core::tun::write;

struct Counting;

static TAKEN: AtomicUsize = AtomicUsize::new(0);
/// How often, and how much in all.
static ASKED: (AtomicUsize, AtomicUsize) = (AtomicUsize::new(0), AtomicUsize::new(0));

// SAFETY: everything is left to the allocator of the system.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        TAKEN.fetch_add(layout.size(), Relaxed);
        ASKED.0.fetch_add(1, Relaxed);
        ASKED.1.fetch_add(layout.size(), Relaxed);
        // SAFETY: the caller promises the same to us.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        TAKEN.fetch_sub(layout.size(), Relaxed);
        // SAFETY: the caller promises the same to us.
        unsafe { System.dealloc(at, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

#[derive(Default)]
struct Lists {
    incoming: VecDeque<Vec<u8>>,
    packet: Vec<u8>,
    outgoing: Vec<Vec<u8>>,
}

impl Device for Lists {
    fn receive(&mut self) -> io::Result<bool> {
        self.packet = self.incoming.pop_front().unwrap_or_default();
        Ok(!self.packet.is_empty())
    }

    fn packet(&self) -> &[u8] {
        &self.packet
    }

    fn send(&mut self, head: &[u8], body: &[u8]) -> io::Result<bool> {
        self.outgoing.push([head, body].concat());
        Ok(true)
    }
}

/// More than any device has open, so that what does not belong to one of them makes no difference.
const MANY: u16 = 1000;

#[test]
fn a_quiet_connection_takes_less_than_two_kilobytes() {
    let options = Options {
        packet: 1500,
        connections: MANY.into(),
        waiting: 10,
        each: 1 << 18,
        all: 1 << 24,
        announced: 1 << 21,
        is_checked: true,
    };
    let now = Instant::now();
    let (mut stack, mut device) = (Stack::new(options), Lists::default());
    let before = TAKEN.load(Relaxed);
    let to: SocketAddr = "198.51.100.2:443".parse().expect("an address");
    let mut last = None;
    for port in 1..=MANY {
        let from = SocketAddr::new("192.0.2.1".parse().expect("an address"), port);
        let say = |device: &mut Lists, place: (u32, u32), syn: bool, payload: &[u8]| {
            let segment = Segment {
                source: port,
                target: 443,
                sequence: place.0,
                acknowledged: place.1,
                flags: Flags {
                    syn,
                    ack: !syn,
                    ..Flags::default()
                },
                window: 65535,
                options: Said {
                    largest: Some(1460),
                    scale: Some(6),
                },
                payload,
            };
            let head = write::tcp(from.ip(), to.ip(), &segment).expect("a packet");
            device.incoming.push_back(head.with(payload));
        };
        say(&mut device, (0, 0), true, b"");
        let Ok(Some(Event::Connect { id, .. })) = stack.receive(&mut device, now) else {
            panic!("no connection")
        };
        assert!(stack.accept(id, now));
        last = Some(id);
        assert!(stack.flush(&mut device, now).expect("a device"));
        let answer = device.outgoing.pop().expect("an answer");
        let Ok(Body::Tcp(segment)) = Packet::read(&answer, true).map(|packet| packet.body) else {
            panic!("no segment")
        };
        let start = segment.sequence.wrapping_add(1);
        // Each of them was busy before, in both directions.
        say(&mut device, (1, start), false, &[1; 1400]);
        assert_eq!(
            stack.receive(&mut device, now).expect("a device"),
            Some(Event::Changed(id))
        );
        assert_eq!(stack.read(id, &mut [0; 2000]), Read::Bytes(1400));
        assert_eq!(stack.write(id, &[2; 1400], now), Some(1400));
        assert!(stack.flush(&mut device, now).expect("a device"));
        say(&mut device, (1401, start.wrapping_add(1400)), false, b"");
        assert_eq!(
            stack.receive(&mut device, now).expect("a device"),
            Some(Event::Changed(id))
        );
        assert!(stack.flush(&mut device, now).expect("a device"));
        device.outgoing.clear();
    }
    device.incoming = VecDeque::new();
    device.outgoing = Vec::new();
    assert_eq!((stack.size(), stack.deadline()), ((MANY.into(), 0), None));
    let each = (TAKEN.load(Relaxed) - before) / usize::from(MANY);
    println!("{each} bytes each");
    assert!(each < 2048, "{each} bytes each");

    // What is kept is not moved to make room for more, and room is not asked for with each packet.
    let asked = || (ASKED.0.load(Relaxed), ASKED.1.load(Relaxed));
    let id = last.expect("a connection");
    let (data, before) = (vec![3; 1 << 17], asked());
    assert!(
        data.chunks(1000)
            .all(|part| stack.write(id, part, now) == Some(part.len()))
    );
    let after = asked();
    let (times, bytes) = (after.0 - before.0, after.1 - before.1);
    println!("asked {times} times for {bytes} bytes");
    assert!(
        times < 20 && bytes < data.len() * 5 / 4,
        "{times} times, {bytes} bytes"
    );
}
