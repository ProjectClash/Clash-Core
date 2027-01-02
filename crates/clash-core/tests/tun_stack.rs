//! All connections of a device at once, over a device that is nothing but two lists of packets.

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use clash_core::tun::Device;
use clash_core::tun::hijack::Hijack;
use clash_core::tun::packet::{Body, Echo, Flags, Options as Said, Packet, Segment};
use clash_core::tun::stack::{Event, Id, Options, Refusal, Stack};
use clash_core::tun::tcp::Read;
use clash_core::tun::write;

/// A device without a wire.
#[derive(Debug, Default)]
struct Lists {
    incoming: VecDeque<Vec<u8>>,
    packet: Vec<u8>,
    outgoing: Vec<Vec<u8>>,
    /// How many packets there is room for.
    room: usize,
    is_broken: bool,
}

impl Device for Lists {
    fn receive(&mut self) -> io::Result<bool> {
        if self.is_broken {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.packet = self.incoming.pop_front().unwrap_or_default();
        Ok(!self.packet.is_empty())
    }

    fn packet(&self) -> &[u8] {
        &self.packet
    }

    fn send(&mut self, head: &[u8], body: &[u8]) -> io::Result<bool> {
        if self.is_broken {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let has_room = self.outgoing.len() < self.room;
        if has_room {
            self.outgoing.push([head, body].concat());
        }
        Ok(has_room)
    }
}

const OPTIONS: Options = Options {
    packet: 1500,
    connections: 100,
    waiting: 10,
    each: 1 << 17,
    all: 1 << 22,
    announced: 1 << 22,
    is_checked: true,
};

fn address(text: &str) -> SocketAddr {
    text.parse().expect("an address")
}

/// What came out, with owned bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Seen {
    from: SocketAddr,
    to: SocketAddr,
    flags: Flags,
    sequence: u32,
    acknowledged: u32,
    window: u16,
    payload: Vec<u8>,
}

struct Test {
    device: Lists,
    /// The most bytes that programs take in one segment.
    largest: u16,
    stack: Stack,
    now: Instant,
}

/// What a program knows of its connection.
#[derive(Clone, Copy, Debug)]
struct Program {
    from: SocketAddr,
    to: SocketAddr,
    sequence: u32,
    acknowledged: u32,
}

const fn flags(syn: bool, ack: bool, fin: bool, rst: bool) -> Flags {
    Flags {
        syn,
        ack,
        fin,
        rst,
        psh: false,
    }
}

const OPENS: Flags = flags(true, false, false, false);
const SAYS: Flags = flags(false, true, false, false);
const ENDS: Flags = flags(false, true, true, false);
const BREAKS: Flags = flags(false, false, false, true);

impl Test {
    fn new(options: Options) -> Self {
        let device = Lists {
            room: usize::MAX,
            ..Lists::default()
        };
        Self {
            device,
            largest: 1460,
            stack: Stack::new(options),
            now: Instant::now(),
        }
    }

    fn say(&mut self, program: Program, flags: Flags, payload: &[u8]) {
        let segment = Segment {
            source: program.from.port(),
            target: program.to.port(),
            sequence: program.sequence,
            acknowledged: if flags.ack { program.acknowledged } else { 0 },
            flags,
            window: 65535,
            options: Said {
                largest: flags.syn.then_some(self.largest),
                scale: None,
            },
            payload,
        };
        let head = write::tcp(program.from.ip(), program.to.ip(), &segment).unwrap();
        self.device.incoming.push_back(head.with(payload));
    }

    /// Everything that happens, without the datagrams.
    fn events(&mut self) -> Vec<Event<'static>> {
        let mut all = Vec::new();
        while let Some(event) = self
            .stack
            .receive(&mut self.device, self.now)
            .expect("a device")
        {
            all.push(match event {
                Event::Connect { id, from, to } => Event::Connect { id, from, to },
                Event::Changed(id) => Event::Changed(id),
                Event::Datagram { .. } => panic!("nobody sent a datagram"),
            });
        }
        all
    }

    fn sent(&mut self) -> Vec<Seen> {
        assert!(
            self.stack
                .flush(&mut self.device, self.now)
                .expect("a device")
        );
        let packets = std::mem::take(&mut self.device.outgoing);
        let seen = |bytes: &Vec<u8>| {
            let packet = Packet::read(bytes, true).expect("a packet");
            let Body::Tcp(segment) = packet.body else {
                panic!("no segment")
            };
            Seen {
                from: packet.from(),
                to: packet.to(),
                flags: Flags {
                    psh: false,
                    ..segment.flags
                },
                sequence: segment.sequence,
                acknowledged: segment.acknowledged,
                window: segment.window,
                payload: segment.payload.to_vec(),
            }
        };
        packets.iter().map(seen).collect()
    }

    /// A program asks for a connection.
    fn ask(&mut self, port: u16) -> (Program, Option<Id>) {
        let program = Program {
            from: SocketAddr::new(IpAddr::from([192, 0, 2, 1]), port),
            to: address("198.51.100.2:443"),
            sequence: 1000 * u32::from(port),
            acknowledged: 0,
        };
        self.say(program, OPENS, b"");
        let id = self.events().into_iter().find_map(|event| match event {
            Event::Connect { id, from, to } => {
                assert_eq!((from, to), (program.from, program.to));
                Some(id)
            }
            _ => None,
        });
        let program = Program {
            sequence: program.sequence + 1,
            ..program
        };
        (program, id)
    }

    /// A connection that is open.
    fn open(&mut self, port: u16) -> (Program, Id) {
        let (mut program, id) = self.ask(port);
        let id = id.expect("a connection");
        assert!(self.stack.accept(id, self.now));
        let answer = self.sent().pop().expect("an answer");
        assert_eq!(answer.flags, flags(true, true, false, false));
        program.acknowledged = answer.sequence.wrapping_add(1);
        self.say(program, SAYS, b"");
        assert_eq!(self.events(), [Event::Changed(id)]);
        (program, id)
    }

    fn read(&mut self, id: Id) -> Vec<u8> {
        let (mut all, mut buffer) = (Vec::new(), [0; 5000]);
        while let Read::Bytes(count) = self.stack.read(id, &mut buffer) {
            all.extend(&buffer[..count]);
        }
        all
    }
}

#[test]
fn a_connection_lives_and_ends() {
    let mut test = Test::new(OPTIONS);
    let (mut program, id) = test.ask(1);
    let id = id.expect("a connection");
    // The program is not told anything before it is known whether the target answers.
    assert!(test.sent().is_empty());
    assert_eq!(test.stack.read(id, &mut [0; 1]), Read::Waits);
    assert_eq!(test.stack.write(id, b"x", test.now), None);
    assert!(test.stack.accept(id, test.now) && test.stack.accept(id, test.now));
    let answers = test.sent();
    assert_eq!(answers.len(), 1);
    assert_eq!((answers[0].from, answers[0].to), (program.to, program.from));
    assert_eq!(answers[0].acknowledged, program.sequence);
    program.acknowledged = answers[0].sequence.wrapping_add(1);
    test.say(program, SAYS, b"question");
    assert_eq!(test.events(), [Event::Changed(id)]);
    assert_eq!(test.read(id), b"question");
    assert_eq!(test.stack.write(id, b"answer", test.now), Some(6));
    let sent = test.sent();
    assert_eq!((sent.len(), &*sent[0].payload), (1, &b"answer"[..]));
    test.stack.finish(id);
    assert_eq!(test.sent()[0].flags, ENDS);
    program.sequence += 8;
    program.acknowledged += 7;
    test.say(program, ENDS, b"");
    test.events();
    assert_eq!(test.stack.read(id, &mut [0; 1]), Read::Ended);
    assert_eq!(test.sent()[0].acknowledged, program.sequence + 1);
    // It is over, and told of once more. What is known of it stays until it is closed.
    assert_eq!(test.events(), [Event::Changed(id)]);
    assert_eq!(test.stack.size(), (1, 0));
    assert_eq!(test.stack.deadline(), None);
    test.stack.close(id, test.now);
    assert_eq!(test.stack.size(), (0, 0));
    assert!(test.sent().is_empty() && test.events().is_empty());
    assert_eq!(test.stack.read(id, &mut [0; 1]), Read::Broken);
}

#[test]
fn programs_are_turned_down() {
    let mut test = Test::new(OPTIONS);
    let (program, id) = test.ask(1);
    test.stack
        .refuse(id.expect("a connection"), Refusal::Closed);
    let sent = test.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].flags, flags(false, true, false, true));
    assert_eq!(
        (sent[0].sequence, sent[0].acknowledged),
        (0, program.sequence)
    );
    let (_, id) = test.ask(2);
    test.stack
        .refuse(id.expect("a connection"), Refusal::Silent);
    assert!(test.sent().is_empty());
    assert_eq!(test.stack.size(), (0, 0));
    // The same for one that is closed before it was opened.
    let (_, id) = test.ask(3);
    test.stack.close(id.expect("a connection"), test.now);
    assert!(test.sent()[0].flags.rst);
    // None of them waits any more, so that others can.
    for port in 10..40 {
        let (_, id) = test.ask(port);
        test.stack
            .refuse(id.expect("a connection"), Refusal::Silent);
    }
    // And one that is open is broken off.
    let (_, id) = test.open(4);
    test.stack.refuse(id, Refusal::Silent);
    assert!(test.sent()[0].flags.rst);
}

#[test]
fn a_program_may_change_its_mind() {
    let mut test = Test::new(OPTIONS);
    let (program, first) = test.ask(1);
    let first = first.expect("a connection");
    // It asks again, as nobody answers.
    assert_eq!(test.ask(1).1, None);
    assert!(test.events().is_empty());
    // It asks for another one from the same port.
    let mut other = program;
    other.sequence += 77;
    test.say(other, OPENS, b"");
    let events = test.events();
    let [Event::Connect { id, .. }, Event::Changed(gone)] = events[..] else {
        panic!("{events:?}")
    };
    assert_eq!(gone, first);
    assert!(!test.stack.accept(first, test.now));
    // It gives up.
    test.say(other, BREAKS, b"");
    assert_eq!(test.events(), [Event::Changed(id)]);
    assert!(!test.stack.accept(id, test.now));
    assert_eq!(test.stack.size(), (0, 0));
    assert!(test.sent().is_empty());
}

#[test]
fn nobody_knows_an_old_connection() {
    let mut test = Test::new(OPTIONS);
    let program = Program {
        from: address("[2001:db8::1]:5"),
        to: address("[2001:db8::2]:80"),
        sequence: 10,
        acknowledged: 99,
    };
    test.say(program, SAYS, b"hello");
    test.say(program, flags(false, false, true, false), b"hello");
    test.say(program, flags(true, true, false, false), b"");
    test.say(program, BREAKS, b"");
    test.say(program, flags(false, true, false, true), b"");
    assert!(test.events().is_empty());
    let sent: Vec<_> = (test.sent().iter())
        .map(|sent| (sent.flags, sent.sequence, sent.acknowledged))
        .collect();
    let with = flags(false, true, false, true);
    assert_eq!(sent, [(BREAKS, 99, 15), (with, 0, 16), (BREAKS, 99, 11)]);
}

#[test]
fn others_than_programs_are_not_listened_to() {
    let mut test = Test::new(OPTIONS);
    for (from, to) in [
        ("192.0.2.1:1", "224.0.0.1:1"),
        ("192.0.2.1:1", "0.0.0.0:1"),
        ("192.0.2.1:1", "255.255.255.255:1"),
        ("192.0.2.1:1", "127.0.0.1:1"),
        ("192.0.2.1:1", "169.254.1.1:1"),
        ("[2001:db8::1]:1", "[::1]:1"),
        ("[2001:db8::1]:1", "[fe80::1]:1"),
        ("224.0.0.1:1", "192.0.2.1:1"),
        ("[2001:db8::1]:1", "[ff02::1]:1"),
    ] {
        let program = Program {
            from: address(from),
            to: address(to),
            sequence: 0,
            acknowledged: 0,
        };
        test.say(program, OPENS, b"");
        test.say(program, SAYS, b"");
    }
    assert!(test.events().is_empty());
    assert!(test.sent().is_empty());
}

#[test]
fn an_echo_comes_back() {
    let mut test = Test::new(OPTIONS);
    let asked = Echo {
        numbers: [1, 2, 3, 4],
        payload: b"ping",
    };
    for (from, to) in [
        ("192.0.2.1", "198.51.100.2"),
        ("2001:db8::1", "2001:db8::2"),
    ] {
        let (from, to): (IpAddr, IpAddr) = (from.parse().unwrap(), to.parse().unwrap());
        // The question is the answer to one from the other side, but for its kind.
        let mut question = write::echo_reply(to, from, &asked).unwrap();
        let at = if from.is_ipv4() { 20 } else { 40 };
        question[at] = if from.is_ipv4() { 8 } else { 128 };
        // One less at one place is one more at another.
        question[at + 2] = question[at + 2].wrapping_sub(if from.is_ipv4() { 8 } else { 0xff });
        let answer = write::echo_reply(from, to, &asked).unwrap();
        assert!(Packet::read(&question, true).is_ok(), "{from}");
        test.device.incoming.push_back(question);
        assert!(test.events().is_empty());
        assert!(test.stack.flush(&mut test.device, test.now).unwrap());
        assert_eq!(std::mem::take(&mut test.device.outgoing), [answer]);
    }
}

#[test]
fn datagrams_go_both_ways() {
    let mut test = Test::new(OPTIONS);
    let (from, to) = (address("192.0.2.1:5000"), address("198.51.100.2:53"));
    let mut out = write::udp(from, to, b"question").unwrap().with(b"question");
    // Something behind the end.
    out.extend([1, 2, 3]);
    test.device.incoming.push_back(out);
    let wanted = Event::Datagram {
        from,
        to,
        payload: b"question",
    };
    assert_eq!(
        test.stack.receive(&mut test.device, test.now).unwrap(),
        Some(wanted)
    );
    assert_eq!(
        test.stack.receive(&mut test.device, test.now).unwrap(),
        None
    );
    assert!(
        test.stack
            .send(&mut test.device, to, from, b"answer")
            .unwrap()
    );
    test.stack.refuse_datagram(from, to, b"question");
    assert!(test.stack.flush(&mut test.device, test.now).unwrap());
    let sent = std::mem::take(&mut test.device.outgoing);
    let answer = Packet::read(&sent[0], true).unwrap();
    assert_eq!((answer.from(), answer.to()), (to, from));
    assert!(matches!(answer.body, Body::Udp(datagram) if datagram.payload == b"answer"));
    // A word of ICMP, that a port is closed.
    assert_eq!((sent[1][9], sent[1][20], sent[1][21]), (1, 3, 3));
    // Too long for a packet of this device.
    assert!(
        test.stack
            .send(&mut test.device, to, from, &[0; 1472])
            .unwrap()
    );
    assert!(
        !test
            .stack
            .send(&mut test.device, to, from, &[0; 1473])
            .unwrap()
    );
    test.device.room = 0;
    assert!(
        !test
            .stack
            .send(&mut test.device, to, from, b"lost")
            .unwrap()
    );
}

#[test]
fn a_full_device_loses_nothing() {
    let mut test = Test::new(OPTIONS);
    let (program, id) = test.open(1);
    let bytes: Vec<u8> = (0..50_000_u32).map(|at| at as u8).collect();
    assert_eq!(test.stack.write(id, &bytes, test.now), Some(50_000));
    test.stack.refuse_datagram(program.from, program.to, b"");
    test.stack.refuse_datagram(program.from, program.to, b"");
    let mut came = Vec::new();
    test.device.room = 0;
    assert!(!test.stack.flush(&mut test.device, test.now).unwrap());
    for _ in 0..100 {
        test.device.room = 1;
        if test.stack.flush(&mut test.device, test.now).unwrap() {
            break;
        }
        came.append(&mut test.device.outgoing);
    }
    came.append(&mut test.device.outgoing);
    assert_eq!(came.len(), 2 + 50_000_usize.div_ceil(1460));
    let mut whole = Vec::<u8>::new();
    for packet in &came[2..] {
        let Body::Tcp(segment) = Packet::read(packet, true).unwrap().body else {
            panic!("no segment")
        };
        assert_eq!(
            segment.sequence.wrapping_sub(program.acknowledged) as usize,
            whole.len()
        );
        whole.extend(segment.payload);
    }
    assert!(whole == bytes);
    test.device.is_broken = true;
    assert!(test.stack.receive(&mut test.device, test.now).is_err());
    test.stack.refuse_datagram(program.from, program.to, b"");
    assert!(test.stack.flush(&mut test.device, test.now).is_err());
}

/// No connection may keep the others from sending.
#[test]
fn connections_take_turns() {
    let mut test = Test::new(OPTIONS);
    let (first, one) = test.open(1);
    let (_, other) = test.open(2);
    // So that the first one is the first to have something to send.
    assert!(test.sent().is_empty());
    test.stack.write(one, &[1; 60_000], test.now);
    test.stack.write(other, b"short", test.now);
    let sent = test.sent();
    let at = sent.iter().position(|sent| sent.to != first.from).unwrap();
    assert!(at < 20 && sent.len() > 40, "{at} of {}", sent.len());
}

#[test]
fn what_nobody_reads_is_refused() {
    let mut test = Test::new(OPTIONS);
    // Something was not read.
    let (program, id) = test.open(1);
    test.say(program, SAYS, b"!");
    test.events();
    test.stack.close(id, test.now);
    assert!(test.sent()[0].flags.rst);
    assert_eq!(test.stack.size(), (0, 0));
    // The same if the program broke it off itself.
    let (mut program, id) = test.open(1);
    test.say(program, SAYS, b"unread");
    program.sequence += 6;
    test.say(program, BREAKS, b"");
    test.events();
    assert!(test.sent().is_empty());
    assert!(test.stack.size().1 > 0);
    test.stack.close(id, test.now);
    assert_eq!(test.stack.size(), (0, 0));
    // What was written still arrives. Then the program sends something more.
    let (mut program, id) = test.open(2);
    test.stack.write(id, b"goodbye", test.now);
    test.stack.close(id, test.now);
    let last = test.sent().remove(0);
    assert_eq!((last.flags, &*last.payload), (ENDS, &b"goodbye"[..]));
    // It is sent again long before the program would have to be done.
    let soon = test.stack.deadline().expect("something to wait for");
    assert!(soon - test.now <= Duration::from_secs(1));
    program.acknowledged += 8;
    test.say(program, SAYS, b"");
    test.events();
    assert_eq!(test.stack.size().0, 1);
    test.say(program, SAYS, b"?");
    test.events();
    assert!(test.sent()[0].flags.rst);
    assert_eq!(test.stack.size(), (0, 0));
    // One that ends as it should.
    let (mut program, id) = test.open(3);
    test.stack.close(id, test.now);
    test.sent();
    program.acknowledged += 1;
    test.say(program, ENDS, b"");
    test.events();
    assert_eq!(test.sent().len(), 1);
    assert_eq!((test.stack.size(), test.stack.deadline()), ((0, 0), None));
    // And one that never ends.
    let (mut program, id) = test.open(4);
    test.stack.close(id, test.now);
    test.sent();
    program.acknowledged += 1;
    test.say(program, SAYS, b"");
    test.events();
    assert!(test.sent().is_empty());
    let until = test.stack.deadline().expect("an end");
    assert_eq!(until - test.now, Duration::from_secs(60));
    test.now = until;
    assert!(test.sent()[0].flags.rst);
    assert_eq!((test.stack.size(), test.stack.deadline()), ((0, 0), None));
}

#[test]
fn a_silent_program_is_told_of() {
    let mut test = Test::new(OPTIONS);
    let (_, id) = test.open(1);
    test.stack.write(id, b"anyone?", test.now);
    let mut count = 0;
    while let Some(at) = {
        test.sent();
        test.stack.deadline()
    } {
        // Whoever only waits until then has to hear that it was given up.
        if at <= test.now {
            break;
        }
        test.now = at;
        count += 1;
        assert!(count < 20);
    }
    assert!(test.stack.deadline().is_some());
    assert_eq!(test.events(), [Event::Changed(id)]);
    assert_eq!(test.stack.deadline(), None);
    assert_eq!(test.stack.read(id, &mut [0; 1]), Read::Broken);
    assert_eq!(test.stack.size(), (1, 0));
    // The program may use the port again meanwhile.
    let (_, other) = test.ask(1);
    assert!(other.is_some_and(|other| other != id));
    test.stack.close(id, test.now);
    assert!(test.stack.accept(other.unwrap(), test.now));
}

#[test]
fn there_is_an_end_to_connections() {
    let mut test = Test::new(Options {
        connections: 3,
        waiting: 2,
        ..OPTIONS
    });
    let (_, one) = test.ask(1);
    assert!(test.ask(2).1.is_some());
    // Without a word, as it asks again.
    assert_eq!(test.ask(3).1, None);
    assert!(test.sent().is_empty());
    test.stack.accept(one.unwrap(), test.now);
    test.sent();
    let (_, quiet) = test.ask(3);
    test.stack.accept(quiet.unwrap(), test.now);
    test.sent();
    // All of them did something a moment ago.
    test.now += Duration::from_secs(9);
    assert_eq!(test.ask(4).1, None);
    assert!(test.sent()[0].flags.rst);
    assert_eq!(test.stack.write(one.unwrap(), b"busy", test.now), Some(4));
    test.now += Duration::from_secs(1);
    let (program, new) = test.ask(5);
    assert!(new.is_some());
    assert_eq!(test.stack.read(quiet.unwrap(), &mut [0; 1]), Read::Broken);
    assert_eq!(test.stack.read(one.unwrap(), &mut [0; 1]), Read::Waits);
    let sent = test.sent();
    assert!(
        sent.iter()
            .any(|sent| sent.flags.rst && sent.to.port() == 3)
    );
    assert!(sent.iter().all(|sent| sent.to != program.from));
}

/// Many may ask before anything goes out, and whoever had those that ended may be slow to close them.
#[test]
fn nobody_gets_around_the_end_of_connections() {
    let options = Options {
        connections: 3,
        waiting: 10,
        ..OPTIONS
    };
    let mut test = Test::new(options);
    for port in 1..=3 {
        test.open(port);
    }
    test.now += Duration::from_secs(20);
    let all: Vec<_> = (4..50).filter_map(|port| test.ask(port).1).collect();
    assert_eq!(all.len(), 3);
    // Each of the three was told of once.
    assert_eq!(test.stack.size().0, 6);

    let mut test = Test::new(options);
    for port in 1..100 {
        let (program, id) = test.ask(port);
        if let Some(id) = id {
            test.stack.accept(id, test.now);
            test.sent();
            test.say(program, BREAKS, b"");
            test.events();
        }
    }
    let many = test.stack.size().0;
    assert!((3..=13).contains(&many), "{many}");
}

/// What was written goes out although nobody here waits for it any more, for as long as the program takes it.
#[test]
fn a_slow_program_gets_all() {
    let mut test = Test::new(OPTIONS);
    let (mut program, id) = test.open(1);
    assert_eq!(
        test.stack.write(id, &[7; OPTIONS.each], test.now),
        Some(OPTIONS.each)
    );
    test.stack.close(id, test.now);
    let (mut came, mut has_ended) = (0, false);
    while !has_ended {
        for sent in test.sent() {
            assert!(!sent.flags.rst, "{came}");
            if sent.sequence == program.acknowledged {
                came += sent.payload.len();
                program.acknowledged += sent.payload.len() as u32 + u32::from(sent.flags.fin);
                has_ended |= sent.flags.fin;
            }
        }
        test.now += Duration::from_secs(1);
        let segment = Segment {
            source: program.from.port(),
            target: program.to.port(),
            sequence: program.sequence,
            acknowledged: program.acknowledged,
            flags: SAYS,
            window: 1000,
            ..Segment::default()
        };
        let head = write::tcp(program.from.ip(), program.to.ip(), &segment).unwrap();
        test.device.incoming.push_back(head.bytes().to_vec());
        test.events();
    }
    assert_eq!(came, OPTIONS.each);
    // It never says that it is done, too. So there is an end to that.
    let mut waited = Duration::ZERO;
    while test.stack.size().0 > 0 {
        test.sent();
        let Some(at) = test.stack.deadline() else {
            break;
        };
        waited += at.saturating_duration_since(test.now);
        test.now = at.max(test.now);
        assert!(waited < Duration::from_secs(200));
    }
    assert_eq!(test.stack.size(), (0, 0));
}

/// However much all programs send, only so much is kept. And none of them is shut out by the others.
#[test]
fn there_is_an_end_to_what_is_kept() {
    let all = 1 << 20;
    let mut test = Test::new(Options { all, ..OPTIONS });
    let mut open: Vec<_> = (1..=60).map(|port| (test.open(port), 0)).collect();
    for _ in 0..100 {
        for ((program, _), sent) in &mut open {
            let mut next = *program;
            next.sequence += *sent;
            test.say(next, SAYS, &[7; 1460]);
        }
        test.events();
        for answer in test.sent() {
            let ((program, _), sent) = &mut open[usize::from(answer.to.port()) - 1];
            *sent = answer.acknowledged - program.sequence;
        }
        // A buffer may have twice the room that it needs, and each connection may keep a little.
        assert!(
            test.stack.size().1 <= 2 * all + 60 * (1 << 14),
            "{:?}",
            test.stack.size()
        );
    }
    assert!(open.iter().all(|(_, sent)| *sent >= 8 * 1460), "{open:?}");
    for ((_, id), sent) in &open {
        assert_eq!(test.read(*id).len(), *sent as usize);
    }
    assert_eq!(test.stack.size(), (60, 0));
}

/// A device has room for so many bytes that nobody has taken yet, whoever sends them. What is more gets lost in there.
#[test]
fn programs_share_what_the_device_has_room_for() {
    let announced = 1 << 20;
    let mut test = Test::new(Options {
        announced,
        ..OPTIONS
    });
    let mut open: Vec<_> = (1..=32).map(|port| test.open(port)).collect();
    // Each of them sends `count` segments, and hears how much more it may send.
    let carry = |test: &mut Test, all: &mut [(Program, Id)], count: u32| -> Vec<u16> {
        for (program, _) in &mut *all {
            for _ in 0..count {
                test.say(*program, SAYS, &[7; 1460]);
                program.sequence += 1460;
            }
        }
        test.events();
        for (_, id) in &*all {
            assert_eq!(test.read(*id).len(), 1460 * count as usize);
        }
        let sent = test.sent();
        let heard = all.iter().map(|(program, _)| {
            let mut answers = sent.iter().rev();
            let last = answers.find(|answer| answer.to == program.from);
            let last = last.expect("an answer");
            assert_eq!(last.acknowledged, program.sequence);
            last.window
        });
        heard.collect()
    };
    let sum = |windows: &[u16]| {
        windows
            .iter()
            .map(|window| usize::from(*window))
            .sum::<usize>()
    };
    (0..30).for_each(|_| _ = carry(&mut test, &mut open, 4));
    let windows = carry(&mut test, &mut open, 4);
    assert!(sum(&windows) <= announced, "{windows:?}");
    // Nobody waits for another one.
    assert!(windows.iter().all(|window| *window > 20_000), "{windows:?}");
    // Those that are quiet leave it to the others.
    test.now += Duration::from_secs(1);
    (0..30).for_each(|_| _ = carry(&mut test, &mut open[..1], 4));
    assert!(carry(&mut test, &mut open[..1], 4)[0] > 60_000);
}

/// Nobody knows yet whether a new program will send much, and there may be many of them at once.
#[test]
fn windows_grow_with_what_comes() {
    let mut test = Test::new(OPTIONS);
    let id = test.ask(1).1.expect("a connection");
    assert!(test.stack.accept(id, test.now));
    assert_eq!(test.sent()[0].window, 1 << 14);
    // One that is quiet keeps what it has.
    let (mut program, id) = test.open(3);
    test.events();
    assert_eq!(test.read(id), b"");
    assert!(test.sent().iter().all(|sent| sent.window <= 1 << 14));
    let mut windows = vec![1 << 14];
    for _ in 0..60 {
        test.say(program, SAYS, &[7; 1460]);
        program.sequence += 1460;
        test.events();
        assert_eq!(test.read(id).len(), 1460);
        windows.extend(test.sent().iter().map(|sent| sent.window));
    }
    assert!(
        windows.iter().take(4).all(|window| *window < 25_000),
        "{windows:?}"
    );
    assert!(windows.last() > Some(&60_000), "{windows:?}");
}

/// What a server sends fills no more memory than what programs send, whatever waits in the other direction.
#[test]
fn there_is_an_end_to_what_is_written() {
    let all = 1 << 20;
    let mut test = Test::new(Options { all, ..OPTIONS });
    let mut open: Vec<_> = (1..=16).map(|port| test.open(port)).collect();
    // Nobody reads what these say.
    for _ in 0..44 {
        for (program, _) in &mut open {
            test.say(*program, SAYS, &[7; 1460]);
            program.sequence += 1460;
        }
        test.events();
        test.sent();
    }
    let before = test.stack.size().1;
    assert!(before > all / 2, "{before}");
    for _ in 0..50 {
        for (_, id) in &open {
            test.stack.write(*id, &[7; 10_000], test.now);
        }
    }
    // A little for each, and no block is longer than another 16 KB.
    let held = test.stack.size().1;
    assert!(held <= all + 16 * (1 << 15), "{held}");
}

/// What came too early may fill all there is. Then the part that is missing has to get in, or nobody ever goes on.
#[test]
fn a_missing_part_gets_in_when_nothing_else_does() {
    let all = 1 << 18;
    let mut test = Test::new(Options { all, ..OPTIONS });
    let open: Vec<_> = (1..=40).map(|port| test.open(port)).collect();
    // All but the first segment of each.
    for at in 1..40 {
        for (program, _) in &open {
            let sequence = program.sequence + at * 1460;
            test.say(
                Program {
                    sequence,
                    ..*program
                },
                SAYS,
                &[7; 1460],
            );
        }
        test.events();
        test.sent();
    }
    let full = test.stack.size().1;
    // All there is for all, and a little for each.
    assert!((all..all + 40 * (1 << 15)).contains(&full), "{full}");
    for (program, id) in &open {
        // What came too early makes room for what is missing. Nothing else gets in.
        let before = test.stack.size().1;
        let is_full = before >= all;
        for at in 1..40 {
            let sequence = program.sequence + at * 1460;
            let next = Program {
                sequence,
                ..*program
            };
            test.say(next, SAYS, &[7; 1460]);
            test.events();
            assert!(!is_full || test.stack.size().1 == before, "{at}");
        }
        test.say(*program, SAYS, &[7; 1460]);
        test.events();
        let came = test.read(*id).len();
        assert!(
            came == 1460 || !is_full && came > 1460,
            "{program:?} {came}"
        );
    }
}

/// Profiles ask for packets of any size. Whatever it is, and however little memory there is, streams go on both ways.
#[test]
fn packets_may_have_any_size() {
    for packet in [
        576,
        1280,
        1500,
        4064,
        9000,
        16_000,
        32_768,
        40_000,
        u16::MAX,
    ] {
        for (all, announced) in [(1 << 22, 1 << 21), (1 << 15, 1 << 14)] {
            let mut test = Test::new(Options {
                packet,
                all,
                announced,
                ..OPTIONS
            });
            test.largest = packet - 40;
            let id = test.ask(1).1.unwrap();
            assert!(test.stack.accept(id, test.now));
            let answer = test.sent().pop().unwrap();
            let mut program = Program {
                from: answer.to,
                to: answer.from,
                sequence: answer.acknowledged,
                acknowledged: answer.sequence.wrapping_add(1),
            };
            let largest = usize::from(packet) - 40;
            let (mut edge, mut up, mut down) = (answer.window.into(), 0, 0);
            let wanted = 300_000;
            for turn in 0.. {
                assert!(turn < 2000, "{packet} {all}: {up} up, {down} down");
                if up >= wanted && down >= wanted {
                    break;
                }
                // As much as it may say, in one piece or a few.
                let mut said = 0;
                while said < edge {
                    let size = largest.min(edge - said);
                    test.say(program, SAYS, &vec![7; size]);
                    program.sequence = program.sequence.wrapping_add(size as u32);
                    said += size;
                }
                if said == 0 {
                    test.say(program, SAYS, b"");
                }
                test.events();
                up += test.read(id).len();
                test.stack.write(id, &[7; 20_000], test.now);
                for sent in test.sent() {
                    assert!(sent.payload.len() <= largest);
                    assert_eq!(sent.sequence, program.acknowledged);
                    let length = sent.payload.len();
                    (down, program.acknowledged) = (
                        down + length,
                        program.acknowledged.wrapping_add(length as u32),
                    );
                    let heard = sent.acknowledged.wrapping_add(sent.window.into());
                    edge = heard.wrapping_sub(program.sequence) as usize;
                }
            }
        }
    }
}

/// A segment that there is no room for is as if it had been lost, and so is the end that it carries.
#[test]
fn what_is_refused_ends_nothing() {
    let all = 1 << 16;
    let mut test = Test::new(Options { all, ..OPTIONS });
    let (mut program, id) = test.open(1);
    for _ in 0..all / 1460 + 1 {
        test.say(program, SAYS, &[7; 1460]);
        test.events();
        if let Some(answer) = test.sent().pop() {
            program.sequence = answer.acknowledged;
        }
    }
    test.say(program, ENDS, &[7; 1460]);
    test.events();
    let came = test.read(id).len();
    assert_eq!(came % 1460, 0);
    assert_eq!(test.stack.read(id, &mut [0; 1]), Read::Waits);
    test.sent();
    // It comes again, and now there is room.
    test.say(program, ENDS, &[7; 1460]);
    test.events();
    assert_eq!(test.read(id).len(), 1460);
    assert_eq!(test.stack.read(id, &mut [0; 1]), Read::Ended);
}

/// Who only sends is as busy as who is sent something.
#[test]
fn a_program_that_sends_is_not_quiet() {
    let mut test = Test::new(Options {
        connections: 2,
        ..OPTIONS
    });
    let ((busy, one), (_, quiet)) = (test.open(1), test.open(2));
    test.now += Duration::from_secs(20);
    test.say(busy, SAYS, b"still here");
    test.events();
    assert!(test.ask(3).1.is_some());
    assert_eq!(test.stack.read(quiet, &mut [0; 1]), Read::Broken);
    assert_eq!(test.read(one), b"still here");
}

/// The time that a server takes to answer does not make a new connection an old one.
#[test]
fn a_connection_is_new_when_it_is_accepted() {
    let mut test = Test::new(Options {
        connections: 2,
        ..OPTIONS
    });
    let (_, quiet) = test.open(1);
    let (_, id) = test.ask(2);
    let id = id.expect("a connection");
    test.now += Duration::from_secs(20);
    test.stack.write(quiet, b"busy", test.now);
    assert!(test.stack.accept(id, test.now));
    test.sent();
    assert_eq!(test.ask(3).1, None);
    assert_eq!(test.stack.read(id, &mut [0; 1]), Read::Waits);
}

/// Answers wait for a device that takes nothing, but not all there may ever be.
#[test]
fn few_answers_wait() {
    let mut test = Test::new(OPTIONS);
    for port in 1..1000 {
        let program = Program {
            from: SocketAddr::new(IpAddr::from([192, 0, 2, 1]), port),
            to: address("198.51.100.2:443"),
            sequence: 1,
            acknowledged: 1,
        };
        test.say(program, SAYS, b"");
    }
    assert!(test.events().is_empty());
    assert_eq!(test.sent().len(), 64);
}

#[test]
fn damaged_packets_are_left_out_if_sums_are_looked_at() {
    for is_checked in [true, false] {
        let mut test = Test::new(Options {
            is_checked,
            ..OPTIONS
        });
        let (from, to) = (address("192.0.2.1:5000"), address("198.51.100.2:53"));
        let mut packet = write::udp(from, to, b"question").unwrap().with(b"question");
        *packet.last_mut().unwrap() ^= 1;
        test.device.incoming.push_back(packet);
        let event = test.stack.receive(&mut test.device, test.now).unwrap();
        assert_eq!(event.is_none(), is_checked);
    }
}

/// A program may take nothing before it has said all. So what waits for it must not keep that out.
#[test]
fn what_waits_for_a_program_does_not_shut_it_up() {
    let mut test = Test::new(Options {
        all: 1 << 16,
        ..OPTIONS
    });
    let (program, id) = test.open(1);
    while let Some(1..) = test.stack.write(id, &[7; 1000], test.now) {}
    assert!(test.stack.size().1 >= 1 << 16);
    test.say(program, SAYS, b"more");
    test.events();
    assert_eq!(test.read(id), b"more");
}

/// However whoever reads goes about it, and if all start at once.
#[test]
fn programs_share_what_there_is_room_for_from_the_start() {
    let announced = 1 << 20;
    let mut test = Test::new(Options {
        announced,
        ..OPTIONS
    });
    let mut open: Vec<_> = (1..=32).map(|port| test.open(port)).collect();
    let mut buffer = vec![0; 1 << 17];
    for turn in 0..60 {
        // Each sends as much as it may, up to 40 segments.
        for (program, _) in &mut open {
            for _ in 0..4 {
                test.say(*program, SAYS, &[7; 1460]);
                program.sequence += 1460;
            }
        }
        test.events();
        for (_, id) in &open {
            // Once, and not until there is nothing.
            assert_eq!(test.stack.read(*id, &mut buffer), Read::Bytes(4 * 1460));
        }
        let sent = test.sent();
        let last = |(program, _): &(Program, Id)| {
            let mut answers = sent.iter().rev();
            let last = answers.find(|answer| answer.to == program.from);
            last.map_or(0, |last| usize::from(last.window))
        };
        let sum: usize = open.iter().map(last).sum();
        // What was told before is not taken back, so there are a few turns until all have their share.
        assert!(turn < 20 || sum <= announced, "{turn}: {sum}");
        // Time goes on, and nobody stops. So nobody is forgotten when a new count begins.
        test.now += Duration::from_millis(if turn < 40 { 30 } else { 0 });
        if turn == 40 {
            test.now += Duration::from_secs(1);
        }
    }
    // One of them is the first to go on. The others are not forgotten yet.
    test.now += Duration::from_millis(120);
    let (program, id) = &mut open[0];
    for _ in 0..30 {
        test.say(*program, SAYS, &[7; 1460]);
        program.sequence += 1460;
        test.events();
        test.stack.read(*id, &mut buffer);
        let told = test.sent().iter().map(|sent| sent.window).max();
        assert!(told.is_none_or(|window| window < 40_000), "{told:?}");
    }
}

/// As long as nobody else needs it, one connection may use all that is meant for one.
#[test]
fn one_connection_may_keep_a_lot() {
    let mut test = Test::new(OPTIONS);
    let (program, id) = test.open(1);
    let mut next = program;
    for _ in 0..200 {
        test.say(next, SAYS, &[7; 1460]);
        test.events();
        if let Some(answer) = test.sent().pop() {
            next.sequence = answer.acknowledged;
        }
    }
    let came = (next.sequence - program.sequence) as usize;
    // The last bit of room is not worth a segment.
    assert!(
        (OPTIONS.each - 1460..=OPTIONS.each).contains(&came),
        "{came}"
    );
    assert!(
        test.stack.size().1 <= 2 * OPTIONS.each,
        "{:?}",
        test.stack.size()
    );
    assert_eq!(test.read(id).len(), came);
    let mut count = 0;
    while let Some(1..) = test.stack.write(id, &[7; 1000], test.now) {
        count += 1;
    }
    assert_eq!(count, OPTIONS.each.div_ceil(1000));
}

#[test]
fn nobody_can_guess_where_a_stream_starts() {
    let mut starts = Vec::new();
    let mut test = Test::new(OPTIONS);
    for port in [1, 2, 3, 1] {
        let (program, id) = test.open(port);
        starts.push(program.acknowledged);
        test.stack.reset(id);
        test.sent();
        test.stack.close(id, test.now);
        test.now += Duration::from_millis(40);
    }
    // For the same ends it goes on with the time. For others there is no telling.
    assert_eq!(starts[3].wrapping_sub(starts[0]), 3 * 10_000);
    assert!(starts[1].abs_diff(starts[0]) > 20_000 || starts[2].abs_diff(starts[1]) > 20_000);
    let mut other = Test::new(OPTIONS);
    assert_ne!(other.open(1).0.acknowledged, starts[0]);
}

/// Nothing that comes in may end the core, or make it lose count.
#[test]
fn whatever_comes_in_is_survived() {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut random = move |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % below
    };
    let options = Options {
        connections: 5,
        waiting: 3,
        each: 20_000,
        all: 30_000,
        is_checked: false,
        ..OPTIONS
    };
    for _ in 0..300 {
        let mut test = Test::new(options);
        let mut known: Vec<Id> = Vec::new();
        let mut next = 0;
        for _ in 0..300 {
            let program = Program {
                from: SocketAddr::new(IpAddr::from([192, 0, 2, 1]), 1 + random(8) as u16),
                to: address("198.51.100.2:443"),
                sequence: 1000 + random(3000) as u32,
                acknowledged: next + random(3000) as u32,
            };
            let bits = random(32);
            let has = |bit: u32| bits >> bit & 1 == 1;
            let flags = flags(
                has(0) && has(1),
                has(2) || has(3),
                has(1) && has(2),
                has(0) && has(4),
            );
            test.say(program, flags, &vec![1; random(1400) as usize]);
            if random(10) == 0 {
                let packet = test.device.incoming.back_mut().unwrap();
                let at = random(packet.len() as u64) as usize;
                packet[at] = random(256) as u8;
            }
            test.device.room = random(10) as usize;
            while let Ok(Some(event)) = test.stack.receive(&mut test.device, test.now) {
                match event {
                    Event::Connect { id, .. } | Event::Changed(id) => known.push(id),
                    Event::Datagram { .. } => {}
                }
            }
            if !known.is_empty() {
                let id = known[random(known.len() as u64) as usize];
                match random(9) {
                    0..3 => drop(test.stack.accept(id, test.now)),
                    3 => drop(test.stack.read(id, &mut [0; 999])),
                    4 => drop(test.stack.write(id, &[2; 999], test.now)),
                    5 => test.stack.finish(id),
                    6 => test.stack.reset(id),
                    7 => test.stack.refuse(id, Refusal::Closed),
                    _ => test.stack.close(id, test.now),
                }
            }
            drop(test.stack.flush(&mut test.device, test.now));
            for packet in std::mem::take(&mut test.device.outgoing) {
                if let Ok(Packet {
                    body: Body::Tcp(segment),
                    ..
                }) = Packet::read(&packet, true)
                {
                    next = segment.sequence;
                }
            }
            test.now += Duration::from_millis(random(20_000));
        }
        for id in known {
            test.stack.close(id, test.now);
        }
        test.device.room = usize::MAX;
        for _ in 0..40 {
            drop(test.stack.flush(&mut test.device, test.now));
            while let Ok(Some(event)) = test.stack.receive(&mut test.device, test.now) {
                assert!(matches!(event, Event::Changed(_)));
            }
            test.now += Duration::from_secs(61);
        }
        assert_eq!((test.stack.size(), test.stack.deadline()), ((0, 0), None));
    }
}

#[test]
fn questions_are_hijacked() {
    let own = [
        "198.18.0.1".parse().unwrap(),
        "fdfe:dcba:9876::1".parse().unwrap(),
    ];
    let read = |list: &[&str]| {
        let list: Vec<_> = list.iter().map(ToString::to_string).collect();
        Hijack::new(&list, &own)
    };
    let hijack = read(&["any:53", "tcp://192.0.2.1:5353"]).unwrap();
    for (target, wanted) in [
        ("203.0.113.1:53", true),
        ("[2001:db8::1]:53", true),
        ("192.0.2.1:5353", true),
        ("192.0.2.2:5353", false),
        ("203.0.113.1:54", false),
    ] {
        assert_eq!(hijack.takes(address(target)), wanted, "{target}");
    }
    let hijack = read(&["192.0.2.1:53"]).unwrap();
    for (target, wanted) in [
        ("192.0.2.1:53", true),
        ("203.0.113.1:53", false),
        // What the system is told to ask.
        ("198.18.0.2:53", true),
        ("198.18.0.1:53", false),
        ("[fdfe:dcba:9876::2]:53", true),
    ] {
        assert_eq!(hijack.takes(address(target)), wanted, "{target}");
    }
    // Any address with another port is about port 53 all the same.
    let hijack = read(&["any:1053", "[::]:1"]).unwrap();
    assert!(hijack.takes(address("203.0.113.1:53")));
    assert!(!hijack.takes(address("203.0.113.1:1053")));
    for wrong in ["any", "192.0.2.1", "dns.example:53", ""] {
        let why = read(&[wrong]).unwrap_err().to_string();
        assert!(why.contains("parse dns-hijack url error"), "{why}");
    }
}
