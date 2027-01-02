//! A connection of TCP, held against a program that speaks it in the simplest way, over a way that loses, doubles and
//! mixes up what it is given. No clock and no network take part.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use clash_core::tun::packet::{Flags, Options, Segment};
use clash_core::tun::tcp::{Connection, Limits, Read};

/// A segment that is on its way.
#[derive(Clone, Debug)]
struct Sent {
    segment: Segment<'static>,
    payload: Vec<u8>,
}

impl Sent {
    fn new(segment: &Segment<'_>) -> Self {
        let segment_alone = Segment {
            source: segment.source,
            target: segment.target,
            sequence: segment.sequence,
            acknowledged: segment.acknowledged,
            flags: segment.flags,
            window: segment.window,
            options: segment.options,
            payload: &[],
        };
        Self {
            segment: segment_alone,
            payload: segment.payload.to_vec(),
        }
    }

    fn seen(&self) -> Segment<'_> {
        Segment {
            payload: &self.payload,
            ..self.segment
        }
    }
}

const fn flags(text: &str) -> Flags {
    let (bytes, mut at) = (text.as_bytes(), 0);
    let mut flags = Flags {
        syn: false,
        ack: false,
        fin: false,
        rst: false,
        psh: false,
    };
    while at < bytes.len() {
        match bytes[at] {
            b'S' => flags.syn = true,
            b'A' => flags.ack = true,
            b'F' => flags.fin = true,
            b'R' => flags.rst = true,
            b'P' => flags.psh = true,
            _ => {}
        }
        at += 1;
    }
    flags
}

const LIMITS: Limits = Limits {
    packet: 1500,
    received: 1 << 18,
    at_first: u32::MAX,
    sending: 1 << 18,
};
/// Where the streams start: close to where places go round.
const THEIRS: u32 = 0xffff_ff00;
const OURS: u32 = 0xffff_fff8;

fn request(largest: u16, scale: Option<u8>, window: u16) -> Segment<'static> {
    Segment {
        sequence: THEIRS,
        flags: flags("S"),
        window,
        options: Options {
            largest: Some(largest),
            scale,
        },
        ..Segment::default()
    }
}

/// One side by hand: says exactly what it is told to.
struct Hand {
    connection: Connection,
    now: Instant,
    /// The next places of both streams.
    sequence: u32,
    acknowledged: u32,
    window: u16,
}

impl Hand {
    fn new(limits: Limits, window: u16) -> Self {
        let connection = Connection::accept(&request(1460, None, window), limits, OURS, true);
        Self {
            connection,
            now: Instant::now(),
            sequence: THEIRS.wrapping_add(1),
            acknowledged: OURS.wrapping_add(1),
            window,
        }
    }

    /// One that is open already.
    fn open(limits: Limits, window: u16) -> Self {
        let mut hand = Self::new(limits, window);
        assert_eq!(hand.polled().len(), 1);
        hand.say("A", b"");
        assert!(hand.polled().is_empty());
        hand
    }

    fn polled(&mut self) -> Vec<Sent> {
        let mut all = Vec::new();
        while let Some(segment) = self.connection.poll(self.now) {
            all.push(Sent::new(&segment));
            assert!(all.len() < 1000, "it never stops");
        }
        all
    }

    fn say_at(&mut self, sequence: u32, text: &str, payload: &[u8]) {
        let segment = Segment {
            sequence,
            acknowledged: self.acknowledged,
            flags: flags(text),
            window: self.window,
            payload,
            ..Segment::default()
        };
        self.connection.receive(&segment, self.now);
    }

    /// Says something at the next place.
    fn say(&mut self, text: &str, payload: &[u8]) {
        self.say_at(self.sequence, text, payload);
        let length = payload.len() as u32 + u32::from(text.contains('F'));
        self.sequence = self.sequence.wrapping_add(length);
    }

    fn read(&mut self) -> Vec<u8> {
        let (mut all, mut buffer) = (Vec::new(), [0; 1000]);
        while let Read::Bytes(count) = self.connection.read(&mut buffer) {
            all.extend(&buffer[..count]);
        }
        all
    }

    /// Lets time pass until something is due.
    fn wait(&mut self) -> Duration {
        let deadline = self.connection.deadline().expect("something to wait for");
        let waited = deadline.saturating_duration_since(self.now);
        self.now = deadline;
        waited
    }
}

fn places(all: &[Sent]) -> Vec<(u32, usize)> {
    let place = |sent: &Sent| {
        let place = sent.segment.sequence.wrapping_sub(OURS).wrapping_sub(1);
        (place, sent.payload.len())
    };
    all.iter().map(place).collect()
}

#[test]
fn a_connection_is_opened() {
    for (is_v4, scale, largest) in [(true, Some(6), 1460), (false, None, 1440)] {
        let request = request(1400, scale, 1000);
        let mut connection = Connection::accept(&request, LIMITS, OURS, is_v4);
        let now = Instant::now();
        let answer = Sent::new(&connection.poll(now).expect("an answer"));
        let wanted = Segment {
            sequence: OURS,
            acknowledged: THEIRS.wrapping_add(1),
            flags: flags("SA"),
            window: 0xffff,
            options: Options {
                largest: Some(largest),
                // Only if the other end knows of it.
                scale: scale.map(|_| 3),
            },
            ..Segment::default()
        };
        assert_eq!(answer.segment, wanted);
        assert!(connection.poll(now).is_none());
        assert_eq!(connection.write(b"early"), Some(5));
        assert!(connection.poll(now).is_none(), "nobody has heard yet");
        let confirms = Segment {
            sequence: THEIRS.wrapping_add(1),
            acknowledged: OURS.wrapping_add(1),
            flags: flags("A"),
            window: 1000,
            ..Segment::default()
        };
        connection.receive(&confirms, now);
        let sent = connection.poll(now).expect("the bytes");
        assert_eq!((sent.payload, sent.flags), (&b"early"[..], flags("AP")));
        let promised = u32::from(sent.window) << scale.map_or(0, |_| 3);
        assert_eq!(promised, if scale.is_some() { 1 << 18 } else { 0xffff });
    }
}

/// The windows of both ends are short of bits only if both have said of how many, even if that is none.
#[test]
fn windows_are_short_of_bits_if_both_say_so() {
    let limits = Limits {
        received: 1000,
        ..LIMITS
    };
    let now = Instant::now();
    let mut connection = Connection::accept(&request(1460, Some(7), 100), limits, OURS, true);
    let answer = connection.poll(now).expect("an answer");
    assert_eq!((answer.options.scale, answer.window), (Some(0), 1000));
    connection.write(&[7; 5000]);
    // The first window of all is as it is written. Later ones are not.
    for (window, wanted) in [(0, 0), (2, 256)] {
        let confirms = Segment {
            sequence: THEIRS.wrapping_add(1),
            acknowledged: OURS.wrapping_add(1),
            flags: flags("A"),
            window,
            ..Segment::default()
        };
        connection.receive(&confirms, now);
        let size = connection.poll(now).map_or(0, |sent| sent.payload.len());
        assert_eq!(size, wanted);
    }
}

#[test]
fn the_answer_to_an_opening_is_said_again() {
    let mut hand = Hand::new(LIMITS, 1000);
    let first = hand.polled();
    assert!(first[0].segment.flags.syn);
    // The program asks again, as it heard nothing.
    hand.connection
        .receive(&request(1460, None, 1000), hand.now);
    assert_eq!(hand.polled()[0].segment, first[0].segment);
    let mut waited = Vec::new();
    loop {
        waited.push(hand.wait().as_secs());
        let all = hand.polled();
        if all[0].segment.flags.rst {
            break;
        }
        assert_eq!(all[0].segment, first[0].segment);
    }
    assert_eq!(waited, [1, 2, 4, 8, 16, 32, 60, 60, 60]);
    assert!(hand.connection.is_over());
    assert_eq!(hand.connection.deadline(), None);
    // What confirms something else opens nothing.
    let mut hand = Hand::new(LIMITS, 1000);
    hand.polled();
    hand.acknowledged = OURS;
    hand.say("A", b"hello");
    hand.acknowledged = OURS.wrapping_add(2);
    hand.say("A", b"hello");
    assert_eq!(hand.read(), b"");
}

#[test]
fn bytes_come_in_any_order() {
    let mut hand = Hand::open(LIMITS, 1000);
    let start = hand.sequence;
    let at = |place: u32| start.wrapping_add(place);
    let next = |all: &[Sent]| {
        let last = all.last().expect("an answer");
        assert!(last.payload.is_empty());
        last.segment.acknowledged.wrapping_sub(start)
    };
    hand.say_at(at(5), "A", b"fghij");
    assert_eq!(next(&hand.polled()), 0);
    hand.say_at(at(20), "AF", b"");
    assert_eq!(next(&hand.polled()), 0);
    // Nothing comes behind the end, even if that has not come yet.
    hand.say_at(at(20), "A", b"more");
    assert_eq!(next(&hand.polled()), 0);
    // Partly known already.
    hand.say_at(at(3), "A", b"defgh");
    hand.say_at(at(12), "A", b"mnopqrst");
    assert_eq!(hand.read(), b"");
    hand.say_at(at(0), "A", b"abcd");
    assert_eq!(next(&hand.polled()), 10);
    // The same once more, and something from the past.
    hand.say_at(at(0), "A", b"abcd");
    assert_eq!(next(&hand.polled()), 10);
    assert_eq!(hand.read(), b"abcdefghij");
    assert_eq!(hand.connection.read(&mut [0; 9]), Read::Waits);
    hand.say_at(at(10), "A", b"kl");
    // The end takes one place.
    assert_eq!(next(&hand.polled()), 21);
    assert_eq!(hand.read(), b"klmnopqrst");
    assert_eq!(hand.connection.read(&mut [0; 9]), Read::Ended);
    // Nothing comes behind the end.
    hand.say_at(at(21), "A", b"more");
    assert_eq!(hand.read(), b"");
    assert_eq!(hand.connection.held(), 0);
}

#[test]
fn what_was_lost_is_sent_again_soon() {
    let mut hand = Hand::open(LIMITS, 65535);
    assert_eq!(hand.connection.write(&[7; 14600]), Some(14600));
    let all = hand.polled();
    let wanted: Vec<_> = (0..10).map(|at| (at * 1460, 1460)).collect();
    assert_eq!(places(&all), wanted);
    assert!(all[9].segment.flags.psh && !all[8].segment.flags.psh);
    // The second is lost, and the fifth. The program says the same for each one that comes.
    hand.acknowledged = hand.acknowledged.wrapping_add(1460);
    hand.say("A", b"");
    assert!(hand.polled().is_empty());
    for _ in 0..2 {
        hand.say("A", b"");
        assert!(hand.polled().is_empty(), "it may just be mixed up");
    }
    hand.say("A", b"");
    assert_eq!(places(&hand.polled()), [(1460, 1460)]);
    hand.say("A", b"");
    assert!(hand.polled().is_empty(), "once is enough");
    hand.acknowledged = hand.acknowledged.wrapping_add(3 * 1460);
    hand.say("A", b"");
    assert_eq!(places(&hand.polled()), [(4 * 1460, 1460)]);
    hand.acknowledged = hand.acknowledged.wrapping_add(6 * 1460);
    hand.say("A", b"");
    assert!(hand.polled().is_empty());
    assert_eq!(hand.connection.deadline(), None);
    assert_eq!(hand.connection.held(), 0);
}

/// How long something is waited for depends on how long it took before.
#[test]
fn patience_is_learned() {
    for (took, wanted) in [(1, 200), (400, 1200), (30_000, 60_000)] {
        let mut hand = Hand::open(LIMITS, 65535);
        hand.connection.write(b"x");
        hand.polled();
        hand.now += Duration::from_millis(took);
        hand.acknowledged = hand.acknowledged.wrapping_add(1);
        hand.say("A", b"");
        hand.connection.write(b"x");
        hand.polled();
        assert_eq!(hand.wait(), Duration::from_millis(wanted));
    }
    // It comes closer step by step.
    let mut hand = Hand::open(LIMITS, 65535);
    for _ in 0..100 {
        hand.connection.write(b"x");
        hand.polled();
        hand.now += Duration::from_millis(500);
        hand.acknowledged = hand.acknowledged.wrapping_add(1);
        hand.say("A", b"");
    }
    hand.connection.write(b"x");
    hand.polled();
    let waited = hand.wait().as_millis();
    assert!((500..510).contains(&waited), "{waited}");
}

/// A program that does not say how much it takes in one segment takes what everyone does.
#[test]
fn segments_are_small_if_nobody_says_more() {
    for (is_v4, wanted) in [(true, 536), (false, 1220)] {
        let mut asks = request(0, None, 65535);
        asks.options.largest = None;
        let mut connection = Connection::accept(&asks, LIMITS, OURS, is_v4);
        let now = Instant::now();
        connection.write(&[7; 5000]);
        assert!(connection.poll(now).is_some());
        let confirms = Segment {
            sequence: THEIRS.wrapping_add(1),
            acknowledged: OURS.wrapping_add(1),
            flags: flags("A"),
            window: 65535,
            ..Segment::default()
        };
        connection.receive(&confirms, now);
        let sent = connection.poll(now).expect("the bytes");
        assert_eq!(sent.payload.len(), wanted);
    }
}

/// A byte that went out to ask for room is not counted in by a program that had none. Whatever else is said has to come
/// from where it still listens, or it is not heard.
#[test]
fn a_full_program_still_hears() {
    let mut hand = Hand::open(LIMITS, 65535);
    hand.window = 0;
    hand.say("A", b"");
    hand.connection.write(&[7; 100]);
    assert!(hand.polled().is_empty());
    hand.wait();
    assert_eq!(places(&hand.polled()), [(0, 1)]);
    hand.say("A", b"upload");
    assert_eq!(places(&hand.polled()), [(0, 0)]);
    hand.connection.reset();
    let all = hand.polled();
    assert!(all[0].segment.flags.rst);
    assert_eq!(places(&all), [(0, 0)]);
}

/// A program may ask whether someone is still there, or whether there is room now, with a segment that says nothing and
/// comes from just before the next place.
#[test]
fn whoever_asks_gets_an_answer() {
    let mut hand = Hand::open(LIMITS, 65535);
    for _ in 0..3 {
        hand.say_at(hand.sequence.wrapping_sub(1), "A", b"");
        let all = hand.polled();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].segment.acknowledged, hand.sequence);
        hand.say("A", b"");
        assert!(hand.polled().is_empty(), "two would never stop answering");
    }
}

/// Bytes in the same segment would hide from a program that something is missing.
#[test]
fn a_loss_is_told_of_beside_the_bytes() {
    let mut hand = Hand::open(LIMITS, 65535);
    for at in 1..4 {
        hand.say_at(hand.sequence.wrapping_add(at * 1000), "A", &[1; 1000]);
    }
    hand.connection.write(&[7; 2000]);
    assert_eq!(
        places(&hand.polled()),
        [(0, 0), (0, 0), (0, 0), (0, 1460), (1460, 540)]
    );
}

/// To tell of room that cannot be told of helps nobody.
#[test]
fn nothing_is_said_without_news() {
    let mut hand = Hand::open(LIMITS, 65535);
    hand.say("A", &[1; 1460]);
    assert_eq!(hand.polled().len(), 1);
    for _ in 0..14 {
        assert_eq!(hand.connection.read(&mut [0; 100]), Read::Bytes(100));
        assert!(hand.polled().is_empty());
    }
}

/// Whoever reads may have little room, and wants each byte once.
#[test]
fn bytes_are_read_in_pieces() {
    let mut hand = Hand::open(LIMITS, 65535);
    let bytes: Vec<u8> = (0..6000).map(|at| (at % 251) as u8).collect();
    bytes.chunks(1000).for_each(|part| hand.say("A", part));
    let (mut all, mut buffer) = (Vec::<u8>::new(), [0; 700]);
    while let Read::Bytes(count) = hand.connection.read(&mut buffer) {
        // As much as fits, however it lies inside.
        assert_eq!(count, buffer.len().min(bytes.len() - all.len()));
        all.extend(&buffer[..count]);
    }
    assert!(all == bytes);
}

/// Where a stream ends is said once.
#[test]
fn the_end_does_not_move() {
    let mut hand = Hand::open(LIMITS, 65535);
    let start = hand.sequence;
    let at = |place: u32| start.wrapping_add(place);
    hand.say_at(at(5000), "A", &[1; 1000]);
    hand.say_at(at(1000), "A", &[1; 500]);
    hand.say_at(at(2000), "AF", b"");
    // Another end before that one, and one behind it.
    hand.say_at(at(1800), "AF", b"");
    hand.say_at(at(2000), "AF", &[1; 10]);
    hand.say_at(start, "A", &[1; 1000]);
    hand.say_at(at(1400), "A", &[1; 600]);
    assert_eq!(hand.polled().pop().unwrap().segment.acknowledged, at(2001));
    assert_eq!(hand.read().len(), 2000);
    assert_eq!(hand.connection.read(&mut [0; 1]), Read::Ended);
    assert_eq!(hand.connection.held(), 0);
}

/// Something that fits nowhere may come before the answer is out.
#[test]
fn an_opening_is_answered_whatever_comes() {
    let mut hand = Hand::new(LIMITS, 1000);
    hand.acknowledged = OURS.wrapping_add(500);
    hand.say("A", b"");
    assert!(hand.polled()[0].segment.flags.syn);
}

/// Room that someone else gave back is told of, too.
#[test]
fn more_room_is_told_of() {
    let mut hand = Hand::open(LIMITS, 65535);
    hand.connection.limit(0, 0);
    hand.say("A", &[1; 60_000]);
    hand.polled();
    assert_eq!(hand.read().len(), 60_000);
    hand.polled();
    hand.connection.limit(1 << 18, 1 << 18);
    let all = hand.polled();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].segment.window, 65535);
    hand.connection.limit(1 << 18, 1 << 18);
    assert!(hand.polled().is_empty());
}

/// Neither more than the program takes nor more than the device does.
#[test]
fn segments_fit_both_ends() {
    for (packet, largest, wanted) in [(1500, 9000, 1460), (1500, 1000, 1000)] {
        let limits = Limits { packet, ..LIMITS };
        let connection = Connection::accept(&request(largest, None, 65535), limits, OURS, true);
        let mut hand = Hand {
            connection,
            ..Hand::new(limits, 65535)
        };
        hand.polled();
        hand.say("A", b"");
        hand.connection.write(&[7; 9000]);
        assert_eq!(hand.polled()[0].payload.len(), wanted);
    }
}

/// What lies far behind all room is not looked at, not even for what it confirms.
#[test]
fn far_segments_confirm_nothing() {
    let mut hand = Hand::open(LIMITS, 65535);
    hand.connection.write(b"hello");
    hand.polled();
    hand.acknowledged = hand.acknowledged.wrapping_add(5);
    hand.say_at(hand.sequence.wrapping_add(1 << 20), "A", b"");
    assert_eq!(hand.polled().len(), 1);
    assert!(
        hand.connection.deadline().is_some(),
        "it still waits for a word"
    );
}

/// Much is on its way at first, twice as much after each answer, half of it after a loss, and then a little more each time.
#[test]
fn a_loss_makes_it_slower() {
    let limits = Limits {
        sending: 1 << 22,
        ..LIMITS
    };
    let asks = request(1460, Some(10), 65535);
    let connection = Connection::accept(&asks, limits, OURS, true);
    let mut hand = Hand {
        connection,
        ..Hand::new(limits, 4096)
    };
    hand.polled();
    hand.connection.write(&vec![7; 1 << 22]);
    let all = |hand: &mut Hand| {
        let sent = hand.polled();
        assert!(sent.iter().all(|sent| sent.payload.len() == 1460));
        sent.len() as u32
    };
    let confirm = |hand: &mut Hand, count: u32| {
        hand.acknowledged = hand.acknowledged.wrapping_add(count * 1460);
        hand.say("A", b"");
    };
    confirm(&mut hand, 0);
    assert_eq!(all(&mut hand), 65536 / 1460);
    confirm(&mut hand, 44);
    assert_eq!(all(&mut hand), (65536 + 44 * 1460) / 1460);
    for _ in 0..3 {
        confirm(&mut hand, 0);
    }
    assert_eq!(all(&mut hand), 1, "the one that was lost");
    confirm(&mut hand, 88);
    assert_eq!(all(&mut hand), 44);
    for _ in 0..10 {
        confirm(&mut hand, 44);
        assert!((44..=45).contains(&all(&mut hand)));
        confirm(&mut hand, 0);
    }
}

/// A program that sends something itself says the same again and again, and so does one that has room again.
#[test]
fn not_every_answer_is_a_complaint() {
    let mut hand = Hand::open(LIMITS, 60_000);
    for _ in 0..5 {
        hand.say("A", b"");
    }
    hand.connection.write(&[7; 2920]);
    assert_eq!(hand.polled().len(), 2);
    for _ in 0..5 {
        hand.say("A", b"busy");
        assert!(places(&hand.polled()).iter().all(|(_, size)| *size == 0));
        hand.window += 1;
        hand.say("A", b"");
        assert!(hand.polled().is_empty());
    }
    for _ in 0..3 {
        assert!(hand.polled().is_empty());
        hand.say("A", b"");
    }
    assert_eq!(places(&hand.polled()), [(0, 1460)]);
}

/// What arrives late says nothing about now.
#[test]
fn only_the_latest_word_counts() {
    let mut hand = Hand::open(LIMITS, 3000);
    let old = hand.sequence;
    hand.say("A", b"first");
    hand.say("A", b"second");
    hand.polled();
    hand.window = 0;
    hand.say_at(old, "A", b"first");
    hand.connection.write(&[7; 1000]);
    assert_eq!(places(&hand.polled()), [(0, 1000)], "it has room");
    // The same place, but it has confirmed more.
    hand.acknowledged = hand.acknowledged.wrapping_add(500);
    hand.window = 3000;
    hand.say("A", b"");
    (hand.acknowledged, hand.window) = (hand.acknowledged.wrapping_sub(500), 0);
    hand.say("A", b"");
    hand.connection.write(&[7; 1000]);
    assert_eq!(places(&hand.polled()), [(1000, 1000)], "it has room");
}

/// A program that takes nothing is no reason to wake up as long as there is nothing for it.
#[test]
fn a_full_program_may_be_left_alone() {
    let mut hand = Hand::open(LIMITS, 65535);
    hand.window = 0;
    hand.say("A", b"");
    assert!(hand.polled().is_empty());
    assert_eq!(hand.connection.deadline(), None);
    hand.connection.write(b"x");
    assert!(hand.polled().is_empty());
    let due = hand.connection.deadline().expect("a question later");
    hand.now += Duration::from_millis(500);
    assert!(hand.polled().is_empty());
    assert_eq!(hand.connection.deadline(), Some(due), "it is not put off");
}

#[test]
fn a_silent_program_is_given_up() {
    let mut hand = Hand::open(LIMITS, 65535);
    hand.connection.write(&[7; 4000]);
    assert_eq!(hand.polled().len(), 3);
    let mut waited = Vec::new();
    loop {
        waited.push(hand.wait().as_millis());
        let all = hand.polled();
        if all[0].segment.flags.rst {
            // From where the program may still wait for something.
            assert_eq!(places(&all), [(4000, 0)]);
            break;
        }
        // One at a time, as nobody knows whether anything gets through.
        assert_eq!(places(&all), [(0, 1460)]);
    }
    let seconds: Vec<_> = waited.iter().map(|time| time / 1000).collect();
    assert_eq!(seconds, [1, 2, 4, 8, 16, 32, 60, 60, 60]);
    assert_eq!(hand.connection.read(&mut [0; 1]), Read::Broken);
    assert_eq!(hand.connection.write(b"x"), None);
    assert!(hand.connection.is_over());
}

/// After a while without an answer all goes out once more, a few at first.
#[test]
fn a_connection_recovers() {
    let mut hand = Hand::open(LIMITS, 65535);
    hand.connection.write(&[7; 5 * 1460]);
    assert_eq!(hand.polled().len(), 5);
    hand.wait();
    assert_eq!(places(&hand.polled()), [(0, 1460)]);
    let mut came = 1;
    let mut all = Vec::new();
    while came < 5 {
        hand.acknowledged = OURS.wrapping_add(1 + came * 1460);
        hand.say("A", b"");
        let sent = places(&hand.polled());
        came += sent.len() as u32;
        all.extend(sent);
    }
    assert_eq!(
        all,
        [(1460, 1460), (2920, 1460), (4380, 1460), (5840, 1460)]
    );
    // Nobody knows which of two was confirmed so soon. So it is still not known how long an answer takes.
    hand.acknowledged = OURS.wrapping_add(1 + 5 * 1460);
    hand.say("A", b"");
    hand.connection.write(b"more");
    hand.polled();
    assert_eq!(hand.wait(), Duration::from_secs(1));
}

#[test]
fn a_program_that_is_full_is_waited_for() {
    let mut hand = Hand::open(LIMITS, 2000);
    hand.connection.write(&[7; 5000]);
    // The rest of the room is not worth a segment while there is another one on its way.
    assert_eq!(places(&hand.polled()), [(0, 1460)]);
    (hand.acknowledged, hand.window) = (hand.acknowledged.wrapping_add(1460), 0);
    hand.say("A", b"");
    assert!(hand.polled().is_empty());
    // It is asked for as long as it answers, ever more seldom.
    let mut longest = Duration::ZERO;
    for _ in 0..40 {
        longest = longest.max(hand.wait());
        let all = hand.polled();
        assert_eq!(places(&all), [(1460, 1)]);
        for _ in 0..4 {
            hand.say("A", b"");
            assert!(hand.polled().is_empty());
        }
    }
    assert_eq!(longest, Duration::from_secs(60));
    hand.window = 65535;
    hand.say("A", b"");
    assert_eq!(
        places(&hand.polled()),
        [(1460, 1460), (2920, 1460), (4380, 620)]
    );
    // That was no loss, so nothing is slower than before.
    assert!(hand.wait() <= Duration::from_secs(3));
}

#[test]
fn nobody_sends_more_than_there_is_room_for() {
    let limits = Limits {
        received: 10_000,
        ..LIMITS
    };
    let mut hand = Hand::open(limits, 1000);
    let start = hand.sequence;
    hand.say("A", &[1; 6000]);
    assert_eq!(hand.polled()[0].segment.window, 4000);
    // More than was promised. What does not fit is not taken.
    hand.say_at(hand.sequence, "AF", &[2; 5000]);
    let answer = hand.polled().remove(0).segment;
    assert_eq!(
        (answer.acknowledged.wrapping_sub(start), answer.window),
        (10_000, 0)
    );
    // A question whether there is room now.
    hand.say_at(start.wrapping_add(10_000), "A", &[3]);
    assert_eq!(hand.polled()[0].segment.window, 0);
    // A little room is not worth a word.
    assert_eq!(hand.connection.read(&mut [0; 1000]), Read::Bytes(1000));
    assert!(hand.polled().is_empty());
    hand.say_at(start.wrapping_add(10_000), "A", &[3]);
    assert_eq!(hand.polled()[0].segment.window, 0);
    assert_eq!(hand.connection.read(&mut [0; 2000]), Read::Bytes(2000));
    assert_eq!(hand.polled()[0].segment.window, 3000);
    assert_eq!(hand.read().len(), 7000);
    assert_eq!(hand.polled()[0].segment.window, 10_000);
}

/// The end takes a place, too, although there is no room promised for it.
#[test]
fn a_stream_may_end_where_the_room_does() {
    let limits = Limits {
        received: 1000,
        ..LIMITS
    };
    let mut hand = Hand::open(limits, 65535);
    hand.say("AF", &[1; 1000]);
    hand.connection.write(b"answer");
    assert_eq!(hand.polled().len(), 1);
    hand.acknowledged = hand.acknowledged.wrapping_add(6);
    hand.say("A", b"");
    assert_eq!(hand.connection.deadline(), None, "it was not heard");
    assert!(hand.polled().is_empty());
}

/// The program closes first, and goes on reading.
#[test]
fn either_side_may_be_done_first() {
    let mut hand = Hand::open(LIMITS, 65535);
    hand.say("AF", b"question");
    assert_eq!(hand.polled().len(), 1);
    assert_eq!(hand.read(), b"question");
    assert_eq!(hand.connection.read(&mut [0; 1]), Read::Ended);
    hand.connection.write(b"answer");
    hand.connection.finish();
    assert_eq!(hand.connection.write(b"more"), None);
    let last = hand.polled().remove(0);
    assert_eq!(
        (last.segment.flags, &*last.payload),
        (flags("AFP"), &b"answer"[..])
    );
    assert!(!hand.connection.is_over());
    hand.acknowledged = hand.acknowledged.wrapping_add(7);
    hand.say("A", b"");
    assert!(hand.connection.is_over());
    assert_eq!(hand.connection.deadline(), None);

    // The other way round.
    let mut hand = Hand::open(LIMITS, 65535);
    hand.connection.finish();
    assert_eq!(hand.polled().remove(0).segment.flags, flags("AF"));
    hand.acknowledged = hand.acknowledged.wrapping_add(1);
    hand.say("A", b"still here");
    assert_eq!(hand.read(), b"still here");
    assert!(!hand.connection.is_over());
    assert_eq!(hand.connection.deadline(), None);
    hand.say("AF", b"");
    assert!(!hand.connection.is_over(), "the program has to hear that");
    assert_eq!(hand.polled().len(), 1);
    assert!(hand.connection.is_over());
}

#[test]
fn connections_break_off() {
    // What came before still counts.
    let mut hand = Hand::open(LIMITS, 65535);
    hand.connection.write(&[7; 5000]);
    hand.polled();
    hand.say("A", b"last words");
    hand.say("R", b"");
    assert!(hand.polled().is_empty());
    assert!(hand.connection.is_over());
    assert_eq!(hand.read(), b"last words");
    assert_eq!(hand.connection.read(&mut [0; 1]), Read::Broken);
    assert_eq!(
        (hand.connection.held(), hand.connection.deadline()),
        (0, None)
    );

    // One that only guesses where the stream is gets nowhere.
    let mut hand = Hand::open(LIMITS, 65535);
    hand.say_at(hand.sequence.wrapping_add(1), "R", b"");
    let answer = hand.polled().remove(0).segment;
    assert_eq!(
        (answer.flags, answer.acknowledged),
        (flags("A"), hand.sequence)
    );
    hand.say_at(hand.sequence.wrapping_sub(1), "R", b"");
    assert!(hand.polled().is_empty());
    hand.say_at(hand.sequence.wrapping_add(1 << 20), "R", b"");
    assert_eq!(hand.polled().len(), 1);
    assert_eq!(hand.connection.read(&mut [0; 1]), Read::Waits);

    // From this side.
    let mut hand = Hand::open(LIMITS, 65535);
    hand.say("A", b"never read");
    hand.connection.write(b"never sent");
    hand.connection.reset();
    assert!(!hand.connection.is_over());
    let all = hand.polled();
    assert_eq!((all.len(), all[0].segment.flags), (1, flags("RA")));
    assert_eq!(all[0].segment.sequence, hand.acknowledged);
    assert!(hand.connection.is_over());
    assert_eq!(hand.connection.read(&mut [0; 1]), Read::Broken);
    assert_eq!(hand.connection.held(), 0);
    hand.connection.reset();
    assert!(hand.polled().is_empty());
}

/// Whoever reads has to tell a stream that was cut off here from one that came to its end.
#[test]
fn a_stream_that_is_cut_off_has_no_end() {
    for is_read in [false, true] {
        let mut hand = Hand::open(LIMITS, 65535);
        hand.say("FA", b"all of it");
        if is_read {
            assert_eq!(hand.read(), b"all of it");
        }
        hand.connection.reset();
        let wanted = if is_read { Read::Ended } else { Read::Broken };
        assert_eq!(hand.connection.read(&mut [0; 1]), wanted);
        // The program hears of it either way, as its connection is not over yet.
        assert!(hand.polled().iter().any(|sent| sent.segment.flags.rst));
        assert_eq!(hand.connection.read(&mut [0; 1]), wanted);
    }
}

/// What does not fit to this connection changes nothing, and the program hears where things are.
#[test]
fn strange_segments_change_nothing() {
    let mut hand = Hand::open(LIMITS, 65535);
    // Something was confirmed that was never sent.
    hand.acknowledged = hand.acknowledged.wrapping_add(1);
    hand.say_at(hand.sequence, "A", b"hello");
    assert_eq!(hand.polled().len(), 1);
    assert_eq!(hand.read(), b"");
    hand.acknowledged = hand.acknowledged.wrapping_sub(1);
    // Without any confirmation, a second opening, and far behind what there is room for.
    hand.say_at(hand.sequence, "", b"hello");
    assert!(hand.polled().is_empty());
    hand.say_at(hand.sequence, "S", b"");
    hand.say_at(hand.sequence.wrapping_add(1 << 19), "AF", b"hello");
    assert_eq!(hand.polled().len(), 1);
    assert_eq!(hand.read(), b"");
    hand.say("A", b"fine");
    assert_eq!(hand.read(), b"fine");
    // An end that lies in the past is none.
    hand.say_at(hand.sequence.wrapping_sub(3), "AF", b"i");
    hand.say("A", b"again");
    assert_eq!(hand.read(), b"again");
}

/// A connection that is open and does nothing costs next to nothing.
#[test]
fn a_quiet_connection_is_small() {
    let mut hand = Hand::open(LIMITS, 65535);
    for _ in 0..50 {
        hand.say("A", &[1; 1000]);
        hand.read();
        assert_eq!(hand.connection.write(&[2; 1000]), Some(1000));
        hand.polled();
        hand.acknowledged = hand.acknowledged.wrapping_add(1000);
        hand.say("A", b"");
        hand.polled();
    }
    assert_eq!(hand.connection.held(), 0);
    assert_eq!(hand.connection.deadline(), None, "nothing wakes it up");
    assert!(
        size_of::<Connection>() <= 512,
        "{}",
        size_of::<Connection>()
    );
}

/// Packets come in bundles. The program has to hear of each one that came too early, as it counts that.
#[test]
fn a_loss_is_told_of_at_once() {
    let mut hand = Hand::open(LIMITS, 65535);
    let start = hand.sequence;
    for at in 1..60 {
        hand.say_at(start.wrapping_add(at * 1000), "A", &[1; 1000]);
    }
    let all = hand.polled();
    assert_eq!(all.len(), 3);
    assert!(all.iter().all(|sent| sent.segment.acknowledged == start));
    hand.say_at(start.wrapping_add(62_000), "A", &[1; 1000]);
    assert_eq!(hand.polled().len(), 1);
    // All of that was kept, so that only what is missing has to come again.
    hand.say_at(start.wrapping_add(63_000), "A", &[1; 1000]);
    hand.say_at(start, "A", &[1; 1000]);
    let all = hand.polled();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].segment.acknowledged, start.wrapping_add(60_000));
}

/// Only so much is kept of what comes too early.
#[test]
fn nobody_can_make_it_keep_everything() {
    let limits = Limits {
        received: 50_000,
        ..LIMITS
    };
    // Parts that overlap could be more than there is room for.
    let mut hand = Hand::open(limits, 65535);
    for at in 1..50_000 {
        hand.say_at(hand.sequence.wrapping_add(at), "A", &[1; 1400]);
    }
    assert!(
        hand.connection.held() < 60_000,
        "{}",
        hand.connection.held()
    );
    let mut hand = Hand::open(limits, 65535);
    let start = hand.sequence;
    for at in (1..50_000).rev() {
        hand.say_at(start.wrapping_add(at), "A", &[1; 1400]);
    }
    assert!(
        hand.connection.held() < 60_000,
        "{}",
        hand.connection.held()
    );
    for at in (0..50_000).step_by(1000) {
        hand.say_at(start.wrapping_add(at), "A", &[1; 1000]);
    }
    assert_eq!(hand.read().len(), 50_000);
}

/// Numbers that look random and are the same in each run.
struct Random(u64);

impl Random {
    fn next(&mut self, below: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % below
    }
}

/// A program that speaks TCP in the simplest way that is right: what is not confirmed in time is sent again, all of it.
struct App {
    sent: Vec<u8>,
    first: usize,
    at: usize,
    knows_end: bool,
    window: usize,
    scale: Option<u8>,
    due: Option<Instant>,
    came: Vec<u8>,
    early: BTreeMap<u32, Vec<u8>>,
    end: Option<usize>,
    room: usize,
    is_open: bool,
    says: bool,
}

impl App {
    const PATIENCE: Duration = Duration::from_millis(300);

    fn new(sent: Vec<u8>, scale: Option<u8>, room: usize) -> Self {
        Self {
            sent,
            first: 0,
            at: 0,
            knows_end: false,
            window: 0,
            scale,
            due: None,
            came: Vec::new(),
            early: BTreeMap::new(),
            end: None,
            room,
            is_open: false,
            says: false,
        }
    }

    fn is_done(&self) -> bool {
        self.knows_end && self.end == Some(self.came.len())
    }

    fn receive(&mut self, sent: &Sent) {
        let segment = &sent.segment;
        assert!(!segment.flags.rst, "it broke off");
        if segment.flags.syn {
            (self.is_open, self.says) = (true, true);
            self.window = segment.window.into();
            return;
        }
        let confirmed = segment.acknowledged.wrapping_sub(THEIRS.wrapping_add(1)) as usize;
        assert!(confirmed <= self.sent.len() + 1);
        if confirmed >= self.first {
            let shift = self.scale.map_or(0, |_| 3);
            self.window = usize::from(segment.window) << shift;
            if confirmed > self.first {
                self.due = None;
            }
            self.knows_end |= confirmed > self.sent.len();
            self.first = confirmed.min(self.sent.len());
            self.at = self.at.max(self.first);
        }
        if segment.length() == 0 && sent.payload.is_empty() {
            return;
        }
        self.says = true;
        let start = segment.sequence.wrapping_sub(OURS.wrapping_add(1));
        assert!(sent.payload.len() <= 1000, "larger than it takes");
        if segment.flags.fin {
            self.end = Some(start as usize + sent.payload.len());
        }
        self.early.insert(start, sent.payload.clone());
        while let Some(entry) = self.early.first_entry() {
            let known = self.came.len().checked_sub(*entry.key() as usize);
            let Some(known) = known else { break };
            let payload = entry.remove();
            if let Some(new) = payload.get(known..) {
                self.came.extend(new);
            }
        }
    }

    fn poll(&mut self, now: Instant, random: &mut Random) -> Vec<Sent> {
        let mut all = Vec::new();
        let mut say = |flags: Flags, sequence: u32, came: usize, window: usize, payload: &[u8]| {
            all.push(Sent::new(&Segment {
                sequence,
                acknowledged: OURS.wrapping_add(1 + came as u32),
                flags,
                window: window as u16,
                payload,
                ..Segment::default()
            }));
        };
        let shift = self.scale.unwrap_or(0);
        let end = self.came.len() + usize::from(self.end == Some(self.came.len()));
        let window = (self.room >> shift).min(65535);
        let is_due = self.due.is_some_and(|due| due <= now);
        if is_due {
            (self.at, self.due) = (self.first, None);
        }
        if !self.is_open {
            if is_due || self.due.is_none() {
                self.due = Some(now + Self::PATIENCE);
                let mut opening = request(1000, self.scale, 65535);
                opening.window = (self.room).min(65535) as u16;
                all.push(Sent::new(&opening));
            }
            return all;
        }
        while !self.knows_end && self.at <= self.sent.len() {
            let left = (self.first + self.window).saturating_sub(self.at);
            // Now and then a byte goes out although there is no room, to hear whether that has changed.
            let most = if left == 0 && is_due && self.at == self.first {
                1
            } else {
                left
            };
            let size = (self.sent.len() - self.at)
                .min(most)
                .min(1 + random.next(1400) as usize);
            let is_last = self.at + size == self.sent.len();
            if size == 0 && !is_last {
                break;
            }
            let flags = if is_last { flags("AF") } else { flags("A") };
            let sequence = THEIRS.wrapping_add(1 + self.at as u32);
            say(flags, sequence, end, window, &self.sent[self.at..][..size]);
            self.says = false;
            self.at += size + usize::from(is_last);
        }
        if !self.knows_end && self.due.is_none() {
            self.due = Some(now + Self::PATIENCE);
        }
        if std::mem::take(&mut self.says) {
            let at = self.first.max(self.at.min(self.sent.len() + 1));
            say(
                flags("A"),
                THEIRS.wrapping_add(1 + at as u32),
                end,
                window,
                &[],
            );
        }
        all
    }
}

/// Carries two streams over a way that treats one in so many segments badly, and gives how long that took.
fn carry(seed: u64, one_in: u64, sizes: (usize, usize), room: usize, limits: Limits) -> Duration {
    let mut random = Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let bytes = |random: &mut Random, size| (0..size).map(|_| random.next(256) as u8).collect();
    let (up, down): (Vec<u8>, Vec<u8>) = (bytes(&mut random, sizes.0), bytes(&mut random, sizes.1));
    let scale = (!seed.is_multiple_of(3)).then_some((seed % 8) as u8);
    let mut app = App::new(up.clone(), scale, room);
    let start = Instant::now();
    let (mut now, mut connection) = (start, None::<Connection>);
    // What is on its way, by when it arrives: to the connection, and to the program.
    let mut way: BTreeMap<(Instant, u64), (bool, Sent)> = BTreeMap::new();
    let (mut came, mut written, mut count, mut is_ended) = (Vec::<u8>::new(), 0, 0, false);
    loop {
        let mut all: Vec<_> = (app.poll(now, &mut random).into_iter())
            .map(|sent| (true, sent))
            .collect();
        if let Some(connection) = &mut connection {
            let mut buffer = vec![0; 1 + random.next(5000) as usize];
            match connection.read(&mut buffer) {
                Read::Bytes(count) => came.extend(&buffer[..count]),
                Read::Ended => is_ended = true,
                Read::Waits => {}
                Read::Broken => panic!("seed {seed}: it broke off"),
            }
            if written < down.len() {
                let most = (down.len() - written).min(1 + random.next(9000) as usize);
                written += connection.write(&down[written..][..most]).expect("open");
            }
            if written == down.len() {
                connection.finish();
            }
            while let Some(segment) = connection.poll(now) {
                all.push((false, Sent::new(&segment)));
                assert!(all.len() < 10_000, "seed {seed}: it never stops");
            }
            if is_ended && connection.is_over() && app.is_done() {
                assert!(came == up && app.came == down, "seed {seed}: other bytes");
                assert_eq!(connection.held(), 0);
                return now - start;
            }
        }
        for (is_up, sent) in all {
            let fate = if random.next(one_in) == 0 {
                random.next(3)
            } else {
                9
            };
            let copies = [0, 2, 1].get(fate as usize).copied().unwrap_or(1);
            for _ in 0..copies {
                count += 1;
                let late = if fate == 2 { random.next(40) } else { 1 };
                let arrives = now + Duration::from_millis(late);
                way.insert((arrives, count), (is_up, sent.clone()));
            }
        }
        // Whatever happens first: something arrives, or someone has waited for long enough.
        let due = connection.as_ref().and_then(Connection::deadline);
        let soon = connection.is_some() && (written < down.len() || !is_ended);
        let next = [way.first_key_value().map(|((at, _), _)| *at), due, app.due]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(now);
        now = if soon {
            next.min(now + Duration::from_millis(1))
        } else {
            next
        }
        .max(now);
        assert!(
            now - start < Duration::from_secs(3600),
            "seed {seed}: it hangs"
        );
        while let Some(entry) = way.first_entry() {
            if entry.key().0 > now {
                break;
            }
            let (is_up, sent) = entry.remove();
            if !is_up {
                app.receive(&sent);
            } else if let Some(connection) = &mut connection {
                connection.receive(&sent.seen(), now);
            } else if sent.segment.flags.syn {
                connection = Some(Connection::accept(&sent.segment, limits, OURS, true));
            }
        }
    }
}

#[test]
fn streams_arrive_whole() {
    for seed in 0..60 {
        carry(seed, 8, (100_000, 100_000), 65535, LIMITS);
    }
}

#[test]
fn streams_arrive_whole_with_little_room() {
    let limits = Limits {
        received: 3000,
        sending: 2000,
        ..LIMITS
    };
    for seed in 0..60 {
        carry(seed, 8, (20_000, 20_000), 1200, limits);
    }
}

#[test]
fn streams_may_be_empty() {
    for seed in 0..60 {
        carry(seed, 3, (0, 0), 65535, LIMITS);
        carry(seed, 3, (1, 0), 65535, LIMITS);
        carry(seed, 3, (0, 1), 65535, LIMITS);
    }
}

/// Without any loss nothing waits for a clock.
#[test]
fn a_good_way_is_quick() {
    let took = carry(1, u64::MAX, (1 << 20, 1 << 20), 65535, LIMITS);
    assert!(took < Duration::from_secs(2), "{took:?}");
}
