//! One connection of TCP with a program on this device. It knows neither a clock nor a network: it is told what came in
//! and what time it is, and is asked what should go out.
//!
//! Packets get lost here only if a queue inside the device is full. So there is no more than is needed to go on after
//! that: no selective acknowledgements, and a simple way to slow down.

use std::time::{Duration, Instant};

use super::packet::{Flags, Options, Segment};
use super::queue::{Queue, Spot};

/// How long an answer may take at least, at most, and before one was measured.
const PATIENCE: (Duration, Duration, Duration) = (
    Duration::from_millis(200),
    Duration::from_secs(60),
    Duration::from_secs(1),
);
/// How often something is sent again to a program that says nothing at all, until the connection is given up.
const TRIES: u8 = 8;
/// How many stretches that came too early are kept.
const EARLY: usize = 64;
/// How many bytes are on their way at first, at most.
const START: u32 = 1 << 16;

/// What a connection may use.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// How many bytes a packet may have.
    pub packet: u16,
    /// How many bytes that nobody has read yet are kept.
    pub received: u32,
    /// How many of them a program is told that it may send when it opens the connection.
    pub at_first: u32,
    /// How many bytes that have not arrived yet are kept.
    pub sending: usize,
}

/// What reading gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Read {
    /// So many bytes.
    Bytes(usize),
    /// Nothing yet.
    Waits,
    /// Nothing any more: the program said that it has sent all.
    Ended,
    /// Nothing any more: the connection broke off.
    Broken,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// The program asked for it, and has not heard the answer yet.
    Opening,
    Open,
    /// It broke off. The program has to be told if that was not its own doing.
    Broken {
        is_told: bool,
    },
}

/// A connection that a program opened.
#[derive(Debug)]
pub struct Connection {
    state: State,
    limits: Limits,

    /// What came in order, and was not read yet.
    received: Queue,
    /// What came too early, with its place.
    early: Vec<(u32, Vec<u8>)>,
    /// The place of the next byte to come, and of the first one that there was no room promised for.
    next: u32,
    edge: u32,
    /// How many bytes that have not come yet the program may be told of, whatever room there is.
    announced: u32,
    /// Where the stream of the program ends, once that is known, and whether all came up to there.
    end: Option<u32>,
    has_ended: bool,
    /// How many bits our windows are short of.
    scale: u8,
    /// The most bytes that the program may put in one segment.
    takes: u16,
    /// Whether the program has to hear what has arrived, and how often more it has to hear that something is missing: three
    /// times tell it to send that again at once, and packets come in bundles.
    owes_answer: bool,
    complaints: u8,

    /// What goes to the program, from the first byte that it has not confirmed.
    sending: Queue,
    /// The place of that byte, of the next one to send, and of the first one that was never sent.
    first: u32,
    at: u32,
    furthest: u32,
    /// Whether nothing is added any more, and whether the program knows.
    is_finished: bool,
    is_finish_known: bool,
    /// How much the program takes, how many bits its windows are short of, and where it said so last.
    window: u32,
    their_scale: u8,
    window_from: (u32, u32),
    /// The most bytes in one segment.
    largest: u16,

    /// How much may be on its way, and from where on that grows slowly.
    allowed: u32,
    threshold: u32,
    /// How often the program said the same again, and up to where a loss is being made good.
    repeats: u8,
    recovery: Option<u32>,
    /// Whether the first bytes are sent again, whatever the windows say.
    sends_again: bool,

    /// How long an answer takes, and how much that differs.
    usual: Option<(Duration, Duration)>,
    /// A place whose confirmation is waited for, and since when.
    measured: Option<(u32, Instant)>,
    /// When something has to be sent again. How often that was in a row, and how often without a word.
    deadline: Option<Instant>,
    tries: u8,
    silent: u8,
}

/// Whether a place comes before another one. They go round, so that only near ones can be compared.
fn is_before(one: u32, other: u32) -> bool {
    one.wrapping_sub(other) > u32::MAX / 2
}

impl Connection {
    /// Lets a program in that asked for a connection with `request`. `sequence` is where our stream starts. Nobody else
    /// should be able to guess it.
    #[must_use]
    pub fn accept(request: &Segment<'_>, limits: Limits, sequence: u32, is_v4: bool) -> Self {
        let own = limits
            .packet
            .saturating_sub(if is_v4 { 40 } else { 60 })
            .max(1);
        let usual = if is_v4 { 536 } else { 1220 };
        let theirs = request.options.largest.unwrap_or(usual).max(1);
        let largest = own.min(theirs);
        let (first, next) = (sequence.wrapping_add(1), request.sequence.wrapping_add(1));
        let bits = u32::BITS - (limits.received >> 16).leading_zeros();
        Self {
            state: State::Opening,
            limits,
            received: Queue::new(1),
            early: Vec::new(),
            next,
            edge: next.wrapping_add(limits.received.min(limits.at_first).min(0xffff)),
            announced: u32::MAX,
            end: None,
            has_ended: false,
            // Only if both ends know of it.
            scale: request.options.scale.map_or(0, |_| bits.min(14) as u8),
            takes: own,
            owes_answer: true,
            complaints: 0,
            sending: Queue::new(largest.into()),
            first,
            at: first,
            furthest: first,
            is_finished: false,
            is_finish_known: false,
            window: request.window.into(),
            their_scale: request.options.scale.unwrap_or(0),
            window_from: (request.sequence, first),
            largest,
            allowed: START,
            threshold: u32::MAX,
            repeats: 0,
            recovery: None,
            sends_again: false,
            usual: None,
            measured: None,
            deadline: None,
            tries: 0,
            silent: 0,
        }
    }

    /// Takes what the program sent.
    pub fn receive(&mut self, segment: &Segment<'_>, now: Instant) {
        let flags = segment.flags;
        if matches!(self.state, State::Broken { .. }) {
            return;
        }
        if is_before(self.edge, segment.sequence) {
            self.owes_answer = true;
            return;
        }
        if flags.rst {
            if segment.sequence == self.next {
                self.break_off(true);
            } else if !is_before(segment.sequence, self.next) {
                // It may be from someone who only guesses. The program knows the right place and says it again.
                self.owes_answer = true;
            }
            return;
        }
        if flags.syn {
            self.owes_answer = true;
            return;
        }
        if flags.ack && self.take_answer(segment, now) {
            self.take_bytes(segment);
        }
    }

    /// Takes what a segment says about our stream. Tells whether it is about this connection at all.
    fn take_answer(&mut self, segment: &Segment<'_>, now: Instant) -> bool {
        let place = segment.acknowledged;
        if is_before(self.furthest, place) {
            self.owes_answer |= self.state == State::Open;
            return false;
        }
        if self.state == State::Opening {
            if place != self.first {
                return false;
            }
            self.state = State::Open;
            self.deadline = None;
            self.tries = 0;
        }
        self.silent = 0;
        let window = u32::from(segment.window) << self.their_scale;
        let is_repeated = place == self.first
            && self.first != self.furthest
            && segment.length() == 0
            && window > 0
            && window == self.window;
        let from = (segment.sequence, place);
        let (seen, known) = self.window_from;
        if is_before(seen, from.0) || seen == from.0 && !is_before(place, known) {
            if self.window == 0 && window > 0 {
                // It could not take anything until now, which was no loss.
                (self.tries, self.at) = (0, self.first);
                self.deadline = None;
            }
            (self.window, self.window_from) = (window, from);
        }
        if is_before(self.first, place) {
            self.confirm(place, now);
        } else if is_repeated {
            self.count_repeat();
        }
        true
    }

    /// The program has everything up to a place.
    fn confirm(&mut self, place: u32, now: Instant) {
        let count = place.wrapping_sub(self.first) as usize;
        let bytes = count.min(self.sending.len());
        self.is_finish_known |= count > bytes;
        self.sending.take(bytes);
        self.first = place;
        if is_before(self.at, place) {
            self.at = place;
        }
        if let Some((_, since)) = self
            .measured
            .take_if(|(wanted, _)| !is_before(place, *wanted))
        {
            self.measure(now.saturating_duration_since(since));
        }
        let largest = u32::from(self.largest);
        match self.recovery {
            Some(until) if is_before(place, until) => self.sends_again = true,
            Some(_) => {
                self.recovery = None;
                self.allowed = self.threshold;
            }
            None if self.allowed < self.threshold => {
                self.allowed = self.allowed.saturating_add(count as u32);
            }
            None => {
                let more = (largest.saturating_mul(largest) / self.allowed).max(1);
                self.allowed = self.allowed.saturating_add(more);
            }
        }
        (self.repeats, self.tries) = (0, 0);
        self.deadline = (self.first != self.furthest).then(|| now + self.patience());
    }

    /// The program waits for the same byte as before, although something came. After three times that byte is lost.
    fn count_repeat(&mut self) {
        let largest = u32::from(self.largest);
        self.repeats = self.repeats.saturating_add(1);
        if self.recovery.is_some() {
            self.allowed = self.allowed.saturating_add(largest);
        } else if self.repeats == 3 {
            self.slow_down();
            self.allowed = self.threshold + 3 * largest;
            self.recovery = Some(self.furthest);
            self.sends_again = true;
        }
    }

    fn slow_down(&mut self) {
        let away = self.furthest.wrapping_sub(self.first);
        self.threshold = (away / 2).max(2 * u32::from(self.largest));
    }

    /// Takes the bytes of a segment, and the end of the stream.
    fn take_bytes(&mut self, segment: &Segment<'_>) {
        if segment.length() == 0 {
            // From behind the next place comes only the question whether someone is there, or has room now.
            self.owes_answer |= is_before(segment.sequence, self.next);
            return;
        }
        self.owes_answer = true;
        let (start, mut bytes) = (segment.sequence, segment.payload);
        let end = start.wrapping_add(bytes.len() as u32);
        // Nothing comes behind the end, and it does not move.
        if self.has_ended || self.end.is_some_and(|known| is_before(known, end)) {
            return;
        }
        if is_before(self.edge, end) {
            let room = self.edge.wrapping_sub(start) as usize;
            bytes = &bytes[..room.min(bytes.len())];
        } else if segment.flags.fin && self.end.is_none() && !is_before(end, self.next) {
            self.end = Some(end);
            // Whatever came from behind it is nothing.
            self.early.retain_mut(|(at, bytes)| {
                let room = end.wrapping_sub(*at) as usize;
                let is_within = is_before(*at, end);
                bytes.truncate(if is_within { room } else { 0 });
                is_within
            });
        }
        if is_before(self.next, start) {
            self.complaints = (self.complaints + 1).min(3);
            self.keep_early(start, bytes);
        } else {
            self.complaints = 0;
            self.append(start, bytes);
            while let Some(at) = (self.early.iter()).position(|(at, _)| !is_before(self.next, *at))
            {
                let (start, bytes) = self.early.swap_remove(at);
                self.append(start, &bytes);
            }
            if self.early.is_empty() {
                self.early = Vec::new();
            }
        }
        if self.end == Some(self.next) {
            self.next = self.next.wrapping_add(1);
            // The end takes a place, too, and the next segments come from behind it.
            if is_before(self.edge, self.next) {
                self.edge = self.next;
            }
            self.has_ended = true;
        }
    }

    /// Adds bytes that start at the next place, or before it.
    fn append(&mut self, start: u32, bytes: &[u8]) {
        let known = self.next.wrapping_sub(start) as usize;
        if let Some(new) = bytes.get(known..) {
            self.received.add(new);
            self.next = self.next.wrapping_add(new.len() as u32);
        }
    }

    fn keep_early(&mut self, start: u32, bytes: &[u8]) {
        let kept: usize = self.early.iter().map(|(_, bytes)| bytes.len()).sum();
        if bytes.is_empty() || kept + bytes.len() > self.limits.received as usize {
            return;
        }
        // Most of it goes on where something else ends.
        let end = |(at, bytes): &(u32, Vec<u8>)| at.wrapping_add(bytes.len() as u32);
        if let Some((_, known)) = self.early.iter_mut().find(|known| end(known) == start) {
            known.extend(bytes);
        } else if self.early.len() < EARLY && self.early.iter().all(|(at, _)| *at != start) {
            self.early.push((start, bytes.into()));
        }
    }

    /// Gives bytes to whoever reads, as many as are there and fit. What came before the connection broke off still counts.
    pub fn read(&mut self, into: &mut [u8]) -> Read {
        let mut count = 0;
        while count < into.len() && !self.received.is_empty() {
            let found = self
                .received
                .part(self.received.find(0), into.len() - count);
            let size = found.len();
            into[count..count + size].copy_from_slice(found);
            self.received.take(size);
            count += size;
        }
        if count > 0 {
            self.tell_of_room();
            return Read::Bytes(count);
        }
        match self.state {
            _ if !self.received.is_empty() => Read::Bytes(0),
            _ if self.has_ended => Read::Ended,
            State::Broken { .. } => Read::Broken,
            _ => Read::Waits,
        }
    }

    /// Takes bytes for the program. Gives how many there was room for, or nothing if it gets no more.
    pub fn write(&mut self, bytes: &[u8]) -> Option<usize> {
        if self.is_finished || matches!(self.state, State::Broken { .. }) {
            return None;
        }
        let room = self.limits.sending.saturating_sub(self.sending.len());
        let count = room.min(bytes.len());
        self.sending.add(&bytes[..count]);
        Some(count)
    }

    /// Ends our stream behind what was written. The program may go on sending.
    pub fn finish(&mut self) {
        self.is_finished = true;
    }

    /// Breaks the connection off.
    pub fn reset(&mut self) {
        if !self.is_over() {
            self.break_off(false);
            // What nobody has read is gone, so that whoever reads must not take this for the end.
            self.has_ended &= self.received.is_empty();
            self.received = Queue::new(1);
        }
    }

    fn break_off(&mut self, is_told: bool) {
        self.state = State::Broken { is_told };
        self.sending = Queue::new(1);
        self.early = Vec::new();
        self.deadline = None;
    }

    /// Whether nothing comes in or goes out any more. There may still be something to read.
    #[must_use]
    pub fn is_over(&self) -> bool {
        match self.state {
            State::Broken { is_told } => is_told,
            _ => self.has_ended && self.is_finish_known && !self.owes_answer,
        }
    }

    /// When [`Self::poll`] has something to say although nothing happened.
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// How much memory it holds besides itself.
    #[must_use]
    pub fn held(&self) -> usize {
        self.came() + self.sending.held()
    }

    /// How much of that is for what came from the program.
    #[must_use]
    pub fn came(&self) -> usize {
        let early: usize = self.early.iter().map(|(_, bytes)| bytes.capacity()).sum();
        let places = self.early.capacity() * size_of::<(u32, Vec<u8>)>();
        self.received.held() + early + places
    }

    /// Whether a segment carries the byte that has to come next.
    #[must_use]
    pub fn waits_for(&self, segment: &Segment<'_>) -> bool {
        let end = segment.sequence.wrapping_add(segment.payload.len() as u32);
        !is_before(self.next, segment.sequence) && is_before(self.next, end)
    }

    /// Gives back what came too early. The program sends it again, as nobody has confirmed it.
    pub fn forget_early(&mut self) {
        self.early = Vec::new();
    }

    /// How many bytes came in order and wait for someone to read them.
    #[must_use]
    pub fn unread(&self) -> usize {
        self.received.len()
    }

    /// How many bytes that were written the program has not confirmed yet.
    #[must_use]
    pub fn unconfirmed(&self) -> usize {
        self.sending.len()
    }

    /// Changes how many bytes are kept in each direction from now on. What is promised stays promised.
    pub fn limit(&mut self, received: u32, sending: usize) {
        self.limits.received = received;
        self.limits.sending = sending;
        self.tell_of_room();
    }

    /// Changes how many bytes the program is told that it may send from now on, as far as there is room.
    pub fn announce(&mut self, most: u32) {
        self.announced = most;
    }

    /// Someone who waits for room is told once there is a good deal more of it.
    fn tell_of_room(&mut self) {
        let left = self.edge.wrapping_sub(self.next);
        let most = self.most();
        let least = (most / 2).min(2 * u32::from(self.largest)).max(1);
        if self.state == State::Open && left < most / 2 && self.room() - left >= least {
            self.owes_answer = true;
        }
    }

    /// How much may come in at most, if nothing is there that nobody has read.
    fn most(&self) -> u32 {
        self.limits.received.min(self.announced)
    }

    /// How much more may come in, as far as there is room and can be told.
    fn room(&self) -> u32 {
        let held = u32::try_from(self.received.len()).unwrap_or(u32::MAX);
        let free = self
            .limits
            .received
            .saturating_sub(held)
            .min(self.announced)
            .min(0xffff << self.scale);
        free.max(self.edge.wrapping_sub(self.next))
    }

    /// Tells the room for what comes in, as it is written in a segment, and keeps to that.
    fn promise(&mut self) -> u16 {
        if self.has_ended {
            return 0;
        }
        let left = self.edge.wrapping_sub(self.next);
        let (room, least) = (self.room(), u32::from(self.largest).min(self.most() / 2));
        // Little room is not worth a word. The other end would fill it with tiny parts.
        let room = if room - left < least { left } else { room };
        let window = (room >> self.scale).min(0xffff);
        let edge = self.next.wrapping_add(window << self.scale);
        if is_before(self.edge, edge) {
            self.edge = edge;
        }
        window as u16
    }

    /// Gives the next segment that should go out, with no ports in it. Has to be called until there is none: after
    /// something came in, was written or read, and at the [`Self::deadline`].
    pub fn poll(&mut self, now: Instant) -> Option<Segment<'_>> {
        match self.state {
            State::Broken { is_told: true } => return None,
            State::Broken { .. } => {
                self.state = State::Broken { is_told: true };
                return Some(Segment {
                    sequence: self.heard_from(),
                    acknowledged: self.next,
                    flags: Flags {
                        rst: true,
                        ack: true,
                        ..Flags::default()
                    },
                    ..Segment::default()
                });
            }
            _ => {}
        }
        if self.deadline.is_some_and(|deadline| deadline <= now) && !self.try_again() {
            // Nobody is there. The rest of the device may still think that there is.
            self.break_off(false);
            return self.poll(now);
        }
        if self.state == State::Opening {
            return self.poll_opening(now);
        }
        if self.complaints > 0 {
            // On its own, as a program does not count one that carries bytes.
            self.complaints -= 1;
            self.owes_answer = self.complaints > 0;
            return Some(self.bare());
        }
        let Some((from, spot, size, is_last)) = self.choose() else {
            self.wait_for_window(now);
            return std::mem::take(&mut self.owes_answer).then(|| self.bare());
        };
        self.owes_answer = false;
        self.sends_again = false;
        let end = from.wrapping_add(size as u32 + u32::from(is_last));
        if from == self.furthest {
            self.measured.get_or_insert((end, now));
        } else {
            // Nobody knows which of the two would be confirmed.
            self.measured = None;
        }
        if is_before(self.at, end) {
            self.at = end;
        }
        if is_before(self.furthest, end) {
            self.furthest = end;
        }
        if self.deadline.is_none() {
            self.deadline = Some(now + self.patience());
        }
        let window = self.promise();
        let is_all = from.wrapping_sub(self.first) as usize + size == self.sending.len();
        let payload = self.sending.part(spot, size);
        Some(Segment {
            sequence: from,
            acknowledged: self.next,
            flags: Flags {
                ack: true,
                fin: is_last,
                psh: size > 0 && is_all,
                ..Flags::default()
            },
            window,
            payload,
            ..Segment::default()
        })
    }

    /// The place from which a program still hears what carries nothing: it does not listen to what comes from behind the
    /// room that it has, and one byte may have gone out to ask for more.
    fn heard_from(&self) -> u32 {
        let edge = self.first.wrapping_add(self.window);
        if is_before(edge, self.furthest) {
            edge
        } else {
            self.furthest
        }
    }

    /// A segment that only says what has arrived.
    fn bare(&mut self) -> Segment<'static> {
        let window = self.promise();
        Segment {
            sequence: self.heard_from(),
            acknowledged: self.next,
            flags: Flags {
                ack: true,
                ..Flags::default()
            },
            window,
            ..Segment::default()
        }
    }

    fn poll_opening(&mut self, now: Instant) -> Option<Segment<'_>> {
        if !std::mem::take(&mut self.owes_answer) {
            return None;
        }
        self.deadline = Some(now + self.patience());
        Some(Segment {
            sequence: self.first.wrapping_sub(1),
            acknowledged: self.next,
            flags: Flags {
                syn: true,
                ack: true,
                ..Flags::default()
            },
            // This one is never short of any bits.
            window: self.edge.wrapping_sub(self.next).min(0xffff) as u16,
            options: Options {
                largest: Some(self.takes),
                scale: (self.scale > 0 || self.their_scale > 0).then_some(self.scale),
            },
            ..Segment::default()
        })
    }

    /// Chooses what to send, if anything: from where, where that lies, how many bytes, and whether the end of the stream
    /// goes with them.
    fn choose(&self) -> Option<(u32, Spot, usize, bool)> {
        let total = self.sending.len();
        let end = self.first.wrapping_add(total as u32);
        let from = if self.sends_again {
            self.first
        } else {
            self.at
        };
        let offset = from.wrapping_sub(self.first) as usize;
        if offset > total || self.is_finish_known {
            return None;
        }
        let away = offset as u32;
        let window = match (self.sends_again, self.window) {
            // One byte more than it takes, to hear whether that has changed.
            (true, 0) => 1,
            (true, window) => window,
            (false, window) => window.min(self.allowed).saturating_sub(away),
        };
        let most = (window as usize).min(self.largest.into());
        let spot = self.sending.find(offset);
        let size = self.sending.part(spot, most).len();
        let is_last = self.is_finished && from.wrapping_add(size as u32) == end;
        // A tiny part is worth it only if nothing else is on its way.
        let is_tiny = size < self.largest.into() && offset + size < total && size == most;
        if is_tiny && !self.sends_again && self.at != self.first {
            return None;
        }
        (size > 0 || is_last).then_some((from, spot, size, is_last))
    }

    /// If there is something to send and the program takes nothing, it is asked again after a while.
    fn wait_for_window(&mut self, now: Instant) {
        if self.window == 0 && !self.sending.is_empty() && self.deadline.is_none() {
            self.deadline = Some(now + self.patience());
        }
    }

    /// Nothing was heard for too long. Tells whether to go on.
    fn try_again(&mut self) -> bool {
        self.deadline = None;
        self.silent += 1;
        self.tries = self.tries.saturating_add(1);
        if self.silent > TRIES {
            return false;
        }
        if self.state == State::Opening {
            self.owes_answer = true;
            return true;
        }
        if self.window > 0 {
            self.slow_down();
            self.allowed = self.largest.into();
        }
        // All that is not confirmed is sent again, one after the other.
        (self.at, self.sends_again) = (self.first, true);
        (self.recovery, self.repeats, self.measured) = (None, 0, None);
        true
    }

    /// How long an answer may take.
    fn patience(&self) -> Duration {
        let (least, most, unknown) = PATIENCE;
        let usual = self
            .usual
            .map_or(unknown, |(usual, spread)| usual + 4 * spread);
        let factor = 1_u32 << self.tries.min(16);
        usual.max(least).saturating_mul(factor).min(most)
    }

    fn measure(&mut self, took: Duration) {
        self.usual = Some(match self.usual {
            None => (took, took / 2),
            Some((usual, spread)) => (
                (usual * 7 + took) / 8,
                (spread * 3 + usual.abs_diff(took)) / 4,
            ),
        });
    }
}
