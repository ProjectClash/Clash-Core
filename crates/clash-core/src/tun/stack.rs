//! Makes streams and datagrams of packets, and the other way round, for all programs of a device at once.
//!
//! It never waits. Whoever runs it calls [`Stack::receive`] when packets may be there and at the [`Stack::deadline`], and
//! [`Stack::flush`] after that and after every change to a connection.

use std::collections::hash_map::{Entry, HashMap, RandomState};
use std::collections::{BTreeSet, VecDeque};
use std::hash::BuildHasher;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use super::packet::{Body, Datagram, Flags, Packet, Segment};
use super::table::{Ends, Quick, Table};
use super::tcp::{Connection, Limits, Read};
use super::{Device, write};

pub use super::table::Id;

/// How long a connection has to be quiet before a new one may take its place.
const QUIET: Duration = Duration::from_secs(10);
/// How long a program may take nothing of a connection that nobody here reads or writes any more, or not close it.
const LINGER: Duration = Duration::from_secs(60);
/// How many short answers wait for a device that has no room.
const ANSWERS: usize = 64;
/// How many segments of one connection go out before the next one has its turn.
const TURN: usize = 16;
/// For how long a program counts as one that sends, at least, and at most twice as long.
const BUSY: Duration = Duration::from_millis(100);
/// What a connection may hold in each direction whatever the others do, so that none waits for another one.
const LEAST: usize = 1 << 14;

/// What a stack may use.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// How many bytes a packet may have.
    pub packet: u16,
    /// How many connections there may be. Those that ended and wait for [`Stack::close`] come on top, as many as
    /// `waiting` at most.
    pub connections: usize,
    /// How many of them may wait to be accepted.
    pub waiting: usize,
    /// How many bytes one connection keeps in each direction.
    pub each: usize,
    /// How many bytes all of them keep together, besides a little for each.
    pub all: usize,
    /// How many bytes the programs that send are told that they may send, all together. The device has to have room for as
    /// many, as what is more gets lost in there. Who is quiet is not counted, as programs start slowly again after that.
    pub announced: usize,
    /// Whether sums are looked at. The packets of a system on the same machine are as it made them.
    pub is_checked: bool,
}

impl Options {
    /// Tells a connection how much it may keep and announce while all of them together keep so much.
    fn allow(&self, connection: &mut Connection, held: usize, share: usize) {
        // What nobody uses is there for everyone. It goes to one direction or the other, and not to both.
        let free = self.all.saturating_sub(held);
        let most = |kept: usize| kept.saturating_add(free).max(LEAST).min(self.each);
        let as_told = |count| u32::try_from(count).unwrap_or(u32::MAX);
        connection.announce(as_told(share));
        let (unread, unconfirmed) = (connection.unread(), connection.unconfirmed());
        connection.limit(as_told(most(unread)), most(unconfirmed));
    }
}

/// What happened.
#[derive(Debug, PartialEq, Eq)]
pub enum Event<'a> {
    /// A program wants to connect. It hears nothing until [`Stack::accept`] or [`Stack::refuse`].
    Connect {
        /// The connection.
        id: Id,
        /// Who wants that.
        from: SocketAddr,
        /// Where to.
        to: SocketAddr,
    },
    /// There may be something to read from a connection or room to write, or it is over.
    Changed(Id),
    /// A datagram.
    Datagram {
        /// Who sent it.
        from: SocketAddr,
        /// Who it is for.
        to: SocketAddr,
        /// What it says.
        payload: &'a [u8],
    },
}

/// How a connection is turned down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// As if nobody listened. The program knows at once.
    Closed,
    /// Without a word. The program tries again for a while.
    Silent,
}

#[derive(Debug)]
enum State {
    /// The program asked with this segment, and waits.
    Waiting(Segment<'static>),
    Open(Box<Connection>),
}

/// Whether a target is somewhere else. What is for this device, for its neighbours or for everyone near has no business in
/// a tunnel. It would reach whoever is at the other end, or what listens only for the device that this core runs on.
fn is_for_a_tunnel(ip: IpAddr) -> bool {
    let is_near = match ip {
        IpAddr::V4(ip) => ip.is_link_local() || ip.is_broadcast(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    };
    !(is_near || ip.is_loopback() || ip.is_multicast() || ip.is_unspecified())
}

/// What a packet was about.
enum Found {
    Event(Event<'static>),
    /// A datagram, with the place of what it says.
    Datagram(SocketAddr, SocketAddr, std::ops::Range<usize>),
}

#[derive(Debug)]
struct Flow {
    from: SocketAddr,
    to: SocketAddr,
    state: State,
    /// When something last came in or went out.
    used: Instant,
    /// How many bytes the program has sent, or about that.
    came: usize,
    /// The turn in which it was counted among those that send.
    counted: u64,
    /// When it is in the list of those that have something to do.
    due: Option<Instant>,
    /// Whether it has something to send, and is in the list for that.
    is_ready: bool,
    /// Until when the program may take more of it or close it, if nobody here cares for it any more, and how many bytes it
    /// had not taken when that was set.
    abandoned: Option<(Instant, usize)>,
}

/// Counts who sends, in turns. Nobody has to be told when one stops: it is missing in the next turn.
#[derive(Debug)]
struct Senders {
    turn: u64,
    since: Instant,
    /// How many there are in this turn until now, and how many there were in the one before.
    now: usize,
    before: usize,
    /// How much may be announced, in all and by each of them.
    all: usize,
    each: usize,
}

impl Senders {
    fn new(all: usize, since: Instant) -> Self {
        Self {
            turn: 1,
            since,
            now: 0,
            before: 0,
            all,
            each: all.max(LEAST),
        }
    }

    /// How much one may be told of that has sent so much. Who has not sent much is not told of much, so that many who
    /// never do hold no share of it.
    fn share(&self, came: usize) -> usize {
        self.each.min(LEAST.saturating_add(came))
    }

    /// Counts one, unless it was counted in this turn.
    fn count(&mut self, counted: &mut u64, now: Instant) {
        let past = now.saturating_duration_since(self.since);
        if past >= BUSY {
            self.before = if past < 2 * BUSY { self.now } else { 0 };
            (self.turn, self.since, self.now) = (self.turn + 1, now, 0);
        }
        if *counted != self.turn {
            *counted = self.turn;
            self.now += 1;
            self.each = (self.all / self.now.max(self.before)).max(LEAST);
        }
    }
}

/// All connections of a device.
#[derive(Debug)]
pub struct Stack {
    options: Options,
    flows: Table<Flow>,
    ids: HashMap<Ends, Id, Quick>,
    waiting: usize,
    /// How many bytes all of them keep.
    held: usize,
    /// How many programs send. They share what may be announced.
    senders: Senders,
    due: BTreeSet<(Instant, Id)>,
    ready: VecDeque<Id>,
    answers: VecDeque<Vec<u8>>,
    /// Connections that changed while nobody asked.
    news: VecDeque<Id>,
    /// A packet that there was no room for.
    stuck: Vec<u8>,
    /// Makes numbers that nobody can guess, together with the time.
    secret: RandomState,
    start: Instant,
}

impl Stack {
    /// Makes a stack without any connections.
    #[must_use]
    pub fn new(options: Options) -> Self {
        let start = Instant::now();
        Self {
            options,
            flows: Table::new(),
            ids: HashMap::with_hasher(Quick::new()),
            waiting: 0,
            held: 0,
            senders: Senders::new(options.announced, start),
            due: BTreeSet::new(),
            ready: VecDeque::new(),
            answers: VecDeque::new(),
            news: VecDeque::new(),
            stuck: Vec::new(),
            secret: RandomState::new(),
            start,
        }
    }

    /// How many connections there are, and how many bytes they keep together.
    #[must_use]
    pub fn size(&self) -> (usize, usize) {
        (self.flows.len(), self.held)
    }

    /// Takes packets until something happens that someone has to know, or there are no more.
    ///
    /// # Errors
    /// Returns why the device gives no more.
    pub fn receive<'a>(
        &mut self,
        device: &'a mut impl Device,
        now: Instant,
    ) -> io::Result<Option<Event<'a>>> {
        loop {
            if let Some(id) = self.news.pop_front() {
                return Ok(Some(Event::Changed(id)));
            }
            if !device.receive()? {
                return Ok(None);
            }
            match self.take(device.packet(), now) {
                None => {}
                Some(Found::Event(event)) => return Ok(Some(event)),
                Some(Found::Datagram(from, to, place)) => {
                    let payload = &device.packet()[place];
                    return Ok(Some(Event::Datagram { from, to, payload }));
                }
            }
        }
    }

    /// Looks at a packet, and does what can be done at once.
    fn take(&mut self, input: &[u8], now: Instant) -> Option<Found> {
        let packet = Packet::read(input, self.options.is_checked).ok()?;
        let (from, to) = (packet.from(), packet.to());
        if !is_for_a_tunnel(to.ip()) || from.ip().is_multicast() {
            return None;
        }
        match packet.body {
            Body::Echo(asked) => {
                self.answer(|| write::echo_reply(packet.source, packet.target, &asked));
                None
            }
            Body::Udp(datagram) => {
                let start = datagram.payload.as_ptr().addr() - input.as_ptr().addr();
                let place = start..start + datagram.payload.len();
                Some(Found::Datagram(from, to, place))
            }
            Body::Tcp(segment) => self.take_segment(from, to, &segment, now).map(Found::Event),
        }
    }

    fn take_segment(
        &mut self,
        from: SocketAddr,
        to: SocketAddr,
        segment: &Segment<'_>,
        now: Instant,
    ) -> Option<Event<'static>> {
        let opens = segment.flags.syn && !segment.flags.ack && !segment.flags.rst;
        let Some(&id) = self.ids.get(&Ends::new(from, to)) else {
            if opens {
                return self.ask(from, to, segment, now);
            }
            // Nobody knows this connection.
            self.turn_down(from, to, segment);
            return None;
        };
        let flow = self.flows.get_mut(id)?;
        let State::Open(_) = flow.state else {
            return self.take_while_waiting(id, from, to, segment, now);
        };
        flow.used = now;
        if !segment.payload.is_empty() {
            self.senders.count(&mut flow.counted, now);
            flow.came = flow.came.saturating_add(segment.payload.len());
        }
        let has_room = self.held < self.options.all || segment.payload.is_empty();
        self.change(id, |connection, is_abandoned| {
            let is_let_in = if has_room || connection.came() < LEAST {
                true
            } else if connection.unread() < LEAST && connection.waits_for(segment) {
                // What is missing has to get in, or what came behind it would stay for good and keep everyone out.
                connection.forget_early();
                true
            } else {
                false
            };
            if is_let_in {
                connection.receive(segment, now);
            } else {
                // It is as if the bytes had been lost on the way. They come again.
                let mut flags = segment.flags;
                flags.fin = false;
                let bare = Segment {
                    payload: &[],
                    flags,
                    ..*segment
                };
                connection.receive(&bare, now);
            }
            if is_abandoned && connection.unread() > 0 {
                connection.reset();
            }
        });
        Some(Event::Changed(id))
    }

    /// A program wants a connection.
    fn ask(
        &mut self,
        from: SocketAddr,
        to: SocketAddr,
        segment: &Segment<'_>,
        now: Instant,
    ) -> Option<Event<'static>> {
        // Those that ended stay until whoever has them closes them. There is an end to that, too.
        let most = (self.options.connections).saturating_add(self.options.waiting);
        if self.waiting >= self.options.waiting || self.flows.len() >= most {
            // It asks again in a second.
            return None;
        }
        if self.ids.len() >= self.options.connections && !self.end_quietest(now) {
            self.turn_down(from, to, segment);
            return None;
        }
        let request = Segment {
            sequence: segment.sequence,
            flags: segment.flags,
            window: segment.window,
            options: segment.options,
            ..Segment::default()
        };
        self.waiting += 1;
        let flow = Flow {
            from,
            to,
            state: State::Waiting(request),
            used: now,
            came: 0,
            counted: 0,
            due: None,
            is_ready: false,
            abandoned: None,
        };
        let id = self.flows.insert(flow);
        self.ids.insert(Ends::new(from, to), id);
        Some(Event::Connect { id, from, to })
    }

    /// Something comes from a program that has not been told yet whether it gets its connection.
    fn take_while_waiting(
        &mut self,
        id: Id,
        from: SocketAddr,
        to: SocketAddr,
        segment: &Segment<'_>,
        now: Instant,
    ) -> Option<Event<'static>> {
        let flow = self.flows.get(id)?;
        let State::Waiting(request) = &flow.state else {
            return None;
        };
        if segment.flags.syn && segment.sequence == request.sequence {
            return None;
        }
        // It gave up, or asks for another one from the same port.
        self.remove(id);
        self.news.push_back(id);
        if segment.flags.syn && !segment.flags.ack {
            return self.ask(from, to, segment, now);
        }
        None
    }

    /// Ends the connection that has been quiet for the longest time, if that is long enough.
    fn end_quietest(&mut self, now: Instant) -> bool {
        // One that was ended a moment ago has given its ends away. To end it once more would make no room.
        let open = self.flows.iter().filter(|(id, flow)| {
            matches!(flow.state, State::Open(_))
                && self.ids.get(&Ends::new(flow.from, flow.to)) == Some(id)
        });
        let quietest = open.min_by_key(|(_, flow)| flow.used);
        let Some((id, _)) = quietest.filter(|(_, flow)| flow.used + QUIET <= now) else {
            return false;
        };
        self.change(id, |connection, _| connection.reset());
        self.forget_ends(id);
        self.news.push_back(id);
        true
    }

    /// Answers a segment of a connection that is not there.
    fn turn_down(&mut self, from: SocketAddr, to: SocketAddr, segment: &Segment<'_>) {
        if segment.flags.rst {
            return;
        }
        let answer = Segment {
            source: to.port(),
            target: from.port(),
            sequence: if segment.flags.ack {
                segment.acknowledged
            } else {
                0
            },
            acknowledged: segment.sequence.wrapping_add(segment.length()),
            flags: Flags {
                rst: true,
                ack: !segment.flags.ack,
                ..Flags::default()
            },
            ..Segment::default()
        };
        self.answer(|| Some(write::tcp(to.ip(), from.ip(), &answer)?.with(&[])));
    }

    /// Keeps a short packet until the device has room. If there are many already, this one is lost.
    fn answer(&mut self, write: impl FnOnce() -> Option<Vec<u8>>) {
        if self.answers.len() < ANSWERS
            && let Some(answer) = write()
            && answer.len() <= self.options.packet.into()
        {
            self.answers.push_back(answer);
        }
    }

    /// Changes an open connection, and sees to it that it has its turn afterwards.
    fn change<T>(&mut self, id: Id, change: impl FnOnce(&mut Connection, bool) -> T) -> Option<T> {
        let flow = self.flows.get_mut(id)?;
        let State::Open(connection) = &mut flow.state else {
            return None;
        };
        let before = connection.held();
        (self.options).allow(connection, self.held, self.senders.share(flow.came));
        let changed = change(connection, flow.abandoned.is_some());
        self.held = self.held + connection.held() - before;
        if !flow.is_ready {
            flow.is_ready = true;
            self.ready.push_back(id);
        }
        Some(changed)
    }

    /// Lets a program have its connection. Tells whether it is still there.
    pub fn accept(&mut self, id: Id, now: Instant) -> bool {
        let Some(flow) = self.flows.get_mut(id) else {
            return false;
        };
        let State::Waiting(request) = &flow.state else {
            return true;
        };
        let limits = Limits {
            packet: self.options.packet,
            received: u32::try_from(self.options.each).unwrap_or(u32::MAX),
            at_first: LEAST as u32,
            sending: self.options.each,
        };
        // It goes on with the time, so that a later one from the same port does not fall into this one.
        let ticks = now.saturating_duration_since(self.start).as_micros() / 4;
        let place = self.secret.hash_one((flow.from, flow.to));
        let sequence = (place as u32).wrapping_add(ticks as u32);
        let connection = Connection::accept(request, limits, sequence, flow.from.is_ipv4());
        flow.state = State::Open(Box::new(connection));
        flow.used = now;
        self.waiting -= 1;
        self.change(id, |_, _| ()).is_some()
    }

    /// Turns a program down that waits for its connection, or ends one that is open.
    pub fn refuse(&mut self, id: Id, how: Refusal) {
        let Some(flow) = self.flows.get(id) else {
            return;
        };
        let State::Waiting(request) = flow.state else {
            self.reset(id);
            return;
        };
        let (from, to) = (flow.from, flow.to);
        self.remove(id);
        if how == Refusal::Closed {
            self.turn_down(from, to, &request);
        }
    }

    /// Gives bytes that a program sent.
    pub fn read(&mut self, id: Id, into: &mut [u8]) -> Read {
        let is_waiting =
            (self.flows.get(id)).is_some_and(|flow| matches!(flow.state, State::Waiting(_)));
        if is_waiting {
            return Read::Waits;
        }
        (self.change(id, |connection, _| connection.read(into))).unwrap_or(Read::Broken)
    }

    /// Takes bytes for a program. Gives how many there was room for, or nothing if it gets no more.
    pub fn write(&mut self, id: Id, bytes: &[u8], now: Instant) -> Option<usize> {
        let count = self.change(id, |connection, _| connection.write(bytes))??;
        if let Some(flow) = self.flows.get_mut(id).filter(|_| count > 0) {
            flow.used = now;
        }
        Some(count)
    }

    /// Tells a program that it gets no more. It may go on sending.
    pub fn finish(&mut self, id: Id) {
        self.change(id, |connection, _| connection.finish());
    }

    /// Breaks a connection off. It still has to be closed.
    pub fn reset(&mut self, id: Id) {
        self.change(id, |connection, _| connection.reset());
    }

    /// Nobody here cares for a connection any more. What was written still goes out. If the program sent something that
    /// nobody has read, or goes on sending, it learns that this was in vain.
    pub fn close(&mut self, id: Id, now: Instant) {
        let Some(flow) = self.flows.get_mut(id) else {
            return;
        };
        match &flow.state {
            State::Waiting(_) => self.refuse(id, Refusal::Closed),
            State::Open(connection) if connection.is_over() => self.remove(id),
            State::Open(connection) => {
                flow.abandoned = Some((now + LINGER, connection.unconfirmed()));
                self.change(id, |connection, _| {
                    if connection.unread() > 0 {
                        connection.reset();
                    } else {
                        connection.finish();
                    }
                });
            }
        }
    }

    /// Sends a datagram to a program. Tells whether there was room for it: one that is too long for a packet, or that the
    /// device does not take now, is lost.
    ///
    /// # Errors
    /// Returns why the device takes no more.
    pub fn send(
        &self,
        device: &mut impl Device,
        from: SocketAddr,
        to: SocketAddr,
        payload: &[u8],
    ) -> io::Result<bool> {
        match write::udp(from, to, payload) {
            Some(head) if head.bytes().len() + payload.len() <= self.options.packet.into() => {
                device.send(head.bytes(), payload)
            }
            _ => Ok(false),
        }
    }

    /// Tells a program that nobody takes the datagram it sent, so that it does not wait for an answer.
    pub fn refuse_datagram(&mut self, from: SocketAddr, to: SocketAddr, payload: &[u8]) {
        let asked = Datagram {
            source: from.port(),
            target: to.port(),
            payload,
        };
        self.answer(|| write::unreachable(from, to, &asked));
    }

    /// Until when there is nothing to do if no packet comes and nobody reads or writes. That is over already if
    /// [`Self::receive`] has something to tell.
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        if !self.news.is_empty() {
            return Some(self.start);
        }
        self.due.first().map(|(at, _)| *at)
    }

    /// Sends what can be sent. Tells whether that was all: if not, the device has no room now, and this has to be called
    /// again once it has.
    ///
    /// # Errors
    /// Returns why the device takes no more.
    pub fn flush(&mut self, device: &mut impl Device, now: Instant) -> io::Result<bool> {
        while let Some(&(at, id)) = self.due.first().filter(|(at, _)| *at <= now) {
            self.due.remove(&(at, id));
            if let Some(flow) = self.flows.get_mut(id) {
                flow.due = None;
                let late = flow.abandoned.filter(|(until, _)| *until <= now);
                let left = self.change(id, |connection, _| {
                    let left = connection.unconfirmed();
                    // Whoever still takes what was written may be as slow as it likes.
                    if late.is_some_and(|(_, before)| left >= before) {
                        connection.reset();
                    }
                    left
                });
                if let (Some(_), Some(left), Some(flow)) = (late, left, self.flows.get_mut(id)) {
                    flow.abandoned = Some((now + LINGER, left));
                }
            }
        }
        if !self.stuck.is_empty() {
            if !device.send(&self.stuck, &[])? {
                return Ok(false);
            }
            self.stuck = Vec::new();
        }
        while let Some(answer) = self.answers.front() {
            if !device.send(answer, &[])? {
                return Ok(false);
            }
            self.answers.pop_front();
        }
        while let Some(id) = self.ready.pop_front() {
            let Some((is_done, has_room)) = self.send_some(device, id, now)? else {
                continue;
            };
            if is_done {
                self.settle(id);
            } else {
                self.ready.push_back(id);
            }
            if !has_room {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Sends a few segments of one connection. Tells whether that was all of them, and whether the device has room for
    /// more.
    fn send_some(
        &mut self,
        device: &mut impl Device,
        id: Id,
        now: Instant,
    ) -> io::Result<Option<(bool, bool)>> {
        let Some(flow) = self.flows.get_mut(id) else {
            return Ok(None);
        };
        let State::Open(connection) = &mut flow.state else {
            return Ok(None);
        };
        let before = connection.held();
        // By now all are counted that sent at the same time.
        (self.options).allow(connection, self.held, self.senders.share(flow.came));
        let (mut is_done, mut has_room) = (false, true);
        for _ in 0..TURN {
            let Some(segment) = connection.poll(now) else {
                is_done = true;
                break;
            };
            let segment = Segment {
                source: flow.to.port(),
                target: flow.from.port(),
                ..segment
            };
            // Both ends are of one kind, and no segment is longer than a packet.
            let Some(head) = write::tcp(flow.to.ip(), flow.from.ip(), &segment) else {
                continue;
            };
            if !device.send(head.bytes(), segment.payload)? {
                self.stuck = head.with(segment.payload);
                has_room = false;
                break;
            }
        }
        // It may have been given up.
        self.held = self.held + connection.held() - before;
        Ok(Some((is_done, has_room)))
    }

    /// A connection has nothing to send for now.
    fn settle(&mut self, id: Id) {
        let Some(flow) = self.flows.get_mut(id) else {
            return;
        };
        flow.is_ready = false;
        let State::Open(connection) = &flow.state else {
            return;
        };
        let (is_over, is_abandoned) = (connection.is_over(), flow.abandoned.is_some());
        let due = [
            connection.deadline(),
            flow.abandoned.map(|(until, _)| until),
        ];
        let due = due.into_iter().flatten().min().filter(|_| !is_over);
        if flow.due != due {
            if let Some(at) = flow.due {
                self.due.remove(&(at, id));
            }
            self.due.extend(due.map(|at| (at, id)));
            flow.due = due;
        }
        if is_over && is_abandoned {
            self.remove(id);
        } else if is_over && self.forget_ends(id) {
            self.news.push_back(id);
        }
    }

    /// Lets another connection have the same ends. Tells whether that is new.
    fn forget_ends(&mut self, id: Id) -> bool {
        let Some(flow) = self.flows.get(id) else {
            return false;
        };
        match self.ids.entry(Ends::new(flow.from, flow.to)) {
            Entry::Occupied(entry) if *entry.get() == id => {
                entry.remove();
                true
            }
            _ => false,
        }
    }

    fn remove(&mut self, id: Id) {
        self.forget_ends(id);
        let Some(flow) = self.flows.remove(id) else {
            return;
        };
        match flow.state {
            State::Waiting(_) => self.waiting -= 1,
            State::Open(connection) => self.held -= connection.held(),
        }
        if let Some(at) = flow.due {
            self.due.remove(&(at, id));
        }
    }
}
