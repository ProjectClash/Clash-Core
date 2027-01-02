//! The two ends of a connection through a tunnel device, for the program beside this and for an app on a phone.

pub mod ciphers;

use std::ffi::{c_char, c_int, c_ulong, c_void};
use std::io::{Error, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::fd::AsRawFd;
use std::ptr::null_mut;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI32, AtomicU8, AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::{JoinHandle, sleep, spawn};
use std::time::{Duration, Instant};

pub const PROGRAM: [u8; 4] = [192, 0, 2, 1];
pub const OTHER: [u8; 4] = [192, 0, 2, 2];
const PORT: u16 = 5201;
/// In front of each packet: the kind of address.
const KIND: usize = 4;
/// How many packets may be on their way at most. They lie in memory of the kernel, and if that runs out the machine stands
/// still.
pub const GATE: usize = 256;
const HEADS: usize = KIND + 20 + 20;
/// How much the program may send before it hears from us, as its window is written. `Plan::scale` are the bits left out.
const WINDOW: u16 = u16::MAX;

#[repr(C)]
struct Part {
    at: *mut u8,
    length: usize,
}

#[repr(C)]
struct Message {
    name: *mut c_void,
    name_length: u32,
    parts: *mut Part,
    count: c_int,
    control: *mut c_void,
    control_length: u32,
    flags: c_int,
    length: usize,
}

#[repr(C)]
struct Waiting {
    device: c_int,
    wanted: i16,
    came: i16,
}

unsafe extern "C" {
    fn getpeername(device: c_int, to: *mut c_void, length: *mut u32) -> c_int;
    pub fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    pub fn ioctl(device: c_int, request: c_ulong, ...) -> c_int;
    fn close(device: c_int) -> c_int;
    pub fn fcntl(device: c_int, command: c_int, ...) -> c_int;
    pub fn connect(device: c_int, address: *const c_void, length: u32) -> c_int;
    pub fn getsockopt(device: c_int, level: c_int, name: c_int, to: *mut c_void, length: *mut u32) -> c_int;
    pub fn setsockopt(device: c_int, level: c_int, name: c_int, from: *const c_void, length: u32) -> c_int;
    fn pthread_set_qos_class_self_np(class: u32, less: c_int) -> c_int;
    fn proc_pid_rusage(process: c_int, kind: c_int, to: *mut u64) -> c_int;
    fn poll(waiting: *mut Waiting, count: u32, milliseconds: c_int) -> c_int;
    fn read(device: c_int, to: *mut c_void, length: usize) -> isize;
    fn write(device: c_int, from: *const c_void, length: usize) -> isize;
    fn recvmsg_x(device: c_int, to: *mut Message, count: u32, flags: c_int) -> isize;
    fn sendmsg_x(device: c_int, from: *const Message, count: u32, flags: c_int) -> isize;
    pub fn clock_gettime_nsec_np(clock: u32) -> u64;
}

pub const WHOLE_PROGRAM: u32 = 12;
const THIS_THREAD: u32 = 16;

/// Packets that come or go together.
struct Packets {
    device: c_int,
    size: usize,
    bytes: Vec<u8>,
    messages: Vec<Message>,
    lengths: Vec<usize>,
    _parts: Vec<Part>,
}

// SAFETY: what its pointers point to is its own, and goes with it.
unsafe impl Send for Packets {}

impl Packets {
    fn new(device: c_int, size: usize, count: usize) -> Self {
        let mut bytes = vec![0; size * count];
        let start = bytes.as_mut_ptr();
        let mut parts: Vec<_> = (0..count)
            .map(|at| Part {
                at: start.wrapping_add(at * size),
                length: size,
            })
            .collect();
        let first = parts.as_mut_ptr();
        let messages = (0..count).map(|at| Message {
            name: null_mut(),
            name_length: 0,
            parts: first.wrapping_add(at),
            count: 1,
            control: null_mut(),
            control_length: 0,
            flags: 0,
            length: 0,
        });
        Self {
            device,
            size,
            messages: messages.collect(),
            lengths: vec![0; count],
            bytes,
            _parts: parts,
        }
    }

    fn at(&mut self, at: usize) -> &mut [u8] {
        &mut self.bytes[at * self.size..][..self.size]
    }

    /// Takes what is there. Gives how many packets that is.
    fn take(&mut self) -> usize {
        let count = self.messages.len();
        if count == 1 {
            // SAFETY: the bytes are ours, and as many as is said.
            let size = unsafe { read(self.device, self.bytes.as_mut_ptr().cast(), self.size) };
            self.lengths[0] = size.max(0) as usize;
            return usize::from(size > 0);
        }
        for message in &mut self.messages {
            (message.flags, message.length) = (0, 0);
        }
        // SAFETY: each message points to a part of its own, and that to bytes of its own.
        let came = unsafe { recvmsg_x(self.device, self.messages.as_mut_ptr(), count as u32, 0) };
        let came = came.max(0) as usize;
        for (length, message) in self.lengths.iter_mut().zip(&self.messages[..came]) {
            *length = message.length;
        }
        came
    }

    /// Sends so many, from this one on. Gives how many went.
    fn send(&mut self, from: usize, count: usize) -> usize {
        let sent = if count == 1 {
            // SAFETY: the bytes are ours, and as many as is said.
            let sent = unsafe { write(self.device, self.bytes[from * self.size..].as_ptr().cast(), self.size) };
            if sent < 0 { -1 } else { 1 }
        } else {
            // SAFETY: as above.
            unsafe { sendmsg_x(self.device, self.messages[from..].as_ptr(), count as u32, 0) }
        };
        if sent < 0 {
            FAILED.fetch_add(1, Relaxed);
            let why = Error::last_os_error();
            WHY.store(why.raw_os_error().unwrap_or(-1), Relaxed);
            return 0;
        }
        sent as usize
    }
}

/// Adds bytes as the sum of a packet does. The bytes of it are the wrong way round on both sides, so it fits.
fn sum(bytes: &[u8]) -> u64 {
    let (pairs, _) = bytes.as_chunks::<2>();
    let all = pairs.chunks(1 << 16);
    all.map(|pairs| {
        let pairs = pairs.iter().map(|&pair| u32::from(u16::from_ne_bytes(pair)));
        u64::from(pairs.sum::<u32>())
    })
    .sum()
}

fn fold(mut sum: u64) -> [u8; 2] {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (!(sum as u16)).to_ne_bytes()
}

/// Writes the heads in front of bytes with this sum. `more` are options, as long as the bytes are then.
fn head(packet: &mut [u8], to: u16, place: u32, heard: u32, flags: u8, more: u8, bytes: u64) {
    let length = packet.len() - KIND;
    packet[..KIND].copy_from_slice(&2_u32.to_be_bytes());
    let (ip, tcp) = packet[KIND..].split_at_mut(20);
    ip.copy_from_slice(&[0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 6, 0, 0, 192, 0, 2, 2, 192, 0, 2, 1]);
    ip[2..4].copy_from_slice(&(length as u16).to_be_bytes());
    let all = fold(sum(ip));
    ip[10..12].copy_from_slice(&all);
    tcp[..2].copy_from_slice(&PORT.to_be_bytes());
    tcp[2..4].copy_from_slice(&to.to_be_bytes());
    tcp[4..8].copy_from_slice(&place.to_be_bytes());
    tcp[8..12].copy_from_slice(&heard.to_be_bytes());
    tcp[12..14].copy_from_slice(&[(20 + more) << 2, flags]);
    tcp[14..16].copy_from_slice(&WINDOW.to_be_bytes());
    tcp[16..20].fill(0);
    let around = sum(&[PROGRAM, OTHER].concat()) + u64::from(u16::to_be(6)) + u64::from((tcp.len() as u16).to_be());
    let all = fold(around + sum(&tcp[..20 + usize::from(more)]) + bytes);
    tcp[16..18].copy_from_slice(&all);
}

/// What a segment of the program says.
struct Said {
    from: u16,
    place: u32,
    heard: u32,
    flags: u8,
    window: u16,
    options: Vec<u8>,
    bytes: u32,
}

fn hear(packet: &[u8]) -> Option<Said> {
    let ip = packet.get(KIND..)?;
    if ip.len() < 40 || ip[0] != 0x45 || ip[9] != 6 || ip[16..20] != OTHER {
        return None;
    }
    let tcp = ip.get(20..usize::from(u16::from_be_bytes([ip[2], ip[3]])))?;
    let long = |at: usize| u32::from_be_bytes([tcp[at], tcp[at + 1], tcp[at + 2], tcp[at + 3]]);
    let size = usize::from(tcp[12] >> 4) * 4;
    let is_first = tcp[13] & 2 != 0;
    Some(Said {
        from: u16::from_be_bytes([tcp[0], tcp[1]]),
        place: long(4),
        heard: long(8),
        flags: tcp[13],
        window: u16::from_be_bytes([tcp[14], tcp[15]]),
        options: if is_first { tcp[20..size].to_vec() } else { Vec::new() },
        bytes: (tcp.len() - size) as u32,
    })
}

/// 1 while it is measured, and 2 behind that.
pub static STAGE: AtomicU8 = AtomicU8::new(0);
pub static CARRIED: AtomicU64 = AtomicU64::new(0);
pub static BUSY: AtomicU64 = AtomicU64::new(0);
pub static FAILED: AtomicU64 = AtomicU64::new(0);
pub static AGAIN: AtomicU64 = AtomicU64::new(0);
pub static CAME: AtomicU64 = AtomicU64::new(0);
pub static CALLS: AtomicU64 = AtomicU64::new(0);
/// How many bytes came in packets, and how many go into one.
pub static BYTES: AtomicU64 = AtomicU64::new(0);
pub static PAYLOAD: AtomicU64 = AtomicU64::new(0);

/// Why something did not go out the last time.
pub static WHY: AtomicI32 = AtomicI32::new(0);

/// Notes how long this thread worked while it is measured.
fn note(stage: &mut u8, since: &mut u64) {
    let now = STAGE.load(Relaxed);
    if now != *stage {
        // SAFETY: it takes a number and gives one.
        let worked = unsafe { clock_gettime_nsec_np(THIS_THREAD) };
        if now == 1 {
            *since = worked;
        } else {
            BUSY.store(worked - *since, Relaxed);
        }
        *stage = now;
    }
}

fn wait(device: c_int, milliseconds: c_int) -> bool {
    let mut waiting = Waiting {
        device,
        wanted: 1,
        came: 0,
    };
    // SAFETY: there is one, as is said.
    unsafe { poll(&raw mut waiting, 1, milliseconds) > 0 }
}

/// What is done with the bytes of each packet.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Work {
    Nothing,
    Sums,
    /// Sums and AES-128-GCM of `ring`.
    Ring,
    /// Sums and AES-128-GCM of `aws-lc-rs`.
    AwsLc,
}

/// How the other end goes about it.
#[derive(Clone, Copy)]
pub struct Plan {
    pub mtu: usize,
    /// How many packets go in one call.
    pub batch: usize,
    /// How many packets are confirmed at once.
    pub acks: usize,
    pub is_down: bool,
    /// Whether the system is told that somebody waits for this thread.
    pub is_urgent: bool,
    pub work: Work,
    /// How many bits the window is moved by: with 4 it is 1 MiB. What is more than the device has room for gets lost.
    pub scale: u8,
    /// How many other threads do that work. Without one it is done between the calls.
    pub helpers: usize,
}

type Seal = Box<dyn FnMut(&mut [u8])>;

/// Both libraries have the same way to be asked.
macro_rules! sealing {
    ($library:ident) => {{
        use $library::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
        let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &[7; 16]).expect("a key"));
        let mut count = 0_u64;
        Box::new(move |bytes: &mut [u8]| {
            count += 1;
            let mut nonce = [0; 12];
            nonce[..8].copy_from_slice(&count.to_le_bytes());
            let tag = key.seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), bytes);
            std::hint::black_box(tag.expect("a tag").as_ref());
        })
    }};
}

fn sealing(work: Work) -> Option<Seal> {
    match work {
        Work::Nothing | Work::Sums => None,
        Work::Ring => Some(sealing!(ring)),
        Work::AwsLc => Some(sealing!(aws_lc_rs)),
    }
}

/// Packets, and what is known of their bytes.
struct Load {
    packets: Packets,
    sums: Vec<u64>,
    /// How many there are, and how many of them went out.
    count: usize,
    gone: usize,
}

impl Load {
    fn new(packets: Packets) -> Self {
        let sums = vec![0; packets.messages.len()];
        Self {
            packets,
            sums,
            count: 0,
            gone: 0,
        }
    }

    /// Does the work with the bytes of each. What goes out is encrypted first, and what came is looked at first.
    fn work(&mut self, seal: &mut Option<Seal>, is_walked: bool, is_down: bool) {
        for at in 0..self.count {
            let length = if is_down {
                self.packets.size
            } else {
                self.packets.lengths[at]
            };
            let bytes = &mut self.packets.at(at)[HEADS.min(length)..length];
            if !is_down && is_walked {
                self.sums[at] = std::hint::black_box(sum(bytes));
            }
            if let Some(seal) = seal {
                seal(bytes);
            }
            if is_down && is_walked {
                self.sums[at] = sum(bytes);
            }
        }
    }
}

/// Threads that do the work with the bytes. Loads go round: to one of them, and from there back.
struct Helpers {
    to: Vec<Sender<Load>>,
    from: Receiver<Load>,
    turn: usize,
}

impl Helpers {
    fn new(plan: Plan, loads: impl Iterator<Item = Load>) -> Self {
        let (back, from) = channel();
        let to: Vec<_> = (0..plan.helpers)
            .map(|_| {
                let (to, work) = channel::<Load>();
                let back = back.clone();
                spawn(move || {
                    be_urgent(plan.is_urgent);
                    let mut seal = sealing(plan.work);
                    for mut load in work {
                        load.work(&mut seal, true, plan.is_down);
                        if back.send(load).is_err() {
                            return;
                        }
                    }
                });
                to
            })
            .collect();
        for load in loads {
            if plan.is_down {
                to[0].send(load).expect("a helper");
            } else {
                back.send(load).expect("room");
            }
        }
        Self { to, from, turn: 0 }
    }

    /// Gives one away and gets another that is done.
    fn change(&mut self, load: Load) -> Load {
        self.turn = (self.turn + 1) % self.to.len();
        self.to[self.turn].send(load).expect("a helper");
        self.from.recv().expect("a helper")
    }
}

fn be_urgent(is_urgent: bool) {
    if is_urgent {
        // SAFETY: it takes two numbers, and this thread has no other class.
        unsafe { pthread_set_qos_class_self_np(0x21, 0) };
    }
}

/// The other end of one connection.
struct End {
    program: u16,
    /// The place of the byte that is expected.
    next: u32,
    /// What was confirmed, and what went out.
    known: u32,
    at: u32,
    /// How much may be away, and by how many bits that is moved.
    window: u32,
    scale: u8,
    /// How often the same was confirmed, and how many packets came without an answer so far.
    repeats: u32,
    owed: usize,
    /// How many packets go out in this call.
    ahead: u32,
    /// What was confirmed when it was last looked whether it goes on.
    mark: u32,
}

impl End {
    /// Takes a new connection. Gives how many bytes go into a packet, too.
    fn new(said: &Said) -> (Self, usize) {
        let (mut scale, mut largest, mut rest) = (0, 536, &said.options[..]);
        while let [kind, more @ ..] = rest {
            let size = if *kind < 2 { 1 } else { usize::from(more[0]) };
            match *kind {
                2 => largest = usize::from(u16::from_be_bytes([rest[2], rest[3]])),
                3 => scale = rest[2],
                _ => {}
            }
            rest = &rest[size..];
        }
        let end = Self {
            program: said.from,
            next: said.place.wrapping_add(1),
            known: 1,
            at: 1,
            window: 0,
            scale,
            repeats: 0,
            owed: 0,
            ahead: 0,
            mark: 0,
        };
        (end, largest)
    }

    fn greet(&self, first: &mut Packets) {
        head(first.at(0), self.program, 0, self.next, 0x12, 8, 0);
        first.send(0, 1);
    }

    fn away(&self) -> usize {
        self.at.wrapping_sub(self.known) as usize
    }

    /// Notes what the program says. Gives whether that has to be answered now.
    fn note(&mut self, said: &Said, acks: usize) -> bool {
        let mut is_due = false;
        if said.bytes > 0 {
            self.owed += 1;
            // What is sent again may be cut in another way, and start before what is missing.
            if self.next.wrapping_sub(said.place) < said.bytes {
                self.next = said.place.wrapping_add(said.bytes);
            } else {
                // Something is missing, and who sent it has to hear of that for each packet, or waits for long.
                AGAIN.fetch_add(1, Relaxed);
                self.owed = acks;
            }
            is_due = self.owed == acks;
        }
        let (more, room) = (
            said.heard.wrapping_sub(self.known),
            u32::from(said.window) << self.scale,
        );
        if more > 0 && more < 1 << 31 {
            (self.known, self.repeats) = (said.heard, 0);
            if self.at.wrapping_sub(self.known) > 1 << 31 {
                self.at = self.known;
            }
        } else if more == 0 && said.bytes == 0 && room == self.window && self.at != self.known {
            self.repeats += 1;
            if self.repeats == 3 {
                self.again();
            }
        }
        self.window = room;
        is_due
    }

    /// Goes back to what is confirmed, if more went out.
    fn again(&mut self) {
        if self.at != self.known {
            AGAIN.fetch_add(1, Relaxed);
            self.at = self.known;
        }
    }
}

/// By how many bits the window of each connection is moved, so that all of them together are 2 MiB at most. The device has
/// room for 4, and what is more gets lost.
pub fn scale(connections: usize) -> u8 {
    (32 / connections.clamp(1, 32)).ilog2().min(4) as u8
}

/// The other end of all connections, as many as come.
pub fn answer(device: c_int, plan: Plan) {
    let Plan {
        mtu,
        batch,
        acks,
        is_down,
        work,
        helpers,
        ..
    } = plan;
    be_urgent(plan.is_urgent);
    let is_walked = work != Work::Nothing;
    let mut sealing = sealing(work);
    let mut came = Load::new(Packets::new(device, KIND + mtu, batch));
    let (end, largest) = loop {
        if STAGE.load(Relaxed) == 2 {
            return;
        }
        wait(device, 50);
        let count = came.packets.take();
        let said = (0..count).filter_map(|at| {
            let length = came.packets.lengths[at];
            hear(&came.packets.at(at)[..length])
        });
        if let Some(said) = said.into_iter().find(|said| said.flags & 2 != 0) {
            break End::new(&said);
        }
    };
    let mut first = Packets::new(device, HEADS + 8, 1);
    let most = ((mtu - 40) as u16).to_be_bytes();
    first.at(0)[HEADS..].copy_from_slice(&[2, 4, most[0], most[1], 3, 3, plan.scale, 0]);
    end.greet(&mut first);
    let mut ends = vec![end];

    // For each packet that comes there is one answer at most.
    let mut bare = Packets::new(device, HEADS, batch);
    let payload = largest.min(mtu - 40);
    PAYLOAD.store(payload as u64, Relaxed);
    // Loads that wait while others are worked on.
    let more = |size| (0..2 * helpers + 1).map(move |_| Load::new(Packets::new(device, size, batch)));
    let mut going = Load::new(Packets::new(device, HEADS + payload, batch));
    going.count = batch;
    going.gone = batch;
    let mut helpers = (helpers > 0).then(|| {
        if is_down {
            let full = |mut load: Load| {
                load.count = batch;
                load
            };
            Helpers::new(plan, more(HEADS + payload).map(full))
        } else {
            Helpers::new(plan, more(KIND + mtu))
        }
    });
    // Whose packets go out in a call, and who is the first of them.
    let (mut whose, mut turn) = (Vec::with_capacity(batch), 0);
    let (mut stage, mut since, mut looked) = (0, 0, Instant::now());
    while stage < 2 {
        note(&mut stage, &mut since);
        let count = came.packets.take();
        CALLS.fetch_add(1, Relaxed);
        CAME.fetch_add(count as u64, Relaxed);
        BYTES.fetch_add(came.packets.lengths[..count].iter().sum::<usize>() as u64, Relaxed);
        let (mut due, mut last) = (0, 0);
        for place in 0..count {
            let length = came.packets.lengths[place];
            let Some(said) = hear(&came.packets.at(place)[..length]) else {
                continue;
            };
            if ends[last].program != said.from {
                let known = ends.iter().position(|end| end.program == said.from);
                let is_first = said.flags & 2 != 0;
                last = match known {
                    Some(at) => at,
                    None if is_first => {
                        ends.push(End::new(&said).0);
                        ends.len() - 1
                    }
                    // The system still asks for the end of connections that programs before this one left.
                    None => continue,
                };
            }
            let end = &mut ends[last];
            if said.flags & 2 != 0 {
                end.greet(&mut first);
            } else if end.note(&said, acks) {
                end.owed = 0;
                head(bare.at(due), end.program, 1, end.next, 0x10, 0, 0);
                due += 1;
            }
        }
        for end in &mut ends {
            if end.owed > 0 {
                end.owed = 0;
                head(bare.at(due), end.program, 1, end.next, 0x10, 0, 0);
                due += 1;
            }
        }
        let mut told = 0;
        while told < due {
            match bare.send(told, due - told) {
                // The next ones say the same and more.
                0 => break,
                sent => told += sent,
            }
        }
        // What came is worked on behind the answer, which says nothing of it.
        if !is_down && is_walked && count > 0 {
            came.count = count;
            match &mut helpers {
                Some(helpers) => came = helpers.change(came),
                None => came.work(&mut sealing, true, false),
            }
        }
        // One may wait for what was lost while the others go on.
        if looked.elapsed() > Duration::from_millis(200) {
            looked = Instant::now();
            for end in &mut ends {
                if end.mark == end.known {
                    end.again();
                }
                end.mark = end.known;
            }
        }
        whose.clear();
        if is_down {
            let away: usize = ends.iter().map(|end| end.away().div_ceil(payload)).sum();
            let most = batch.min(GATE.saturating_sub(away));
            let (all, mut before) = (ends.len(), usize::MAX);
            // Each gets the same part of a call, and what some cannot use goes to the others.
            while whose.len() < most && whose.len() != before {
                before = whose.len();
                for at in (0..all).map(|at| (turn + at) % all) {
                    let end = &mut ends[at];
                    let taken = end.away() + end.ahead as usize * payload;
                    let room = (end.window as usize).saturating_sub(taken) / payload;
                    let count = room.min((batch / all).max(1)).min(most - whose.len());
                    end.ahead += count as u32;
                    whose.extend(std::iter::repeat_n(at, count));
                }
            }
            turn = (turn + 1) % all;
            for end in &mut ends {
                end.ahead = 0;
            }
        }
        if !whose.is_empty() {
            if !is_walked {
                going.gone = 0;
            } else if going.gone == going.count {
                match &mut helpers {
                    Some(helpers) => going = helpers.change(going),
                    None => going.work(&mut sealing, true, true),
                }
                going.gone = 0;
            }
            whose.truncate(going.count - going.gone);
            for (place, &at) in whose.iter().enumerate() {
                let end = &mut ends[at];
                let from = end.at.wrapping_add(end.ahead * payload as u32);
                end.ahead += 1;
                let here = going.gone + place;
                let bytes = going.sums[here];
                head(going.packets.at(here), end.program, from, end.next, 0x10, 0, bytes);
            }
            let sent = going.packets.send(going.gone, whose.len());
            going.gone += sent;
            for (place, &at) in whose.iter().enumerate() {
                let end = &mut ends[at];
                end.ahead = 0;
                if place < sent {
                    end.at = end.at.wrapping_add(payload as u32);
                }
            }
            if sent == 0 {
                wait(device, 1);
            }
        } else if !wait(device, 50) {
            // Nothing for so long is a loss.
            ends.iter_mut().for_each(End::again);
        }
    }
}

/// The program that uses the device and knows nothing of it. It ends with its connection.
///
/// `room` is how many bytes may wait to go out, or 0 for what the system thinks.
pub fn carry(is_down: bool, room: c_int) -> Result<TcpStream, Error> {
    let to = (std::net::Ipv4Addr::from(OTHER), PORT).into();
    let stream = TcpStream::connect_timeout(&to, Duration::from_secs(5))?;
    if room > 0 {
        set_room(stream.as_raw_fd(), SEND_ROOM, room)?;
    }
    // What is left at the end is thrown away, or the system would go on with it while the next one is measured.
    let at_once: [c_int; 2] = [1, 0];
    // SAFETY: the pointer is to values that live here, with their length.
    if unsafe { setsockopt(stream.as_raw_fd(), 0xffff, 0x80, (&raw const at_once).cast(), 8) } != 0 {
        return Err(Error::last_os_error());
    }
    let mut same = stream.try_clone()?;
    spawn(move || {
        let mut bytes = vec![0; 1 << 20];
        loop {
            let count = if is_down {
                same.read(&mut bytes)
            } else {
                same.write(&bytes)
            };
            match count {
                Ok(count) if count > 0 => CARRIED.fetch_add(count as u64, Relaxed),
                _ => return,
            };
        }
    });
    Ok(stream)
}

const SEND_ROOM: c_int = 0x1001;
const READ_ROOM: c_int = 0x1002;

fn set_room(device: c_int, which: c_int, room: c_int) -> Result<(), Error> {
    // SAFETY: the pointer is to a value that lives here, with its length.
    let is_set = unsafe { setsockopt(device, 0xffff, which, (&raw const room).cast(), 4) } == 0;
    if is_set { Ok(()) } else { Err(Error::last_os_error()) }
}

/// Reads an option that is a number, or gives -1.
fn option(device: c_int, level: c_int, name: c_int) -> c_int {
    let (mut value, mut length): (c_int, u32) = (0, 4);
    // SAFETY: the pointers are to values that live here, with their length.
    let is_read = unsafe { getsockopt(device, level, name, (&raw mut value).cast(), &raw mut length) } == 0;
    if is_read { value } else { -1 }
}

/// Makes a device ready: it takes no part in waiting, and may have many packets ready, with room for all of them. What
/// finds no room is lost.
pub fn prepare(device: c_int) -> Result<(), Error> {
    let waiting = GATE as c_int;
    // SAFETY: the pointer is to a value that lives here, with its length. The others take and give numbers.
    unsafe {
        fcntl(device, 4, fcntl(device, 3, 0 as c_int) | 4);
        if setsockopt(device, 2, 16, (&raw const waiting).cast(), 4) != 0 {
            return Err(Error::last_os_error());
        }
    }
    set_room(device, SEND_ROOM, 4 << 20)?;
    set_room(device, READ_ROOM, 4 << 20)
}

/// What the processor counted for this program: instructions and cycles, and those of them on its fast cores.
pub fn counted() -> [u64; 4] {
    let mut all = [0_u64; 128];
    // SAFETY: what it writes of this kind is less than half as long as the room. The process is this one.
    let is_read = unsafe { proc_pid_rusage(std::process::id() as c_int, 6, all.as_mut_ptr()) } == 0;
    if is_read {
        [all[31], all[32], all[40], all[41]]
    } else {
        [0; 4]
    }
}

/// The size of packets that the system goes by, which need not be the one that was asked for. -1 if it does not say.
pub fn mtu(device: c_int) -> c_int {
    let (mut asked, mut length) = (([0_u8; 16], [0 as c_int; 4]), 16_u32);
    // SAFETY: the pointers are to values that live here, with their lengths. The socket is closed again.
    unsafe {
        let other = socket(2, 2, 0);
        let is_read = getsockopt(device, 2, 2, (&raw mut asked.0).cast(), &raw mut length) == 0
            && ioctl(other, 0xc020_6933, &raw mut asked) == 0;
        close(other);
        if is_read { asked.1[0] } else { -1 }
    }
}

// What an app calls. Its tunnel and its screen are two programs, and each of them has all of this for itself.

static DEVICE: AtomicI32 = AtomicI32::new(-1);
static ENDS: Mutex<(Option<JoinHandle<()>>, Vec<TcpStream>)> = Mutex::new((None, Vec::new()));

/// Finds the device that the system opened for this program, or gives -1.
#[unsafe(no_mangle)]
pub extern "C" fn limits_device() -> c_int {
    let mut info = (0_u32, [0_u8; 96]);
    let name = b"com.apple.net.utun_control";
    info.1[..name.len()].copy_from_slice(name);
    (0..1024)
        .find(|&device| {
            let (mut address, mut length) = ([0_u32; 8], 32_u32);
            // SAFETY: all pointers are to values that live here, with their lengths.
            unsafe {
                getpeername(device, (&raw mut address).cast(), &raw mut length) == 0
                    && address[0] >> 8 & 0xff == 32
                    && ioctl(device, 0xc064_4e03, &raw mut info) == 0
                    && address[1] == info.0
            }
        })
        .unwrap_or(-1)
}

/// Starts to answer on a device, as `Plan` says. `work` counts from 0. Gives 0, or why the device was not made ready.
#[unsafe(no_mangle)]
pub extern "C" fn limits_answer(
    device: c_int,
    mtu: u32,
    batch: u32,
    acks: u32,
    is_down: bool,
    is_urgent: bool,
    work: u32,
    helpers: u32,
    scale: u8,
) -> c_int {
    limits_stage(2);
    let mut ends = ENDS.lock().expect("no thread broke");
    if let Some(thread) = ends.0.take() {
        let _ = thread.join();
    }
    for number in [&BUSY, &FAILED, &AGAIN, &CAME, &CALLS, &BYTES, &PAYLOAD] {
        number.store(0, Relaxed);
    }
    WHY.store(0, Relaxed);
    DEVICE.store(device, Relaxed);
    limits_stage(0);
    let why = prepare(device).err().and_then(|why| why.raw_os_error());
    let plan = Plan {
        mtu: mtu as usize,
        batch: batch as usize,
        acks: acks as usize,
        is_down,
        is_urgent,
        work: [Work::Nothing, Work::Sums, Work::Ring, Work::AwsLc][work.min(3) as usize],
        helpers: helpers as usize,
        scale,
    };
    ends.0 = Some(spawn(move || answer(device, plan)));
    why.unwrap_or(0)
}

/// 1 when measuring begins, and 2 when it ends.
#[unsafe(no_mangle)]
pub extern "C" fn limits_stage(stage: u8) {
    STAGE.store(stage, Relaxed);
}

/// One of the numbers: nanoseconds that the answering thread worked, those of the whole program, packets that came, calls
/// for them, losses, failed calls, and the last reason for one; the bytes that came, and those that go into a packet; and of
/// the device the size of packets, the room for what waits to be read, and how many packets may wait;
/// and what `counted` gives.
#[unsafe(no_mangle)]
pub extern "C" fn limits_number(which: u32) -> u64 {
    match which {
        0 => BUSY.load(Relaxed),
        // SAFETY: it takes a number and gives one.
        1 => unsafe { clock_gettime_nsec_np(WHOLE_PROGRAM) },
        2 => CAME.load(Relaxed),
        3 => CALLS.load(Relaxed),
        4 => AGAIN.load(Relaxed),
        5 => FAILED.load(Relaxed),
        6 => WHY.load(Relaxed) as u64,
        7 => BYTES.load(Relaxed),
        8 => PAYLOAD.load(Relaxed),
        9 => mtu(DEVICE.load(Relaxed)) as u64,
        10 => option(DEVICE.load(Relaxed), 0xffff, READ_ROOM) as u64,
        11 => option(DEVICE.load(Relaxed), 2, 16) as u64,
        12..16 => counted()[which as usize - 12],
        _ => 0,
    }
}

/// Opens so many connections through the device and carries bytes until it is told to stop. Gives 0, or why one of them
/// could not be opened.
#[unsafe(no_mangle)]
pub extern "C" fn limits_carry(is_down: bool, room: c_int, connections: u32) -> c_int {
    limits_carry_stop();
    for _ in 0..connections {
        match carry(is_down, room) {
            Ok(stream) => ENDS.lock().expect("no thread broke").1.push(stream),
            Err(why) => return why.raw_os_error().unwrap_or(-1),
        }
    }
    0
}

/// How many bytes were carried since the program began.
#[unsafe(no_mangle)]
pub extern "C" fn limits_carried() -> u64 {
    CARRIED.load(Relaxed)
}

/// Ends the connections.
#[unsafe(no_mangle)]
pub extern "C" fn limits_carry_stop() {
    for stream in ENDS.lock().expect("no thread broke").1.drain(..) {
        let _ = stream.shutdown(Shutdown::Both);
    }
}

static TABLE: Mutex<String> = Mutex::new(String::new());

/// Measures what encrypts, on a thread of its own, and some time after this has come back. So nobody waits for it then.
#[unsafe(no_mangle)]
pub extern "C" fn limits_ciphers(seconds: f64) {
    spawn(move || {
        sleep(Duration::from_secs_f64(seconds));
        let before = counted();
        let text = ciphers::all(&[4_000], 10);
        let after = counted();
        let [_, cycles, _, fast] = std::array::from_fn(|at| (after[at] - before[at]) as f64);
        let text = format!("{text}{cycles:.0} cycles, {fast:.0} of them on fast cores\n");
        *TABLE.lock().expect("no thread broke") = text;
    });
}

/// Writes that table as text that ends with a 0. It is cut if there is too little room.
///
/// # Safety
/// `to` has to have room for so many bytes, and more than none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn limits_table(to: *mut c_char, room: usize) {
    let text = TABLE.lock().expect("no thread broke");
    let count = text.len().min(room - 1);
    // SAFETY: there is room for so many and one more, as the caller says.
    unsafe {
        std::ptr::copy_nonoverlapping(text.as_ptr().cast(), to, count);
        to.add(count).write(0);
    }
}
