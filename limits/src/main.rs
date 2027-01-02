//! What a tunnel device of the system lets through, with next to nothing around it.
//!
//! A program sends to itself through the device. The other end of its connection is here, and is as little of TCP as can
//! be: it keeps no bytes, and looks at no more than it has to. So whatever a real one does comes on top of this.
//!
//! Of the bytes, nothing is done with them (`bare`), or the sum of each packet is added up as well (`walked`), or each
//! packet is encrypted with AES-128-GCM before that, too (`sealed`), which takes as long as to decrypt it.
//!
//! `sudo limits [SIZES [PACKETS IN A CALL [SECONDS [ROUNDS]]]]` measures them in turn, such as `sudo limits 1500,4064 1,32
//! 3 5`, and `limits ciphers` only what encrypts. Only for macOS. Nothing else should run.

mod ciphers;

use std::ffi::{c_char, c_int, c_ulong, c_void};
use std::io::{Error, Read, Write};
use std::net::TcpStream;
use std::process::Command;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering::Relaxed};
use std::thread::{sleep, spawn};
use std::time::Duration;

use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};

const PROGRAM: [u8; 4] = [192, 0, 2, 1];
const OTHER: [u8; 4] = [192, 0, 2, 2];
const PORT: u16 = 5201;
/// In front of each packet: the kind of address.
const KIND: usize = 4;
/// How many packets may be on their way at most. They lie in memory of the kernel, and if that runs out the machine stands
/// still.
const GATE: usize = 256;
const HEADS: usize = KIND + 20 + 20;
/// How much the program may send before it hears from us, as its window is written, and the bits that are left out.
const WINDOW: (u16, u8) = (u16::MAX, 7);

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
    fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    fn ioctl(device: c_int, request: c_ulong, ...) -> c_int;
    fn fcntl(device: c_int, command: c_int, ...) -> c_int;
    fn connect(device: c_int, address: *const c_void, length: u32) -> c_int;
    fn getsockopt(device: c_int, level: c_int, name: c_int, to: *mut c_void, length: *mut u32) -> c_int;
    fn setsockopt(device: c_int, level: c_int, name: c_int, from: *const c_void, length: u32) -> c_int;
    fn poll(waiting: *mut Waiting, count: u32, milliseconds: c_int) -> c_int;
    fn read(device: c_int, to: *mut c_void, length: usize) -> isize;
    fn write(device: c_int, from: *const c_void, length: usize) -> isize;
    fn recvmsg_x(device: c_int, to: *mut Message, count: u32, flags: c_int) -> isize;
    fn sendmsg_x(device: c_int, from: *const Message, count: u32, flags: c_int) -> isize;
    fn clock_gettime_nsec_np(clock: u32) -> u64;
}

const WHOLE_PROGRAM: u32 = 12;
const THIS_THREAD: u32 = 16;

/// Opens a device and gives its name.
fn open() -> (c_int, String) {
    #[repr(C)]
    struct Info {
        id: u32,
        name: [u8; 96],
    }
    let fail = |what: &str| -> ! { panic!("{what}: {}", Error::last_os_error()) };
    let mut info = Info { id: 0, name: [0; 96] };
    let name = b"com.apple.net.utun_control";
    info.name[..name.len()].copy_from_slice(name);
    // SAFETY: all pointers are to values that live here, with their lengths.
    unsafe {
        let device = socket(32, 2, 2);
        if device < 0 || ioctl(device, 0xc064_4e03, &raw mut info) != 0 {
            fail("no device");
        }
        // Its length and family, the kind, the number of the control, and any unit.
        let address: [u32; 8] = [32 | 32 << 8 | 2 << 16, info.id, 0, 0, 0, 0, 0, 0];
        if connect(device, (&raw const address).cast(), 32) != 0 {
            fail("no unit");
        }
        let (mut name, mut length) = ([0_u8; 32], 32_u32);
        if getsockopt(device, 2, 2, (&raw mut name).cast(), &raw mut length) != 0 {
            fail("no name");
        }
        for option in [0x1001, 0x1002] {
            let room: c_int = 4 << 20;
            if setsockopt(device, 0xffff, option, (&raw const room).cast(), 4) != 0 {
                eprintln!("no more room for {option:x}: {}", Error::last_os_error());
            }
        }
        // How many packets may wait to be read. It is one if nothing is said, and then there is never more to take.
        let waiting: c_int = GATE as c_int;
        if setsockopt(device, 2, 16, (&raw const waiting).cast(), 4) != 0 {
            eprintln!("no more packets may wait: {}", Error::last_os_error());
        }
        fcntl(device, 4, 4 as c_int);
        let name = std::ffi::CStr::from_ptr(name.as_ptr().cast::<c_char>());
        (device, name.to_string_lossy().into_owned())
    }
}

/// Packets that come or go together.
struct Packets {
    device: c_int,
    size: usize,
    bytes: Vec<u8>,
    messages: Vec<Message>,
    lengths: Vec<usize>,
    _parts: Vec<Part>,
}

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

    /// Sends the first ones. Gives how many went.
    fn send(&mut self, count: usize) -> usize {
        let sent = if count == 1 {
            // SAFETY: the bytes are ours, and as many as is said.
            let sent = unsafe { write(self.device, self.bytes.as_ptr().cast(), self.size) };
            if sent < 0 { -1 } else { 1 }
        } else {
            // SAFETY: as above.
            unsafe { sendmsg_x(self.device, self.messages.as_ptr(), count as u32, 0) }
        };
        if sent < 0 {
            FAILED.fetch_add(1, Relaxed);
            let why = Error::last_os_error();
            // No room now: nothing was sent. All else would not get better.
            assert!(matches!(why.raw_os_error(), Some(35 | 55 | 28 | 12)), "sending: {why}");
            return 0;
        }
        sent as usize
    }
}

/// Adds bytes as the sum of a packet does.
fn sum(bytes: &[u8]) -> u64 {
    let (pairs, _) = bytes.as_chunks::<2>();
    let all = pairs.chunks(1 << 15);
    all.map(|pairs| {
        u64::from(
            pairs
                .iter()
                .map(|&pair| u32::from(u16::from_be_bytes(pair)))
                .sum::<u32>(),
        )
    })
    .sum()
}

fn fold(mut sum: u64) -> [u8; 2] {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    (!(sum as u16)).to_be_bytes()
}

/// Writes the heads in front of bytes that are all zero. `more` are options, as long as the bytes are then.
fn head(packet: &mut [u8], to: u16, place: u32, heard: u32, flags: u8, more: u8, is_walked: bool) {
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
    tcp[14..16].copy_from_slice(&WINDOW.0.to_be_bytes());
    tcp[16..20].fill(0);
    let walked = if is_walked { tcp.len() } else { 20 + usize::from(more) };
    let around = sum(&[PROGRAM, OTHER].concat()) + 6 + tcp.len() as u64;
    let all = fold(around + sum(&tcp[..walked]));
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

fn hear(packet: &[u8], is_walked: bool) -> Option<Said> {
    let ip = packet.get(KIND..)?;
    if ip.len() < 40 || ip[0] != 0x45 || ip[9] != 6 || ip[16..20] != OTHER {
        return None;
    }
    let tcp = ip.get(20..usize::from(u16::from_be_bytes([ip[2], ip[3]])))?;
    if is_walked {
        std::hint::black_box(sum(tcp));
    }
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
static STAGE: AtomicU8 = AtomicU8::new(0);
static CARRIED: AtomicU64 = AtomicU64::new(0);
static BUSY: AtomicU64 = AtomicU64::new(0);
static FAILED: AtomicU64 = AtomicU64::new(0);
static AGAIN: AtomicU64 = AtomicU64::new(0);
static CAME: AtomicU64 = AtomicU64::new(0);
static CALLS: AtomicU64 = AtomicU64::new(0);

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

struct Sealing {
    key: LessSafeKey,
    count: u64,
}

impl Sealing {
    fn new() -> Self {
        let key = UnboundKey::new(&AES_128_GCM, &[7; 16]).expect("a key");
        Self {
            key: LessSafeKey::new(key),
            count: 0,
        }
    }

    fn seal(&mut self, bytes: &mut [u8]) {
        self.count += 1;
        let mut nonce = [0; 12];
        nonce[..8].copy_from_slice(&self.count.to_le_bytes());
        let nonce = Nonce::assume_unique_for_key(nonce);
        let tag = self.key.seal_in_place_separate_tag(nonce, Aad::empty(), bytes);
        std::hint::black_box(tag.expect("a tag").as_ref());
    }
}

/// The other end of the connection.
fn answer(device: c_int, mtu: usize, batch: usize, is_down: bool, work: &str) {
    let is_walked = work != "bare";
    let mut sealing = (work == "sealed").then(Sealing::new);
    let mut came = Packets::new(device, KIND + mtu, batch);
    let (program, mut next, scale, largest) = loop {
        wait(device, -1);
        let count = came.take();
        let said = (0..count).filter_map(|at| {
            let length = came.lengths[at];
            hear(&came.at(at)[..length], false)
        });
        let Some(said) = said.into_iter().find(|said| said.flags & 2 != 0) else {
            continue;
        };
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
        break (said.from, said.place.wrapping_add(1), scale, largest);
    };
    let mut first = Packets::new(device, HEADS + 8, 1);
    let most = ((mtu - 40) as u16).to_be_bytes();
    first.at(0)[HEADS..].copy_from_slice(&[2, 4, most[0], most[1], 3, 3, WINDOW.1, 0]);
    head(first.at(0), program, 0, next, 0x12, 8, false);
    first.send(1);

    let mut bare = Packets::new(device, HEADS, 1);
    let payload = largest.min(mtu - 40);
    let mut going = Packets::new(device, HEADS + payload, batch);
    // What is confirmed, what went out, and how much may be away.
    let (mut known, mut at, mut window, mut repeats) = (1_u32, 1_u32, 0_u32, 0);
    let (mut stage, mut since, mut quiet) = (0, 0, 0);
    while stage < 2 {
        note(&mut stage, &mut since);
        let count = came.take();
        CALLS.fetch_add(1, Relaxed);
        CAME.fetch_add(count as u64, Relaxed);
        let mut is_owed = false;
        for place in 0..count {
            let length = came.lengths[place];
            let Some(said) = hear(&came.at(place)[..length], is_walked && !is_down) else {
                continue;
            };
            // The system still asks for the end of connections that programs before this one left.
            if said.from != program {
                continue;
            }
            if said.flags & 2 != 0 {
                first.send(1);
                continue;
            }
            if said.bytes > 0 {
                is_owed = true;
                if let Some(sealing) = &mut sealing {
                    sealing.seal(&mut came.at(place)[HEADS..length]);
                }
                // What is sent again may be cut in another way, and start before what is missing.
                if next.wrapping_sub(said.place) < said.bytes {
                    next = said.place.wrapping_add(said.bytes);
                }
            }
            let (more, room) = (said.heard.wrapping_sub(known), u32::from(said.window) << scale);
            if more > 0 && more < 1 << 31 {
                (known, repeats) = (said.heard, 0);
                if at.wrapping_sub(known) > 1 << 31 {
                    at = known;
                }
            } else if more == 0 && said.bytes == 0 && room == window && at != known {
                repeats += 1;
                if repeats == 3 {
                    AGAIN.fetch_add(1, Relaxed);
                    at = known;
                }
            }
            window = room;
        }
        if is_owed {
            head(bare.at(0), program, 1, next, 0x10, 0, false);
            bare.send(1);
        }
        let away = at.wrapping_sub(known) as usize;
        let room = (window as usize).saturating_sub(away) / payload;
        let count = room.min(batch).min(GATE - away.div_ceil(payload).min(GATE));
        if is_down && count > 0 {
            for place in 0..count {
                let from = at.wrapping_add((place * payload) as u32);
                if let Some(sealing) = &mut sealing {
                    sealing.seal(&mut going.at(place)[HEADS..]);
                }
                head(going.at(place), program, from, next, 0x10, 0, is_walked);
            }
            let sent = going.send(count);
            at = at.wrapping_add((sent * payload) as u32);
            if sent == 0 {
                wait(device, 1);
            }
        } else if !wait(device, 50) {
            // Nothing for so long is a loss.
            quiet += 1;
            if quiet % 8 == 1 && STAGE.load(Relaxed) == 1 {
                eprintln!(
                    "quiet {quiet}: confirmed {known}, sent {at}, window {window}, heard {next}, {repeats} times the same"
                );
            }
            if at != known {
                AGAIN.fetch_add(1, Relaxed);
                at = known;
            }
        }
    }
}

/// The program that uses the device and knows nothing of it.
fn carry(is_down: bool) {
    let mut stream = TcpStream::connect((std::net::Ipv4Addr::from(OTHER), PORT)).expect("a connection");
    let mut bytes = vec![0; 1 << 20];
    loop {
        let count = if is_down {
            stream.read(&mut bytes)
        } else {
            stream.write(&bytes)
        };
        match count {
            Ok(count) if count > 0 => CARRIED.fetch_add(count as u64, Relaxed),
            _ => return,
        };
    }
}

fn one(words: &[String]) {
    let (mtu, batch): (usize, usize) = (words[0].parse().unwrap(), words[1].parse().unwrap());
    let (is_down, work) = (words[2] == "down", words[3].clone());
    let seconds: f64 = words[4].parse().unwrap();
    let (device, name) = open();
    let text = |ip: [u8; 4]| std::net::Ipv4Addr::from(ip).to_string();
    let size = mtu.to_string();
    let set = Command::new("/sbin/ifconfig")
        .args([&name, &text(PROGRAM), &text(OTHER), "mtu", &size, "up"])
        .status();
    assert!(set.expect("ifconfig").success(), "the device does not take {mtu}");
    spawn(move || answer(device, mtu, batch, is_down, &work));
    spawn(move || carry(is_down));
    sleep(Duration::from_secs(1));
    // SAFETY: it takes a number and gives one.
    let all = || unsafe { clock_gettime_nsec_np(WHOLE_PROGRAM) };
    let (carried, worked) = (CARRIED.load(Relaxed), all());
    let (came, calls) = (CAME.load(Relaxed), CALLS.load(Relaxed));
    STAGE.store(1, Relaxed);
    sleep(Duration::from_secs_f64(seconds));
    STAGE.store(2, Relaxed);
    let (carried, worked) = ((CARRIED.load(Relaxed) - carried) as f64, (all() - worked) as f64);
    let each = (CAME.load(Relaxed) - came) as f64 / (CALLS.load(Relaxed) - calls).max(1) as f64;
    sleep(Duration::from_millis(100));
    let busy = BUSY.load(Relaxed) as f64 / 1e9 / seconds;
    println!(
        "{:.2} {:.3} {:.2} {each:.1} {} {}",
        carried * 8.0 / 1e9 / seconds,
        busy / (carried / 1e9 / seconds),
        worked / 1e9 / seconds,
        AGAIN.load(Relaxed),
        FAILED.load(Relaxed),
    );
}

/// Stops everything if the kernel has little memory left for packets, before the whole machine stands still.
fn look_at_memory() {
    let out = Command::new("/usr/sbin/netstat").arg("-m").output().expect("netstat");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let line = text
        .lines()
        .find(|line| line.contains("allocated to network"))
        .unwrap_or_default();
    let taken: u64 = line
        .split_whitespace()
        .next()
        .and_then(|word| word.parse().ok())
        .unwrap_or(u64::MAX);
    if taken > 600_000 {
        println!("stopped: {line}");
        std::process::exit(1);
    }
}

fn main() {
    let words: Vec<String> = std::env::args().skip(1).collect();
    if words.first().is_some_and(|word| word == "ciphers") {
        return ciphers::all();
    }
    if words.len() == 5 {
        return one(&words);
    }
    // Without words all there is, and with words the sizes, the packets in a call, the seconds and the rounds.
    let list = |at: usize, usual: &str| -> Vec<String> {
        let text = words.get(at).map_or(usual, |text| text);
        text.split(',').map(str::to_owned).collect()
    };
    let (sizes, batches) = (list(0, "1500,4064,8192,16000,32000,65535"), list(1, "1,8,32,64"));
    let (seconds, rounds) = (list(2, "3").concat(), list(3, "5").concat());
    let mut all = Vec::new();
    for way in ["down", "up"] {
        for size in &sizes {
            for batch in &batches {
                all.push([size, batch, way, "bare", &seconds]);
            }
            for work in ["walked", "sealed"] {
                all.push([size, &batches[batches.len() - 1], way, work, &seconds]);
            }
        }
    }
    let program = std::env::current_exe().expect("a place");
    let mut found = vec![Vec::new(); all.len()];
    // One after the other, and not one three times, so that a slow minute does not hit one alone.
    for _ in 0..rounds.parse().expect("a number of rounds") {
        for (words, found) in all.iter().zip(&mut found) {
            let out = Command::new(&program).args(words).output().expect("itself");
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            let said = String::from_utf8_lossy(&out.stderr).into_owned();
            println!(
                "{} | {} {}",
                words.join(" "),
                text.trim(),
                said.trim().replace('\n', "; ")
            );
            look_at_memory();
            if out.status.success() {
                found.push(
                    text.split_whitespace()
                        .map(|word| word.parse::<f64>().unwrap())
                        .collect::<Vec<_>>(),
                );
            }
        }
    }
    println!(
        "way mtu batch sum | Gbit/s (least-most) | s/GB of this end | cores in all | packets a read | again | no room"
    );
    for (words, mut found) in all.iter().zip(found) {
        found.sort_by(|one, other| one[0].total_cmp(&other[0]));
        let [mtu, batch, way, sum, _] = words;
        let (Some(least), Some(most), Some(usual)) = (found.first(), found.last(), found.get(found.len() / 2)) else {
            println!("{way} {mtu} {batch} {sum} | nothing");
            continue;
        };
        let [speed, cost, cores, each, again, failed] = usual[..] else {
            continue;
        };
        println!(
            "{way:4} {mtu:5} {batch:2} {sum:6} | {speed:6.2} ({:.2}-{:.2}) | {cost:.3} | {cores:.2} | {each:.1} | {again} | {failed}",
            least[0], most[0],
        );
    }
}
