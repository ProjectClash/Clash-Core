//! Counts what a connection holds in the heap while nothing goes through it, and what it asks for while something does.
//!
//! It is one test in a program of its own, as everything that takes memory at the same time would count as well. It gets by
//! with 256 open files, which is all that a process may have on some systems, and whatever it waits for may fail to come.
#![allow(unsafe_code, reason = "an allocator that counts")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::thread::sleep;
use std::time::{Duration, Instant};

use clash_core::Core;
use clash_core::config::raw::Profile;
use clash_core::config::{Config, Surroundings};

struct Counting;

static HELD: AtomicUsize = AtomicUsize::new(0);
/// All that was ever asked for.
static ASKED: AtomicUsize = AtomicUsize::new(0);
/// What of it is for the output of the test, which grows with each line.
static NOTES: AtomicUsize = AtomicUsize::new(0);
/// How many pieces of memory there are of each size. The last one is for all that are larger.
static PIECES: [AtomicUsize; 70_000] = [const { AtomicUsize::new(0) }; 70_000];

fn pieces(size: usize) -> &'static AtomicUsize {
    &PIECES[size.min(PIECES.len() - 1)]
}

// SAFETY: the allocator of the system does all of it, and is given what came in.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        HELD.fetch_add(layout.size(), Relaxed);
        ASKED.fetch_add(layout.size(), Relaxed);
        pieces(layout.size()).fetch_add(1, Relaxed);
        // SAFETY: the caller keeps the promises of this function, which are the same.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        HELD.fetch_sub(layout.size(), Relaxed);
        pieces(layout.size()).fetch_sub(1, Relaxed);
        // SAFETY: as above, and all memory is from there.
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// Each connection takes four files: both of its ends, and both of those of the core.
const COUNT: usize = 24;
/// How many there are before anything is counted. A hash table grows if more than half of it is in use when it is full of
/// what was taken out, and else is tidied up. So twice as many, or it might grow later, as chance has it.
const BEFORE: usize = 2 * COUNT;
/// What one connection may hold while it is idle: 512 bytes for its task, twice 256 for what tokio knows of a socket, 520
/// for the entry in the list of connections with its texts, and 200 for the boxes and lists around the stream to its target.
const IDLE: usize = 1_800 + LOCKS;
/// A `Mutex` of the standard library is a number on Linux. On the systems of Apple it is a pointer to 64 bytes that are
/// taken when it is first locked. Three are for each connection: in what tokio knows of its two sockets, and in the `Notify`
/// that ends it, which grows by 8 bytes for the pointer as well.
const LOCKS: usize = if cfg!(target_vendor = "apple") {
    3 * 64 + 8
} else {
    0
};
/// What a client and a server that wait for the next request may hold. As the greeting is not over, all of it is there as well:
/// 5,700 bytes.
const KEPT: usize = 7_700 + LOCKS;
/// What may be asked for while at least 50 messages go through one connection: nothing for a message, and not even a byte
/// for each of them.
const PASSED: usize = 49;
/// What one direction may hold while its receiver is slow.
const WAITING: usize = 64 * 1024;

/// How long anything may take that should come at once. A machine may be very busy.
const PATIENCE: Duration = Duration::from_secs(60);

/// The bytes that are held once that does not change any more.
fn held() -> usize {
    let start = Instant::now();
    let mut last = (HELD.load(Relaxed), start);
    while last.1.elapsed() < Duration::from_millis(150) {
        assert!(start.elapsed() < PATIENCE, "the memory never stands still");
        sleep(Duration::from_millis(5));
        let now = HELD.load(Relaxed);
        if now != last.0 {
            last = (now, Instant::now());
        }
    }
    last.0 - NOTES.load(Relaxed)
}

/// A port below those that a system gives out, which nobody uses.
fn free_port() -> u16 {
    let start = u16::try_from(std::process::id() % 5000).unwrap();
    (0..5000)
        .map(|at| 20_000 + (start + at) % 5000)
        .find(|port| TcpListener::bind((Ipv4Addr::LOCALHOST, *port)).is_ok())
        .expect("a free port")
}

/// A client and its target.
type Ends = (TcpStream, TcpStream);

/// How a client comes in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Way {
    Socks,
    Connect,
    /// HTTP/1.1 up to an answer with 101, as a WebSocket begins.
    Upgrade,
    /// A request and its answer, after which both connections stay open for the next one.
    Request,
}

/// What is said before the bytes of a connection.
#[derive(Clone, Copy, Debug)]
struct Greeting {
    way: Way,
    /// How long a field of each head is, which SOCKS has none of.
    long: usize,
    /// Whether the end of who speaks last, as [`speaker`] tells, is right behind the greeting.
    is_done: bool,
}

/// Parts the ends into the one that has the last word of the greeting, and with it the first bytes, and the other one.
fn speaker(way: Way, (client, target): &mut Ends) -> (&mut TcpStream, &mut TcpStream) {
    if matches!(way, Way::Upgrade | Way::Request) {
        (target, client)
    } else {
        (client, target)
    }
}

/// Waits for so many bytes.
#[track_caller]
fn hear(from: &mut TcpStream, count: usize, what: &str) -> Vec<u8> {
    let mut read = vec![0; count];
    hear_all(from, &mut read, what);
    read
}

/// Waits until all of it is filled, and takes no memory for that.
#[track_caller]
fn hear_all(from: &mut TcpStream, read: &mut [u8], what: &str) {
    let (count, mut at) = (read.len(), 0);
    while at < count {
        match from.read(&mut read[at..]) {
            Ok(0) => panic!("{what}: the end came after {at} of {count} bytes"),
            Ok(more) => at += more,
            Err(why) => panic!("{what}: {at} of {count} bytes came: {why}"),
        }
    }
}

/// Reads up to the end of a head.
#[track_caller]
fn head(from: &mut TcpStream, what: &str) {
    let mut read = Vec::new();
    while !read.ends_with(b"\r\n\r\n") {
        read.extend(hear(from, 1, what));
    }
}

#[track_caller]
fn say(to: &mut TcpStream, bytes: &[u8], what: &str) {
    if let Err(why) = to.write_all(bytes) {
        panic!("{what} was not taken: {why}");
    }
}

/// Neither its reads nor its writes wait for ever.
fn with_patience(end: TcpStream) -> TcpStream {
    end.set_nodelay(true).unwrap();
    end.set_read_timeout(Some(PATIENCE)).unwrap();
    end.set_write_timeout(Some(PATIENCE)).unwrap();
    end
}

/// The next connection of the core to its target. The listener does not block.
fn accept(server: &TcpListener) -> TcpStream {
    let start = Instant::now();
    loop {
        match server.accept() {
            Ok((target, _)) => {
                target.set_nonblocking(false).unwrap();
                return with_patience(target);
            }
            Err(why) if why.kind() == ErrorKind::WouldBlock => {
                assert!(start.elapsed() < PATIENCE, "the core opens no way out");
                sleep(Duration::from_micros(100));
            }
            Err(why) => panic!("the connection of the core: {why}"),
        }
    }
}

/// Goes to a target, and gives both ends. The first bytes come along with the last of the greeting.
fn open(
    greeting: Greeting,
    port: u16,
    server: &TcpListener,
    first: &[u8],
    others: &[Ends],
) -> Ends {
    let Greeting { way, long, is_done } = greeting;
    // The core refuses a client whose address is its own on the way to the same target. Here both are on one machine, so
    // that the system may give the same port to both.
    let is_taken = |client: &TcpStream| {
        let own = client.local_addr().unwrap();
        (others.iter()).any(|(_, target)| target.peer_addr().unwrap() == own)
    };
    let connect = || {
        let core = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        with_patience(TcpStream::connect_timeout(&core, PATIENCE).expect("a way to the core"))
    };
    let mut client = connect();
    while is_taken(&client) {
        client = connect();
    }
    let to = server.local_addr().unwrap();
    let field = format!("X-Long: {}\r\n", "a".repeat(long));
    let mut asks = match way {
        Way::Socks => {
            say(&mut client, &[5, 1, 0], "the way to log in");
            hear(&mut client, 2, "the answer to the way to log in");
            let [high, low] = to.port().to_be_bytes();
            vec![5, 1, 0, 1, 127, 0, 0, 1, high, low]
        }
        Way::Connect => format!("CONNECT {to} HTTP/1.1\r\n{field}\r\n").into_bytes(),
        Way::Upgrade => {
            format!("GET http://{to}/ HTTP/1.1\r\nHost: {to}\r\n{field}{UPGRADE}").into_bytes()
        }
        Way::Request => {
            let stays = "Proxy-Connection: keep-alive";
            format!("GET http://{to}/ HTTP/1.1\r\nHost: {to}\r\n{field}{stays}\r\n\r\n")
                .into_bytes()
        }
    };
    let is_client_last = matches!(way, Way::Socks | Way::Connect);
    if is_client_last {
        asks.extend(first);
    }
    say(&mut client, &asks, "what a client wants");
    if is_client_last && is_done {
        client.shutdown(Shutdown::Write).unwrap();
    }
    if way == Way::Socks {
        hear(&mut client, 10, "the answer of SOCKS");
    } else if way == Way::Connect {
        head(&mut client, "the answer to CONNECT");
    }
    let mut ends = (client, accept(server));
    if !is_client_last {
        let (client, target) = &mut ends;
        head(target, "the head of a request");
        let mut answer = if way == Way::Upgrade {
            format!("HTTP/1.1 101 Switching Protocols\r\n{field}{UPGRADE}")
        } else {
            let length = first.len();
            format!("HTTP/1.1 200 OK\r\n{field}Content-Length: {length}\r\n\r\n")
        }
        .into_bytes();
        answer.extend(first);
        say(target, &answer, "an answer");
        if is_done {
            target.shutdown(Shutdown::Write).unwrap();
        }
        head(client, "the head of an answer");
    }
    let (_, hears) = speaker(way, &mut ends);
    assert_eq!(hear(hears, first.len(), "the first bytes"), first);
    if is_done && way != Way::Request {
        match hears.read(&mut [0]) {
            Ok(0) => {}
            other => panic!("the end behind the greeting: {other:?}"),
        }
    }
    ends
}

const UPGRADE: &str = "Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n";

/// Sends one message after the other. It takes no memory of its own, as what is asked for meanwhile is counted.
fn pass(from: &mut TcpStream, to: &mut TcpStream, count: usize) {
    let sent = [7; 1000];
    for _ in 0..count {
        say(from, &sent, "a message");
        let mut read = [0; 1000];
        hear_all(to, &mut read, "a message");
        assert_eq!(read, sent);
    }
}

/// Sends from all of them until nothing more is taken for a while. Gives how much it was for each.
fn fill(ends: &mut [&mut TcpStream]) -> Vec<usize> {
    let start = Instant::now();
    let (bytes, mut counts, mut last) = ([7; 50_000], vec![0; ends.len()], start);
    for end in &mut *ends {
        end.set_nonblocking(true).unwrap();
    }
    while last.elapsed() < Duration::from_millis(300) {
        assert!(start.elapsed() < PATIENCE, "the core takes more and more");
        for (end, count) in ends.iter_mut().zip(&mut counts) {
            match end.write(&bytes) {
                Ok(more) => (*count, last) = (*count + more, Instant::now()),
                Err(why) if why.kind() == ErrorKind::WouldBlock => {}
                Err(why) => panic!("a burst was not taken: {why}"),
            }
        }
        sleep(Duration::from_micros(100));
    }
    for end in ends {
        end.set_nonblocking(false).unwrap();
    }
    counts
}

fn empty(end: &mut TcpStream, mut count: usize) {
    while count > 0 {
        let most = count.min(50_000);
        let read = hear(end, most, "the rest of a burst");
        assert!(read.iter().all(|byte| *byte == 7));
        count -= most;
    }
}

#[test]
fn an_idle_connection_holds_next_to_nothing() {
    let port = free_port();
    let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    server.set_nonblocking(true).unwrap();
    let profile = format!("{{mixed-port: {port}, mode: direct, log-level: silent}}");
    let config = Config::new(
        Profile::read(profile.as_bytes()).unwrap(),
        &Surroundings::default(),
    );
    let core = Core::new(config.unwrap()).unwrap();
    // It is never dropped, as that would wait for its tasks. They end with the program.
    let runtime = Box::leak(Box::new(
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap(),
    ));
    runtime
        .block_on(async { tokio::time::timeout(PATIENCE, core.open()).await })
        .expect("the core opens its port");

    let mut open_ends = Vec::with_capacity(BEFORE);
    // What is made once, and the lists that grow, are there after this.
    for way in [Way::Socks, Way::Connect, Way::Upgrade, Way::Request] {
        let short = Greeting {
            way,
            long: 0,
            is_done: false,
        };
        for _ in 0..BEFORE {
            let ends = open(short, port, &server, b"", &open_ends);
            open_ends.push(ends);
        }
        open_ends.clear();
        held();
    }
    let mut all = Vec::new();
    for way in [Way::Socks, Way::Connect, Way::Upgrade, Way::Request] {
        for (long, is_done) in [(0, false), (12_000, false), (0, true), (12_000, true)] {
            if long == 0 || way != Way::Socks {
                all.push(Greeting { way, long, is_done });
            }
        }
    }
    let pieces_before: Vec<usize> = PIECES.iter().map(|count| count.load(Relaxed)).collect();
    let start = held();
    let for_each = |now: usize| now.saturating_sub(start) / COUNT;
    let mut wrong = Vec::new();
    let mut check = |greeting: Greeting, when: &str, holds: usize, most: usize| {
        let before = HELD.load(Relaxed);
        println!("{greeting:?}, {when}: {holds} bytes");
        if holds > most {
            wrong.push(format!(
                "{greeting:?}, {when}: {holds} bytes, and not {most}"
            ));
            for (size, before) in pieces_before.iter().enumerate() {
                let more = PIECES[size].load(Relaxed).saturating_sub(*before);
                if size * more > COUNT {
                    wrong.push(format!("    {more} times {size} bytes"));
                }
            }
        }
        NOTES.fetch_add(HELD.load(Relaxed) - before, Relaxed);
    };

    for greeting in all {
        let way = greeting.way;
        for at in 0..COUNT {
            // With SOCKS nothing else is large.
            let first: &[u8] = if at % 2 == 0 { b"" } else { &[9; 1500] };
            let ends = open(greeting, port, &server, first, &open_ends);
            open_ends.push(ends);
        }
        if way == Way::Request {
            check(greeting, "after the answer", for_each(held()), KEPT);
            open_ends.clear();
            check(greeting, "once all are closed", for_each(held()), 50);
            continue;
        }
        check(greeting, "after the greeting", for_each(held()), IDLE);
        let asked = ASKED.load(Relaxed);
        for ends in &mut open_ends {
            let (speaks, hears) = speaker(way, ends);
            pass(hears, speaks, 50);
            if !greeting.is_done {
                pass(speaks, hears, 50);
            }
        }
        let idle = held();
        let asks = (ASKED.load(Relaxed) - asked) / COUNT;
        check(greeting, "asked for by all messages", asks, PASSED);
        check(greeting, "after bytes went", for_each(idle), IDLE);

        // Every receiver is slow, in both directions at once.
        let mut slow = Vec::new();
        for ends in &mut open_ends[..2] {
            let (speaks, hears) = speaker(way, ends);
            slow.push(hears);
            if !greeting.is_done {
                slow.push(speaks);
            }
        }
        let sent = fill(&mut slow);
        let waits = held().saturating_sub(idle) / sent.len();
        check(greeting, "while the receiver is slow", waits, WAITING + 100);
        let mut sent = sent.into_iter();
        for ends in &mut open_ends[..2] {
            let (speaks, hears) = speaker(way, ends);
            empty(speaks, sent.next().unwrap());
            if !greeting.is_done {
                empty(hears, sent.next().unwrap());
            }
        }
        check(greeting, "after a burst", for_each(held()), IDLE);

        // It still works, and nothing stays of those that are over.
        for ends in &mut open_ends {
            let (speaks, hears) = speaker(way, ends);
            pass(hears, speaks, 1);
            if !greeting.is_done {
                pass(speaks, hears, 1);
            }
        }
        open_ends.clear();
        check(greeting, "once all are closed", for_each(held()), 50);
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
