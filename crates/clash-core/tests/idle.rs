//! Counts what a connection holds in the heap while nothing goes through it.
//!
//! It is one test in a program of its own, as everything that takes memory at the same time would count as well.
#![allow(unsafe_code, reason = "an allocator that counts")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::thread::sleep;
use std::time::{Duration, Instant};

use clash_core::Core;
use clash_core::config::raw::Profile;
use clash_core::config::{Config, Surroundings};

struct Counting;

static HELD: AtomicUsize = AtomicUsize::new(0);
/// How many pieces of memory there are of each size. The last one is for all that are larger.
static PIECES: [AtomicUsize; 70_000] = [const { AtomicUsize::new(0) }; 70_000];

fn pieces(size: usize) -> &'static AtomicUsize {
    &PIECES[size.min(PIECES.len() - 1)]
}

// SAFETY: the allocator of the system does all of it, and is given what came in.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        HELD.fetch_add(layout.size(), Relaxed);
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

const COUNT: usize = 150;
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
/// What one direction may hold while its receiver is slow.
const WAITING: usize = 64 * 1024;

/// The bytes that are held once that does not change any more.
fn held() -> usize {
    let mut last = (HELD.load(Relaxed), Instant::now());
    while last.1.elapsed() < Duration::from_millis(150) {
        sleep(Duration::from_millis(5));
        let now = HELD.load(Relaxed);
        if now != last.0 {
            last = (now, Instant::now());
        }
    }
    last.0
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

/// Goes to a target, and gives both ends. The first bytes may come along with the greeting, or with the
/// answer to an upgrade.
fn open(way: Way, port: u16, server: &TcpListener, first: &[u8], others: &[Ends]) -> Ends {
    // The core refuses a client whose address is its own on the way to the same target. Here both are on one machine, so
    // that the system may give the same port to both.
    let is_taken = |client: &TcpStream| {
        let own = client.local_addr().unwrap();
        (others.iter()).any(|(_, target)| target.peer_addr().unwrap() == own)
    };
    let connect = || TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    let mut client = connect();
    while is_taken(&client) {
        client = connect();
    }
    client.set_nodelay(true).unwrap();
    let to = server.local_addr().unwrap();
    let mut asks = match way {
        Way::Socks => {
            client.write_all(&[5, 1, 0]).unwrap();
            client.read_exact(&mut [0; 2]).unwrap();
            let [high, low] = to.port().to_be_bytes();
            vec![5, 1, 0, 1, 127, 0, 0, 1, high, low]
        }
        Way::Connect => format!("CONNECT {to} HTTP/1.1\r\n\r\n").into_bytes(),
        Way::Upgrade => {
            format!("GET http://{to}/ HTTP/1.1\r\nHost: {to}\r\n{UPGRADE}").into_bytes()
        }
        Way::Request => {
            let stays = "Proxy-Connection: keep-alive";
            format!("GET http://{to}/ HTTP/1.1\r\nHost: {to}\r\n{stays}\r\n\r\n").into_bytes()
        }
    };
    if way != Way::Upgrade {
        asks.extend(first);
    }
    client.write_all(&asks).unwrap();
    if way == Way::Socks {
        client.read_exact(&mut [0; 10]).unwrap();
    } else if way == Way::Connect {
        head(&mut client);
    }
    let (mut target, _) = server.accept().unwrap();
    target.set_nodelay(true).unwrap();
    if way == Way::Upgrade {
        head(&mut target);
        let answer = format!("HTTP/1.1 101 Switching Protocols\r\n{UPGRADE}");
        target
            .write_all(&[answer.as_bytes(), first].concat())
            .unwrap();
        head(&mut client);
    } else if way == Way::Request {
        head(&mut target);
        (target.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")).unwrap();
        head(&mut client);
        client.read_exact(&mut [0; 5]).unwrap();
    }
    let mut read = [0; 100];
    let hears = if way == Way::Upgrade {
        &mut client
    } else {
        &mut target
    };
    hears.read_exact(&mut read[..first.len()]).unwrap();
    assert_eq!(&read[..first.len()], first);
    (client, target)
}

const UPGRADE: &str = "Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n";

/// Reads up to the end of a head.
fn head(end: &mut TcpStream) {
    let mut read = Vec::new();
    while !read.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        end.read_exact(&mut byte).unwrap();
        read.extend(byte);
    }
}

fn pass(from: &mut TcpStream, to: &mut TcpStream, count: usize) {
    let (sent, mut read) = ([7; 1000], [0; 1000]);
    for _ in 0..count {
        from.write_all(&sent).unwrap();
        to.read_exact(&mut read).unwrap();
        assert_eq!(read, sent);
    }
}

/// Sends until nothing more is taken for a while. Gives how much it was.
fn fill(end: &mut TcpStream) -> usize {
    end.set_nonblocking(true).unwrap();
    let (bytes, mut count, mut last) = ([7; 50_000], 0, Instant::now());
    while last.elapsed() < Duration::from_millis(300) {
        match end.write(&bytes) {
            Ok(more) => (count, last) = (count + more, Instant::now()),
            Err(why) if why.kind() == ErrorKind::WouldBlock => sleep(Duration::from_millis(1)),
            Err(why) => panic!("{why}"),
        }
    }
    end.set_nonblocking(false).unwrap();
    count
}

fn empty(end: &mut TcpStream, mut count: usize) {
    let mut room = [0; 50_000];
    while count > 0 {
        let most = count.min(room.len());
        let read = end.read(&mut room[..most]).unwrap();
        assert!(read > 0 && room[..read].iter().all(|byte| *byte == 7));
        count -= read;
    }
}

#[test]
fn an_idle_connection_holds_next_to_nothing() {
    let port = free_port();
    let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let profile = format!("{{mixed-port: {port}, mode: direct, log-level: silent}}");
    let config = Config::new(
        Profile::read(profile.as_bytes()).unwrap(),
        &Surroundings::default(),
    );
    let core = Core::new(config.unwrap()).unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(core.open());

    let mut open_ends = Vec::with_capacity(BEFORE);
    // What is made once, and the lists that grow, are there after this.
    for way in [Way::Socks, Way::Connect, Way::Upgrade, Way::Request] {
        for _ in 0..BEFORE {
            let ends = open(way, port, &server, b"", &open_ends);
            open_ends.push(ends);
        }
        open_ends.clear();
        held();
    }
    let pieces_before: Vec<usize> = PIECES.iter().map(|count| count.load(Relaxed)).collect();
    let start = held();
    let for_each = |now: usize| now.saturating_sub(start) / COUNT;
    let mut wrong = Vec::new();
    let mut check = |way: Way, when: &str, holds: usize, most: usize| {
        println!("{way:?}, {when}: {holds} bytes");
        if holds > most {
            wrong.push(format!("{way:?}, {when}: {holds} bytes, and not {most}"));
            for (size, before) in pieces_before.iter().enumerate() {
                let more = PIECES[size].load(Relaxed).saturating_sub(*before);
                if size * more > COUNT {
                    wrong.push(format!("    {more} times {size} bytes"));
                }
            }
        }
    };

    for way in [Way::Socks, Way::Connect, Way::Upgrade] {
        for at in 0..COUNT {
            let first: &[u8] = if at % 2 == 0 { b"" } else { &[9; 100] };
            let ends = open(way, port, &server, first, &open_ends);
            open_ends.push(ends);
        }
        check(way, "after the greeting", for_each(held()), IDLE);
        for (client, target) in &mut open_ends {
            pass(client, target, 50);
            pass(target, client, 50);
        }
        let idle = held();
        check(way, "after bytes both ways", for_each(idle), IDLE);

        // Every receiver is slow, in both directions.
        const SLOW: usize = 2;
        let mut sent = [(0, 0); SLOW];
        for ((client, target), sent) in open_ends.iter_mut().zip(&mut sent) {
            *sent = (fill(client), fill(target));
        }
        let waits = held().saturating_sub(idle) / (2 * SLOW);
        check(way, "while the receiver is slow", waits, WAITING + 100);
        for ((client, target), (up, down)) in open_ends.iter_mut().zip(sent) {
            empty(target, up);
            empty(client, down);
        }
        check(way, "after a burst", for_each(held()), IDLE);

        // It still works, and nothing stays of those that are over.
        for (client, target) in &mut open_ends {
            pass(client, target, 1);
            pass(target, client, 1);
        }
        open_ends.clear();
        check(way, "once all are closed", for_each(held()), 50);
    }

    for _ in 0..COUNT {
        let ends = open(Way::Request, port, &server, b"", &open_ends);
        open_ends.push(ends);
    }
    check(Way::Request, "after the answer", for_each(held()), KEPT);
    open_ends.clear();
    check(Way::Request, "once all are closed", for_each(held()), 50);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
