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

// SAFETY: the allocator of the system does all of it, and is given what came in.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        HELD.fetch_add(layout.size(), Relaxed);
        // SAFETY: the caller keeps the promises of this function, which are the same.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        HELD.fetch_sub(layout.size(), Relaxed);
        // SAFETY: as above, and all memory is from there.
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

const COUNT: usize = 300;
/// What one connection may hold while it is idle: about 500 bytes for its task, twice 256 for what tokio knows of a socket,
/// 500 for the entry in the list of connections, and 250 for the boxes and lists around the stream to its target.
const IDLE: usize = 1_900;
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

/// Goes through SOCKS5 to a target, and gives both ends. The first bytes may come along with the greeting.
fn open(port: u16, server: &TcpListener, first: &[u8], others: &[Ends]) -> Ends {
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
    let to = server.local_addr().unwrap().port().to_be_bytes();
    client.write_all(&[5, 1, 0]).unwrap();
    client.read_exact(&mut [0; 2]).unwrap();
    let mut asks = [0; 110];
    asks[..10].copy_from_slice(&[5, 1, 0, 1, 127, 0, 0, 1, to[0], to[1]]);
    asks[10..10 + first.len()].copy_from_slice(first);
    client.write_all(&asks[..10 + first.len()]).unwrap();
    client.read_exact(&mut [0; 10]).unwrap();
    let (mut target, _) = server.accept().unwrap();
    target.set_nodelay(true).unwrap();
    let mut read = [0; 100];
    target.read_exact(&mut read[..first.len()]).unwrap();
    assert_eq!(&read[..first.len()], first);
    (client, target)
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
    let profile = format!("{{socks-port: {port}, mode: direct, log-level: silent}}");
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

    let mut open_ends = Vec::with_capacity(COUNT);
    // What is made once, and the lists that grow, are there after this.
    for _ in 0..COUNT {
        let ends = open(port, &server, b"first", &open_ends);
        open_ends.push(ends);
    }
    open_ends.clear();
    let start = held();
    let for_each = |now: usize, count: usize| now.saturating_sub(start) / count;
    let mut wrong = Vec::new();
    let mut check = |what: &str, holds: usize, most: usize| {
        println!("{what}: {holds} bytes");
        if holds > most {
            wrong.push(format!("{what}: {holds} bytes, and not {most}"));
        }
    };

    for at in 0..COUNT {
        let first: &[u8] = if at % 2 == 0 { b"" } else { &[9; 100] };
        let ends = open(port, &server, first, &open_ends);
        open_ends.push(ends);
    }
    check("after the greeting", for_each(held(), COUNT), IDLE);
    for (client, target) in &mut open_ends {
        pass(client, target, 50);
        pass(target, client, 50);
    }
    let idle = held();
    check("after bytes both ways", for_each(idle, COUNT), IDLE);

    // Every receiver is slow, in both directions.
    const SLOW: usize = 4;
    let mut sent = [(0, 0); SLOW];
    for ((client, target), sent) in open_ends.iter_mut().zip(&mut sent) {
        *sent = (fill(client), fill(target));
    }
    let waits = held().saturating_sub(idle) / (2 * SLOW);
    check("while the receiver is slow", waits, WAITING + 100);
    for ((client, target), (up, down)) in open_ends.iter_mut().zip(sent) {
        empty(target, up);
        empty(client, down);
    }
    check("after a burst", for_each(held(), COUNT), IDLE);

    // It still works, and nothing stays of those that are over.
    for (client, target) in &mut open_ends {
        pass(client, target, 1);
        pass(target, client, 1);
    }
    open_ends.clear();
    check("once all are closed", for_each(held(), COUNT), 50);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
