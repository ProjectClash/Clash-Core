//! What goes through a core: servers behind it, and clients in front of it, which speak SOCKS5 to it.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Barrier, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crate::Result;

/// What goes through a core, again and again, and how far apart the bytes are that are looked at. All of them would take time.
const BYTE: u8 = 7;
const APART: usize = 997;
/// How many clients make connections at the same time, and how many threads answer them.
pub const CLIENTS: usize = 16;
/// How many addresses the core has for its clients, and the servers for the core. A system has some 28,000 ports to come from,
/// and keeps each for a minute after use. Once half of them went to one address it looks through all for every new
/// connection, which takes 400 µs in place of 16: that would be measured, and not a core. Real targets are many as well.
pub const SPREAD: usize = 16;
/// How much is read and written at once. It is more than either core takes, so that it does not hold them up.
const PIECE: usize = 256 * 1024;
/// Nothing here takes that long. A core that does not answer should be noticed.
const PATIENCE: Duration = Duration::from_secs(30);

/// The servers, which stay until the program ends.
pub struct Servers {
    /// Where they are.
    pub address: Ipv4Addr,
    /// Sends for as long as somebody reads.
    pub down: SocketAddr,
    /// Gives one byte, and reads for as long as somebody sends.
    pub up: SocketAddr,
    /// Where that one counts what comes on new connections. Each load has a place of its own, as bytes of the one before may
    /// still be on their way.
    came: Arc<Mutex<Arc<AtomicU64>>>,
    /// Each gives one byte back.
    pub echo: Vec<SocketAddr>,
    /// Gives one byte back, and stays there.
    pub quiet: SocketAddr,
    held: Arc<Mutex<Vec<TcpStream>>>,
}

impl Servers {
    pub fn start() -> Result<Self> {
        Self::start_at(own_address()?)
    }

    fn start_at(address: Ipv4Addr) -> Result<Self> {
        let came = Arc::<Mutex<Arc<AtomicU64>>>::default();
        let count_it = Arc::clone(&came);
        let held = Arc::new(Mutex::new(Vec::new()));
        let hold = Arc::clone(&held);
        Ok(Self {
            address,
            down: serve(address, 1, |mut stream| {
                thread::spawn(move || {
                    let piece = vec![BYTE; PIECE];
                    while stream.write_all(&piece).is_ok() {}
                });
            })?,
            came,
            up: serve(address, 1, move |mut stream| {
                let came = count_it.lock().unwrap_or_else(PoisonError::into_inner);
                let came = Arc::clone(&came);
                thread::spawn(move || {
                    let mut piece = vec![0; PIECE];
                    // Somebody reads from now on.
                    if stream.write_all(&[BYTE]).is_err() {
                        return;
                    }
                    while let Ok(count @ 1..) = stream.read(&mut piece) {
                        if !is_sound(&piece[..count]) {
                            // The client hears of it as an end.
                            return;
                        }
                        came.fetch_add(count as u64, Relaxed);
                    }
                });
            })?,
            echo: (0..SPREAD)
                .map(|_| {
                    serve(address, CLIENTS, |mut stream| {
                        if echo(&mut stream, |_| ()).is_ok() {
                            // The client closes first, as most do.
                            let _ = stream.read(&mut [0]);
                        }
                    })
                })
                .collect::<Result<_>>()?,
            quiet: serve(address, 1, move |mut stream| {
                // It is held before the client goes on. One that is broken is no loss.
                let _ = echo(&mut stream, |stream| {
                    let held = stream.try_clone();
                    let mut all = hold.lock().unwrap_or_else(PoisonError::into_inner);
                    all.extend(held);
                });
            })?,
            held,
        })
    }

    /// Closes the connections that were quiet.
    pub fn let_go(&self) {
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }
}

/// The address of this machine in its network, where the servers are, as the targets on a device are not on `127.0.0.1`
/// either. Both cores refuse a client that comes from the address and port of a connection which they have open to a target,
/// because it has to be their own. With clients and targets on the same address that hits one of some thousand by chance.
fn own_address() -> Result<Ipv4Addr> {
    // Nothing is sent. The system only looks up from where it would be.
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    let found = (socket.connect(("192.0.2.1", 9))).and_then(|()| socket.local_addr());
    match found.map(|address| address.ip()) {
        Ok(IpAddr::V4(address)) if !address.is_loopback() => Ok(address),
        _ => Err(
            "this needs an address of IPv4 and a way to other networks, even if nobody is there"
                .into(),
        ),
    }
}

/// Gives a byte back, after something else was done with the stream.
fn echo(stream: &mut TcpStream, first: impl FnOnce(&TcpStream)) -> io::Result<()> {
    stream.set_read_timeout(Some(PATIENCE))?;
    let mut byte = [0];
    stream.read_exact(&mut byte)?;
    first(stream);
    stream.write_all(&byte)
}

/// Has `threads` of them wait for connections, each of which does one after the other.
fn serve(
    address: Ipv4Addr,
    threads: usize,
    answer: impl Fn(TcpStream) + Send + Sync + 'static,
) -> Result<SocketAddr> {
    let listener = Arc::new(TcpListener::bind((address, 0))?);
    let target = listener.local_addr()?;
    let answer = Arc::new(answer);
    for _ in 0..threads {
        let (listener, answer) = (Arc::clone(&listener), Arc::clone(&answer));
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                // The network can reach this, and is not meant.
                if stream.peer_addr().is_ok_and(|peer| is_near(peer, address)) {
                    answer(stream);
                }
            }
        });
    }
    Ok(target)
}

/// Whether a client is on this machine: it comes from the address that it asked for.
fn is_near(peer: SocketAddr, address: Ipv4Addr) -> bool {
    peer.ip() == address
}

/// What a client asks a core for.
#[derive(Clone, Copy)]
pub struct Target<'a> {
    /// They are taken in turns.
    at: &'a [SocketAddr],
    named: bool,
}

impl<'a> Target<'a> {
    pub fn address(at: &'a [SocketAddr]) -> Self {
        Self { at, named: false }
    }

    /// By a name, another one each time, which the profiles say is this machine.
    pub fn name(at: &'a [SocketAddr]) -> Self {
        Self { at, named: true }
    }

    fn at(self, number: usize) -> SocketAddr {
        self.at[number % self.at.len()]
    }

    fn write(self, number: usize, to: &mut Vec<u8>) {
        let at = self.at(number);
        if self.named {
            let name = format!("t{number}.example.com");
            to.extend([3, name.len() as u8]);
            to.extend(name.bytes());
        } else if let IpAddr::V4(address) = at.ip() {
            to.push(1);
            to.extend(address.octets());
        }
        to.extend(at.port().to_be_bytes());
    }
}

/// Connects through a core, and waits for its word that it is done. Without one it goes to the target by itself.
fn connect(core: Option<u16>, target: Target, number: usize) -> Result<TcpStream> {
    let mut stream = match core {
        Some(port) => {
            let address = Ipv4Addr::new(127, 0, 0, 1 + (number % SPREAD) as u8);
            TcpStream::connect((address, port))?
        }
        None => TcpStream::connect(target.at(number))?,
    };
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(PATIENCE))?;
    stream.set_write_timeout(Some(PATIENCE))?;
    if core.is_none() {
        return Ok(stream);
    }
    stream.write_all(&[5, 1, 0])?;
    let mut answer = [0; 10];
    stream.read_exact(&mut answer[..2])?;
    if answer[..2] != [5, 0] {
        return Err("the core does not speak SOCKS5".into());
    }
    let mut request = vec![5, 1, 0];
    target.write(number, &mut request);
    stream.write_all(&request)?;
    stream.read_exact(&mut answer)?;
    if answer[..4] != [5, 0, 0, 1] {
        return Err(format!("the core answers {answer:?} to a request").into());
    }
    Ok(stream)
}

/// One connection that carries a byte there and back.
fn once(core: Option<u16>, target: Target, number: usize) -> Result<TcpStream> {
    let mut stream = connect(core, target, number)
        .map_err(|why| format!("connection {number} was not made: {why}"))?;
    let (sent, mut byte) = ([number as u8], [0]);
    (stream.write_all(&sent))
        .and_then(|()| stream.read_exact(&mut byte))
        .map_err(|why| format!("connection {number} did not give its byte back: {why}"))?;
    if byte != sent {
        return Err(format!("connection {number} gave another byte back").into());
    }
    Ok(stream)
}

/// A connection that was of use once, and says nothing from now on.
pub fn quiet(core: Option<u16>, at: SocketAddr, number: usize) -> Result<TcpStream> {
    once(core, Target::address(&[at]), number)
}

/// Whether nobody has closed any of them.
pub fn are_open(streams: &[TcpStream]) -> Result<bool> {
    for stream in streams {
        stream.set_nonblocking(true)?;
        let is_open = stream
            .peek(&mut [0])
            .is_err_and(|why| why.kind() == io::ErrorKind::WouldBlock);
        stream.set_nonblocking(false)?;
        if !is_open {
            return Ok(false);
        }
    }
    Ok(true)
}

fn is_sound(bytes: &[u8]) -> bool {
    bytes.iter().step_by(APART).all(|byte| *byte == BYTE)
}

/// Makes connections one after the other, and says how long each took until its first byte was back.
pub fn alone(core: Option<u16>, target: Target, count: usize) -> Result<Vec<Duration>> {
    (0..count)
        .map(|number| {
            let start = Instant::now();
            once(core, target, number)?;
            Ok(start.elapsed())
        })
        .collect()
}

/// Has several clients make `count` connections, and says how long all of it took.
pub fn crowd(core: Option<u16>, target: Target, count: usize) -> Result<Duration> {
    let next = AtomicUsize::new(0);
    let start = Instant::now();
    together(CLIENTS, |_| {
        loop {
            let number = next.fetch_add(1, Relaxed);
            if number >= count {
                return Ok(());
            }
            once(core, target, number)?;
        }
    })?;
    Ok(start.elapsed())
}

/// Reads from `count` connections for some time, and says how much there was and how long it took.
pub fn down(
    core: Option<u16>,
    servers: &Servers,
    count: usize,
    time: Duration,
) -> Result<(u64, Duration)> {
    let bytes = AtomicU64::new(0);
    flow(core, servers.down, count, time, &bytes, |stream, piece| {
        let count = stream.read(piece)?;
        if !is_sound(&piece[..count]) {
            return Err(io::Error::other("the core changed what went through it"));
        }
        bytes.fetch_add(count as u64, Relaxed);
        Ok(count)
    })
}

/// Writes to `count` connections for some time, in the same way. What counts is what came to the server.
pub fn up(
    core: Option<u16>,
    servers: &Servers,
    count: usize,
    time: Duration,
) -> Result<(u64, Duration)> {
    let write = |stream: &mut TcpStream, piece: &mut [u8]| stream.write(piece);
    let bytes = Arc::<AtomicU64>::default();
    *servers.came.lock().unwrap_or_else(PoisonError::into_inner) = Arc::clone(&bytes);
    flow(core, servers.up, count, time, &bytes, write)
}

fn flow(
    core: Option<u16>,
    at: SocketAddr,
    count: usize,
    time: Duration,
    bytes: &AtomicU64,
    step: impl Fn(&mut TcpStream, &mut [u8]) -> io::Result<usize> + Sync,
) -> Result<(u64, Duration)> {
    let done = AtomicBool::new(false);
    let streams: Vec<_> = (0..count)
        .map(|_| {
            // Both servers say something first. Only then is there a way, and somebody at its end.
            let mut stream = connect(core, Target::address(&[at]), 0)?;
            stream.read_exact(&mut [0])?;
            Ok(Mutex::new(stream))
        })
        .collect::<Result<_>>()?;
    let ready = Barrier::new(count);
    let before = bytes.load(Relaxed);
    let start = Instant::now();
    // Whoever sees first that the time is over says how much there was then.
    let end = Mutex::new(None);
    together(count, |number| {
        let mut stream = streams[number]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut piece = vec![BYTE; PIECE];
        ready.wait();
        while !done.load(Relaxed) {
            if step(&mut stream, &mut piece)? == 0 {
                return Err("the core closed a connection that was in use".into());
            }
            let (so_far, took) = (bytes.load(Relaxed) - before, start.elapsed());
            // On a busy machine the other end may not have had its turn yet, which is not the same as a loss.
            let is_over = took >= if so_far > 0 { time } else { 20 * time };
            if is_over && !done.swap(true, Relaxed) {
                let all = (so_far, took);
                *end.lock().unwrap_or_else(PoisonError::into_inner) = Some(all);
            }
        }
        Ok(())
    })?;
    match end.into_inner().unwrap_or_else(PoisonError::into_inner) {
        Some((0, _)) | None => Err("nothing arrived".into()),
        Some(all) => Ok(all),
    }
}

/// Does something in several threads, and gives the first thing that went wrong.
fn together(count: usize, work: impl Fn(usize) -> Result<()> + Sync) -> Result<()> {
    let work = &work;
    thread::scope(|scope| {
        let all: Vec<_> = (0..count)
            .map(|number| scope.spawn(move || work(number)))
            .collect();
        // Every one is waited for, so that none is left at work.
        let ends: Vec<_> = (all.into_iter())
            .map(|one| one.join().unwrap_or_else(|_| Err("a client broke".into())))
            .collect();
        ends.into_iter().collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::{Way, listen};
    use crate::wait_for;

    /// What a core may do to what goes through it.
    #[derive(Clone, Copy, PartialEq)]
    enum Does {
        PassOn,
        Lose,
        Change,
    }

    fn pass(mut from: TcpStream, mut to: TcpStream, does: Does) {
        let mut piece = vec![0; PIECE];
        while let Ok(count @ 1..) = from.read(&mut piece) {
            if does == Does::Lose {
                continue;
            }
            if does == Does::Change {
                piece[..count].iter_mut().for_each(|byte| *byte ^= 1);
            }
            if to.write_all(&piece[..count]).is_err() {
                break;
            }
        }
        let _ = to.shutdown(std::net::Shutdown::Write);
    }

    fn relay(way: Way) -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listen(listener, way, 8).unwrap();
        port
    }

    /// A core that breaks what it is given.
    fn stand_in(up: Does, down: Does) -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for mut client in listener.incoming().flatten() {
                thread::spawn(move || {
                    let mut head = [0; 13];
                    client.read_exact(&mut head[..3]).unwrap();
                    client.write_all(&[5, 0]).unwrap();
                    client.read_exact(&mut head[..10]).unwrap();
                    let [.., a, b, c, d, high, low, _, _, _] = head;
                    let port = u16::from_be_bytes([high, low]);
                    let target = TcpStream::connect((Ipv4Addr::new(a, b, c, d), port)).unwrap();
                    client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
                    let (from, to) = (client.try_clone().unwrap(), target.try_clone().unwrap());
                    thread::spawn(move || pass(from, to, up));
                    pass(target, client, down);
                });
            }
        });
        port
    }

    #[test]
    fn what_arrives_counts() {
        let servers = Servers::start_at(Ipv4Addr::LOCALHOST).unwrap();
        let time = Duration::from_millis(200);
        for core in [None, Some(relay(Way::Copy)), Some(relay(Way::Splice))] {
            for count in [1, 4] {
                for flow in [down, up] {
                    let (bytes, took) = flow(core, &servers, count, time).unwrap();
                    assert!(bytes > 0 && took >= time, "{bytes} {took:?}");
                }
            }
            assert_eq!(
                alone(core, Target::address(&servers.echo), 20)
                    .unwrap()
                    .len(),
                20
            );
            crowd(core, Target::address(&servers.echo), 40).unwrap();
            let all: Vec<_> = (0..5)
                .map(|at| quiet(core, servers.quiet, at).unwrap())
                .collect();
            assert_eq!(servers.held.lock().unwrap().len(), all.len());
            assert!(are_open(&all).unwrap());
            servers.let_go();
            wait_for("the end of them", || Ok(!are_open(&all)?)).unwrap();
        }
        let lost = Some(stand_in(Does::Lose, Does::PassOn));
        let why = up(lost, &servers, 1, time).unwrap_err();
        assert_eq!(why.to_string(), "nothing arrived");
        let changed = Some(stand_in(Does::Change, Does::PassOn));
        assert!(up(changed, &servers, 1, time).is_err());
        // What comes late counts for nobody else.
        let mut late = connect(None, Target::address(&[servers.up]), 0).unwrap();
        late.read_exact(&mut [0]).unwrap();
        let why = thread::scope(|scope| {
            let lost = scope.spawn(|| up(lost, &servers, 1, time).unwrap_err().to_string());
            while !lost.is_finished() {
                late.write_all(&[BYTE]).unwrap();
                thread::sleep(Duration::from_millis(1));
            }
            lost.join().unwrap()
        });
        assert_eq!(why, "nothing arrived");
        let changed = Some(stand_in(Does::PassOn, Does::Change));
        let why = down(changed, &servers, 1, time).unwrap_err();
        assert_eq!(why.to_string(), "the core changed what went through it");
        assert!(alone(changed, Target::address(&servers.echo), 1).is_err());
    }

    #[test]
    fn the_servers_are_for_this_machine() {
        let address = Ipv4Addr::new(192, 0, 2, 1);
        assert!(is_near("192.0.2.1:5000".parse().unwrap(), address));
        assert!(!is_near("192.0.2.2:5000".parse().unwrap(), address));
        // Whoever asks for the second address of the loop comes from the first one.
        for (last, expected) in [(1, 1), (2, 0)] {
            let at = Ipv4Addr::new(127, 0, 0, last);
            let at = serve(at, 1, |mut stream| drop(stream.write_all(&[BYTE]))).unwrap();
            let mut stream = TcpStream::connect(at).unwrap();
            assert_eq!(stream.read(&mut [0]).unwrap_or(0), expected, "{last}");
        }
    }

    #[test]
    fn a_target_is_written_as_socks5_says() {
        let (mut address, mut name) = (Vec::new(), Vec::new());
        Target::address(&["192.0.2.7:4660".parse().unwrap()]).write(5, &mut address);
        assert_eq!(address, [1, 192, 0, 2, 7, 0x12, 0x34]);
        Target::name(&["192.0.2.7:80".parse().unwrap()]).write(5, &mut name);
        assert_eq!(name, b"\x03\x0et5.example.com\x00\x50");
    }

    #[test]
    fn what_goes_wrong_in_one_thread_is_told() {
        let end = together(4, |number| match number {
            2 => Err("no".into()),
            _ => Ok(()),
        });
        assert_eq!(end.unwrap_err().to_string(), "no");
        assert!(together(4, |_| Ok(())).is_ok());
    }
}
