//! Lets clients talk to the core as `parity/traffic` has it, and compares what they read with the answers of the reference.

use std::collections::{BTreeMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::ops::{Deref, Range, RangeInclusive};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use std::{fmt, io};

use clash_core::Core;
use clash_core::config::raw::Profile;
use clash_core::config::{Config, Surroundings};
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::runtime::Runtime;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;

mod common;

use common::{names, read};

const PATIENCE: Duration = Duration::from_secs(7);
/// How long the core may take for what it does once a client has its answer.
const SETTLING: Duration = Duration::from_millis(500);

#[derive(Deserialize)]
struct Cases {
    cases: BTreeMap<String, Case>,
}

#[derive(Clone, Deserialize)]
struct Case {
    profile: String,
    script: Vec<Vec<String>>,
}

#[derive(Deserialize)]
struct Answers {
    cases: BTreeMap<String, Answer>,
}

#[derive(Debug, Default, Deserialize, PartialEq)]
struct Answer {
    read: Vec<String>,
    #[serde(default)]
    web: Vec<String>,
    #[serde(default)]
    names: Vec<String>,
}

fn to_bytes(text: &str) -> Vec<u8> {
    text.chars()
        .map(|c| u8::try_from(u32::from(c)).expect("a byte"))
        .collect()
}

fn from_bytes(bytes: &[u8]) -> String {
    bytes.iter().copied().map(char::from).collect()
}

/// What is around a core: servers, and names for their addresses.
#[derive(Default)]
struct World {
    names: Vec<(String, String)>,
    /// Those of the servers of DNS, whose ports the system picks. No answer names one, so what a client reads is not
    /// searched for them: there they could only be found by chance.
    unseen: Vec<(String, String)>,
    asked: Mutex<Vec<String>>,
    /// What the servers of DNS were asked.
    looked: names::Notes,
    count: Mutex<usize>,
}

/// What stands for a port in a script, and what it is there.
fn names_of(name: &str, port: u16) -> Vec<(String, String)> {
    let port_bytes = from_bytes(&port.to_be_bytes());
    let mut names = vec![
        (format!("${name}::"), port_bytes.clone()),
        (format!("${name}:"), format!("\u{7f}\0\0\u{1}{port_bytes}")),
    ];
    if name.chars().all(|c| c.is_ascii_uppercase()) {
        names.push((format!("${name}"), port.to_string()));
    } else {
        names.push((format!("${name}"), format!("127.0.0.1:{port}")));
        names.push((format!("%{name}"), port.to_string()));
    }
    names
}

impl World {
    fn name(&mut self, name: &str, port: u16) {
        self.names.extend(names_of(name, port));
    }

    fn fill(&self, text: &str) -> String {
        (self.names.iter().chain(&self.unseen)).fold(text.to_owned(), |text, (name, value)| {
            text.replace(name, value)
        })
    }

    /// Puts the names back. At each place the first that fits counts, as in the oracle.
    fn hide(&self, text: &str) -> String {
        let mut out = String::new();
        let mut rest = text;
        while let Some(c) = rest.chars().next() {
            match self
                .names
                .iter()
                .find(|(_, value)| rest.starts_with(value.as_str()))
            {
                Some((name, value)) => {
                    out.push_str(name);
                    rest = &rest[value.len()..];
                }
                None => {
                    out.push(c);
                    rest = &rest[c.len_utf8()..];
                }
            }
        }
        out
    }

    /// Whether each name in what is to be read comes back, and no other. The bytes of a port may be in it by chance, and two
    /// servers may have the same number.
    fn fits(&self, want: &Answer) -> bool {
        (want.read.iter().chain(&want.web)).all(|text| self.hide(&self.fill(text)) == *text)
    }
}

struct Head {
    line: String,
    fields: Vec<String>,
}

impl Head {
    fn get(&self, name: &str) -> &str {
        let field = self
            .fields
            .iter()
            .find_map(|field| field.strip_prefix(name)?.strip_prefix(": "));
        field.unwrap_or_default()
    }

    fn show(&self) -> String {
        let mut parts = vec![self.line.clone()];
        parts.extend(self.fields.iter().cloned());
        parts.join(" | ")
    }
}

type Reader = BufReader<OwnedReadHalf>;

async fn read_line(reader: &mut Reader) -> io::Result<String> {
    let mut line = Vec::new();
    reader.read_until(b'\n', &mut line).await?;
    if line.last() != Some(&b'\n') {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(from_bytes(&line).trim_end_matches(['\r', '\n']).to_owned())
}

/// Reads a head into `head`, so that what was read of it is there even if the connection ends.
async fn read_head(reader: &mut Reader, head: &mut Head) -> io::Result<()> {
    loop {
        let line = read_line(reader).await?;
        if line.is_empty() {
            head.fields.sort_unstable();
            return Ok(());
        }
        if head.line.is_empty() {
            head.line = line;
        } else {
            let (name, value) = line.split_once(':').unwrap_or((&line, ""));
            head.fields
                .push(format!("{}: {}", name.to_lowercase(), value.trim()));
        }
    }
}

async fn read_chunks(reader: &mut Reader, body: &mut String) -> io::Result<()> {
    loop {
        let line = read_line(reader).await?;
        let size = usize::from_str_radix(line.trim(), 16).map_err(io::Error::other)?;
        let mut bytes = vec![0; size + 2];
        reader.read_exact(&mut bytes).await?;
        if size == 0 {
            return Ok(());
        }
        body.push_str(&from_bytes(&bytes[..size]));
    }
}

/// Answers by the path. It notes what it was asked, and on which connection.
async fn web(world: Arc<World>, stream: TcpStream) -> io::Result<()> {
    let number = {
        let mut count = world.count.lock().expect("no panic");
        *count += 1;
        *count
    };
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    loop {
        let mut head = Head {
            line: String::new(),
            fields: Vec::new(),
        };
        read_head(&mut reader, &mut head).await?;
        if head.line.contains("/eager ") {
            // It has enough of it before the body is there.
            let answer = b"HTTP/1.1 413 Too Much\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            writer.write_all(answer).await?;
            tokio::time::sleep(Duration::from_millis(200)).await;
            return Ok(());
        }
        let mut body = String::new();
        if let Ok(length) = head.get("content-length").parse() {
            let mut bytes = vec![0; length];
            reader.read_exact(&mut bytes).await?;
            body = from_bytes(&bytes);
        } else if head.get("transfer-encoding") == "chunked" {
            read_chunks(&mut reader, &mut body).await?;
        }
        let line = world.hide(&format!("#{number} {} <{body}>", head.show()));
        world.asked.lock().expect("no panic").push(line);
        let path = head.line.split(' ').nth(1).unwrap_or_default();
        let path = path
            .strip_prefix('/')
            .unwrap_or(path)
            .split('?')
            .next()
            .unwrap_or_default();
        let (answer, ends) = match path {
            "" => (
                "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-One: 1\r\nConnection: X-One\r\n\r\nhello",
                false,
            ),
            "empty" => ("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", false),
            "nothing" => ("HTTP/1.1 204 No Content\r\n\r\n", false),
            "chunks" => (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6;x=y\r\n world\r\n0\r\n\r\n",
                false,
            ),
            "control" => (
                "HTTP/1.1 200 OK\r\nX-A: a\x01b\r\nContent-Length: 2\r\n\r\nok",
                false,
            ),
            "return" => (
                "HTTP/1.1 200 OK\r\nX-A: a\rX-B: b\r\nContent-Length: 2\r\n\r\nok",
                false,
            ),
            "both" => (
                "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
                false,
            ),
            "same" => (
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok",
                false,
            ),
            "trailer" => (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sum\r\n\r\n5\r\nhello\r\n0\r\nX-Sum: 7\r\n\r\n",
                false,
            ),
            "head" => ("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", false),
            "moved" => (
                "HTTP/1.1 302 Found\r\nLocation: http://server.example/\r\nContent-Length: 0\r\n\r\n",
                false,
            ),
            "early" => (
                "HTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                false,
            ),
            "switch" => (
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: echo\r\nConnection: Upgrade\r\n\r\n",
                false,
            ),
            "refuse" => (
                "HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\n\r\nno",
                false,
            ),
            "broken" => ("HTTP/1.1 2x0 what\r\n\r\n", false),
            "end" => ("HTTP/1.1 200 OK\r\n\r\nuntil the end", true),
            "last" => (
                "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nlast",
                true,
            ),
            "old" => ("HTTP/1.0 200 OK\r\nContent-Length: 3\r\n\r\nold", true),
            "short" => ("HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nnot all", true),
            "bad-length" => ("HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n", false),
            "hangup" => return Ok(()),
            _ => ("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", false),
        };
        writer.write_all(answer.as_bytes()).await?;
        if path == "switch" {
            tokio::io::copy(&mut reader, &mut writer).await?;
            return Ok(());
        }
        if ends {
            return Ok(());
        }
    }
}

/// The ports of these tests. Runs at the same time are kept apart by claims. Everybody else is kept away by what `unused`
/// holds, and by where these lie: a system gives out ports from 32768 (Linux) or 49152 (macOS) on by itself, if nobody has
/// set it up in another way. The oracle takes its own from 20000 to 25999, which the claims stay below, too.
const PORTS: Range<u16> = 10_000..14_999;
/// As long as a port is in use, someone listens on the one that lies this far above it.
const CLAIMS: u16 = 5_000;
/// Nobody's port. Who has claimed it has the turn.
#[cfg(not(target_os = "linux"))]
const TURN: u16 = PORTS.end;

/// Ports that are taken from `PORTS`, each by nobody else, in this run of the tests and in any other. A claim ends with
/// the process at the latest, however that ends.
#[derive(Default)]
struct Claims(Vec<std::net::TcpListener>);

/// A port that nobody gets, by choice or from the system, until the core opens it.
struct Hold {
    /// Bound as the core will do it, and never listening. On Linux the core can open the port beside it, while the system
    /// gives a port at which anybody is bound to nobody, neither for a connection nor for a server.
    streams: Option<TcpSocket>,
    /// For packets. At 127.0.0.1 nothing can be open beside it, not even the core.
    packets: Option<std::net::UdpSocket>,
}

impl Hold {
    /// Lets the core open the port, and keeps what can be kept beside that.
    ///
    /// On Linux the port is then held for packets at 127.0.0.2. The system gives it to no socket for all addresses while
    /// that is there, only to one that asks for a port of 127.0.0.1 itself, and nothing here does that for packets.
    ///
    /// macOS has no such address, and does not refuse a connection to a port that is only bound. It needs neither, as none
    /// of the ports that the system gives out is used there.
    fn let_go(self) -> io::Result<Self> {
        let (mut streams, mut packets) = (None, None);
        if let (true, Some(own)) = (cfg!(target_os = "linux"), &self.packets) {
            let port = own.local_addr()?.port();
            streams = self.streams;
            packets = match std::net::UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), port)) {
                // Whoever has it there keeps the others away, too.
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => None,
                beside => Some(beside?),
            };
        }
        Ok(Self { streams, packets })
    }
}

/// Fails with `AddrInUse` if somebody has the port, for streams or packets. Until the end of what it gives nobody else can
/// have it. What the core can open is free here, too: a connection of an earlier run that still waits is no obstacle.
fn unused(port: u16) -> io::Result<Hold> {
    let (own, all) = ((Ipv4Addr::LOCALHOST, port), (Ipv4Addr::UNSPECIFIED, port));
    let streams = TcpSocket::new_v4()?;
    streams.set_reuseaddr(true)?;
    streams.bind(all.into())?;
    // macOS does not see at all addresses who listens at one of them.
    std::net::TcpListener::bind(own)?;
    let packets = std::net::UdpSocket::bind(own)?;
    Ok(Hold {
        streams: Some(streams),
        packets: Some(packets),
    })
}

/// Fails with `AddrInUse` if somebody works with the port, whether it is open already or not.
fn claim(port: u16) -> io::Result<std::net::TcpListener> {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port + CLAIMS))
}

/// What the system gives out by itself, if that cannot be held against it.
#[cfg(target_os = "linux")]
static GIVEN_OUT: RangeInclusive<u16> = RangeInclusive::new(1, 0);
#[cfg(not(target_os = "linux"))]
static GIVEN_OUT: LazyLock<RangeInclusive<u16>> = LazyLock::new(|| {
    let names = ["first", "last"].map(|name| format!("net.inet.ip.portrange.{name}"));
    let said = std::process::Command::new("sysctl")
        .arg("-n")
        .args(names)
        .output();
    let said = String::from_utf8(said.expect("sysctl").stdout).expect("text");
    let mut ends: Vec<u16> = (said.split_whitespace())
        .map(|end| end.parse().expect("a port"))
        .collect();
    ends.sort_unstable();
    ends[0]..=ends[1]
});

/// Reads until the other side is gone, in whatever way.
async fn end_of(mut stream: impl AsyncRead + Unpin) {
    let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
}

/// The turn among all that go on in this run and in others on this machine. Its name is not one of a port, so that the system cannot give it to anybody, and
/// it ends with the process at the latest.
#[cfg(target_os = "linux")]
mod turn {
    use std::io;
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};

    pub type Turn = UnixListener;

    fn name() -> io::Result<SocketAddr> {
        SocketAddr::from_abstract_name("clash-core/tests/traffic")
    }

    pub fn take() -> io::Result<Turn> {
        UnixListener::bind_addr(&name()?)
    }

    pub async fn wait() -> io::Result<()> {
        let stream = UnixStream::connect_addr(&name()?)?;
        stream.set_nonblocking(true)?;
        super::end_of(tokio::net::UnixStream::from_std(stream)?).await;
        Ok(())
    }
}
#[cfg(not(target_os = "linux"))]
mod turn {
    use std::{io, net};

    pub type Turn = net::TcpListener;

    pub fn take() -> io::Result<Turn> {
        super::claim(super::TURN)
    }

    pub async fn wait() -> io::Result<()> {
        let there = (net::Ipv4Addr::LOCALHOST, super::TURN + super::CLAIMS);
        super::end_of(tokio::net::TcpStream::connect(there).await?).await;
        Ok(())
    }
}

/// Only who has the turn waits for ports that others have while it has some itself.
///
/// So no two wait for each other for good. What it waits for are ports of a world that is complete, which needs no other one
/// and ends, or of a world that is made without the turn. That one gets all its ports at once, or lets go of them and only
/// then waits for the turn. It does so once, so nobody with the turn is passed over for ever either.
struct Turn {
    /// What it got so far. To wait for one of these would be to wait for itself.
    taken: HashSet<u16>,
    _turn: turn::Turn,
}

impl Turn {
    async fn come() -> io::Result<Self> {
        let turn = loop {
            match turn::take() {
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => {}
                taken => break taken?,
            }
            match turn::wait().await {
                Err(error) if is_gone(&error) => {}
                ended => ended?,
            }
        };
        Ok(Self {
            taken: HashSet::new(),
            _turn: turn,
        })
    }

    /// Comes back when one of these ports may be free. Gives the reason back if nobody is there to wait for.
    async fn wait(&self, missed: Missed) -> io::Result<()> {
        let others = (missed.claimed.iter().copied()).filter(|port| !self.taken.contains(port));
        if one_ends(others).await? {
            return Ok(());
        }
        Err(io::Error::other(missed))
    }
}

/// Takes a port as `Site::take` does. With the turn it waits if others of these tests have all that fit.
async fn take<T>(
    turn: &mut Option<Turn>,
    site: &mut Site<'_>,
    name: &str,
    open: impl Fn(u16) -> io::Result<T>,
) -> io::Result<T> {
    loop {
        match (site.take(name, &open), &mut *turn) {
            (Ok(opened), Some(turn)) => {
                turn.taken.extend(site.claims.ports());
                return Ok(opened);
            }
            (Err(error), Some(turn)) => turn.wait(error.downcast()?).await?,
            (result, None) => return result,
        }
    }
}

/// Whether an error means that nobody listens there, or not any longer. macOS only says so after a while if a port is bound.
fn is_gone(error: &io::Error) -> bool {
    use io::ErrorKind as Kind;
    matches!(
        error.kind(),
        Kind::ConnectionAborted
            | Kind::ConnectionRefused
            | Kind::ConnectionReset
            | Kind::NotConnected
            | Kind::TimedOut
    )
}

/// Connects to whoever has claimed a port. If nobody listens there, the system may connect a socket with itself.
async fn reach(port: u16) -> io::Result<Option<TcpStream>> {
    let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port + CLAIMS)).await?;
    let is_own = stream.local_addr()? == stream.peer_addr()?;
    Ok((!is_own).then_some(stream))
}

/// Waits until a claim ends. Gives `false` if there is none, but only a connection of somebody else at its place.
async fn ends(port: u16) -> io::Result<bool> {
    match reach(port).await {
        Ok(Some(stream)) => {
            end_of(stream).await;
            Ok(true)
        }
        Err(error) if !is_gone(&error) => Err(error),
        _ => Ok(claim(port).is_ok()),
    }
}

/// Waits until one of these claims ends. Gives `false` if nobody is there to wait for.
async fn one_ends(mut claimed: impl Iterator<Item = u16>) -> io::Result<bool> {
    /// Each costs an open file, and any one will do.
    const AT_ONCE: usize = 32;
    let mut all: JoinSet<_> = claimed.by_ref().take(AT_ONCE).map(ends).collect();
    while let Some(ended) = all.join_next().await {
        if ended.expect("no panic")? {
            return Ok(true);
        }
        all.extend(claimed.next().map(ends));
    }
    Ok(false)
}

/// Why there is no port for a server.
#[derive(Debug)]
struct Missed {
    name: String,
    /// Those that fit, and that somebody has claimed.
    claimed: Vec<u16>,
    /// Those that fit, and that somebody has who knows nothing of claims.
    in_use: Vec<u16>,
    /// How many were not looked at, as the system may give them to anybody.
    given_out: usize,
}

impl fmt::Display for Missed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            name,
            claimed,
            in_use,
            given_out,
        } = self;
        let fit = claimed.len() + in_use.len();
        write!(f, "no port for {name}: {fit} of {PORTS:?} fit the answer, ")?;
        let count = claimed.len();
        write!(f, "{count} are claimed {claimed:?}, ")?;
        let count = in_use.len();
        write!(f, "{count} are in use by others {in_use:?}, ")?;
        write!(f, "and {given_out} more are for the system to give out")
    }
}

impl std::error::Error for Missed {}

/// Whether the bytes of a port may be a part of an address as text. Such a port would be seen in the address of every other
/// server, and none that is taken after it would fit.
fn is_like_an_address(port: u16) -> bool {
    let bytes = port.to_be_bytes();
    bytes.iter().all(|byte| b"0123456789.:".contains(byte))
}

/// The ports whose number stands in an answer, as text or as bytes.
fn standing_in(want: &Answer) -> HashSet<u16> {
    let mut ports = HashSet::new();
    for text in want.read.iter().chain(&want.web) {
        let bytes = to_bytes(text);
        ports.extend((bytes.windows(2)).map(|pair| u16::from_be_bytes([pair[0], pair[1]])));
        // All of `PORTS` have five digits.
        let digits = (bytes.windows(5)).filter(|five| five.iter().all(u8::is_ascii_digit));
        ports.extend(digits.filter_map(|five| from_bytes(five).parse::<u16>().ok()));
    }
    ports
}

impl Claims {
    fn ports(&self) -> impl Iterator<Item = u16> {
        let addresses = self.0.iter().map(|claim| claim.local_addr());
        addresses.map(|address| address.expect("an address").port() - CLAIMS)
    }
}

/// What a world is built with.
struct Site<'a> {
    world: World,
    claims: Claims,
    want: &'a Answer,
    /// None of these fits. Without them that would show as well, but each would cost a search of the whole answer.
    standing: HashSet<u16>,
    /// None of these is out of reach for others, nor is one whose claim would be among them.
    given_out: RangeInclusive<u16>,
}

impl<'a> Site<'a> {
    fn new(want: &'a Answer) -> Self {
        Self {
            world: World::default(),
            claims: Claims::default(),
            want,
            standing: standing_in(want),
            given_out: GIVEN_OUT.clone(),
        }
    }

    /// Takes a port that fits the answer, and opens it. One that somebody else has is passed over. Fails with `Missed` if
    /// there is none.
    fn take<T>(&mut self, name: &str, open: impl Fn(u16) -> io::Result<T>) -> io::Result<T> {
        /// Where the next one is looked for. Runs at the same time start at different places.
        static NEXT: LazyLock<AtomicU32> =
            LazyLock::new(|| AtomicU32::new(std::process::id().wrapping_mul(1009)));
        let count = u32::try_from(PORTS.len()).expect("a count of ports");
        let mut missed = Missed {
            name: name.to_owned(),
            claimed: Vec::new(),
            in_use: Vec::new(),
            given_out: 0,
        };
        let start = NEXT.load(Relaxed) % count;
        for at in start..start + count {
            let port = PORTS.start + u16::try_from(at % count).expect("a port");
            if self.standing.contains(&port) || is_like_an_address(port) {
                continue;
            }
            if [port, port + CLAIMS]
                .iter()
                .any(|port| self.given_out.contains(port))
            {
                missed.given_out += 1;
                continue;
            }
            let known = self.world.names.len();
            self.world.name(name, port);
            // Beside what stands around it, or beside another port, it may look like something else.
            if self.world.fits(self.want) {
                let is_in_use = |error: &io::Error| error.kind() == io::ErrorKind::AddrInUse;
                match claim(port).map(|claim| (open(port), claim)) {
                    Ok((Ok(opened), claim)) => {
                        self.claims.0.push(claim);
                        NEXT.store(at + 1, Relaxed);
                        return Ok(opened);
                    }
                    Err(error) if is_in_use(&error) => missed.claimed.push(port),
                    Ok((Err(error), _)) if is_in_use(&error) => missed.in_use.push(port),
                    Err(error) | Ok((Err(error), _)) => return Err(error),
                }
            }
            self.world.names.truncate(known);
        }
        Err(io::Error::other(missed))
    }
}

/// The runtime of the servers of a world. They end with it, those of DNS as well, and so does every connection to them.
struct Servers(Option<Runtime>);

impl Servers {
    fn new() -> io::Result<Self> {
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        Ok(Self(Some(builder.worker_threads(1).enable_all().build()?)))
    }

    fn spawn<T: Send + 'static>(
        &self,
        server: impl Future<Output = T> + Send + 'static,
    ) -> JoinHandle<T> {
        self.0.as_ref().expect("a runtime").spawn(server)
    }
}

impl Drop for Servers {
    fn drop(&mut self) {
        // To wait for the end is not allowed here. Who takes one of the ports next looks whether it is closed.
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}

/// A world with its servers. After it others may have its ports.
struct Place {
    world: Arc<World>,
    /// The ports that the core may open, and the one that nobody does.
    holds: Vec<(&'static str, Hold)>,
    _servers: Servers,
    _claims: Claims,
}

impl Place {
    fn let_go(&mut self) -> io::Result<()> {
        for (name, hold) in std::mem::take(&mut self.holds) {
            self.holds.push((name, hold.let_go()?));
        }
        Ok(())
    }

    /// Lets the core open its ports, and looks whether it got all that it wanted.
    async fn open(&mut self, core: &Core) -> io::Result<()> {
        self.let_go()?;
        let mut lines = core.hub.now().log.listen();
        core.open().await;
        while let Ok(line) = lines.try_recv() {
            if line.text.contains(" error: listen ") {
                return Err(io::Error::other(line.text));
            }
        }
        // The others are open now, or nobody uses them.
        self.holds.retain(|(name, _)| *name == "nobody");
        Ok(())
    }
}

impl Deref for Place {
    type Target = Arc<World>;

    fn deref(&self) -> &Arc<World> {
        &self.world
    }
}

fn listen(port: u16) -> io::Result<std::net::TcpListener> {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

fn receive(port: u16) -> io::Result<std::net::UdpSocket> {
    let packets = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port))?;
    packets.set_nonblocking(true)?;
    Ok(packets)
}

/// Makes a world whose ports fit the answer.
async fn build(want: &Answer) -> io::Result<Place> {
    match build_in(&mut None, want).await {
        Err(error) if error.get_ref().is_some_and(|why| why.is::<Missed>()) => {
            build_in(&mut Some(Turn::come().await?), want).await
        }
        built => built,
    }
}

/// Who wants several worlds at once makes them in one turn. To wait for a turn with a world at hand could be for good.
async fn build_in(turn: &mut Option<Turn>, want: &Answer) -> io::Result<Place> {
    let mut site = Site::new(want);
    let echo = take(turn, &mut site, "echo", listen).await?;
    let web_server = take(turn, &mut site, "web", listen).await?;
    let packets = take(turn, &mut site, "packets", receive).await?;
    let mut holds = Vec::new();
    for name in ["nobody", "MIXED", "HTTP", "SOCKS", "OTHER", "DNS"] {
        holds.push((name, take(turn, &mut site, name, unused).await?));
    }
    let Site {
        mut world, claims, ..
    } = site;
    let servers = Servers::new()?;
    let looked = Arc::clone(&world.looked);
    let of_names = servers.spawn(async move { names::serve(&looked).await });
    for (name, port) in of_names.await.map_err(io::Error::other)?? {
        world.unseen.extend(names_of(name, port));
    }
    let world = Arc::new(world);
    servers.spawn(async move {
        let echo = TcpListener::from_std(echo).expect("a listener");
        while let Ok((mut stream, _)) = echo.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                tokio::io::copy(&mut reader, &mut writer).await
            });
        }
    });
    let own = Arc::clone(&world);
    servers.spawn(async move {
        let web_server = TcpListener::from_std(web_server).expect("a listener");
        while let Ok((stream, _)) = web_server.accept().await {
            tokio::spawn(web(Arc::clone(&own), stream));
        }
    });
    servers.spawn(async move {
        let packets = UdpSocket::from_std(packets).expect("a socket");
        let mut buffer = vec![0; 65535];
        while let Ok((count, from)) = packets.recv_from(&mut buffer).await {
            let answer = [b"re: ", &buffer[..count]].concat();
            let _ = packets.send_to(&answer, from).await;
        }
    });
    Ok(Place {
        world,
        holds,
        _servers: servers,
        _claims: claims,
    })
}

/// Adds how a read went on to what was read.
fn ended(text: String, result: Result<io::Result<()>, tokio::time::error::Elapsed>) -> String {
    match result {
        Ok(Ok(())) => text,
        Ok(Err(_)) => text + "<ends>",
        Err(_) => text + "<waits>",
    }
}

/// A client for packets. It asks for a port of all addresses, as the system could give it one that a core is about to open if
/// it asked for one of 127.0.0.1. `Hold` has more on that.
async fn packet_client() -> io::Result<UdpSocket> {
    UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await
}

async fn play(world: &World, script: &[Vec<String>]) -> io::Result<Vec<String>> {
    let mut client: Option<(Reader, OwnedWriteHalf)> = None;
    let packets = packet_client().await?;
    let mut read = Vec::new();
    for step in script {
        let argument = world.fill(step.get(1).map_or("", String::as_str));
        let port = |text: &str| text.parse::<u16>().map_err(io::Error::other);
        let opened = client.as_mut().ok_or(io::ErrorKind::NotConnected);
        match step[0].as_str() {
            "open" => {
                let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port(&argument)?)).await?;
                let (reader, writer) = stream.into_split();
                client = Some((BufReader::new(reader), writer));
            }
            "send" => {
                // The core may have ended the connection. The next read shows it.
                let _ = opened?.1.write_all(&to_bytes(&argument)).await;
            }
            "shut" => opened?.1.shutdown().await?,
            "pause" => tokio::time::sleep(Duration::from_millis(100)).await,
            "read" => {
                let reader = &mut opened?.0;
                let count: usize = argument.parse().map_err(io::Error::other)?;
                let mut bytes = Vec::new();
                let result = timeout(PATIENCE, async {
                    while bytes.len() < count {
                        if (&mut *reader)
                            .take((count - bytes.len()) as u64)
                            .read_buf(&mut bytes)
                            .await?
                            == 0
                        {
                            return Err(io::ErrorKind::UnexpectedEof.into());
                        }
                    }
                    Ok(())
                });
                let result = result.await;
                read.push(world.hide(&ended(from_bytes(&bytes), result)));
            }
            "head" => {
                let mut head = Head {
                    line: String::new(),
                    fields: Vec::new(),
                };
                let result = timeout(PATIENCE, read_head(&mut opened?.0, &mut head)).await;
                read.push(world.hide(&ended(head.show(), result)));
            }
            "chunks" => {
                let mut body = String::new();
                let result = timeout(PATIENCE, read_chunks(&mut opened?.0, &mut body)).await;
                read.push(world.hide(&ended(body, result)));
            }
            "rest" => {
                let mut bytes = Vec::new();
                let result = timeout(PATIENCE, opened?.0.read_to_end(&mut bytes)).await;
                let result = result.map(|_| Err(io::ErrorKind::UnexpectedEof.into()));
                read.push(world.hide(&ended(from_bytes(&bytes), result)));
            }
            "ask" => {
                let socket = packet_client().await?;
                let to = SocketAddr::from((Ipv4Addr::LOCALHOST, port(&argument)?));
                socket.send_to(&names::question(&step[2..]), to).await?;
                let mut answer = vec![0; 65535];
                let received = timeout(PATIENCE, socket.recv(&mut answer)).await;
                read.push(match received {
                    Ok(Ok(count)) => names::show(&answer[..count]),
                    _ => "<no answer>".to_owned(),
                });
            }
            "ask-tcp" => {
                let to = (Ipv4Addr::LOCALHOST, port(&argument)?);
                let mut stream = TcpStream::connect(to).await?;
                let asked = names::question(&step[2..]);
                let length = u16::try_from(asked.len()).map_err(io::Error::other)?;
                stream.write_u16(length).await?;
                stream.write_all(&asked).await?;
                let mut answer = vec![0; usize::from(stream.read_u16().await?)];
                stream.read_exact(&mut answer).await?;
                read.push(names::show(&answer));
            }
            "packet" => {
                let to = SocketAddr::from((Ipv4Addr::LOCALHOST, port(&argument)?));
                packets
                    .send_to(&to_bytes(&world.fill(&step[2])), to)
                    .await?;
            }
            "answer" => {
                let mut bytes = vec![0; 65535];
                let received = timeout(PATIENCE / 7, packets.recv_from(&mut bytes)).await;
                let count = match &received {
                    Ok(Ok((count, _))) => *count,
                    _ => 0,
                };
                let result = received.map(|result| result.map(|_| ()));
                read.push(world.hide(&ended(from_bytes(&bytes[..count]), result)));
            }
            other => panic!("no such step: {other}"),
        }
    }
    Ok(read)
}

async fn answer(case: Case, want: &Answer) -> io::Result<Answer> {
    let mut world = build(want).await?;
    let profile = Profile::read(world.fill(&case.profile).as_bytes()).map_err(io::Error::other)?;
    let config = Config::new(profile, &Surroundings::default()).map_err(io::Error::other)?;
    let core = Core::new(config).map_err(io::Error::other)?;
    world.open(&core).await?;
    let read = play(&world, &case.script).await?;
    tokio::time::sleep(SETTLING).await;
    let web = world.asked.lock().expect("no panic").clone();
    let mut names = world.looked.lock().expect("no panic").clone();
    names.sort_unstable();
    Ok(Answer { read, web, names })
}

/// The flags of an answer of DNS are the bytes of port 33025, too.
#[test]
fn a_port_is_not_seen_where_there_is_none() {
    let refused = "\u{10}\u{92}\u{81}\u{1}\0\0".to_owned();
    for (port, wanted) in [(33_024, true), (33_025, false), (37_505, false)] {
        let mut world = World::default();
        world.name("web", port);
        let want = Answer {
            read: vec!["$web::".to_owned(), refused.clone()],
            ..Answer::default()
        };
        assert_eq!(world.fits(&want), wanted, "{port}");
    }
}

/// The system may give one number to a server of streams and to one of packets.
#[test]
fn servers_do_not_share_a_number() {
    let want = Answer {
        read: vec!["$packets:re: x".to_owned()],
        ..Answer::default()
    };
    for (port, wanted) in [(40_000, true), (40_001, false)] {
        let mut world = World::default();
        world.name("echo", 40_001);
        world.name("packets", port);
        assert_eq!(world.fits(&want), wanted, "{port}");
    }
}

/// If nobody looked at the answer, one of the servers would get one of these ports.
#[tokio::test]
async fn servers_have_ports_that_fit() {
    let some = PORTS.filter(|port| port % 8 == 1);
    let want = Answer {
        read: some.map(|port| from_bytes(&port.to_be_bytes())).collect(),
        ..Answer::default()
    };
    for _ in 0..4 {
        assert!(build(&want).await.expect("servers").fits(&want));
    }
}

/// An answer in which the number of each of `PORTS` stands, as bytes or as text, but for those that it leaves.
fn answer_that_leaves(is_left: impl Fn(u16) -> bool) -> Answer {
    let mut text = String::new();
    for port in PORTS.filter(|port| !is_left(*port)) {
        if port % 2 == 0 {
            text.push_str(&from_bytes(&port.to_be_bytes()));
        } else {
            text.push_str(&port.to_string());
        }
        text.push('\0');
    }
    Answer {
        read: vec![text],
        ..Answer::default()
    }
}

/// It leaves one in 32.
fn answer_that_leaves_few() -> Answer {
    answer_that_leaves(|port| port % 32 == 1)
}

/// The fifth server gets the last one. The next would wait for ever if it waited for those of its own world.
#[tokio::test]
async fn an_error_tells_who_wanted_a_port_and_why_there_is_none() {
    let left = [12_001, 12_033, 12_065, 12_097, 12_129];
    let want = answer_that_leaves(|port| left.contains(&port));
    let error = build(&want).await.err().expect("no ports").to_string();
    assert!(error.starts_with("no port for "), "{error}");
    assert!(error.contains(": 5 of 10000..14999 fit"), "{error}");

    let none = answer_that_leaves(|_| false);
    let error = build(&none).await.err().expect("no ports").to_string();
    assert!(error.starts_with("no port for echo: 0 of "), "{error}");
}

/// Every port that is looked at for the first server of a world, in order, if none of them can be opened.
fn looked_at(site: &mut Site<'_>) -> Vec<u16> {
    let none = site.take("echo", |_| Err::<(), _>(io::ErrorKind::AddrInUse.into()));
    let error = none.expect_err("none");
    let missed: Missed = error.downcast().expect("why");
    // Others may have some of them.
    let mut ports = [missed.claimed, missed.in_use].concat();
    ports.sort_unstable();
    ports
}

/// Linux keeps them from others if they are held, so there it gives out none in this sense.
#[tokio::test]
async fn no_port_is_used_that_the_system_gives_out() {
    let want = Answer::default();
    for (given_out, left) in [
        (1024..=14_000, 14_001..PORTS.end),
        (19_000..=u16::MAX, PORTS.start..14_000),
    ] {
        let mut site = Site::new(&want);
        site.given_out = given_out;
        let left: Vec<_> = left.filter(|port| !is_like_an_address(*port)).collect();
        assert_eq!(looked_at(&mut site), left);
    }
    if cfg!(not(target_os = "linux")) {
        let streams = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await;
        let packets = packet_client().await;
        for address in [
            streams.expect("streams").local_addr(),
            packets.expect("packets").local_addr(),
        ] {
            let port = address.expect("an address").port();
            assert!(GIVEN_OUT.contains(&port), "{port}");
        }
    }
}

/// On Linux a connection of somebody else can be at the place of a claim. Nobody can wait for its end there, but for one that
/// comes after many of them.
#[tokio::test]
async fn nobody_waits_where_nobody_has_claimed() {
    let count = if cfg!(target_os = "linux") { 40 } else { 0 };
    // In other runs only who has the turn puts something else than a claim there.
    let mut turn = Some(Turn::come().await.expect("a turn"));
    let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await;
    let server = server.expect("a server");
    let (mut ports, mut strangers) = (Vec::new(), Vec::new());
    for port in PORTS {
        if ports.len() == count {
            break;
        }
        let stranger = TcpSocket::new_v4().expect("a socket");
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port + CLAIMS));
        if stranger.bind(address).is_ok() {
            let stranger = stranger.connect(server.local_addr().expect("an address"));
            strangers.push(stranger.await.expect("a connection"));
            ports.push(port);
        }
    }
    let all = ports.iter().copied();
    assert!(!one_ends(all).await.expect("an answer"));

    let place = build_in(&mut turn, &Answer::default()).await;
    let place = place.expect("servers");
    let ended_ports: Vec<_> = place._claims.ports().collect();
    ports.push(ended_ports[0]);
    {
        let ended = one_ends(ports.into_iter());
        tokio::pin!(ended);
        let waits = tokio::select! {
            ended = &mut ended => panic!("nobody has ended: {ended:?}"),
            waits = somebody_waits(&place._claims.0) => waits,
        };
        let soon = timeout(Duration::from_millis(50), &mut ended).await;
        assert!(soon.is_err(), "nobody has ended");
        drop((place, waits));
        assert!(ended.await.expect("an answer"));
    }
    // All of them ended. Whoever takes one again ends as well, so there is always one to come back for.
    assert!(one_ends(ended_ports.into_iter()).await.expect("an answer"));
}

/// Two that have some ports and wait for more could wait for each other.
#[tokio::test]
async fn one_at_a_time_has_the_turn() {
    let turn = Turn::come().await.expect("a turn");
    let next = Turn::come();
    tokio::pin!(next);
    let soon = timeout(Duration::from_millis(50), &mut next).await;
    assert!(soon.is_err(), "two have it");
    drop(turn);
    next.await.expect("a turn");
}

/// A world is at the core's service as a whole, and nobody listens where nobody should while it is there.
#[tokio::test]
async fn a_core_opens_the_ports_of_its_world() {
    let mut place = build(&Answer::default()).await.expect("servers");
    let profile = "mixed-port: $MIXED\nport: $HTTP\nsocks-port: $SOCKS\n\
        dns: {enable: true, listen: \"127.0.0.1:$DNS\", nameserver: [192.0.2.1]}\n";
    let profile = Profile::read(place.fill(profile).as_bytes()).expect("a profile");
    let config = Config::new(profile, &Surroundings::default()).expect("a config");
    let core = Core::new(config).expect("a core");
    place.open(&core).await.expect("the ports");
    assert_eq!(core.hub.ports().len(), 4);
    let nobody: u16 = place.fill("%nobody").parse().expect("a port");
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, nobody));
    let error = TcpStream::connect(address).await.expect_err("nobody");
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
    if cfg!(target_os = "linux") {
        let streams = TcpSocket::new_v4().expect("a socket");
        let error = streams.bind(address).expect_err("held");
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
    }
}

#[test]
fn an_error_tells_who_has_the_ports_that_fit() {
    let missed = Missed {
        name: "web".to_owned(),
        claimed: vec![10_001],
        in_use: vec![10_003, 10_005],
        given_out: 7,
    };
    let wanted = "no port for web: 3 of 10000..14999 fit the answer, 1 are claimed [10001], \
        2 are in use by others [10003, 10005], and 7 more are for the system to give out";
    assert_eq!(missed.to_string(), wanted);
}

/// The port is the core's from then on, so somebody can have taken it only on purpose.
#[tokio::test]
async fn a_core_that_does_not_get_its_port_says_so() {
    let mut place = build(&Answer::default()).await.expect("servers");
    let port: u16 = place.fill("$MIXED").parse().expect("a port");
    let profile = Profile::read(format!("mixed-port: {port}").as_bytes()).expect("a profile");
    let config = Config::new(profile, &Surroundings::default()).expect("a config");
    place.holds.retain(|(name, _)| *name != "MIXED");
    let somebody = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).expect("packets");
    let core = Core::new(config).expect("a core");
    let error = place.open(&core).await.expect_err("in use").to_string();
    assert!(error.contains(&format!("127.0.0.1:{port}: ")), "{error}");
    drop(somebody);
}

/// What is held for the core is open to it, and for a server that is not there a connection is refused at once.
#[tokio::test]
async fn the_core_can_open_what_is_held_for_it() {
    let mut place = build(&Answer::default()).await.expect("servers");
    // Somebody may be beside one already.
    let other = place.fill("$OTHER").parse().expect("a port");
    let _beside = std::net::UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), other));
    place.let_go().expect("the ports");
    for name in ["$MIXED", "$HTTP", "$SOCKS", "$OTHER", "$DNS"] {
        let port: u16 = place.fill(name).parse().expect("a port");
        let (own, all) = ((Ipv4Addr::LOCALHOST, port), (Ipv4Addr::UNSPECIFIED, port));
        if cfg!(target_os = "linux") {
            let streams = TcpSocket::new_v4().expect("a socket");
            let error = streams.bind(own.into()).expect_err("streams");
            assert_eq!(error.kind(), io::ErrorKind::AddrInUse, "{name}");
            let error = std::net::UdpSocket::bind(all).expect_err("packets");
            assert_eq!(error.kind(), io::ErrorKind::AddrInUse, "{name}");
        }
        let streams = TcpListener::bind(own).await;
        assert!(streams.is_ok(), "{name}: {streams:?}");
        let packets = UdpSocket::bind(own).await;
        assert!(packets.is_ok(), "{name}: {packets:?}");
    }
    let nobody = place.fill("%nobody").parse().expect("a port");
    let error = TcpStream::connect((Ipv4Addr::LOCALHOST, nobody)).await;
    let error = error.expect_err("nobody");
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
}

#[test]
fn a_port_stands_in_an_answer_as_bytes_or_as_text() {
    let want = Answer {
        read: vec!["\0'\u{11}\0".to_owned()],
        web: vec!["x123456".to_owned(), "a99999".to_owned()],
        ..Answer::default()
    };
    let standing = standing_in(&want);
    let found: Vec<_> = PORTS.filter(|port| standing.contains(port)).collect();
    // Two digits are the bytes of a port, too.
    let bytes = [0x3132, 0x3233, 0x3334, 0x3435, 0x3536, 0x3939];
    let mut wanted = [&[0x2711, 12_345][..], &bytes].concat();
    wanted.sort_unstable();
    assert_eq!(found, wanted);
    assert!(standing.contains(&23_456));
}

/// The bytes of port 12594 are `12`. If one server had it, `127.0.0.1` would be seen as its name, and no port would fit for
/// another one.
#[test]
fn no_port_looks_like_a_part_of_an_address() {
    let want = Answer::default();
    let ports = looked_at(&mut Site::new(&want));
    assert!(ports.len() > 1000, "only {}", ports.len());
    for port in ports {
        let mut world = World::default();
        world.name("echo", port);
        for address in ["127.0.0.1:29384", "127.0.0.1:56710"] {
            assert_eq!(world.hide(address), address, "{port}");
        }
    }
}

fn ports_of(world: &World) -> [u16; 9] {
    let names = [
        "%echo", "%web", "%packets", "%nobody", "$MIXED", "$HTTP", "$SOCKS", "$OTHER", "$DNS",
    ];
    names.map(|name| world.fill(name).parse().expect("a port"))
}

/// Most of them are not open yet when a world is ready, and one never is.
#[tokio::test]
async fn nobody_else_gets_the_ports_of_a_world() {
    let place = build(&Answer::default()).await.expect("servers");
    for port in ports_of(&place) {
        let error = claim(port).expect_err("a claim");
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse, "{port}");
    }
}

/// The system looks at the ports that it gives out by itself as it does at one that is asked for without `SO_REUSEADDR`.
#[tokio::test]
async fn the_system_gives_nobody_a_port_that_the_core_will_open() {
    let client = packet_client().await.expect("a client");
    let all = client.local_addr().expect("an address").ip();
    assert!(all.is_unspecified(), "{all}");
    let place = build(&Answer::default()).await.expect("servers");
    for name in ["%nobody", "$MIXED", "$HTTP", "$SOCKS", "$OTHER", "$DNS"] {
        for host in [Ipv4Addr::LOCALHOST, Ipv4Addr::UNSPECIFIED] {
            let address = SocketAddr::from((host, place.fill(name).parse().expect("a port")));
            let streams = TcpSocket::new_v4().expect("a socket");
            let error = streams.bind(address).expect_err("streams");
            assert_eq!(error.kind(), io::ErrorKind::AddrInUse, "{name} {host}");
            let error = std::net::UdpSocket::bind(address).expect_err("packets");
            assert_eq!(error.kind(), io::ErrorKind::AddrInUse, "{name} {host}");
        }
    }
}

/// `freePort` of the oracle gives out these, and may run at the same time.
#[test]
fn the_ports_are_not_those_of_the_oracle() {
    let oracle = 20_000..26_000;
    for port in PORTS.chain([PORTS.end]) {
        assert!(
            !oracle.contains(&port) && !oracle.contains(&(port + CLAIMS)),
            "{port}"
        );
        assert!(
            port + CLAIMS < 32_768 && !PORTS.contains(&(port + CLAIMS)),
            "{port}"
        );
    }
}

#[tokio::test]
async fn servers_end_with_their_world() {
    let place = build(&Answer::default()).await.expect("servers");
    let servers = [
        "%echo", "%web", "%names", "%others", "%tls", "%https", "%plain",
    ];
    let ports = servers.map(|name| place.fill(name).parse::<u16>().expect("a port"));
    for port in ports {
        let is_there = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await;
        assert!(is_there.is_ok(), "{port}");
    }
    // The claims stay, or another world might have one of the ports by now and count these connections.
    let Place {
        _servers, _claims, ..
    } = place;
    drop(_servers);
    for (name, port) in servers.into_iter().zip(ports) {
        let ends = async {
            while TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .await
                .is_ok()
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        assert!(timeout(PATIENCE, ends).await.is_ok(), "{name} goes on");
    }
}

/// Nobody draws so many of these by luck. Two worlds at once do not get the same ones, although nobody has opened most of
/// them yet.
#[tokio::test]
async fn servers_have_the_few_ports_that_an_answer_leaves() {
    let want = answer_that_leaves_few();
    let mut turn = Some(Turn::come().await.expect("a turn"));
    let one = build_in(&mut turn, &want).await;
    let other = build_in(&mut turn, &want).await;
    let (one, other) = (one.expect("servers"), other.expect("servers"));
    assert!(one.fits(&want) && other.fits(&want));
    let ports: HashSet<u16> = ports_of(&one).into_iter().chain(ports_of(&other)).collect();
    assert_eq!(ports.len(), 18, "{ports:?}");
}

/// Comes back as soon as somebody waits for one of the ports, with the connection that does. For none nobody ever does.
async fn somebody_waits(claims: &[std::net::TcpListener]) -> TcpStream {
    let mut waits = JoinSet::new();
    for claim in claims {
        let claim = claim.try_clone().expect("a claim");
        claim.set_nonblocking(true).expect("a claim");
        let claim = TcpListener::from_std(claim).expect("a claim");
        waits.spawn(async move { claim.accept().await });
    }
    let Some(first) = waits.join_next().await else {
        return std::future::pending().await;
    };
    first.expect("no panic").expect("somebody").0
}

/// Other runs have all ports that fit, and let them go once somebody waits for one.
#[tokio::test]
async fn whoever_needs_a_port_gets_it_when_others_let_it_go() {
    let want = answer_that_leaves_few();
    let standing = standing_in(&want);
    let fit = PORTS.filter(|port| !standing.contains(port));
    let others: Vec<_> = fit.filter_map(|port| claim(port).ok()).collect();
    let world = build(&want);
    tokio::pin!(world);
    let world = tokio::select! {
        world = &mut world => world,
        waits = somebody_waits(&others) => {
            drop((others, waits));
            world.await
        }
    };
    assert!(world.expect("servers").fits(&want));
}

/// A digit in front of a port and the first four of its own may be the number of another one.
#[test]
fn a_port_fits_beside_what_stands_around_it() {
    let want = Answer {
        read: vec!["1$MIXED".to_owned()],
        ..Answer::default()
    };
    for (others, wanted) in [(11_000..11_500, false), (11_500..11_501, true)] {
        let mut site = Site::new(&want);
        let others = others.map(|port: u16| ("$OTHER".to_owned(), port.to_string()));
        site.world.names.extend(others);
        assert_eq!(site.take("MIXED", unused).is_ok(), wanted);
    }
}

/// Leaves the port as a server of an earlier run does that ended a connection first: its side waits for a while.
fn leave_waiting(port: u16) {
    let address = (Ipv4Addr::LOCALHOST, port);
    let server = std::net::TcpListener::bind(address).expect("a server");
    let mut client = std::net::TcpStream::connect(address).expect("a client");
    drop(server.accept().expect("a connection"));
    io::copy(&mut client, &mut io::sink()).expect("the end");
}

#[test]
fn a_port_in_use_is_passed_over() {
    let want = Answer::default();
    let mut site = Site::new(&want);
    let port = site.take("MIXED", |port| unused(port).map(|_| port));
    let port = port.expect("a port");
    assert!(PORTS.contains(&port));
    leave_waiting(port);
    // The claim keeps others away while this goes on.
    let is_in_use = || unused(port).is_err_and(|error| error.kind() == io::ErrorKind::AddrInUse);
    assert!(!is_in_use());
    for host in [Ipv4Addr::LOCALHOST, Ipv4Addr::UNSPECIFIED] {
        let streams = std::net::TcpListener::bind((host, port)).expect("streams");
        assert!(is_in_use(), "{host}");
        drop(streams);
        let packets = std::net::UdpSocket::bind((host, port)).expect("packets");
        assert!(is_in_use(), "{host}");
        drop(packets);
    }
    // Nobody listens there yet, but nobody else can either. The option counts for what waits there as it is bound, and after
    // that for others.
    let bound = TcpSocket::new_v4().expect("a socket");
    bound.set_reuseaddr(true).expect("an option");
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    bound.bind(address).expect("streams");
    bound.set_reuseaddr(false).expect("an option");
    assert!(is_in_use());
    drop(bound);
    assert!(!is_in_use());

    // Only those that are in use are passed over, and nothing of them stays.
    let tried = Mutex::new(Vec::new());
    let next = site.take("HTTP", |port| {
        let mut tried = tried.lock().expect("no panic");
        tried.push(port);
        if tried.len() < 3 {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        Ok(port)
    });
    let tried = tried.into_inner().expect("no panic");
    assert_eq!((tried.len(), tried.last().copied()), (3, next.ok()));
    assert_eq!(site.world.fill("$MIXED"), port.to_string());
    assert_eq!(site.world.fill("$HTTP"), tried[2].to_string());
    assert_eq!(site.claims.0.len(), 2);
}

/// What is wrong with a port that nobody has is not hidden behind "no port fits".
#[test]
fn another_error_ends_the_search() {
    let want = Answer::default();
    let denied = |_| Err::<(), _>(io::ErrorKind::PermissionDenied.into());
    let error = Site::new(&want).take("MIXED", denied).expect_err("denied");
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
}

#[tokio::test(flavor = "multi_thread")]
async fn clients_read_what_the_reference_answers() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../parity/traffic");
    let (mut count, mut wrong) = (0, Vec::new());
    for entry in std::fs::read_dir(root.join("cases")).expect("cases") {
        let file = entry.expect("an entry").file_name();
        let cases: Cases = read(&root.join("cases").join(&file));
        let mut answers: Answers = read(&root.join("answers").join(&file));
        assert!(cases.cases.keys().eq(answers.cases.keys()));
        let cases: Vec<_> = cases.cases.into_iter().collect();
        for some in cases.chunks(32) {
            let all: Vec<_> = (some.iter())
                .map(|(name, case)| {
                    let (name, case) = (name.clone(), case.clone());
                    let want = answers.cases.remove(&name).expect("an answer");
                    let got = tokio::spawn(async move { (answer(case, &want).await, want) });
                    (name, got)
                })
                .collect();
            for (name, got) in all {
                count += 1;
                let (got, want) = got.await.expect("no panic");
                if !got.as_ref().is_ok_and(|got| *got == want) {
                    wrong.push(format!("{name}\n  got  {got:?}\n  want {want:?}"));
                }
            }
        }
    }
    assert!(count > 250, "only {count}");
    let shown = wrong.iter().take(40).cloned().collect::<Vec<_>>();
    assert!(
        wrong.is_empty(),
        "{} of {count}:\n{}",
        wrong.len(),
        shown.join("\n")
    );
}
