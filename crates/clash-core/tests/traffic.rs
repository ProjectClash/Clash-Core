//! Lets clients talk to the core as `parity/traffic` has it, and compares what they read with the answers of the reference.

use std::collections::{BTreeMap, HashSet};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::ops::{Deref, Range};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use clash_core::Core;
use clash_core::config::raw::Profile;
use clash_core::config::{Config, Surroundings};
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;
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

/// The ports of these tests. Linux gives out those from 32768 on by itself, macOS those from 49152 on, so no connection
/// gets one of these. The oracle takes its own from 20000 to 25999, which the claims stay below, too.
const PORTS: Range<u16> = 10_000..15_000;
/// As long as a port is in use, someone listens on the one that lies this far above it.
const CLAIMS: u16 = PORTS.end - PORTS.start;

/// Ports that are taken from `PORTS`, each by nobody else, in this run of the tests and in any other. A claim ends with
/// the process at the latest, however that ends.
#[derive(Default)]
struct Claims(Vec<std::net::TcpListener>);

/// Fails with `AddrInUse` if somebody has the port, for streams or packets.
fn unused(port: u16) -> io::Result<()> {
    let address = (Ipv4Addr::LOCALHOST, port);
    std::net::TcpListener::bind(address)?;
    std::net::UdpSocket::bind(address)?;
    // On macOS it can be opened although somebody listens on it at all addresses.
    match std::net::TcpStream::connect(address) {
        Ok(_) => Err(io::ErrorKind::AddrInUse.into()),
        Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => Ok(()),
        Err(error) => Err(error),
    }
}

/// Fails with `AddrInUse` if somebody works with the port, whether it is open already or not.
fn claim(port: u16) -> io::Result<std::net::TcpListener> {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port + CLAIMS))
}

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

/// What a world is built with.
struct Site<'a> {
    world: World,
    claims: Claims,
    want: &'a Answer,
    /// None of these fits. Without them that would show as well, but each would cost a search of the whole answer.
    standing: HashSet<u16>,
}

impl<'a> Site<'a> {
    fn new(want: &'a Answer) -> Self {
        Self {
            world: World::default(),
            claims: Claims::default(),
            want,
            standing: standing_in(want),
        }
    }

    /// Takes a port that fits the answer, and opens it. One that somebody else has is passed over.
    fn take<T>(&mut self, name: &str, open: impl Fn(u16) -> io::Result<T>) -> io::Result<T> {
        /// Where the next one is looked for. Runs at the same time start at different places.
        static NEXT: LazyLock<AtomicU32> =
            LazyLock::new(|| AtomicU32::new(std::process::id().wrapping_mul(1009)));
        let count = u32::from(CLAIMS);
        let start = NEXT.load(Relaxed) % count;
        for at in start..start + count {
            let port = PORTS.start + u16::try_from(at % count).expect("less than CLAIMS");
            if self.standing.contains(&port) || is_like_an_address(port) {
                continue;
            }
            let known = self.world.names.len();
            self.world.name(name, port);
            // Beside what stands around it, or beside another port, it may look like something else.
            if self.world.fits(self.want) {
                match claim(port).and_then(|claim| Ok((open(port)?, claim))) {
                    Ok((opened, claim)) => {
                        self.claims.0.push(claim);
                        NEXT.store(at + 1, Relaxed);
                        return Ok(opened);
                    }
                    Err(error) if error.kind() == io::ErrorKind::AddrInUse => {}
                    Err(error) => return Err(error),
                }
            }
            self.world.names.truncate(known);
        }
        Err(io::Error::other(format!("no port fits for {name}")))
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
    _servers: Servers,
    _claims: Claims,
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
    let mut site = Site::new(want);
    let echo = site.take("echo", listen)?;
    let web_server = site.take("web", listen)?;
    let packets = site.take("packets", receive)?;
    for name in ["nobody", "MIXED", "HTTP", "SOCKS", "OTHER", "DNS"] {
        site.take(name, unused)?;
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

async fn play(world: &World, script: &[Vec<String>]) -> io::Result<Vec<String>> {
    let mut client: Option<(Reader, OwnedWriteHalf)> = None;
    let packets = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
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
                let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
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
    let world = build(want).await?;
    let profile = Profile::read(world.fill(&case.profile).as_bytes()).map_err(io::Error::other)?;
    let config = Config::new(profile, &Surroundings::default()).map_err(io::Error::other)?;
    let core = Core::new(config).map_err(io::Error::other)?;
    core.open().await;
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

/// An answer in which the number of nearly every port stands, as bytes or as text. It leaves one in 32.
fn answer_that_leaves_few() -> Answer {
    let mut text = String::new();
    for port in (1024..=u16::MAX).filter(|port| port % 32 != 1) {
        if port % 2 == 0 || port < 10_000 {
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
    let offered = Mutex::new(Vec::new());
    let none = Site::new(&want).take("echo", |port| {
        offered.lock().expect("no panic").push(port);
        Err::<(), _>(io::ErrorKind::AddrInUse.into())
    });
    assert!(none.is_err());
    let offered = offered.into_inner().expect("no panic");
    assert!(offered.len() > 1000, "only {}", offered.len());
    for port in offered {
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
    let place = build(&Answer::default()).await.expect("servers");
    for name in ["%nobody", "$MIXED", "$HTTP", "$SOCKS", "$OTHER", "$DNS"] {
        for host in [Ipv4Addr::LOCALHOST, Ipv4Addr::UNSPECIFIED] {
            let address = SocketAddr::from((host, place.fill(name).parse().expect("a port")));
            let streams = tokio::net::TcpSocket::new_v4().expect("a socket");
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
    for port in PORTS {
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
    let (one, other) = (build(&want).await, build(&want).await);
    let (one, other) = (one.expect("servers"), other.expect("servers"));
    assert!(one.fits(&want) && other.fits(&want));
    let ports: HashSet<u16> = ports_of(&one).into_iter().chain(ports_of(&other)).collect();
    assert_eq!(ports.len(), 18, "{ports:?}");
}

/// Comes back as soon as somebody waits for one of the ports.
async fn somebody_waits(claims: &[std::net::TcpListener]) {
    let mut waits = tokio::task::JoinSet::new();
    for claim in claims {
        let claim = claim.try_clone().expect("a claim");
        claim.set_nonblocking(true).expect("a claim");
        let claim = TcpListener::from_std(claim).expect("a claim");
        waits.spawn(async move { claim.accept().await.map(|_| ()) });
    }
    let first = waits.join_next().await.expect("claims");
    first.expect("no panic").expect("somebody");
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
        () = somebody_waits(&others) => {
            drop(others);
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
    let port = site.take("MIXED", |port| unused(port).map(|()| port));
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
    // Nobody listens there yet, but nobody else can either.
    let bound = tokio::net::TcpSocket::new_v4().expect("a socket");
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    bound.bind(address).expect("streams");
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
