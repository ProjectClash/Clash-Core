//! Lets clients talk to the core as `parity/traffic` has it, and compares what they read with the answers of the reference.

use std::collections::BTreeMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU16, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clash_core::config::raw::Profile;
use clash_core::config::{Config, Surroundings};
use clash_core::{Core, Error, Profiles};
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

mod common;

use common::{api, names, read};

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
    asked: Mutex<Vec<String>>,
    /// What the servers of DNS were asked.
    looked: names::Notes,
    count: Mutex<usize>,
}

impl World {
    fn name(&mut self, name: &str, port: u16) {
        let port_bytes = from_bytes(&port.to_be_bytes());
        self.names.extend([
            (format!("${name}::"), port_bytes.clone()),
            (format!("${name}:"), format!("\u{7f}\0\0\u{1}{port_bytes}")),
        ]);
        if name.chars().all(|c| c.is_ascii_uppercase()) {
            self.names.push((format!("${name}"), port.to_string()));
        } else {
            self.names
                .push((format!("${name}"), format!("127.0.0.1:{port}")));
            self.names.push((format!("%{name}"), port.to_string()));
        }
    }

    fn fill(&self, text: &str) -> String {
        (self.names.iter()).fold(text.to_owned(), |text, (name, value)| {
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
        if head.get("if-none-match") == "\"1\"" {
            writer
                .write_all(b"HTTP/1.1 304 Not Modified\r\n\r\n")
                .await?;
            continue;
        }
        let (answer, ends) = match path {
            "proxies" => (
                "HTTP/1.1 200 OK\r\nETag: \"1\"\r\n\
                 Subscription-Userinfo: upload=1; download=2; total=3; expire=4\r\n\
                 Content-Length: 102\r\n\r\nproxies:\n- {name: one, type: direct}\n\
                 - {name: two, type: http, server: 127.0.0.1, port: 1, tfo: true}\n",
                false,
            ),
            "rules" => (
                "HTTP/1.1 200 OK\r\nETag: \"1\"\r\nContent-Length: 33\r\n\r\npayload:\n- DOMAIN,listed.example\n",
                false,
            ),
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

/// A port that nobody else gets, below those that a system gives out. Its bytes are no text.
fn free_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    // Another run of these tests at the same time starts elsewhere.
    let start = std::process::id().wrapping_mul(1009) % 6000;
    loop {
        let port = (start + u32::from(NEXT.fetch_add(1, Relaxed))) % 6000;
        let port = 26_000 + u16::try_from(port).expect("less than 6000");
        let is_text = port & 0x80 == 0;
        if !is_text && std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
            return port;
        }
    }
}

async fn build() -> io::Result<Arc<World>> {
    let mut world = World::default();
    let local = (Ipv4Addr::LOCALHOST, 0);
    let (echo, web_server) = (
        TcpListener::bind(local).await?,
        TcpListener::bind(local).await?,
    );
    let packets = UdpSocket::bind(local).await?;
    world.name("echo", echo.local_addr()?.port());
    world.name("web", web_server.local_addr()?.port());
    world.name("packets", packets.local_addr()?.port());
    for (name, port) in names::serve(&world.looked).await? {
        world.name(name, port);
    }
    for name in ["nobody", "MIXED", "HTTP", "SOCKS", "OTHER", "DNS", "API"] {
        world.name(name, free_port());
    }
    let world = Arc::new(world);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = echo.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                tokio::io::copy(&mut reader, &mut writer).await
            });
        }
    });
    let own = Arc::clone(&world);
    tokio::spawn(async move {
        while let Ok((stream, _)) = web_server.accept().await {
            tokio::spawn(web(Arc::clone(&own), stream));
        }
    });
    tokio::spawn(async move {
        let mut buffer = vec![0; 65535];
        while let Ok((count, from)) = packets.recv_from(&mut buffer).await {
            let answer = [b"re: ", &buffer[..count]].concat();
            let _ = packets.send_to(&answer, from).await;
        }
    });
    Ok(world)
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
            "api" => {
                let step: Vec<_> = step[1..].iter().map(|part| world.fill(part)).collect();
                read.push(world.hide(&api::ask(port(&world.fill("$API"))?, &step).await));
            }
            "feed" | "socket" => {
                let (count, fields) = (step[2].parse().map_err(io::Error::other)?, &step[3..]);
                let (door, is_socket) = (port(&world.fill("$API"))?, step[0] == "socket");
                read.push(
                    world.hide(&api::listen(door, &argument, count, fields, is_socket).await),
                );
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

/// Makes profiles in a folder of their own.
#[derive(Debug)]
struct Files(PathBuf);

impl Files {
    fn surroundings(&self) -> Surroundings {
        Surroundings {
            home: self.0.clone(),
            // The machine that answers for the reference has no address of IPv6 that others can reach.
            addresses: Some(Vec::new()),
            ..Surroundings::default()
        }
    }
}

impl Profiles for Files {
    fn in_file(&self, path: Option<&Path>) -> Result<Config, Error> {
        let path = path.map_or("config.yaml".into(), Path::to_string_lossy);
        let surroundings = self.surroundings();
        self.in_text(&std::fs::read(surroundings.path(&path)?).map_err(Error::from)?)
    }

    fn in_text(&self, text: &[u8]) -> Result<Config, Error> {
        self.again(Profile::read(text)?)
    }

    fn again(&self, profile: Profile) -> Result<Config, Error> {
        let surroundings = self.surroundings();
        Config::new(profile, &surroundings)
    }
}

async fn answer(case: Case) -> io::Result<Answer> {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let world = build().await?;
    let home = format!(
        "clash-core-traffic-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Relaxed)
    );
    let home = std::env::temp_dir().join(home);
    std::fs::create_dir_all(&home)?;
    let files = Arc::new(Files(home.clone()));
    let config = files
        .in_text(world.fill(&case.profile).as_bytes())
        .map_err(io::Error::other)?;
    let core = Core::with_profiles(config, files).map_err(io::Error::other)?;
    core.open().await;
    let shown = home.to_string_lossy().into_owned();
    let mut read = play(&world, &case.script).await?;
    for one in &mut read {
        // Our errors begin with our name, but for what the API itself says.
        *one = one.replace(&shown, "$home").replace("\"Clash Core: ", "\"");
    }
    tokio::time::sleep(SETTLING).await;
    core.close().await;
    std::fs::remove_dir_all(home)?;
    let mut web = world.asked.lock().expect("no panic").clone();
    if case.profile.contains("$API") {
        // Tests of proxies go on beside, so that no order is right.
        web = web
            .iter()
            .map(|line| line.split_once(' ').map_or("", |(_, rest)| rest).to_owned())
            .collect();
        web.sort_unstable();
    }
    let mut names = world.looked.lock().expect("no panic").clone();
    names.sort_unstable();
    Ok(Answer { read, web, names })
}

/// Shows where an answer differs, from a little before that place on.
fn differing(got: &io::Result<Answer>, want: &Answer) -> String {
    let got = match got {
        Ok(got) => got,
        Err(why) => return format!("\n  got  {why}"),
    };
    let mut shown = String::new();
    let parts = [
        (&got.read, &want.read),
        (&got.web, &want.web),
        (&got.names, &want.names),
    ];
    for (got, want) in parts {
        for at in 0..got.len().max(want.len()) {
            let nothing = "<nothing>".to_owned();
            let [got, want] = [got, want].map(|all| all.get(at).unwrap_or(&nothing));
            if got == want {
                continue;
            }
            let same = got
                .chars()
                .zip(want.chars())
                .take_while(|(one, other)| one == other)
                .count();
            let part = |text: &str| -> String {
                text.chars()
                    .skip(same.saturating_sub(60))
                    .take(200)
                    .collect()
            };
            shown += &format!(
                "\n  got  {at}: {:?}\n  want {at}: {:?}",
                part(got),
                part(want)
            );
        }
    }
    shown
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
                .map(|(name, case)| (name.clone(), tokio::spawn(answer(case.clone()))))
                .collect();
            for (name, got) in all {
                count += 1;
                let want = answers.cases.remove(&name).expect("an answer");
                let got = got.await.expect("no panic");
                if !got.as_ref().is_ok_and(|got| *got == want) {
                    wrong.push(format!("{name}{}", differing(&got, &want)));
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
