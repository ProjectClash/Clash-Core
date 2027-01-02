//! Goes out through proxies, by the whole of the core: to servers of the reference, which `TestProxies` in `parity/oracle`
//! opens, and to some that go wrong. Whatever goes wrong, nothing gets to a target another way.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use clash_core::config::raw::Profile;
use clash_core::config::{Config, Surroundings};
use clash_core::tunnel::Open;
use clash_core::{Core, Speaks};
use common::{names, read, said};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{sleep, timeout};

const LOCAL: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, 0);
const LONG: Duration = Duration::from_secs(40);

#[derive(Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Case {
    proxy: String,
    #[serde(default)]
    wrong: Vec<String>,
    /// How long the longest packet is.
    packets: usize,
    loses_empty: bool,
    is_checked: bool,
    port: u16,
}

fn pattern(count: usize) -> Vec<u8> {
    (0..count).map(|at| (at % 251) as u8).collect()
}

/// What is behind the servers.
struct Target {
    streams: SocketAddr,
    packets: SocketAddr,
    /// How many connections and packets got here.
    came: Arc<AtomicUsize>,
}

impl Target {
    /// Sends back what it gets and "over" behind the end. If the first byte is `!`, it says "bye" and goes. One who asks for a
    /// page gets an answer without any.
    async fn open() -> io::Result<Self> {
        let (listener, socket) = (
            TcpListener::bind(LOCAL).await?,
            UdpSocket::bind(LOCAL).await?,
        );
        let came = Arc::new(AtomicUsize::new(0));
        let target = Self {
            streams: listener.local_addr()?,
            packets: socket.local_addr()?,
            came: Arc::clone(&came),
        };
        let counter = Arc::clone(&came);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                counter.fetch_add(1, SeqCst);
                tokio::spawn(async move {
                    let mut first = [0];
                    stream.read_exact(&mut first).await?;
                    if first == *b"!" {
                        return stream.write_all(b"bye").await;
                    }
                    if first == *b"H" {
                        let mut asked = Vec::new();
                        while !asked.ends_with(b"\r\n\r\n") {
                            asked.push(stream.read_u8().await?);
                        }
                        return stream.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await;
                    }
                    stream.write_all(&first).await?;
                    let (mut reader, mut writer) = stream.split();
                    tokio::io::copy(&mut reader, &mut writer).await?;
                    writer.write_all(b"over").await?;
                    writer.shutdown().await
                });
            }
        });
        tokio::spawn(async move {
            let mut buffer = vec![0; 65535];
            while let Ok((count, from)) = socket.recv_from(&mut buffer).await {
                came.fetch_add(1, SeqCst);
                let _ = socket.send_to(&buffer[..count], from).await;
            }
        });
        Ok(target)
    }

    fn count(&self) -> usize {
        self.came.load(SeqCst)
    }
}

/// What happens to the bytes that come from a server.
#[derive(Clone, Copy, Debug)]
enum Fate {
    /// The connection ends after so many.
    Cut(usize),
    /// One bit of the one at this place is changed.
    Flip(usize),
}

/// Stands between the core and a server.
async fn relay(to: u16, fate: Fate) -> io::Result<u16> {
    let listener = TcpListener::bind(LOCAL).await?;
    let port = listener.local_addr()?.port();
    tokio::spawn(async move {
        while let Ok((mut near, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut far = TcpStream::connect((Ipv4Addr::LOCALHOST, to)).await?;
                let (mut from_near, mut to_near) = near.split();
                let (mut from_far, mut to_far) = far.split();
                let up = async {
                    tokio::io::copy(&mut from_near, &mut to_far).await?;
                    to_far.shutdown().await
                };
                let down = async {
                    let (mut at, mut buffer) = (0, vec![0; 4096]);
                    loop {
                        let room = match fate {
                            Fate::Cut(end) if at == end => return Ok(()),
                            Fate::Cut(end) => buffer.len().min(end - at),
                            Fate::Flip(_) => buffer.len(),
                        };
                        let count = from_far.read(&mut buffer[..room]).await?;
                        if count == 0 {
                            return to_near.shutdown().await;
                        }
                        if let Fate::Flip(place) = fate
                            && (at..at + count).contains(&place)
                        {
                            buffer[place - at] ^= 1;
                        }
                        to_near.write_all(&buffer[..count]).await?;
                        at += count;
                    }
                };
                // Either end takes the other with it, but for a client that only says no more.
                tokio::select! {
                    done = down => done,
                    Err(why) = up => Err(why),
                }
            });
        }
    });
    Ok(port)
}

/// Where the files are that the proxies name.
fn home() -> PathBuf {
    std::env::var_os("PROXY_HOME").map_or_else(PathBuf::new, PathBuf::from)
}

/// Starts a core with a port for everything.
async fn start_with(profile: &str) -> (Core, SocketAddr) {
    loop {
        let own = {
            let any = TcpListener::bind(LOCAL).await.expect("a port");
            any.local_addr().expect("an address").port()
        };
        let text = format!("mixed-port: {own}\n{profile}");
        let read = Profile::read(text.as_bytes()).expect("a profile");
        let surroundings = Surroundings {
            home: home(),
            ..Surroundings::default()
        };
        let config = Config::new(read, &surroundings).unwrap_or_else(|why| panic!("{why}\n{text}"));
        let core = Core::new(config).expect("a core");
        core.open().await;
        // Someone else may have been quicker.
        if let [(Speaks::Mixed, address)] = core.hub.ports()[..] {
            return (core, address);
        }
    }
}

/// Starts a core whose only way out is a proxy.
async fn start(proxy: &str, port: u16, more: &str) -> (Core, SocketAddr) {
    start_with(&format!(
        "ipv6: true\nproxies:\n{more}  - {{name: way, server: 127.0.0.1, port: {port}, {proxy}}}\nrules: ['MATCH,way']\n"
    ))
    .await
}

/// Asks the core for a connection, by a name or by an address.
async fn connect(core: SocketAddr, to: SocketAddr, by_name: bool) -> io::Result<TcpStream> {
    connect_to(core, by_name.then_some("localhost"), to).await
}

async fn connect_to(core: SocketAddr, name: Option<&str>, to: SocketAddr) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect(core).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut asked = vec![5, 1, 0];
    if let Some(name) = name {
        asked.extend([3, name.len() as u8]);
        asked.extend(name.as_bytes());
    } else {
        asked.extend([1, 127, 0, 0, 1]);
    }
    asked.extend(to.port().to_be_bytes());
    stream.write_all(&asked).await?;
    let mut answer = [0; 12];
    stream.read_exact(&mut answer).await?;
    if answer[..4] != [5, 0, 5, 0] {
        return Err(io::Error::other("refused"));
    }
    Ok(stream)
}

/// Says a lot and hears it again, then says no more and hears the rest.
async fn talk(mut stream: TcpStream, lengths: &[usize]) -> io::Result<()> {
    let (mut reader, mut writer) = stream.split();
    for count in lengths {
        let said = pattern(*count);
        let mut heard = vec![0; *count];
        let (says, hears) = tokio::join!(writer.write_all(&said), reader.read_exact(&mut heard));
        says?;
        hears?;
        assert!(said == heard, "{count} bytes came back as others");
    }
    writer.write_all(b"last").await?;
    writer.shutdown().await?;
    let mut rest = Vec::new();
    reader.read_to_end(&mut rest).await?;
    assert_eq!(rest, b"lastover", "the rest");
    Ok(())
}

/// Sends packets of these lengths, one after the other, and hears each again.
async fn send(
    core: SocketAddr,
    to: SocketAddr,
    lengths: &[usize],
    patience: Duration,
) -> io::Result<()> {
    let socket = UdpSocket::bind(LOCAL).await?;
    let mut buffer = vec![0; 65535];
    let front = [&[0, 0, 0, 1, 127, 0, 0, 1][..], &to.port().to_be_bytes()].concat();
    for length in lengths {
        let said = [&front[..], &pattern(*length)].concat();
        socket.send_to(&said, core).await?;
        let heard = timeout(patience, socket.recv_from(&mut buffer)).await;
        let (count, _) =
            heard.map_err(|_| io::Error::other(format!("{length} bytes are lost")))??;
        assert!(
            buffer[..count] == said,
            "{length} bytes came back as others"
        );
    }
    Ok(())
}

/// Hears as much as comes after saying something. It has to come to an end.
async fn hear(core: SocketAddr, to: SocketAddr, said: &[u8]) -> Vec<u8> {
    let mut heard = Vec::new();
    let hearing = async {
        let Ok(mut stream) = connect(core, to, false).await else {
            return;
        };
        let (mut reader, mut writer) = stream.split();
        let _ = tokio::join!(writer.write_all(said), reader.read_to_end(&mut heard));
    };
    timeout(LONG, hearing).await.expect("the connection hangs");
    heard
}

/// Goes by each kind of group, whose first member is a server that is not there where the kind finds the one that is.
async fn check_groups(name: &str, case: &Case, target: &Target) {
    let gone = free_port();
    for kind in ["select", "url-test", "fallback", "load-balance"] {
        let all = if kind == "select" { "way" } else { "gone, way" };
        let profile = format!(
            "proxies:
  - {{name: gone, type: vless, server: 127.0.0.1, port: {gone}, uuid: a, udp: true}}
  - {{name: way, server: 127.0.0.1, port: {}, {}}}
proxy-groups: [{{name: g, type: {kind}, proxies: [{all}], url: 'http://{}/', interval: 300}}]
rules: ['MATCH,g']",
            case.port, case.proxy, target.streams
        );
        let (core, address) = start_with(&profile).await;
        // The first tests tell which of them works.
        let mut tried = Err(io::ErrorKind::NotConnected.into());
        for _ in 0..50 {
            tried = match connect(address, target.streams, true).await {
                Ok(stream) => timeout(LONG, talk(stream, &[5, 20_000]))
                    .await
                    .expect("an end"),
                Err(why) => Err(why),
            };
            if tried.is_ok() {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
        tried.unwrap_or_else(|why| panic!("{name} in {kind}: {why}"));
        if case.packets > 0 {
            let sent = send(address, target.packets, &[5, 700], LONG).await;
            sent.unwrap_or_else(|why| panic!("{name} in {kind}: {why}"));
            let open = core.hub.now().connections.all();
            let ways: Vec<_> = open.iter().map(|one| one.chain.clone()).collect();
            assert!(
                ways.contains(&vec!["way".to_owned(), "g".to_owned()]),
                "{name}: {ways:?}"
            );
        }
    }
}

async fn check(name: &str, case: &Case, dialer: &Case) {
    let target = Target::open().await.expect("a target");
    let (streams, packets) = (target.streams, target.packets);
    let (_core, core) = start(&case.proxy, case.port, "").await;
    let long = [1, 100, 16_383, 16_384, 40_000, 3, 1_000_000];
    for by_name in [true, false] {
        let stream = connect(core, streams, by_name).await.expect(name);
        let talked = timeout(LONG, talk(stream, &long)).await;
        talked.expect("the connection hangs").expect(name);
    }
    // Many at once, each of them short.
    let all = (0..16).map(|at| async move {
        let stream = connect(core, streams, true).await?;
        talk(stream, &[at + 1, 5000, 7]).await
    });
    let all = timeout(LONG, futures(all)).await.expect("connections hang");
    all.into_iter().for_each(|one| one.expect(name));
    // The target goes first.
    assert_eq!(hear(core, streams, b"!").await, b"bye", "{name}");

    if case.packets > 0 {
        let sizes = [5, 0, 1, 1200, 1472, 9000, 16_200].map(|size| size.min(case.packets));
        let sizes: Vec<_> = (sizes.into_iter())
            .filter(|size| *size > 0 || !case.loses_empty)
            .collect();
        send(core, packets, &sizes, LONG).await.expect(name);
        let all =
            (0..8).map(|at| async move { send(core, packets, &[at + 1, 700, 3], LONG).await });
        futures(all)
            .await
            .into_iter()
            .for_each(|one| one.expect(name));
    }

    check_groups(name, case, &target).await;
    {
        let more = format!(
            "  - {{name: first, server: 127.0.0.1, port: {}, {}}}\n",
            dialer.port, dialer.proxy
        );
        let proxy = format!("dialer-proxy: first, {}", case.proxy);
        let (_core, core) = start(&proxy, case.port, &more).await;
        let stream = connect(core, streams, true).await.expect(name);
        let talked = timeout(LONG, talk(stream, &[5, 40_000])).await;
        talked.expect("the connection hangs").expect(name);
        if case.packets > 0 {
            let sizes = [5, 1, 1200].map(|size| size.min(case.packets));
            send(core, packets, &sizes, LONG).await.expect(name);
        }
    }

    let said = pattern(20_000);
    for at in [0, 1, 20, 60, 500, 5000] {
        let port = relay(case.port, Fate::Cut(at)).await.expect("a port");
        let (_core, core) = start(&case.proxy, port, "").await;
        let heard = hear(core, streams, &said).await;
        assert!(said.starts_with(&heard), "{name}: cut after {at}");
        assert!(heard.len() < said.len(), "{name}: cut after {at}");
        if !case.is_checked {
            continue;
        }
        let port = relay(case.port, Fate::Flip(at)).await.expect("a port");
        let (_core, core) = start(&case.proxy, port, "").await;
        let heard = hear(core, streams, &said).await;
        assert!(said.starts_with(&heard), "{name}: changed at {at}");
        assert!(heard.len() < said.len(), "{name}: changed at {at}");
    }

    // Nothing gets to the target another way.
    for wrong in &case.wrong {
        let came = target.count();
        let (_core, core) = start(wrong, case.port, "").await;
        // A server may keep quiet about it, so that the client has to go first.
        let hearing = timeout(Duration::from_secs(2), hear(core, streams, b"hello")).await;
        assert!(
            hearing.is_err() || hearing.is_ok_and(|heard| heard.is_empty()),
            "{name}: {wrong}"
        );
        if case.packets > 0 {
            let soon = Duration::from_millis(300);
            let sent = send(core, packets, &[5], soon).await;
            sent.expect_err("no answer");
        }
        sleep(Duration::from_millis(50)).await;
        assert_eq!(target.count(), came, "{name}: {wrong}");
    }
    println!("spoke {name}");
}

/// Waits for all of them.
async fn futures<F: Future<Output = io::Result<()>>>(
    all: impl Iterator<Item = F>,
) -> Vec<io::Result<()>> {
    let mut all: Vec<_> = all.map(|one| (Box::pin(one), None)).collect();
    std::future::poll_fn(|cx| {
        let mut is_over = true;
        for (one, done) in &mut all {
            if done.is_none() {
                match one.as_mut().poll(cx) {
                    std::task::Poll::Ready(result) => *done = Some(result),
                    std::task::Poll::Pending => is_over = false,
                }
            }
        }
        if is_over {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
    all.into_iter().filter_map(|(_, done)| done).collect()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "it needs the servers that `go test .` in parity/oracle opens"]
async fn it_speaks_to_servers_of_the_reference() {
    let path = std::env::var("PROXY_CASES").expect("cases");
    let text = std::fs::read(path).expect("cases");
    let cases: BTreeMap<String, Case> = serde_json::from_slice(&text).expect("cases");
    let only = std::env::var("ONLY").unwrap_or_default();
    // Each gets to its server by way of the next one, so that all protocols carry all others.
    let dialers: Vec<_> = cases
        .values()
        .cloned()
        .cycle()
        .skip(cases.len() / 2)
        .take(cases.len())
        .collect();
    let room = Arc::new(tokio::sync::Semaphore::new(32));
    let mut tasks = tokio::task::JoinSet::new();
    for ((name, case), dialer) in cases
        .into_iter()
        .zip(dialers)
        .filter(|((name, _), _)| name.contains(&only))
    {
        let room = Arc::clone(&room);
        tasks.spawn(async move {
            let _place = room.acquire().await;
            check(&name, &case, &dialer).await;
        });
    }
    let mut failed = 0;
    while let Some(done) = tasks.join_next().await {
        failed += usize::from(done.is_err());
    }
    assert_eq!(failed, 0, "cases failed");
}

/// All of them one behind the other, over and over. Half of the stack that a worker has is enough for that.
#[test]
#[ignore = "it needs the servers that `go test .` in parity/oracle opens"]
fn a_chain_goes_through_all_servers_of_the_reference() {
    on_stacks_of(1 << 20, async {
        let path = std::env::var("PROXY_CASES").expect("cases");
        let text = std::fs::read(path).expect("cases");
        let cases: BTreeMap<String, Case> = serde_json::from_slice(&text).expect("cases");
        let cases: Vec<_> = cases.into_values().collect();
        let target = Target::open().await.expect("a target");
        let mut tasks = tokio::task::JoinSet::new();
        for start in (0..cases.len()).step_by(4) {
            let (cases, aim) = (cases.clone(), (target.streams, target.packets));
            tasks.spawn(async move {
                let of = |at: usize| &cases[(start + at) % cases.len()];
                let (_core, address) = start_with(&chain_of(24, |at| {
                    let case = of(at);
                    format!("server: 127.0.0.1, port: {}, {}", case.port, case.proxy)
                }))
                .await;
                let stream = connect(address, aim.0, true).await.expect("one");
                let talked = timeout(LONG, talk(stream, &[5, 100_000])).await;
                talked.expect("the connection hangs").expect("all of it");
                if of(0).packets >= 1200 {
                    let sent = send(address, aim.1, &[5, 1200], LONG).await;
                    sent.expect("packets");
                }
            });
        }
        while let Some(done) = tasks.join_next().await {
            done.expect("a chain");
        }
    });
}

/// A port that nobody listens on and nobody else gets, below those that the system gives out.
fn free_port() -> u16 {
    /// A thousand ports that no other run of these tests has for as long as this one lasts, and the file that says so.
    static OWN: LazyLock<(File, u16)> = LazyLock::new(|| {
        loop {
            for block in 10..20 {
                let path = std::env::temp_dir().join(format!("clash-core-ports-{block}"));
                // It may be somebody else's.
                if let Ok(file) = File::create(path)
                    && file.try_lock().is_ok()
                {
                    return (file, block * 1000);
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    });
    static NEXT: AtomicU16 = AtomicU16::new(0);
    loop {
        let port = OWN.1 + NEXT.fetch_add(1, SeqCst) % 1000;
        if std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
            return port;
        }
    }
}

/// A server that takes connections and says something, or nothing at all.
async fn server(says: &'static [u8], hangs_up: bool) -> u16 {
    let listener = TcpListener::bind(LOCAL).await.expect("a port");
    let port = listener.local_addr().expect("an address").port();
    tokio::spawn(async move {
        let mut clients = Vec::new();
        while let Ok((mut client, _)) = listener.accept().await {
            let _ = client.write_all(says).await;
            if !hangs_up {
                clients.push(client);
            }
        }
    });
    port
}

/// The name of a target on this machine, for those who ask the servers of DNS that are for targets.
const NAME: &str = "local.example";

/// Tries everything that a client can do to get to a target, and sees that nothing comes back.
async fn try_out(what: &str, core: SocketAddr, target: &Target) {
    let stream = async |name: Option<&str>| {
        let hearing = async {
            let Ok(mut stream) = connect_to(core, name, target.streams).await else {
                return 0;
            };
            let _ = stream.write_all(b"hello").await;
            let mut heard = [0; 64];
            stream.read(&mut heard).await.unwrap_or(0)
        };
        // A server that keeps quiet may be waited for.
        timeout(Duration::from_secs(8), hearing).await.unwrap_or(0)
    };
    let packet = async |name: Option<&str>| {
        let socket = UdpSocket::bind(LOCAL).await.expect("a port");
        let mut packet = vec![0, 0, 0];
        match name {
            Some(name) => {
                packet.extend([3, name.len() as u8]);
                packet.extend(name.as_bytes());
            }
            None => packet.extend([1, 127, 0, 0, 1]),
        }
        packet.extend(target.packets.port().to_be_bytes());
        packet.extend(b"hello");
        socket.send_to(&packet, core).await.expect("the core");
        let mut heard = [0; 64];
        let hearing = timeout(Duration::from_secs(6), socket.recv_from(&mut heard));
        hearing
            .await
            .map_or(0, |heard| heard.map_or(0, |(count, _)| count))
    };
    let heard = tokio::join!(
        stream(None),
        stream(Some(NAME)),
        packet(None),
        packet(Some(NAME))
    );
    assert_eq!(heard, (0, 0, 0, 0), "{what}");
}

/// What to add to a profile, and the proxy `way` of it, which fails.
struct Failing {
    what: &'static str,
    more: String,
    /// What the servers of DNS that are for servers of proxies are asked.
    asked: &'static [&'static str],
}

/// Each way in which a proxy can fail. `own` is a server that works, which nobody gets to.
async fn all_failing(own: u16) -> Vec<Failing> {
    const VLESS: &str = "type: vless, uuid: a, udp: true";
    const TROJAN: &str = "type: trojan, password: a, udp: true";
    const BOTH: &[&str] = &["A", "AAAA"];
    let gone = free_port();
    let silent = server(b"", false).await;
    let rude = server(b"", true).await;
    let tls = names::serve(&names::Notes::default())
        .await
        .expect("servers");
    let tls = tls
        .iter()
        .find(|(name, _)| *name == "tls")
        .expect("one with TLS")
        .1;
    let odd = server(b"HTTP/1.1 400 Bad Request\r\n\r\n", false).await;
    let way = |options: &str| format!("proxies: [{{name: way, {options}}}]");
    let at = |port: u16| format!("server: 127.0.0.1, port: {port}");
    let by = |dialer: &str, more: &str| {
        let own = at(own);
        format!("proxies: [{{name: way, {own}, {VLESS}, dialer-proxy: {dialer}}}{more}]")
    };
    let mut all = Vec::new();
    let mut add = |what, more: String, asked| all.push(Failing { what, more, asked });
    add(
        "nobody is there",
        way(&format!("{}, {VLESS}", at(gone))),
        &[][..],
    );
    add(
        "it says nothing",
        way(&format!("{}, {TROJAN}", at(silent))),
        &[],
    );
    add(
        "it says nothing in plain",
        way(&format!("{}, {VLESS}", at(silent))),
        &[],
    );
    add("it hangs up", way(&format!("{}, {VLESS}", at(rude))), &[]);
    add(
        "it hangs up on TLS",
        way(&format!("{}, {TROJAN}", at(rude))),
        &[],
    );
    add(
        "it speaks something else",
        way(&format!("{}, {VLESS}", at(odd))),
        &[],
    );
    add(
        "it knows no TLS",
        way(&format!("{}, {TROJAN}", at(own))),
        &[],
    );
    add(
        "nobody signed its certificate",
        way(&format!("{}, {TROJAN}", at(tls))),
        &[],
    );
    let pinned = format!("{}, {TROJAN}, fingerprint: {}", at(tls), "00".repeat(32));
    add("its certificate is another", way(&pinned), &[]);
    add("its port is 0", way(&format!("{}, {VLESS}", at(0))), &[]);
    add(
        "its port is none",
        way(&format!("server: 127.0.0.1, port: 70000, {VLESS}")),
        &[],
    );
    let named =
        |name: &str, more: &str| way(&format!("server: {name}, port: {own}, {VLESS}{more}"));
    add("it has no address", named("empty.example", ""), BOTH);
    add("its name cannot be found", named("fails.example", ""), BOTH);
    add(
        "nobody answers for its name",
        named("silent.example", ""),
        BOTH,
    );
    let has_none = named("local.example", ", ip-version: ipv6");
    add("it has no address of IPv6", has_none, &["AAAA"]);
    let far = format!("server: 192.0.2.1, port: 1, {VLESS}, interface-name: nothere0");
    add("its interface is not there", way(&far), &[]);
    add(
        "its type is not spoken",
        way(&format!("{}, type: ssh, username: a", at(own))),
        &[],
    );
    for (what, option) in [
        ("its flow is not spoken", "flow: xtls-rprx-vision"),
        ("its network is not spoken", "network: xhttp"),
        ("it shares connections", "smux: {enabled: true}"),
    ] {
        add(what, way(&format!("{}, {VLESS}, {option}", at(own))), &[]);
    }
    let unseen = format!(
        "{}, {TROJAN}, skip-cert-verify: true, client-fingerprint: chrome",
        at(own)
    );
    add("it is to look like a browser", way(&unseen), &[]);
    let no_file = format!(
        "{}, {TROJAN}, skip-cert-verify: true, certificate: a, private-key: b",
        at(own)
    );
    add("our certificate is not there", way(&no_file), &[]);
    let provided = format!(
        "proxy-providers: {{p: {{type: inline, payload: [{{name: one, {}, {VLESS}, dialer-proxy: nowhere}}]}}}}
proxy-groups: [{{name: way, type: select, use: [p]}}]",
        at(own)
    );
    add("its dialer is missing", provided, &[]);
    let around = by("g", "") + "\nproxy-groups: [{name: g, type: select, proxies: [way, DIRECT]}]";
    add("its dialer leads back to it", around, &[]);
    let further = format!(", {{name: b, {}, {VLESS}, dialer-proxy: g}}", at(own));
    let around =
        by("b", &further) + "\nproxy-groups: [{name: g, type: select, proxies: [way, DIRECT]}]";
    add("its dialer leads back to it by another", around, &[]);
    let dead = format!(", {{name: b, {}, {VLESS}}}", at(gone));
    add("nobody is there for its dialer", by("b", &dead), &[]);
    let none = format!(", {{name: b, server: 127.0.0.1, port: 70000, {VLESS}}}");
    add("the port of its dialer is none", by("b", &none), &[]);
    let unspoken = format!(", {{name: b, {}, type: ssh, username: a}}", at(own));
    add("its dialer is not spoken", by("b", &unspoken), &[]);
    add("its dialer refuses", by("REJECT", ""), &[]);
    add("its dialer drops", by("REJECT-DROP", ""), &[]);
    add(
        "its dialer answers questions",
        by("b", ", {name: b, type: dns}"),
        &[],
    );
    let unknown = format!(", {{name: b, server: empty.example, port: 1, {VLESS}}}");
    add("its dialer has no address", by("b", &unknown), BOTH);
    all
}

/// Whatever goes wrong, a connection ends there: nothing gets to its target, and only those are asked for names that the
/// profile names for it.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_goes_around_a_proxy_that_fails() {
    let mut tasks = tokio::task::JoinSet::new();
    let notes = names::Notes::default();
    // It would take anyone to a target.
    let own = common::vless::serve(&notes).await.expect("a server");
    for failing in all_failing(own).await {
        // A group that uses it goes nowhere else, either.
        for target in ["way", "picks"] {
            let Failing { what, more, asked } = &failing;
            let (what, asked) = (format!("{what}, by {target}"), *asked);
            let group = "{name: picks, type: select, proxies: [way, DIRECT]}";
            let more = match more.split_once("proxy-groups: [") {
                Some((before, groups)) => format!("{before}proxy-groups: [{group}, {groups}"),
                None => format!("{more}\nproxy-groups: [{group}]"),
            };
            let notes = Arc::clone(&notes);
            tasks.spawn(async move {
                let looked = names::Notes::default();
                let ports: BTreeMap<_, _> = names::serve(&looked)
                    .await
                    .expect("servers")
                    .into_iter()
                    .collect();
                let aim = Target::open().await.expect("a target");
                let profile = format!(
                    "ipv6: true
dns: {{enable: true, ipv6: true, use-system-hosts: false, nameserver: ['127.0.0.1:{}'],
  default-nameserver: ['127.0.0.1:{}'], proxy-server-nameserver: ['127.0.0.1:{}']}}
{more}
rules: ['MATCH,{target}']",
                    ports["names"], ports["names"], ports["others"]
                );
                let (_core, core) = start_with(&profile).await;
                try_out(&what, core, &aim).await;
                assert_eq!(aim.count(), 0, "{what}: something got to the target");
                let looked: BTreeSet<_> = looked.lock().expect("no panic").drain(..).collect();
                let mut for_servers = BTreeSet::new();
                for line in looked {
                    // The reference asks for the target of a packet, too, as the server gets its address.
                    if line != format!("names/udp: A {NAME}.")
                        && line != format!("names/udp: AAAA {NAME}.")
                    {
                        let line = line.strip_prefix("others/udp: ");
                        let line =
                            line.unwrap_or_else(|| panic!("{what}: the wrong server was asked"));
                        for_servers.insert(line.split(' ').next().expect("a kind").to_owned());
                    }
                }
                assert!(
                    for_servers.iter().eq(asked),
                    "{what}: asked {for_servers:?}"
                );
                assert!(
                    notes.lock().expect("no panic").is_empty(),
                    "{what}: the server was told a target"
                );
            });
        }
    }
    let mut count = 0;
    while let Some(done) = tasks.join_next().await {
        done.expect("a case");
        count += 1;
    }
    assert_eq!(count, 2 * 32);
}

/// The servers of DNS are only reached through a proxy whose own name they would have to tell. Nobody else is asked for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_name_that_only_the_proxy_could_tell_is_not_found() {
    let (looked, aim) = (
        names::Notes::default(),
        Target::open().await.expect("a target"),
    );
    let ports: BTreeMap<_, _> = names::serve(&looked)
        .await
        .expect("servers")
        .into_iter()
        .collect();
    let (names, server) = (ports["names"], ports["vless"]);
    let profile = format!(
        "dns: {{enable: true, use-system-hosts: false, nameserver: ['udp://127.0.0.1:{names}#way', 'tcp://127.0.0.1:{names}#way'],
  default-nameserver: ['127.0.0.1:{names}']}}
proxies: [{{name: way, type: vless, server: {NAME}, port: {server}, uuid: a, udp: true}}]
rules: ['MATCH,way']"
    );
    let (_core, core) = start_with(&profile).await;
    try_out("only it knows its name", core, &aim).await;
    assert_eq!(aim.count(), 0);
    assert!(looked.lock().expect("no panic").is_empty());
}

/// A group that finds the member that works cannot tell whether one does that needs what is not done yet. It has to stop
/// there, as the next one may be the direct way.
#[tokio::test(flavor = "multi_thread")]
async fn no_group_goes_around_an_option_that_is_not_spoken() {
    let aim = Target::open().await.expect("a target");
    let mut tasks = tokio::task::JoinSet::new();
    const OTHER: &str = ", {name: b, type: ssh, server: 127.0.0.1, port: 1, username: a}";
    const LATE: &str = ", {name: b, type: vless, server: 127.0.0.1, port: 1, uuid: a, network: grpc, grpc-opts: {max-streams: 4}}";
    // Some only lack something on the way to their servers.
    for (proxy, more, why) in [
        ("type: vless, uuid: a, flow: xtls-rprx-vision", "", "flow"),
        (
            "type: vless, uuid: a, tls: true, client-fingerprint: chrome",
            "",
            "client-fingerprint",
        ),
        (
            "type: vmess, uuid: a, alterId: 1, cipher: auto",
            "",
            "alterId",
        ),
        (
            "type: trojan, password: a, client-fingerprint: chrome",
            "",
            "client-fingerprint",
        ),
        (
            "type: trojan, password: a, smux: {enabled: true}",
            "",
            "smux",
        ),
        ("type: trojan, password: a, dialer-proxy: b", OTHER, "Ssh"),
        ("type: vless, uuid: a, dialer-proxy: h", OTHER, "Ssh"),
        (
            "type: vless, uuid: a, network: grpc, grpc-opts: {max-connections: 4}",
            "",
            "max-connections",
        ),
        (
            "type: vmess, uuid: a, alterId: 0, cipher: auto, network: grpc, grpc-opts: {min-streams: 4}",
            "",
            "min-streams",
        ),
        (
            "type: trojan, password: a, network: grpc, grpc-opts: {max-streams: 4}",
            "",
            "max-streams",
        ),
        (
            "type: vless, uuid: a, network: http, http-opts: {headers: {Host: [a.example, \"\u{fc}.example\"]}}",
            "",
            "a host with letters beyond ASCII",
        ),
        (
            "type: vmess, uuid: a, alterId: 0, cipher: auto, network: h2, h2-opts: {host: [a.example, \"\u{fc}.example\"]}",
            "",
            "a host with letters beyond ASCII",
        ),
        (
            "type: trojan, password: a, network: ws, ws-opts: {headers: {Host: \"\u{fc}.example\"}}",
            "",
            "a host with letters beyond ASCII",
        ),
        (
            "type: trojan, password: a, sni: -a.example",
            "",
            "-a.example is not the name of a server",
        ),
        (
            "type: trojan, password: a, dialer-proxy: b",
            LATE,
            "max-streams",
        ),
        ("type: vless, uuid: a, dialer-proxy: h", LATE, "max-streams"),
    ] {
        let all = ["fallback", "url-test", "load-balance", "select"];
        for (kind, is_provided) in all.iter().flat_map(|kind| [(*kind, false), (*kind, true)]) {
            let (streams, packets) = (aim.streams, aim.packets);
            tasks.spawn(async move {
                let gone = free_port();
                let test = format!("url: 'http://127.0.0.1:{gone}/', interval: 300");
                let members = format!(
                    "{{name: way, server: 127.0.0.1, port: {gone}, udp: true, {proxy}}}, {{name: out, type: direct}}"
                );
                // A provider has its proxies for itself. What is on the way to their servers is not among them.
                let (own, provider, from) = if is_provided {
                    let provider = format!("proxy-providers: {{p: {{type: inline, payload: [{members}]}}}}");
                    ("{name: c, type: direct}".to_owned(), provider, "use: [p]")
                } else {
                    (members, String::new(), "proxies: [way, out]")
                };
                let first = if more.is_empty() { "REJECT" } else { "b" };
                let profile = format!(
                    "proxies: [{own}{more}]
{provider}
proxy-groups:
- {{name: g, type: {kind}, {from}, {test}}}
- {{name: h, type: fallback, proxies: [{first}, DIRECT], {test}}}
rules: ['MATCH,g']"
                );
                let (core, address) = start_with(&profile).await;
                let mut lines = core.hub.now().log.listen();
                for _ in 0..4 {
                    assert!(hear(address, streams, b"!").await.is_empty(), "{proxy} in {kind}");
                    let sent = send(address, packets, &[5], Duration::from_millis(100)).await;
                    sent.expect_err("no answer");
                }
                let all = std::iter::from_fn(|| lines.try_recv().ok());
                let all: Vec<_> = all.map(|line| line.text).collect();
                let is_told = |line: &String| line.contains(why) && line.contains("] dial ");
                assert!(all.iter().any(is_told), "{proxy} in {kind}: {all:?}");
            });
        }
    }
    while let Some(done) = tasks.join_next().await {
        done.expect("a case");
    }
    assert_eq!(aim.count(), 0);
}

/// Where the name of a server could only be found by a server of DNS that this core cannot ask yet, nobody knows whether the
/// proxy works. A group stops there once it was tested, also if the proxy is on the way of another one.
#[tokio::test(flavor = "multi_thread")]
async fn no_group_goes_around_a_server_that_nobody_can_be_asked_for() {
    let notes = names::Notes::default();
    let server = common::vless::serve(&notes).await.expect("a server");
    let aim = Target::open().await.expect("a target");
    let mut tasks = tokio::task::JoinSet::new();
    for kind in ["fallback", "url-test", "load-balance"] {
        for (own, v6) in [("", false), ("", true), (", dialer-proxy: b", true)] {
            let (streams, packets) = (aim.streams, aim.packets);
            tasks.spawn(async move {
                let host = if own.is_empty() { "server.example" } else { "127.0.0.1" };
                let profile = format!(
                    "ipv6: {v6}
dns: {{enable: true, ipv6: {v6}, use-system-hosts: false, nameserver: ['quic://192.0.2.1'], default-nameserver: [192.0.2.1]}}
proxies:
- {{name: way, type: vless, server: {host}, port: {server}, uuid: a, udp: true{own}}}
- {{name: b, type: trojan, server: server.example, port: {server}, password: a, udp: true}}
proxy-groups: [{{name: g, type: {kind}, proxies: [way, DIRECT], url: 'http://{streams}/', interval: 300}}]
rules: ['MATCH,g']"
                );
                let (core, address) = start_with(&profile).await;
                let mut lines = core.hub.now().log.listen();
                let is_told = async {
                    loop {
                        // By turns is each of them used until one is known not to work.
                        let heard = hear(address, streams, b"!").await;
                        assert!(heard.is_empty() || kind == "load-balance", "{kind}");
                        while let Ok(line) = lines.try_recv() {
                            if line.text.contains("g cannot pick a member without") {
                                assert!(line.text.contains("DNS over QUIC is not supported yet"));
                                return;
                            }
                        }
                    }
                };
                timeout(LONG, is_told).await.expect("it goes on");
                for _ in 0..4 {
                    assert_eq!(hear(address, streams, b"!").await, b"", "{kind}");
                    let sent = send(address, packets, &[5], Duration::from_millis(100)).await;
                    sent.expect_err("no answer");
                }
            });
        }
    }
    while let Some(done) = tasks.join_next().await {
        done.expect("a case");
    }
    assert!(notes.lock().expect("no panic").is_empty());
}

/// How a server of DNS here answers whatever it is asked.
#[derive(Clone, Copy, Debug)]
enum Says {
    /// This machine, for every name.
    Here,
    /// That there is nothing.
    Empty,
    Failure,
    Nothing,
}

/// The servers of DNS that a profile names, and what they were asked.
struct Asked {
    here: String,
    empty: String,
    fails: String,
    silent: String,
    /// Asked by nobody, as no profile says so for the name of a server.
    usual: String,
    notes: names::Notes,
}

impl Asked {
    async fn open() -> Self {
        let notes = names::Notes::default();
        let serve = async |label: &'static str, says: Says| {
            let (packets, listener) = names::both().await.expect("ports");
            let port = listener.local_addr().expect("an address").port();
            let notes = Arc::clone(&notes);
            tokio::spawn(async move {
                let _listener = listener;
                let mut room = vec![0; 2048];
                while let Ok((count, from)) = packets.recv_from(&mut room).await {
                    notes.lock().expect("no panic").push(label.to_owned());
                    let is_v4 = room[count - 4..count] == [0, 1, 0, 1] || room[count - 3] == 1;
                    let mut answer = room[..count].to_vec();
                    answer[2] = 0x81;
                    answer[3] = 0x80;
                    match says {
                        Says::Nothing => continue,
                        Says::Failure => answer[3] |= 2,
                        Says::Here if is_v4 => {
                            answer[7] = 1;
                            answer.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
                        }
                        Says::Here | Says::Empty => {}
                    }
                    let _ = packets.send_to(&answer, from).await;
                }
            });
            format!("'127.0.0.1:{port}'")
        };
        Self {
            here: serve("here", Says::Here).await,
            empty: serve("empty", Says::Empty).await,
            fails: serve("fails", Says::Failure).await,
            silent: serve("silent", Says::Nothing).await,
            usual: serve("usual", Says::Here).await,
            notes,
        }
    }

    /// Who was asked.
    fn all(&self) -> BTreeSet<String> {
        let notes = self.notes.lock().expect("no panic");
        notes.iter().cloned().collect()
    }
}

/// The kinds of groups that find out by themselves which member works.
const FINDING: [&str; 3] = ["fallback", "url-test", "load-balance"];

/// Goes by groups of each kind whose first member is `way`, and the next one the direct way. The servers of DNS are those that
/// `dns` names. Gives the lines of the log that say why, or what came back in the end.
///
/// A group that takes turns has to take each until one is known not to work. All others know at once.
async fn go_by_groups(what: &str, dns: &str, proxies: &str, is_lacked: bool) {
    let mut aims = Vec::new();
    for _ in FINDING {
        aims.push(Target::open().await.expect("a target"));
    }
    let page = Target::open().await.expect("a page");
    let groups = FINDING.map(|kind| {
        // Each has its own page, so that none goes by the tests of another one.
        format!(
            "{{name: {kind}, type: {kind}, proxies: [way, DIRECT], url: 'http://{}/{kind}', interval: 300, timeout: 1500}}",
            page.streams
        )
    });
    let rules: Vec<_> = (FINDING.iter().zip(&aims))
        .flat_map(|(kind, aim)| [(kind, aim.streams), (kind, aim.packets)])
        .map(|(kind, at)| format!("'DST-PORT,{},{kind}'", at.port()))
        .collect();
    let profile = format!(
        "dns: {{enable: true, use-system-hosts: false, {dns}}}
proxies: [{proxies}]
proxy-groups: [{}]
rules: [{}, 'MATCH,REJECT']",
        groups.join(", "),
        rules.join(", ")
    );
    let (core, address) = start_with(&profile).await;
    for (kind, aim) in FINDING.iter().zip(&aims) {
        let mut lines = core.hub.now().log.listen();
        let told = async {
            loop {
                let heard = hear(address, aim.streams, b"!").await;
                let has_come = heard == b"bye";
                if is_lacked {
                    assert!(
                        !has_come || *kind == "load-balance",
                        "{what}, {kind}: it came to the target"
                    );
                } else if has_come {
                    return;
                }
                while let Ok(line) = lines.try_recv() {
                    let is_told = line
                        .text
                        .contains(&format!("{kind} cannot pick a member without "));
                    assert!(is_lacked || !is_told, "{what}, {kind}: {}", line.text);
                    if is_told {
                        let whys = ["not supported yet", "is not the name of a server"];
                        let is_why = whys.iter().any(|why| line.text.contains(why));
                        assert!(is_why, "{what}: {}", line.text);
                        return;
                    }
                }
                // Each connection keeps a port for a while, also once it is over.
                sleep(Duration::from_millis(50)).await;
            }
        };
        let told = timeout(LONG, told).await;
        assert!(told.is_ok(), "{what}, {kind}: it goes on");
        if is_lacked {
            let came = aim.count();
            for _ in 0..3 {
                assert_eq!(
                    hear(address, aim.streams, b"!").await,
                    b"",
                    "{what}, {kind}"
                );
                let sent = send(address, aim.packets, &[5], Duration::from_millis(50)).await;
                sent.expect_err("no answer");
            }
            assert_eq!(aim.count(), came, "{what}, {kind}: it came to the target");
        }
    }
}

/// Waits for all of them, a part of them at a time.
async fn all_of(cases: Vec<std::pin::Pin<Box<dyn Future<Output = ()> + Send>>>) {
    let room = Arc::new(tokio::sync::Semaphore::new(64));
    let mut tasks = tokio::task::JoinSet::new();
    for case in cases {
        let room = Arc::clone(&room);
        tasks.spawn(async move {
            let _place = room.acquire().await;
            case.await;
        });
    }
    let (mut failed, count) = (0, tasks.len());
    while let Some(done) = tasks.join_next().await {
        failed += usize::from(done.is_err());
    }
    assert_eq!(failed, 0, "of {count} cases");
}

/// The servers of DNS that cannot be asked yet, each with the proxy `by` that it is asked by, if that is why.
fn unasked() -> Vec<(String, String)> {
    let mut all: Vec<_> = [
        "quic://192.0.2.1",
        "https://192.0.2.1/dns-query#h3=true",
        "dhcp://en0",
        "tailscale://a",
        "easytier://a",
    ]
    .map(|server| (format!("'{server}'"), String::new()))
    .into();
    const VLESS: &str = "type: vless, uuid: a";
    const VMESS: &str = "type: vmess, uuid: a, alterId: 0, cipher: auto";
    const TROJAN: &str = "type: trojan, password: a";
    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let modes = [
        "shadow-tls-opts: {password: a, version: 3}".to_owned(),
        "restls-opts: {password: a, version-hint: tls13}".to_owned(),
        "jls-opts: {username: a, password: a}".to_owned(),
        format!("reality-opts: {{public-key: {KEY}}}"),
        "ech-opts: {enable: true}".to_owned(),
        "client-fingerprint: chrome".to_owned(),
    ];
    let wrapped = [
        "network: ws, ws-opts: {headers: {Host: \"\u{fc}.example\"}}",
        "network: grpc, grpc-opts: {max-connections: 4}",
        "network: grpc, grpc-opts: {min-streams: 4}",
        "network: grpc, grpc-opts: {max-streams: 4}",
        "smux: {enabled: true}",
        "dialer-proxy: far",
    ];
    let mut options = Vec::new();
    for protocol in [VLESS, VMESS, TROJAN] {
        let tls = if protocol == TROJAN {
            ""
        } else {
            ", tls: true"
        };
        options.extend(modes.iter().map(|mode| format!("{protocol}{tls}, {mode}")));
        options.extend(wrapped.iter().map(|more| format!("{protocol}, {more}")));
    }
    options.extend(
        [
            "flow: xtls-rprx-vision".to_owned(),
            format!("encryption: mlkem768x25519plus.native.1rtt.{KEY}"),
            "network: xhttp".to_owned(),
            "network: http, http-opts: {headers: {Host: [\"\u{fc}.example\"]}}".to_owned(),
            "network: h2, h2-opts: {host: [\"\u{fc}.example\"]}".to_owned(),
            "tls: true, servername: -a.example".to_owned(),
        ]
        .map(|more| format!("{VLESS}, {more}")),
    );
    options.extend([
        format!("{VMESS}, network: kcp"),
        format!("{VMESS}, network: mekya"),
        format!("{VMESS}, tls: true, tlsmirror-opts: {{primary-key: {KEY}}}"),
        format!("{VMESS}, network: h2, h2-opts: {{host: [\"\u{fc}.example\"]}}"),
        "type: vmess, uuid: a, alterId: 1, cipher: auto".to_owned(),
        "type: vmess, uuid: a, alterId: 0, cipher: aes-128-cfb".to_owned(),
        format!("{TROJAN}, ss-opts: {{enabled: true, password: a}}"),
        format!("{TROJAN}, sni: -a.example"),
    ]);
    let far = "{name: far, type: ssh, server: 127.0.0.1, port: 1, username: a}";
    let ways = [
        "tcp://127.0.0.1:1",
        "udp://127.0.0.1:1",
        "tls://127.0.0.1:1",
        "https://127.0.0.1:1/a",
    ];
    all.extend(options.iter().enumerate().map(|(at, options)| {
        let by = format!("{{name: by, server: 127.0.0.1, port: 1, udp: true, {options}}}, {far}");
        (format!("'{}#by'", ways[at % ways.len()]), by)
    }));
    all
}

/// The ways in which a server of DNS that cannot be asked yet is named beside others: what it is called, the servers, and who may
/// be asked then. `QUIC` stands for the one that cannot be asked, and the others for what they do.
const BESIDE: [(&str, &str, &[&str]); 13] = [
    ("alone", "nameserver: [QUIC]", &[]),
    (
        "before one that fails",
        "nameserver: [QUIC, FAILS]",
        &["fails"],
    ),
    (
        "behind one that fails",
        "nameserver: [FAILS, QUIC]",
        &["fails"],
    ),
    (
        "beside one that is silent",
        "nameserver: [SILENT, QUIC]",
        &["silent"],
    ),
    (
        "as fallback of one that fails",
        "nameserver: [FAILS], fallback: [QUIC]",
        &["fails"],
    ),
    (
        "as fallback of one that is silent",
        "nameserver: [SILENT], fallback: [QUIC]",
        &["silent"],
    ),
    (
        "as the last fallback",
        "nameserver: [FAILS], fallback: [QUIC], fallback-lazy-query: true",
        &["fails"],
    ),
    (
        "with a fallback that fails",
        "nameserver: [QUIC], fallback: [FAILS]",
        &["fails"],
    ),
    (
        "with a fallback that is silent",
        "nameserver: [QUIC], fallback: [SILENT]",
        &["silent"],
    ),
    (
        "with a last fallback that is silent",
        "nameserver: [QUIC], fallback: [SILENT], fallback-lazy-query: true",
        &["silent"],
    ),
    (
        "by a policy",
        "nameserver: [USUAL], nameserver-policy: {'+.example': [QUIC]}",
        &[],
    ),
    (
        "by a policy, beside one that is silent",
        "nameserver: [USUAL], nameserver-policy: {'+.example': [SILENT, QUIC]}",
        &["silent"],
    ),
    (
        "for proxies alone",
        "nameserver: [USUAL], proxy-server-nameserver: [QUIC, FAILS]",
        &["fails"],
    ),
];

/// Names the servers of DNS in a part of a profile.
fn with_servers(dns: &str, unasked: &str, asked: &Asked) -> String {
    dns.replace("QUIC", unasked)
        .replace("HERE", &asked.here)
        .replace("EMPTY", &asked.empty)
        .replace("FAILS", &asked.fails)
        .replace("SILENT", &asked.silent)
        .replace("USUAL", &asked.usual)
}

/// The proxy whose server has a name. Nobody is there, so that only its name matters.
fn named(gone: u16) -> String {
    format!("{{name: way, type: vless, server: server.example, port: {gone}, uuid: a, udp: true}}")
}

/// Where the name of a server may be known to one that this core cannot ask yet, nobody can say that the proxy does not work,
/// whatever the others say or do not say.
#[tokio::test(flavor = "multi_thread")]
async fn no_group_goes_around_a_name_that_this_core_cannot_ask_for() {
    let mut cases: Vec<std::pin::Pin<Box<dyn Future<Output = ()> + Send>>> = Vec::new();
    for (at, (unasked, by)) in unasked().into_iter().enumerate() {
        // The first are of another kind each. Of those by way of a proxy each is there alone and in one other way.
        for (number, (how, dns, who)) in BESIDE.into_iter().enumerate() {
            if at >= 7 && number != 0 && number != 1 + at % (BESIDE.len() - 1) {
                continue;
            }
            let (unasked, by) = (unasked.clone(), by.clone());
            cases.push(Box::pin(async move {
                let asked = Asked::open().await;
                let what = format!("{unasked} {how}, {by}");
                let dns = with_servers(dns, &unasked, &asked);
                let dns = format!(
                    "default-nameserver: [192.0.2.1], fallback-filter: {{geoip: false}}, {dns}"
                );
                let mut proxies = named(free_port());
                if !by.is_empty() {
                    proxies = format!("{proxies}, {by}");
                }
                go_by_groups(&what, &dns, &proxies, true).await;
                let who: BTreeSet<_> = who.iter().map(|one| (*one).to_owned()).collect();
                assert_eq!(asked.all(), who, "{what}");
            }));
        }
    }
    // The server of DNS has a name itself, which nobody can be asked for, and a proxy on the way to it has one.
    let port = server(b"", false).await;
    for (dns, by) in [
        (
            "default-nameserver: [QUIC], nameserver: ['tcp://dns.example:1']",
            "",
        ),
        (
            "default-nameserver: ['https://192.0.2.1/a#h3=true', SILENT], nameserver: ['udp://dns.example:1']",
            "",
        ),
        (
            "default-nameserver: [192.0.2.1], nameserver: [USUAL], nameserver-policy: {server.example: 'tcp://127.0.0.1:1#by', by.example: [SILENT, QUIC]}",
            "{name: by, type: vless, server: by.example, port: 1, uuid: a}",
        ),
        (
            "default-nameserver: [192.0.2.1], nameserver: [USUAL], nameserver-policy: {server.example: 'udp://127.0.0.1:1#by', by.example: [QUIC, FAILS]}",
            "{name: by, type: trojan, server: by.example, port: 1, password: a, udp: true}",
        ),
        (
            "default-nameserver: [SILENT, QUIC], nameserver: ['tcp://dns.example:1']",
            "",
        ),
        // Only TLS here does not know such a name.
        (
            "default-nameserver: [HERE], nameserver: ['tls://-a.example:PORT']",
            "",
        ),
        (
            "default-nameserver: [HERE], nameserver: ['https://-a.example:PORT/a', SILENT]",
            "",
        ),
    ] {
        cases.push(Box::pin(async move {
            let asked = Asked::open().await;
            let text = with_servers(dns, "'quic://192.0.2.1'", &asked);
            let text = text.replace("PORT", &port.to_string());
            let mut proxies = named(free_port());
            if !by.is_empty() {
                proxies = format!("{proxies}, {by}");
            }
            go_by_groups(dns, &text, &proxies, true).await;
            assert!(!asked.all().contains("usual"), "{dns}");
        }));
    }
    // It is the server of its dialer that has such a name.
    for dns in ["nameserver: [QUIC]", "nameserver: [SILENT, QUIC]"] {
        cases.push(Box::pin(async move {
            let asked = Asked::open().await;
            let text = with_servers(dns, "'quic://192.0.2.1'", &asked);
            let text = format!("default-nameserver: [192.0.2.1], {text}");
            let gone = free_port();
            let proxies = format!(
                "{{name: way, type: vless, server: 127.0.0.1, port: {gone}, uuid: a, udp: true, dialer-proxy: by}}, {{name: by, type: trojan, server: server.example, port: {gone}, password: a, udp: true}}"
            );
            go_by_groups(&format!("{dns}, for its dialer"), &text, &proxies, true).await;
        }));
    }
    all_of(cases).await;
}

/// A server that is simply down is no reason to stop, and neither is one of DNS that nobody needs: a group goes on, as in the
/// reference.
#[tokio::test(flavor = "multi_thread")]
async fn a_group_goes_on_if_only_the_server_is_down() {
    let silent = server(b"", false).await;
    let rude = server(b"", true).await;
    let odd = server(b"HTTP/1.1 400 Bad Request\r\n\r\n", false).await;
    let by = "{name: by, type: vless, server: 127.0.0.1, port: 1, uuid: a, udp: true}";
    let mut cases: Vec<std::pin::Pin<Box<dyn Future<Output = ()> + Send>>> = Vec::new();
    for (dns, more) in [
        ("nameserver: [HERE]", ""),
        ("nameserver: [EMPTY]", ""),
        ("nameserver: [FAILS]", ""),
        ("nameserver: [SILENT]", ""),
        ("nameserver: [SILENT, FAILS]", ""),
        ("nameserver: [FAILS], fallback: [SILENT]", ""),
        ("nameserver: ['tcp://127.0.0.1:1#by']", by),
        ("nameserver: ['udp://127.0.0.1:1#by']", by),
        // Whoever answers is believed, and nobody knows of the other one.
        ("nameserver: [QUIC, HERE]", ""),
        ("nameserver: [QUIC, EMPTY]", ""),
        ("nameserver: [QUIC], fallback: [HERE]", ""),
        ("nameserver: [HERE], fallback: [QUIC]", ""),
        // Nobody asks it for this name.
        ("nameserver: [QUIC], proxy-server-nameserver: [FAILS]", ""),
        (
            "nameserver: [QUIC], nameserver-policy: {'+.example': [SILENT]}",
            "",
        ),
        (
            "nameserver: [FAILS], nameserver-policy: {other.example: [QUIC]}",
            "",
        ),
        ("nameserver: [FAILS], direct-nameserver: [QUIC]", ""),
    ] {
        cases.push(Box::pin(async move {
            let asked = Asked::open().await;
            let text = with_servers(dns, "'quic://192.0.2.1'", &asked);
            let text = format!(
                "default-nameserver: [192.0.2.1], fallback-filter: {{geoip: false}}, {text}"
            );
            let mut proxies = named(free_port());
            if !more.is_empty() {
                proxies = format!("{proxies}, {more}");
            }
            go_by_groups(dns, &text, &proxies, false).await;
        }));
    }
    let gone = free_port();
    for options in [
        format!("port: {gone}, type: vless, uuid: a"),
        format!("port: {gone}, type: trojan, password: a"),
        format!("port: {silent}, type: trojan, password: a"),
        format!("port: {rude}, type: trojan, password: a"),
        format!("port: {odd}, type: trojan, password: a"),
        format!("port: {odd}, type: vmess, uuid: a, alterId: 0, cipher: auto"),
        format!("port: {rude}, type: vless, uuid: a, tls: true, fingerprint: a"),
    ] {
        cases.push(Box::pin(async move {
            let proxies = format!("{{name: way, server: 127.0.0.1, udp: true, {options}}}");
            go_by_groups(
                &options,
                "nameserver: ['quic://192.0.2.1']",
                &proxies,
                false,
            )
            .await;
        }));
    }
    all_of(cases).await;
}

/// The address of a target is found once for a packet, however often its way is tried. Another answer could lead elsewhere.
#[tokio::test(flavor = "multi_thread")]
async fn a_packet_keeps_the_address_of_its_target() {
    let notes = names::Notes::default();
    let ports: BTreeMap<_, _> = names::serve(&notes)
        .await
        .expect("servers")
        .into_iter()
        .collect();
    let (core, address) = start_with(&format!(
        "ipv6: true
dns: {{enable: true, ipv6: true, use-system-hosts: false, default-nameserver: [192.0.2.1], nameserver: ['127.0.0.1:{}']}}
proxies: [{{name: way, type: vless, server: 127.0.0.1, port: {}, uuid: a, udp: true}}]
rules: ['MATCH,way']",
        ports["names"],
        free_port()
    ))
    .await;
    let mut lines = core.hub.now().log.listen();
    let socket = UdpSocket::bind(LOCAL).await.expect("a port");
    // Nobody may keep what is said of this name.
    let name = b"zero.example";
    let packet = [
        &[0, 0, 0, 3, name.len() as u8][..],
        name,
        &[0, 80],
        b"hello",
    ]
    .concat();
    socket.send_to(&packet, address).await.expect("the core");
    let tried = async {
        let mut count = 0;
        while count < 5 {
            let line = lines.recv().await.expect("a line");
            count += usize::from(line.text.starts_with("[UDP] dial "));
        }
    };
    timeout(LONG, tried).await.expect("it is not tried again");
    let mut asked = notes.lock().expect("no panic").clone();
    asked.sort();
    assert_eq!(
        asked,
        [
            "names/udp: A zero.example.",
            "names/udp: AAAA zero.example."
        ]
    );
}

/// A profile whose proxies lead to each other, each to the next one: `server` gives what is said of the one with a number.
fn chain_of(count: usize, server: impl Fn(usize) -> String) -> String {
    let line = |at: usize| {
        let dialer = match at + 1 {
            last if last == count => String::new(),
            next => format!(", dialer-proxy: p{next}"),
        };
        format!("- {{name: p{at}, {}{dialer}}}\n", server(at))
    };
    let all: String = (0..count).map(line).collect();
    format!("proxies:\n{all}rules: ['MATCH,p0']\n")
}

/// Runs something on workers with a stack of this size, whatever the system or the environment has for them.
fn on_stacks_of<F: Future<Output = ()>>(bytes: usize, what: F) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .thread_stack_size(bytes)
        .enable_all()
        .build();
    runtime.expect("workers").block_on(what);
}

/// How long a chain is does not show in how deep the stack is, neither when it is opened, nor when it is used, closed or dropped.
#[test]
fn a_chain_may_be_of_any_length() {
    const COUNT: usize = 400;
    on_stacks_of(2 << 20, async {
        let notes = names::Notes::default();
        let server = common::vless::serve(&notes).await.expect("a server");
        let target = Target::open().await.expect("a target");
        let options = "type: vless, uuid: a, udp: true, server: 127.0.0.1";
        let profile = chain_of(COUNT, |_| format!("{options}, port: {server}"));
        let (core, address) = start_with(&profile).await;
        let connections = || core.hub.now().connections.all().len();
        // It is used, and closed by both ends.
        let stream = connect(address, target.streams, true).await.expect("one");
        let talked = timeout(LONG, talk(stream, &[5, 100_000])).await;
        talked.expect("the connection hangs").expect("all of it");
        send(address, target.packets, &[5, 1200], LONG)
            .await
            .expect("packets");
        // Every layer is on the list: that for packets is open, and the other is gone.
        assert_eq!(connections(), COUNT);
        // It is dropped while it is used, and while it is opened.
        let mut stream = connect(address, target.streams, false).await.expect("one");
        stream.write_all(&pattern(1000)).await.expect("the core");
        let mut heard = [0; 1000];
        timeout(LONG, stream.read_exact(&mut heard))
            .await
            .expect("an answer")
            .expect("all of it");
        assert_eq!(connections(), 2 * COUNT);
        // Whoever closes the last one ends all that lies on it.
        let all = core.hub.now().connections.all();
        let of_client = |one: &&Arc<Open>| one.session.connection.dst_port == target.streams.port();
        all.iter().find(of_client).expect("its own").close();
        let ended = timeout(LONG, stream.read(&mut heard)).await;
        assert!(matches!(ended.expect("an end"), Ok(0) | Err(_)));
        for _ in 0..8 {
            let opening = connect(address, target.streams, true);
            drop(timeout(Duration::from_millis(1), opening).await);
        }
        let gone = async {
            while connections() > COUNT {
                sleep(Duration::from_millis(5)).await;
            }
        };
        timeout(LONG, gone).await.expect("something stays");
    });
}

#[derive(Deserialize)]
struct Protocol {
    servers: BTreeMap<String, serde_json::Value>,
    refused: BTreeMap<String, String>,
}

/// What the reference refuses in a profile is refused here in the same words, also of the proxies of a provider. A test of
/// the same name in `parity/oracle` asks the reference.
#[test]
fn wrong_options_are_refused() {
    let mut count = 0;
    for entry in std::fs::read_dir(root().join("proxies")).expect("cases") {
        let protocol: Protocol = read(&entry.expect("an entry").path());
        assert!(!protocol.servers.is_empty());
        for (proxy, why) in &protocol.refused {
            count += 1;
            let own = format!("{{name: way, server: server.example, port: 1, {proxy}}}");
            let refused = |text: &str| {
                let profile = Profile::read(text.as_bytes()).expect("a profile");
                said(&Config::new(profile, &Surroundings::default()).expect_err("an error"))
            };
            assert_eq!(
                refused(&format!("proxies: [{own}]")),
                format!("proxy 0: {why}")
            );
            let provider = format!("proxy-providers: {{p: {{type: inline, payload: [{own}]}}}}");
            let refused = refused(&provider);
            assert!(
                refused.ends_with(&format!("proxy 0 error: {why}")),
                "{refused}"
            );
        }
    }
    assert!(count >= 10, "only {count}");
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../parity")
}

/// What is around a core while a script is played: servers, and names for their addresses. `traffic.rs` plays all scripts and
/// compares what clients read and servers are asked. Here it is about what the core itself says.
struct World(Vec<(String, String)>);

impl World {
    /// Gives none if two servers have the same number, as one of streams and one of packets may. Nobody could tell them apart.
    async fn open() -> io::Result<Option<Self>> {
        let (echo, web) = (
            TcpListener::bind(LOCAL).await?,
            TcpListener::bind(LOCAL).await?,
        );
        let packets = UdpSocket::bind(LOCAL).await?;
        let mut ports = names::serve(&names::Notes::default()).await?;
        ports.push(("echo", echo.local_addr()?.port()));
        ports.push(("web", web.local_addr()?.port()));
        ports.push(("packets", packets.local_addr()?.port()));
        ports.extend([
            ("nobody", free_port()),
            ("MIXED", free_port()),
            ("DNS", free_port()),
        ]);
        let numbers: BTreeSet<_> = ports.iter().map(|(_, port)| *port).collect();
        if numbers.len() < ports.len() {
            return Ok(None);
        }
        let mut all = Vec::new();
        for (name, port) in ports {
            let bytes: String = port.to_be_bytes().map(char::from).into_iter().collect();
            let address = format!("127.0.0.1:{port}");
            all.extend([
                (format!("${name}::"), bytes.clone()),
                (format!("${name}:"), format!("\u{7f}\0\0\u{1}{bytes}")),
                (format!("%{name}"), port.to_string()),
            ]);
            let is_own = name == "MIXED" || name == "DNS";
            all.push((
                format!("${name}"),
                if is_own { port.to_string() } else { address },
            ));
        }
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let (mut reader, mut writer) = stream.split();
                    tokio::io::copy(&mut reader, &mut writer).await
                });
            }
        });
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = web.accept().await {
                tokio::spawn(async move {
                    let mut asked = Vec::new();
                    while !asked.ends_with(b"\r\n\r\n") {
                        asked.push(stream.read_u8().await?);
                    }
                    let answer =
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nlast";
                    stream.write_all(answer).await
                });
            }
        });
        tokio::spawn(async move {
            let mut buffer = vec![0; 65535];
            while let Ok((count, from)) = packets.recv_from(&mut buffer).await {
                let answer = [b"re: ", &buffer[..count]].concat();
                let _ = packets.send_to(&answer, from).await;
            }
        });
        Ok(Some(Self(all)))
    }

    fn fill(&self, text: &str) -> String {
        (self.0.iter()).fold(text.to_owned(), |text, (name, value)| {
            text.replace(name, value)
        })
    }

    /// Puts the names of addresses and ports back.
    fn hide(&self, text: &str) -> String {
        let shown = self.0.iter().filter(|(name, _)| !name.ends_with(':'));
        let (ports, addresses): (Vec<_>, Vec<_>) =
            shown.partition(|(_, value)| !value.contains('.'));
        // A port is a part of an address, and not the other way round.
        let all = addresses.into_iter().chain(ports);
        all.fold(text.to_owned(), |text, (name, value)| {
            text.replace(value, name)
        })
    }
}

/// Does what a script says, and waits as it does. What is read does not matter here.
async fn play(world: &World, script: &[Vec<String>]) -> io::Result<Vec<TcpStream>> {
    let soon = Duration::from_secs(7);
    let (mut streams, mut buffer) = (Vec::new(), vec![0; 65535]);
    let packets = UdpSocket::bind(LOCAL).await?;
    for step in script {
        let words: Vec<_> = step.iter().map(|word| world.fill(word)).collect();
        let bytes = |text: &str| -> Vec<u8> { text.chars().map(|c| c as u8).collect() };
        let port = || -> u16 { words[1].parse().expect("a port") };
        let stream = streams.last_mut().ok_or(io::ErrorKind::NotConnected);
        match &*words[0] {
            "open" => streams.push(TcpStream::connect((Ipv4Addr::LOCALHOST, port())).await?),
            // The core may have ended the connection.
            "send" => drop(stream?.write_all(&bytes(&words[1])).await),
            "shut" => stream?.shutdown().await?,
            "pause" => sleep(Duration::from_millis(100)).await,
            "read" => {
                let count = words[1].parse::<usize>().expect("a number");
                let _ = timeout(soon, stream?.read_exact(&mut buffer[..count])).await;
            }
            "head" => {
                let (stream, mut head) = (stream?, Vec::new());
                let reading = async {
                    while !head.ends_with(b"\r\n\r\n") {
                        head.push(stream.read_u8().await?);
                    }
                    Ok::<_, io::Error>(())
                };
                let _ = timeout(soon, reading).await;
            }
            "rest" => drop(timeout(soon, stream?.read_to_end(&mut Vec::new())).await),
            "packet" => {
                let to = (Ipv4Addr::LOCALHOST, port());
                packets.send_to(&bytes(&words[2]), to).await?;
            }
            "answer" => drop(timeout(soon / 7, packets.recv_from(&mut buffer)).await),
            "ask" => {
                let asked = names::question(&step[2..]);
                let socket = UdpSocket::bind(LOCAL).await?;
                socket
                    .send_to(&asked, (Ipv4Addr::LOCALHOST, port()))
                    .await?;
                let _ = timeout(soon, socket.recv(&mut buffer)).await;
            }
            other => panic!("no such step: {other}"),
        }
    }
    Ok(streams)
}

#[derive(Deserialize)]
struct Scripts {
    tells: bool,
    cases: BTreeMap<String, Script>,
}

#[derive(Deserialize)]
struct Script {
    profile: String,
    script: Vec<Vec<String>>,
}

#[derive(Deserialize)]
struct Answers {
    cases: BTreeMap<String, Told>,
}

/// What a core says: what is on its list, and why it did not get to targets.
#[derive(Debug, Default, Deserialize, PartialEq)]
struct Told {
    #[serde(default)]
    connections: Vec<String>,
    #[serde(default)]
    errors: Vec<String>,
}

fn list(core: &Core) -> Vec<String> {
    let tunnel = core.hub.now();
    let line = |one: &Arc<Open>| {
        let to = &one.session.connection;
        let rule = one.rule.as_ref();
        let rule = rule.map_or_else(|| "()".to_owned(), |(kind, what)| format!("{kind}({what})"));
        format!(
            "{} {} {}/{}:{} by {} rule {rule} up {} down {}",
            format!("{:?}", to.inbound).to_uppercase(),
            format!("{:?}", to.network).to_lowercase(),
            to.host,
            to.dst_ip.map_or_else(String::new, |ip| ip.to_string()),
            to.dst_port,
            one.chain.join(" < "),
            one.traffic.up.load(SeqCst),
            one.traffic.down.load(SeqCst),
        )
    };
    let mut lines: Vec<_> = tunnel.connections.all().iter().map(line).collect();
    let total = &tunnel.connections.total;
    let (up, down) = (total.up.load(SeqCst), total.down.load(SeqCst));
    lines.push(format!("total up {up} down {down}"));
    lines
}

/// Plays a script, and gives what the core says at its end.
async fn tell(script: &Script) -> io::Result<Told> {
    let world = loop {
        if let Some(world) = World::open().await? {
            break world;
        }
    };
    let profile =
        Profile::read(world.fill(&script.profile).as_bytes()).map_err(io::Error::other)?;
    let config = Config::new(profile, &Surroundings::default()).map_err(io::Error::other)?;
    let core = Core::new(config).map_err(io::Error::other)?;
    let mut lines = core.hub.now().log.listen();
    core.open().await;
    let _clients = play(&world, &script.script).await?;
    sleep(Duration::from_millis(500)).await;
    let mut errors = BTreeSet::new();
    while let Ok(line) = lines.try_recv() {
        if let Some((_, what)) = line.text.split_once("] dial ") {
            let (start, to) = what.split_once(" --> ").expect("where it goes");
            let (start, _) = start.rsplit_once("127.0.0.1:").expect("the client");
            errors.insert(world.hide(&format!("{start}$client --> {to}")));
        }
    }
    let mut connections: Vec<_> = list(&core).iter().map(|line| world.hide(line)).collect();
    connections.sort_unstable();
    Ok(Told {
        connections,
        errors: errors.into_iter().collect(),
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn the_core_tells_what_the_reference_tells() {
    let root = root().join("traffic");
    let Scripts { tells, cases } = read(&root.join("cases/proxies.json"));
    let mut answers: Answers = read(&root.join("answers/proxies.json"));
    assert!(tells && cases.len() > 50);
    let mut tasks = tokio::task::JoinSet::new();
    for (name, script) in cases {
        // Only Linux says of port 0 that nobody is there.
        if !cfg!(target_os = "linux") && ["fails/port-0", "fails/dialer/no-port"].contains(&&*name)
        {
            continue;
        }
        let want = answers.cases.remove(&name).expect("an answer");
        tasks.spawn(async move { (tell(&script).await.expect("a core"), want, name) });
    }
    let mut wrong = Vec::new();
    while let Some(played) = tasks.join_next().await {
        let (got, want, name) = played.expect("no panic");
        if got != want {
            wrong.push(format!("{name}\n  got  {got:?}\n  want {want:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
}
