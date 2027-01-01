//! Speaks to servers of the reference, through the whole of the core. `TestProxies` in `parity/oracle` opens them.

use std::collections::BTreeMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::Duration;

use clash_core::config::raw::Profile;
use clash_core::config::{Config, Surroundings};
use clash_core::{Core, Speaks};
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
    /// Sends back what it gets and "over" behind the end. If the first byte is `!`, it says "bye" and goes.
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

/// Starts a core whose only way out is a proxy.
async fn start(proxy: &str, port: u16, more: &str) -> (Core, SocketAddr) {
    loop {
        let own = {
            let any = TcpListener::bind(LOCAL).await.expect("a port");
            any.local_addr().expect("an address").port()
        };
        let profile = format!(
            "mixed-port: {own}\nipv6: true\nproxies:\n{more}  - {{name: way, server: 127.0.0.1, port: {port}, {proxy}}}\n\
             rules: ['MATCH,way']\n"
        );
        let profile = Profile::read(profile.as_bytes()).expect("a profile");
        let config = Config::new(profile, &Surroundings::default()).expect("a config");
        let core = Core::new(config).expect("a core");
        core.open().await;
        // Someone else may have been quicker.
        if let [(Speaks::Mixed, address)] = core.hub.ports()[..] {
            return (core, address);
        }
    }
}

/// Asks the core for a connection, by a name or by an address.
async fn connect(core: SocketAddr, to: SocketAddr, by_name: bool) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect(core).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut asked = vec![5, 1, 0];
    if by_name {
        asked.extend(b"\x03\x09localhost");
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

async fn check(name: &str, case: &Case, dialer: Option<&Case>) {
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
        send(core, packets, &sizes, LONG).await.expect(name);
        let all =
            (0..8).map(|at| async move { send(core, packets, &[at + 1, 700, 3], LONG).await });
        futures(all)
            .await
            .into_iter()
            .for_each(|one| one.expect(name));
    }

    if let Some(dialer) = dialer {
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
            let sizes = [5, 0, 1200].map(|size| size.min(case.packets));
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
    let dialer = cases.get("shadowsocks/aes-128-gcm").cloned();
    let room = Arc::new(tokio::sync::Semaphore::new(4));
    let mut tasks = tokio::task::JoinSet::new();
    for (name, case) in cases.into_iter().filter(|(name, _)| name.contains(&only)) {
        let (room, dialer) = (Arc::clone(&room), dialer.clone());
        tasks.spawn(async move {
            let _place = room.acquire().await;
            check(&name, &case, dialer.as_ref()).await;
        });
    }
    while let Some(done) = tasks.join_next().await {
        done.expect("a case");
    }
}

/// What cannot be done yet has to fail. To go on without it could show who is there, or what is said.
#[tokio::test]
async fn nothing_goes_another_way_if_an_option_is_not_known() {
    let target = Target::open().await.expect("a target");
    // A server that would be reached if the option were ignored.
    let server = Target::open().await.expect("a server");
    let port = server.streams.port();
    const SS: &str = "type: ss, udp: true, password: made up, cipher";
    for proxy in [
        format!("{SS}: aez-384"),
        format!("{SS}: aes-128-gcm, plugin: obfs, plugin-opts: {{mode: http}}"),
        format!("{SS}: aes-128-gcm, plugin: unheard-of"),
        format!("{SS}: aes-128-gcm, udp-over-tcp: true"),
        format!("{SS}: aes-128-gcm, smux: {{enabled: true}}"),
    ] {
        let (_core, core) = start(&proxy, port, "").await;
        let heard = hear(core, target.streams, b"hello").await;
        assert!(heard.is_empty(), "{proxy}");
        let soon = Duration::from_millis(100);
        let sent = send(core, target.packets, &[5], soon).await;
        sent.expect_err("no answer");
        assert_eq!((target.count(), server.count()), (0, 0), "{proxy}");
    }
}

/// What mihomo refuses in a profile is refused here in the same words.
#[test]
fn a_profile_with_wrong_options_is_refused() {
    for (proxy, expected) in [
        (
            "type: ss, cipher: aes-129-gcm, password: a",
            "ss example.com:1 cipher: aes-129-gcm initialize error: unknown method: aes-129-gcm",
        ),
        (
            "type: ss, cipher: aes-128-gcm, password: ''",
            "ss example.com:1 cipher: aes-128-gcm initialize error: missing password",
        ),
    ] {
        let profile = format!("proxies:\n  - {{name: a, server: example.com, port: 1, {proxy}}}");
        let profile = Profile::read(profile.as_bytes()).expect("a profile");
        let why = Config::new(profile, &Surroundings::default()).expect_err("an error");
        assert_eq!(why.to_string(), format!("Clash Core: proxy 0: {expected}"));
    }
}
