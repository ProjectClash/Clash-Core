//! What the API does beside answering as the reference does: `traffic.rs` holds it to that.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clash_core::config::raw::Profile;
use clash_core::config::{Config, Surroundings};
use clash_core::geo::Geo;
use clash_core::{Core, DirectWeb, Error, Profiles};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};

const LONG: Duration = Duration::from_secs(10);

/// A folder of its own, which is gone at the end.
#[derive(Debug)]
struct Home(PathBuf);

impl Home {
    fn new() -> Arc<Self> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            "clash-core-api-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Relaxed)
        );
        let path = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&path).expect("a folder");
        Arc::new(Self(path))
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Profiles for Home {
    fn in_file(&self, path: Option<&Path>) -> Result<Config, Error> {
        let path = path.map_or(self.0.join("config.yaml"), Path::to_owned);
        self.in_text(&std::fs::read(path)?)
    }

    fn in_text(&self, text: &[u8]) -> Result<Config, Error> {
        self.again(Profile::read(text)?)
    }

    fn again(&self, profile: Profile) -> Result<Config, Error> {
        let surroundings = Surroundings {
            home: self.0.clone(),
            geo: Geo::in_folder(self.0.clone(), Arc::new(DirectWeb)),
            ..Surroundings::default()
        };
        Config::new(profile, &surroundings)
    }
}

async fn start(home: &Arc<Home>, profile: &str) -> (Core, SocketAddr) {
    let profile = format!("external-controller: 127.0.0.1:0\n{profile}");
    // It may fetch a file, which takes a runtime of its own.
    let own = Arc::clone(home);
    let config = tokio::task::spawn_blocking(move || own.in_text(profile.as_bytes()));
    let config = config.await.expect("no panic").expect("a config");
    let core = Core::with_profiles(config, Arc::clone(home) as _).expect("a core");
    core.open().await;
    let door = core.hub.api_ports()[0];
    (core, door)
}

/// An answer: the status, the fields, and the body.
struct Answer(u16, String, Vec<u8>);

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.2).expect("JSON")
    }
}

async fn ask_over<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    asked: &str,
    body: &str,
) -> io::Result<Answer> {
    let mut stream = BufReader::new(stream);
    let length = body.len();
    let asked = format!("{asked} HTTP/1.1\r\nHost: x\r\nContent-Length: {length}\r\n\r\n{body}");
    stream.write_all(asked.as_bytes()).await?;
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        if stream.read_line(&mut head).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
    let length = head
        .split("\r\n")
        .find_map(|line| line.strip_prefix("Content-Length: "));
    let mut body = vec![0; length.map_or(0, |length| length.parse().expect("a length"))];
    stream.read_exact(&mut body).await?;
    Ok(Answer(head[9..12].parse().expect("a status"), head, body))
}

async fn ask(door: SocketAddr, asked: &str, body: &str) -> Answer {
    let stream = TcpStream::connect(door).await.expect("the API");
    let answer = timeout(LONG, ask_over(stream, asked, body)).await;
    answer.expect("soon").expect("an answer")
}

/// Files by their paths. They may be changed while they are served.
type Shelf = Arc<Mutex<Vec<(&'static str, Vec<u8>)>>>;

/// Serves files by their paths, and notes what was asked for.
async fn web(files: Shelf) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a port");
    let address = listener.local_addr().expect("an address");
    let asked = Arc::<Mutex<Vec<String>>>::default();
    let notes = Arc::clone(&asked);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (files, notes) = (Arc::clone(&files), Arc::clone(&notes));
            tokio::spawn(async move {
                let mut stream = BufReader::new(stream);
                let mut head = String::new();
                while !head.ends_with("\r\n\r\n") {
                    if stream.read_line(&mut head).await? == 0 {
                        return Ok(());
                    }
                }
                let path = head.split(' ').nth(1).unwrap_or_default().to_owned();
                let found = {
                    let files = files.lock().expect("no panic");
                    files
                        .iter()
                        .find(|(name, _)| *name == path)
                        .map(|(_, bytes)| bytes.clone())
                };
                notes.lock().expect("no panic").push(path);
                let (status, bytes) =
                    found.map_or(("404 Not Found", Vec::new()), |bytes| ("200 OK", bytes));
                let head = format!(
                    "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                    bytes.len()
                );
                stream
                    .write_all(&[head.as_bytes(), &bytes].concat())
                    .await?;
                stream.shutdown().await
            });
        }
    });
    (address, asked)
}

#[tokio::test]
async fn a_core_that_nobody_gave_profiles_keeps_its_own() {
    let profile = Profile::read(b"external-controller: 127.0.0.1:0\nrules: ['MATCH,DIRECT']")
        .expect("a profile");
    let core = Core::new(Config::new(profile, &Surroundings::default()).expect("a config"))
        .expect("a core");
    core.open().await;
    let door = core.hub.api_ports()[0];
    assert_eq!(ask(door, "GET /configs", "").await.0, 200);
    for asked in ["PUT /configs", "PATCH /configs"] {
        assert_eq!(
            ask(door, asked, r#"{"payload": "mode: direct"}"#).await.0,
            405,
            "{asked}"
        );
    }
    for asked in [
        "PATCH /rules/disable",
        "POST /restart",
        "POST /configs/geo",
        "POST /upgrade",
    ] {
        assert_eq!(ask(door, asked, r#"{"0": true}"#).await.0, 404, "{asked}");
    }
    core.close().await;
    TcpListener::bind(door).await.expect("a free port");
}

#[cfg(unix)]
#[tokio::test]
async fn a_socket_of_unix_asks_for_no_secret() {
    use tokio::net::UnixStream;
    let home = Home::new();
    let (core, door) = start(&home, "secret: pw\nexternal-controller-unix: a/api.sock\n").await;
    assert_eq!(ask(door, "GET /version", "").await.0, 401);
    let path = home.0.join("a/api.sock");
    let stream = UnixStream::connect(&path).await.expect("the socket");
    assert_eq!(
        ask_over(stream, "GET /version", "")
            .await
            .expect("an answer")
            .0,
        200
    );
    core.close().await;
    assert!(UnixStream::connect(&path).await.is_err());
    // What the last one left behind is not in the way.
    let (_core, _) = start(&home, "external-controller-unix: a/api.sock\n").await;
    let stream = UnixStream::connect(&path).await.expect("the socket");
    assert_eq!(
        ask_over(stream, "GET /version", "")
            .await
            .expect("an answer")
            .0,
        200
    );
}

/// Connects with TLS. `own` is the certificate of the client and its key.
#[allow(deprecated, reason = "it is the one that the core has")]
async fn greet(
    door: SocketAddr,
    own: Option<&rcgen::CertifiedKey<rcgen::KeyPair>>,
) -> io::Result<impl AsyncRead + AsyncWrite + Unpin> {
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
    use tokio_rustls::rustls::{ClientConfig, RootCertStore, crypto};
    let builder = ClientConfig::builder_with_provider(Arc::new(crypto::ring::default_provider()));
    let builder = builder
        .with_safe_default_protocol_versions()
        .expect("versions");
    let mut roots = RootCertStore::empty();
    let server = std::fs::read(
        std::env::temp_dir().join(format!("clash-core-api-{}.pem", std::process::id())),
    )?;
    use tokio_rustls::rustls::pki_types::pem::PemObject;
    roots
        .add(CertificateDer::from_pem_slice(&server).expect("a certificate"))
        .expect("a root");
    let builder = builder.with_root_certificates(roots);
    let config = match own {
        None => builder.with_no_client_auth(),
        Some(own) => {
            let key = PrivatePkcs8KeyDer::from(own.signing_key.serialize_der());
            let own = vec![own.cert.der().clone()];
            builder
                .with_client_auth_cert(own, key.into())
                .expect("a certificate")
        }
    };
    let stream = TcpStream::connect(door).await?;
    let name = ServerName::try_from("api.example").expect("a name");
    tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, stream)
        .await
}

#[tokio::test]
async fn tls_has_a_certificate_and_may_want_one() {
    let home = Home::new();
    let own =
        rcgen::generate_simple_self_signed(["api.example".to_owned()]).expect("a certificate");
    let client = rcgen::generate_simple_self_signed(["me".to_owned()]).expect("a certificate");
    let shown = std::env::temp_dir().join(format!("clash-core-api-{}.pem", std::process::id()));
    std::fs::write(&shown, own.cert.pem()).expect("a file");
    std::fs::write(home.0.join("own.pem"), own.cert.pem()).expect("a file");
    std::fs::write(home.0.join("key.pem"), own.signing_key.serialize_pem()).expect("a file");
    std::fs::write(home.0.join("client.pem"), client.cert.pem()).expect("a file");
    let files = "certificate: own.pem, private-key: key.pem";
    let ask = async |more: &str, with: bool| -> Option<u16> {
        let profile = format!("external-controller-tls: 127.0.0.1:0\ntls: {{{files}{more}}}\n");
        let (core, _) = start(&home, &profile).await;
        let door = *core.hub.api_ports().get(1)?;
        let stream = greet(door, with.then_some(&client)).await.ok()?;
        ask_over(stream, "GET /version", "")
            .await
            .ok()
            .map(|answer| answer.0)
    };
    assert_eq!(ask("", false).await, Some(200));
    let by = ", client-auth-cert: client.pem";
    assert_eq!(ask(by, false).await, None);
    assert_eq!(ask(by, true).await, Some(200));
    assert_eq!(
        ask(&format!("{by}, client-auth-type: verify-if-given"), false).await,
        Some(200)
    );
    // Without a certificate, or with one from elsewhere, there is no door.
    let (core, _) = start(&home, "external-controller-tls: 127.0.0.1:0\n").await;
    assert_eq!(core.hub.api_ports().len(), 1);
    let (core, _) = start(
        &home,
        "external-controller-tls: 127.0.0.1:0\ntls: {certificate: /etc/hosts, private-key: x}\n",
    )
    .await;
    assert_eq!(core.hub.api_ports().len(), 1);
    std::fs::remove_file(shown).expect("the file");
}

/// Makes a key that cannot be read: damaged at its start, in its middle or at its end.
fn damaged(key: &str) -> Vec<(&'static str, String)> {
    let middle = key.len() / 2;
    let (first, second) = key.split_at(middle);
    let lines: Vec<_> = key.lines().collect();
    let count = lines.len();
    vec![
        ("no line of its own", key.replacen("-----\n", "-----", 1)),
        ("a start that is cut", key[5..].to_owned()),
        ("a start that is open", key.replacen("KEY-----", "KEY--", 1)),
        ("no start", lines[1..].join("\n")),
        ("all in one line", lines.join(" ")),
        (
            "another start inside",
            format!("{first}\n-----BEGIN {second}"),
        ),
        ("an odd letter inside", format!("{first}!{second}")),
        ("a part that is missing", format!("{first}{}", &second[7..])),
        ("a rest like a path", format!("/{second}")),
        ("a rest like a way up", format!("../../{second}")),
        ("no end", lines[..count - 1].join("\n")),
        (
            "an end that is cut",
            key.trim_end()[..key.len() - 6].to_owned(),
        ),
        (
            "an end that is glued on",
            key.replacen("\n-----END", "-----END", 1),
        ),
        ("less than its end", lines[..count - 2].join("\n")),
    ]
}

/// Whether a text shows a part of a key, as it is or as the numbers of its bytes.
fn shows(text: &str, key: &str) -> bool {
    let lines = key.lines().filter(|line| !line.starts_with("-----"));
    let mut parts = lines.flat_map(|line| line.as_bytes().windows(8));
    parts.any(|part| {
        let numbers = format!("{part:?}");
        text.contains(std::str::from_utf8(part).expect("a text"))
            || text.contains(numbers.trim_matches(['[', ']']))
    })
}

/// Everyone who helps with an app gets to see its log.
#[tokio::test]
async fn a_key_that_cannot_be_read_is_not_in_the_log() {
    let home = Home::new();
    let own =
        rcgen::generate_simple_self_signed(["api.example".to_owned()]).expect("a certificate");
    let (certificate, key) = (own.cert.pem(), own.signing_key.serialize_pem());
    std::fs::write(home.0.join("own.pem"), &certificate).expect("a file");
    std::fs::write(home.0.join("key.pem"), &key).expect("a file");
    let mut shown = Vec::new();
    for (how, broken) in damaged(&key) {
        std::fs::write(home.0.join("broken.pem"), &broken).expect("a file");
        let both = format!("{certificate}{broken}");
        std::fs::write(home.0.join("both.pem"), &both).expect("a file");
        for (place, mut tls) in [
            ("text", json!({"private-key": broken})),
            ("file", json!({"private-key": "broken.pem"})),
            // Who mixes them up has shown nothing yet.
            ("text of a certificate", json!({"certificate": broken})),
            (
                "file of a certificate",
                json!({"certificate": "broken.pem"}),
            ),
            ("text of a client", json!({"client-auth-cert": broken})),
            (
                "file of a client",
                json!({"client-auth-cert": "broken.pem"}),
            ),
            (
                "text of both",
                json!({"certificate": both, "private-key": broken}),
            ),
            (
                "file of both",
                json!({"certificate": "both.pem", "private-key": "both.pem"}),
            ),
        ] {
            for (name, usual) in [("certificate", "own.pem"), ("private-key", "key.pem")] {
                let fields = tls.as_object_mut().expect("fields");
                fields.entry(name).or_insert(usual.into());
            }
            let profile = format!("external-controller-tls: 127.0.0.1:0\ntls: {tls}");
            let config = home.in_text(profile.as_bytes()).expect("a config");
            let core = Core::with_profiles(config, Arc::clone(&home) as _).expect("a core");
            let mut lines = core.hub.now().log.listen();
            core.open().await;
            let all = std::iter::from_fn(|| lines.try_recv().ok());
            let all = all.map(|line| line.text).collect::<Vec<_>>().join("\n");
            if shows(&all, &key) {
                shown.push(format!("{how}, {place}: {all}"));
            }
            assert!(core.hub.api_ports().is_empty(), "{how}, {place}");
            let wanted = "External controller tls listen error: parse certificate failed";
            assert!(all.contains(wanted), "{how}, {place}: {all}");
            core.close().await;
        }
    }
    let (count, first) = (shown.len(), shown.first());
    assert!(shown.is_empty(), "{count} show it, such as {first:?}");
}

/// Subscriptions have a password or a token in their address, and whoever has it can use them.
#[tokio::test(flavor = "multi_thread")]
async fn what_opens_an_address_is_not_in_the_log() {
    const SECRET: &str = "s3cr3t";
    let home = Home::new();
    // They are put together here, as no file may hold what looks like a login.
    let login = |password: &str, rest: &str| format!("http://me:{password}@127.0.0.1:1/{rest}");
    for url in [
        login(SECRET, "list"),
        login("any", &format!("list?token={SECRET}#{SECRET}")),
        // These are no addresses at all.
        login(&format!("{SECRET}%zz"), "list"),
        login(&format!("any/{SECRET}"), "list"),
        login("any", &format!("%zz{SECRET}")),
        format!("http://127.0.0.1:{SECRET}/"),
    ] {
        let profile = json!({
            "external-controller": "127.0.0.1:0",
            "external-ui": "ui",
            "external-ui-url": url,
            "log-level": "debug",
            "proxies": [{"name": "a", "type": "direct"}],
            "proxy-groups": [{"name": "g", "type": "url-test", "url": url, "interval": 100, "proxies": ["a"]}],
            "proxy-providers": {"far": {"type": "http", "url": url, "path": "a.yaml"}},
            "rule-providers": {"far": {"type": "http", "behavior": "domain", "url": url, "path": "b.yaml"}},
        });
        let config = home.in_text(profile.to_string().as_bytes());
        let config = config.expect("a config");
        let core = Core::with_profiles(config, Arc::clone(&home) as _).expect("a core");
        let mut lines = core.hub.now().log.listen();
        core.open().await;
        let door = core.hub.api_ports()[0];
        let mut all = String::new();
        for asked in ["PUT /providers/proxies/far", "PUT /providers/rules/far"] {
            let answer = ask(door, asked, "").await;
            assert_eq!(answer.0, 503, "{url}");
            all += &String::from_utf8_lossy(&answer.2);
        }
        let end = tokio::time::Instant::now() + LONG;
        let wanted = [
            "initial proxy provider far error: ",
            "initial rule provider far error: ",
            "Error downloading UI: ",
            "Health Checked, proxy: a, ",
        ];
        while !wanted.iter().all(|wanted| all.contains(wanted)) {
            let line = tokio::time::timeout_at(end, lines.recv()).await;
            let line = line.unwrap_or_else(|_| panic!("{url}: {all}"));
            all += &line.expect("a line").text;
            all.push('\n');
        }
        assert!(!all.contains(SECRET), "{url}: {all}");
        core.close().await;
    }
}

/// Opens a feed as a WebSocket.
async fn listen(door: SocketAddr, path: &str) -> BufReader<TcpStream> {
    let mut stream = BufReader::new(TcpStream::connect(door).await.expect("the API"));
    let asked = format!(
        "GET {path} HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n"
    );
    stream.write_all(asked.as_bytes()).await.expect("the API");
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        assert_ne!(
            stream.read_line(&mut head).await.expect("the API"),
            0,
            "{head}"
        );
    }
    assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
    stream
}

async fn frame(stream: &mut BufReader<TcpStream>) -> (u8, Vec<u8>) {
    let read = async {
        let kind = stream.read_u8().await?;
        let length = match stream.read_u8().await? {
            126 => stream.read_u16().await?.into(),
            length => usize::from(length),
        };
        let mut bytes = vec![0; length];
        stream.read_exact(&mut bytes).await?;
        Ok::<_, io::Error>((kind & 15, bytes))
    };
    timeout(LONG, read).await.expect("soon").expect("a frame")
}

/// What a client sends is masked.
fn masked(kind: u8, bytes: &[u8]) -> Vec<u8> {
    let mask = [1, 2, 3, 4];
    let mut out = vec![0x80 | kind, 0x80 | bytes.len() as u8];
    out.extend(mask);
    out.extend(
        bytes
            .iter()
            .zip(mask.iter().cycle())
            .map(|(byte, mask)| byte ^ mask),
    );
    out
}

#[tokio::test]
async fn a_client_of_a_feed_is_heard() {
    let home = Home::new();
    let (core, door) = start(&home, "").await;
    let mut logs = listen(door, "/logs?level=debug").await;
    logs.write_all(&masked(1, b"nobody listens to this"))
        .await
        .expect("the API");
    logs.write_all(&masked(9, b"there?"))
        .await
        .expect("the API");
    assert_eq!(frame(&mut logs).await, (10, b"there?".to_vec()));
    logs.write_all(&masked(8, &[3, 232]))
        .await
        .expect("the API");
    assert_eq!(frame(&mut logs).await, (8, vec![3, 232]));
    assert_eq!(
        timeout(LONG, logs.read_u8()).await.expect("soon").ok(),
        None
    );
    // The core learns that a client went, though it has nothing to say to it.
    let lines = core.hub.now();
    let count = || lines.log.listeners();
    let before = count();
    let logs = listen(door, "/logs").await;
    assert_eq!(count(), before + 1);
    drop(logs);
    for _ in 0..100 {
        if count() == before {
            return;
        }
        sleep(Duration::from_millis(20)).await;
    }
    panic!("the core still talks to nobody");
}

#[tokio::test]
async fn the_log_is_told_as_it_is_written() {
    let home = Home::new();
    let (core, door) = start(&home, "").await;
    let mut logs = listen(door, "/logs?level=info").await;
    let mut parts = listen(door, "/logs?level=warning&format=structured").await;
    let port = loop {
        let any = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await;
        let port = any.and_then(|any| any.local_addr());
        let port = port.expect("a port").port();
        let body = format!(r#"{{"mixed-port": {port}}}"#);
        assert_eq!(ask(door, "PATCH /configs", &body).await.0, 204);
        let said = format!("Mixed(http+socks) proxy listening at: 127.0.0.1:{port}");
        let (kind, line) = frame(&mut logs).await;
        let line: Value = serde_json::from_slice(&line).expect("JSON");
        if line["type"] == "error" {
            // Someone else was quicker.
            frame(&mut parts).await;
            continue;
        }
        assert_eq!((kind, line), (1, json!({"type": "info", "payload": said})));
        break port;
    };

    let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .expect("the core");
    let mut stream = BufReader::new(stream);
    stream
        .write_all(b"CONNECT 127.0.0.1:1 HTTP/1.1\r\n\r\n")
        .await
        .expect("the core");
    let line: Value = serde_json::from_slice(&frame(&mut parts).await.1).expect("JSON");
    assert_eq!(
        (&line["level"], &line["fields"]),
        (&json!("warn"), &json!([]))
    );
    assert!(
        line["message"]
            .as_str()
            .is_some_and(|text| text.starts_with("[TCP] dial DIRECT ")),
        "{line}"
    );
    drop(core);
}

/// Bytes with their length in front, as a field of Protocol Buffers.
/// What is odd about a profile is told of each time one is read, whoever asked for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_profile_that_is_sent_is_warned_about() {
    let (core, door) = start(&Home::new(), "").await;
    let mut lines = core.hub.now().log.listen();
    let profile =
        "external-controller: 127.0.0.1:0\nhosts: {'a..b': 192.0.2.1}\nntp: {enable: true}";
    let body = json!({"payload": profile}).to_string();
    assert_eq!(ask(door, "PUT /configs", &body).await.0, 204);
    let all = std::iter::from_fn(|| lines.try_recv().ok()).collect::<Vec<_>>();
    for wanted in ["a..b", "ntp: "] {
        let told = all.iter().filter(|line| line.text.contains(wanted));
        assert_eq!(told.count(), 1, "{wanted}: {all:?}");
    }
}

fn field(number: u8, bytes: &[u8]) -> Vec<u8> {
    [&[number << 3 | 2, bytes.len() as u8], bytes].concat()
}

/// A `GeoSite.dat` with one list of one domain.
fn sites(domain: &str) -> Vec<u8> {
    let domain = [&[8, 2][..], &field(2, domain.as_bytes())].concat();
    field(1, &[field(1, b"CN"), field(2, &domain)].concat())
}

#[tokio::test(flavor = "multi_thread")]
async fn newer_geodata_is_used_at_once() {
    let home = Home::new();
    let files = Arc::new(Mutex::new(vec![("/sites", sites("old.example"))]));
    let (server, asked) = web(Arc::clone(&files)).await;
    let port = {
        let any = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("a port");
        any.local_addr().expect("an address").port()
    };
    let link = format!("http://{server}/sites");
    let profile = format!(
        "mixed-port: {port}\ngeox-url: {{geosite: '{link}'}}\nrules: ['GEOSITE,cn,REJECT', 'MATCH,DIRECT']\n"
    );
    let (_core, door) = start(&home, &profile).await;
    let hits = async |host: &str| {
        let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .expect("the core");
        let mut stream = BufReader::new(stream);
        let asked = format!("CONNECT {host}:1 HTTP/1.1\r\n\r\n");
        stream.write_all(asked.as_bytes()).await.expect("the core");
        let mut rest = Vec::new();
        timeout(LONG, stream.read_to_end(&mut rest))
            .await
            .expect("soon")
            .expect("the core");
        let rules = ask(door, "GET /rules", "").await.json();
        assert_eq!(rules["rules"][0]["size"], 1);
        rules["rules"][0]["extra"]["hitCount"].as_u64()
    };
    assert_eq!(hits("a.old.example").await, Some(1));
    // Nothing new changes nothing.
    assert_eq!(ask(door, "POST /configs/geo", "").await.0, 204);
    assert_eq!(hits("a.old.example").await, Some(2));

    ask(door, "PATCH /configs", r#"{"ipv6": false}"#).await;
    files.lock().expect("no panic")[0].1 = sites("new.example");
    assert_eq!(ask(door, "POST /upgrade/geo", "").await.0, 204);
    assert_eq!(hits("a.new.example").await, Some(1));
    // What was changed stays changed.
    assert_eq!(ask(door, "GET /configs", "").await.json()["ipv6"], false);
    // A broken file is not taken.
    files.lock().expect("no panic")[0].1 = b"nonsense".to_vec();
    let refused = ask(door, "POST /configs/geo", "").await;
    assert_eq!(refused.0, 500);
    assert!(
        refused.json()["message"]
            .as_str()
            .is_some_and(|why| why.starts_with("invalid GeoSite database file: "))
    );
    assert_eq!(hits("a.new.example").await, Some(2));
    assert_eq!(asked.lock().expect("no panic").len(), 4);
}

/// A ZIP archive of files that are not packed.
fn zip(files: &[(&str, &str)]) -> Vec<u8> {
    let (mut out, mut list) = (Vec::new(), Vec::new());
    for (name, text) in files {
        let size = (text.len() as u32).to_le_bytes();
        let common = [
            &[20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0][..],
            &size,
            &size,
            &[name.len() as u8, 0, 0, 0],
        ]
        .concat();
        let start = (out.len() as u32).to_le_bytes();
        out.extend(
            [
                &b"PK\x03\x04"[..],
                &common,
                name.as_bytes(),
                text.as_bytes(),
            ]
            .concat(),
        );
        list.extend(
            [
                &b"PK\x01\x02\x14\0"[..],
                &common,
                &[0; 10],
                &start,
                name.as_bytes(),
            ]
            .concat(),
        );
    }
    let (start, count) = ((out.len() as u32).to_le_bytes(), [files.len() as u8, 0]);
    let length = (list.len() as u32).to_le_bytes();
    [
        out,
        list,
        [
            &b"PK\x05\x06\0\0\0\0"[..],
            &count,
            &count,
            &length,
            &start,
            &[0, 0],
        ]
        .concat(),
    ]
    .concat()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_web_page_is_fetched_and_shown() {
    let home = Home::new();
    let page = zip(&[
        ("page-1/index.html", "<p>one"),
        ("page-1/a/b.js", "b"),
        ("page-1/a/index.html", "a"),
    ]);
    let files = Arc::new(Mutex::new(vec![("/page.zip", page)]));
    let (server, _) = web(Arc::clone(&files)).await;
    let profile = format!(
        "secret: pw\nexternal-ui: pages\nexternal-ui-name: x\nexternal-ui-url: 'http://{server}/page.zip'\n"
    );
    let (core, door) = start(&home, &profile).await;
    for _ in 0..200 {
        if home.0.join("pages/x/a/b.js").exists() {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    // The page asks for the secret itself.
    let get = async |path: &str| {
        let answer = ask(door, &format!("GET {path}"), "").await;
        let place = answer
            .1
            .split("\r\n")
            .find_map(|line| line.strip_prefix("Location: "));
        let place = place.unwrap_or_default().to_owned();
        (
            answer.0,
            String::from_utf8(answer.2).expect("text") + &place,
        )
    };
    let is = |status: u16, text: &str| (status, text.to_owned());
    assert_eq!(get("/ui").await, is(307, "/ui/"));
    assert_eq!(get("/ui/x").await, is(301, "x/"));
    assert_eq!(get("/ui/x/").await, is(200, "<p>one"));
    assert_eq!(get("/ui/x/index.html").await, is(301, "./"));
    assert_eq!(get("/ui/x/a/b.js?v=1").await, is(200, "b"));
    assert_eq!(get("/ui/x/a/").await, is(200, "a"));
    std::fs::write(home.0.join("hidden"), "hidden").expect("a file");
    for path in [
        "/ui/",
        "/ui/nope",
        "/ui/../hidden",
        "/ui/x/../../../hidden",
        "/ui/%2e%2e/hidden",
        "/ui/..%2fhidden",
        "/ui//",
        "/ui/x/a//b.js",
    ] {
        assert_eq!(get(path).await.0, 404, "{path}");
    }
    assert_eq!(ask(door, "POST /ui/x/", "").await.0, 405);
    let head = ask(door, "GET /ui/x/a/b.js", "").await.1;
    assert!(head.contains("Content-Type: text/javascript"), "{head}");
    let changed = head
        .split("\r\n")
        .find(|line| line.starts_with("Last-Modified: "))
        .expect("a time");
    let changed = changed.replace("Last-Modified", "If-Modified-Since");
    let again = ask(
        door,
        &format!("GET /ui/x/a/b.js HTTP/1.1\r\n{changed}\r\nX-Rest:"),
        "",
    )
    .await;
    assert_eq!((again.0, again.2.len()), (304, 0));

    // A newer one, when someone asks for it.
    files.lock().expect("no panic")[0].1 = zip(&[("index.html", "<p>two")]);
    assert_eq!(
        ask(
            door,
            "POST /upgrade/ui HTTP/1.1\r\nAuthorization: Bearer pw\r\nX-Rest:",
            ""
        )
        .await
        .0,
        200
    );
    assert_eq!(get("/ui/x/").await, is(200, "<p>two"));
    assert_eq!(get("/ui/x/a/b.js").await.0, 404);
    drop(core);
}

#[tokio::test]
async fn odd_requests_do_no_harm() {
    let home = Home::new();
    let (_core, door) = start(&home, "").await;
    for (asked, wanted) in [
        ("nonsense\r\n\r\n", "HTTP/1.1 400 "),
        ("GET / HTTP/3\r\n\r\n", "HTTP/1.1 400 "),
        ("GET %zz HTTP/1.1\r\n\r\n", "HTTP/1.1 400 "),
        ("GET /%zz HTTP/1.1\r\n\r\n", "HTTP/1.1 400 "),
        (
            "PATCH /configs HTTP/1.1\r\nContent-Length: 999999999999\r\n\r\n",
            "HTTP/1.1 400 ",
        ),
        (
            "PATCH /configs HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nx\r\n",
            "HTTP/1.1 400 ",
        ),
        (
            "PATCH /configs HTTP/1.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
            "HTTP/1.1 204 ",
        ),
        (
            "PATCH /configs HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            "HTTP/1.1 100 ",
        ),
        ("GET /version HTTP/1.0\r\n\r\n", "HTTP/1.1 200 "),
    ] {
        let mut stream = TcpStream::connect(door).await.expect("the API");
        stream.write_all(asked.as_bytes()).await.expect("the API");
        let mut answer = Vec::new();
        // The rest of what was sent may be thrown back.
        let _ = timeout(LONG, stream.read_to_end(&mut answer))
            .await
            .expect("soon");
        let answer = String::from_utf8_lossy(&answer);
        assert!(answer.starts_with(wanted), "{asked:?}: {answer}");
    }
    // One connection after the other goes over the same stream.
    let mut stream = TcpStream::connect(door).await.expect("the API");
    for _ in 0..3 {
        let answer = ask_over(&mut stream, "GET /version", "")
            .await
            .expect("an answer");
        assert_eq!(answer.json()["meta"], true);
    }
}
