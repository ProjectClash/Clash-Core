//! Holds what goes over the wire to `parity/shadowsocks`, and tries what a broken or hostile server may send.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use serde::Deserialize;
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufWriter, DuplexStream, ReadBuf, duplex,
};
use tokio::time::timeout;

use super::cipher::{NONCE, Seal, Sealing, TAG, Turning};
use super::keys::{Block, Key};
use super::method::{Kind, METHODS, Method, find};
use super::packets::{self, Post, Through};
use super::{begin, header, stream, target};
use crate::config::IpVersion;
use crate::config::proxy_options::Shadowsocks;
use crate::packets::{BoxPackets, Packets};
use crate::proxies::address::Address;
use crate::proxies::testing::Near;
use crate::proxies::{Opening, Protocol, Way};
use crate::stream::BoxStream;

/// When everything in `parity/shadowsocks` happens.
const NOW: u64 = 1_800_000_000;

#[derive(Deserialize)]
struct Cases<T> {
    cases: BTreeMap<String, T>,
}

#[derive(Deserialize)]
struct Case {
    cipher: String,
    keys: usize,
    target: String,
    says: Vec<usize>,
    hears: Vec<usize>,
    packets: Vec<Sent>,
}

#[derive(Deserialize)]
struct Sent {
    to: SocketAddr,
    length: usize,
}

#[derive(Deserialize)]
struct Answer {
    request: String,
    response: String,
    sent: Option<Vec<String>>,
    received: Option<Vec<String>>,
}

fn read<T: serde::de::DeserializeOwned>(path: &str) -> BTreeMap<String, T> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../parity/shadowsocks");
    let text = fs::read(root.join(path)).expect("a file");
    let all: Cases<T> = serde_json::from_slice(&text).expect("cases");
    all.cases
}

fn talks() -> Vec<(String, Case, Answer)> {
    let answers = read("answers/talks.json").into_iter();
    let all = read("cases/talks.json").into_iter().zip(answers);
    all.map(|((name, case), (same, answer))| {
        assert_eq!(name, same);
        (name, case, answer)
    })
    .collect()
}

fn from_hex(text: &str) -> Vec<u8> {
    let digit = |at: usize| u8::from_str_radix(&text[at..at + 2], 16).expect("hex");
    (0..text.len()).step_by(2).map(digit).collect()
}

/// What both ends say: as many bytes as asked for.
fn pattern(count: usize) -> Vec<u8> {
    (0..count).map(|at| (at % 251) as u8).collect()
}

/// A cipher with a password that is made up, or so many keys.
fn method(cipher: &str, keys: usize) -> Method {
    let found = find(cipher, &password(cipher, keys)).expect("a cipher");
    found.expect("one that is spoken")
}

fn password(cipher: &str, keys: usize) -> String {
    let length = if cipher.contains("128") { 16 } else { 32 };
    let key = |index: usize| {
        let key: Vec<_> = (0..length).map(|at| (16 * index + at) as u8).collect();
        crate::base64::encode(&key)
    };
    match keys {
        0 => "made up".to_owned(),
        _ => (0..keys).map(key).collect::<Vec<_>>().join(":"),
    }
}

/// What a profile has for it.
fn options(cipher: &str, keys: usize) -> Shadowsocks {
    Shadowsocks {
        server: "example.com".to_owned(),
        port: 8388,
        cipher: cipher.to_owned(),
        password: password(cipher, keys),
        ..Shadowsocks::default()
    }
}

/// A target as the cases have it.
fn to(text: &str) -> Address<'_> {
    match text.parse() {
        Ok(ip) => Address::Ip(ip),
        Err(_) => {
            let (name, port) = text.rsplit_once(':').expect("a port");
            Address::Name(name, port.parse().expect("a port"))
        }
    }
}

/// What would wait for good if something broke.
async fn soon<T>(what: impl Future<Output = T>) -> T {
    let done = timeout(Duration::from_secs(10), what).await;
    done.expect("nobody waits for good")
}

fn written(to: Address<'_>) -> Vec<u8> {
    let mut address = Vec::new();
    to.write(&mut address).expect("an address");
    address
}

fn is_sealed(method: &Method) -> bool {
    matches!(method.kind, Kind::Sealed(_) | Kind::Sealed2022(_))
}

fn is_2022(method: &Method) -> bool {
    matches!(method.kind, Kind::Sealed2022(_))
}

/// The cipher behind a salt, or that of a session.
fn sealing(method: &Method, salt: &[u8]) -> Sealing {
    let key = method.keys.last().expect("a key");
    match method.kind {
        Kind::Sealed(seal) => Sealing::new(seal, &key.behind_salt(salt)),
        Kind::Sealed2022(seal) => Sealing::new(seal, &key.of_session(salt)),
        _ => panic!("nothing is sealed"),
    }
}

/// The cipher of the packets that have a nonce by chance.
fn long(method: &Method) -> Option<Sealing> {
    match method.kind {
        Kind::Sealed2022(seal) => Some(Sealing::new(seal.long()?, &method.keys[0])),
        _ => None,
    }
}

/// Every cipher that is spoken, with how many keys it takes.
fn ciphers() -> impl Iterator<Item = (&'static str, usize)> {
    let spoken = METHODS.iter();
    let spoken = spoken.filter(|(_, kind, ..)| !matches!(kind, Kind::Unspoken { .. }));
    spoken.map(|(name, kind, ..)| (*name, matches!(kind, Kind::Sealed2022(_)).into()))
}

/// A wire that gives what it holds in pieces of every size, and keeps what is written.
#[derive(Clone, Default)]
struct Wire {
    held: VecDeque<u8>,
    written: Arc<Mutex<Vec<u8>>>,
    turn: usize,
}

impl Wire {
    fn new(held: Vec<u8>) -> Self {
        Self {
            held: held.into(),
            ..Self::default()
        }
    }

    /// How much goes this time. Every third time there is nothing yet.
    fn piece(&mut self, cx: &Context<'_>) -> Option<usize> {
        self.turn += 1;
        if self.turn.is_multiple_of(3) {
            cx.waker().wake_by_ref();
            return None;
        }
        Some([1, 7, 30, 2, 5000, 17][self.turn % 6])
    }
}

impl AsyncRead for Wire {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Some(piece) = self.piece(cx) else {
            return Poll::Pending;
        };
        let count = piece.min(buf.remaining()).min(self.held.len());
        for byte in self.held.drain(..count) {
            buf.put_slice(&[byte]);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Wire {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Some(piece) = self.piece(cx) else {
            return Poll::Pending;
        };
        let count = piece.min(buf.len());
        self.written.lock().expect("no panic").extend(&buf[..count]);
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Finds out with which salt and how much padding a request was written.
fn chance_of(method: &Method, request: &[u8], to: Address<'_>) -> stream::Chance {
    let salt = request[..method.salt].to_vec();
    let mut padding = 0;
    if is_2022(method) {
        let start = salt.len() + 16 * (method.keys.len() - 1);
        let mut first = request[start..start + header::REQUEST + TAG].to_vec();
        let opened = sealing(method, &salt).open(&[0; NONCE], &mut first);
        opened.expect("a header");
        let length = u16::from_be_bytes([first[9], first[10]]);
        padding = length - 2 - written(to).len() as u16;
    }
    stream::Chance { salt, padding }
}

/// A chance that was not in the talks.
fn other_chance(method: &Method) -> stream::Chance {
    let salt = vec![9; method.salt];
    stream::Chance { salt, padding: 1 }
}

#[tokio::test]
async fn connections_are_as_in_the_reference() {
    let mut count = 0;
    for (name, case, answer) in talks() {
        let (request, response) = (from_hex(&answer.request), from_hex(&answer.response));
        let method = method(&case.cipher, case.keys);
        let to = to(&case.target);
        let chance = chance_of(&method, &request, to);
        let wire = Wire::new(response);
        let sent = Arc::clone(&wire.written);
        let stream = begin(&method, Box::new(wire), written(to), chance, || NOW).await;
        let mut stream = stream.expect("a stream");
        for length in case.says {
            stream.write_all(&pattern(length)).await.expect("a wire");
        }
        stream.flush().await.expect("a wire");
        assert!(*sent.lock().expect("no panic") == request, "{name}");
        if answer.response.is_empty() {
            continue;
        }
        count += 1;
        for length in case.hears {
            let mut bytes = vec![0; length];
            stream.read_exact(&mut bytes).await.expect(&name);
            assert!(bytes == pattern(length), "{name}");
        }
        // Then it is over, and not broken.
        assert_eq!(stream.read(&mut [0; 9]).await.expect(&name), 0);
    }
    assert!(count >= 30, "only {count}");
}

/// The session of a packet of the edition of 2022, and what made it another one.
fn packet_chance(method: &Method, packet: &[u8]) -> (u64, packets::Chance) {
    let mut front = [0; 32];
    let session_of = |head: &[u8]| u64::from_be_bytes(head[..8].try_into().expect("8 bytes"));
    let (session, padding) = if !is_2022(method) {
        front[..method.salt].copy_from_slice(&packet[..method.salt]);
        (0, 0)
    } else {
        let (session, opened) = if let Some(cipher) = long(method) {
            front[..NONCE].copy_from_slice(&packet[..NONCE]);
            let nonce = packet[..NONCE].try_into().expect("a nonce");
            let mut opened = packet[NONCE..].to_vec();
            cipher.open(&nonce, &mut opened).expect("a packet");
            (session_of(&opened), opened[16..].to_vec())
        } else {
            let mut head: [u8; 16] = packet[..16].try_into().expect("16 bytes");
            Block::new(&method.keys[0]).decrypt(&mut head);
            let mut opened = packet[16 * method.keys.len()..].to_vec();
            let mut nonce = [0; NONCE];
            nonce[..12].copy_from_slice(&head[4..]);
            let opens = sealing(method, &head[..8]).open(&nonce, &mut opened);
            opens.expect("a packet");
            (session_of(&head), opened)
        };
        (session, u16::from_be_bytes([opened[9], opened[10]]))
    };
    let chance = packets::Chance {
        front,
        now: NOW,
        padding,
    };
    (session, chance)
}

#[test]
fn packets_are_as_in_the_reference() {
    let mut count = 0;
    for (name, case, answer) in talks() {
        let method = method(&case.cipher, case.keys);
        let sent = answer.sent.iter().flatten();
        let sent: Vec<_> = sent.map(|one| from_hex(one)).collect();
        let Some(first) = sent.first() else { continue };
        let (session, _) = packet_chance(&method, first);
        let post = Post::new(method.clone(), session);
        assert_eq!(case.packets.len(), sent.len());
        for (packet, want) in case.packets.iter().zip(&sent) {
            let (_, chance) = packet_chance(&method, want);
            let out = post.write(&chance, &pattern(packet.length), Address::Ip(packet.to));
            assert!(out.expect("a packet") == *want, "{name} to {}", packet.to);
        }
        for (packet, came) in case.packets.iter().zip(answer.received.iter().flatten()) {
            count += 1;
            let mut came = from_hex(came);
            let (from, held) = post.read(&mut came, NOW).expect(&name);
            assert_eq!(from, Address::Ip(packet.to), "{name}");
            assert!(held == pattern(packet.length), "{name}");
        }
    }
    assert!(count >= 90, "only {count}");
}

/// What is wrong with a proxy in a profile has the words of the reference, and what this core does not do is refused, too.
#[test]
fn profiles_are_refused_as_in_the_reference_or_for_what_is_not_done() {
    #[derive(Default, Deserialize)]
    #[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
    struct Asked {
        server: String,
        port: isize,
        cipher: String,
        password: String,
        plugin: String,
        #[serde(rename = "plugin-opts")]
        _plugin_opts: serde_json::Value,
        udp_over_tcp: bool,
        udp_over_tcp_version: isize,
    }
    let asked = read::<Asked>("profiles/cases/refusals.json");
    let mut answers = read::<String>("profiles/answers/refusals.json");
    let mut count = 0;
    for (name, asked) in asked {
        let answer = answers.remove(&name).expect("an answer");
        let options = Shadowsocks {
            server: asked.server,
            port: asked.port,
            cipher: asked.cipher,
            password: asked.password,
            plugin: asked.plugin,
            udp_over_tcp: asked.udp_over_tcp,
            udp_over_tcp_version: asked.udp_over_tcp_version,
            ..Shadowsocks::default()
        };
        let why = options.check(&|_| unreachable!("no file"));
        let why = why.err().map(|why| why.to_string()).unwrap_or_default();
        let kind = METHODS.iter().find(|(name, ..)| *name == options.cipher);
        let not_yet = if !options.plugin.is_empty() {
            format!("plugin {}", options.plugin)
        } else if options.udp_over_tcp {
            "udp-over-tcp".to_owned()
        } else if kind.is_some_and(|(_, kind, ..)| matches!(kind, Kind::Unspoken { .. })) {
            format!("cipher {}", options.cipher)
        } else {
            String::new()
        };
        // What is wrong with the options of a plugin does not matter if there is none at all.
        let is_taken = answer.is_empty()
            || !options.plugin.is_empty() && !answer.contains("udp over tcp protocol version");
        let expected = match (is_taken, not_yet.is_empty()) {
            (false, _) => format!("Clash Core: {answer}"),
            (true, false) => {
                format!("Clash Core: ss example.com:8388 {not_yet} is not supported yet")
            }
            (true, true) => String::new(),
        };
        assert_eq!(why, expected, "{name}");
        count += 1;
    }
    assert!(answers.is_empty() && count >= 160, "only {count}");
}

#[test]
fn the_ciphers_that_are_not_spoken_are_these() {
    let missing = METHODS.iter();
    let missing = missing.filter(|(_, kind, ..)| matches!(kind, Kind::Unspoken { .. }));
    let missing: Vec<_> = missing.map(|(name, ..)| *name).collect();
    let expected = [
        "aes-128-ccm",
        "aes-192-ccm",
        "aes-256-ccm",
        "2022-blake3-aes-128-ccm",
        "2022-blake3-aes-256-ccm",
        "aes-128-gcm-siv",
        "aes-256-gcm-siv",
        "aegis-128l",
        "aegis-256",
        "deoxys-ii-256-128",
        "aez-384",
        "rabbit128-poly1305",
        "lea-128-gcm",
        "lea-192-gcm",
        "lea-256-gcm",
        "ascon128",
        "ascon128a",
    ];
    assert_eq!(missing, expected);
    // Every other one talked to the reference.
    let talks = talks();
    for (cipher, _) in ciphers() {
        let name = format!("ciphers/{cipher}");
        assert!(talks.iter().any(|(talk, ..)| *talk == name), "{name}");
    }
}

/// The talks with each cipher of its own.
fn each_cipher() -> impl Iterator<Item = (Method, Case, Answer)> {
    let all = talks().into_iter();
    all.filter(|(name, ..)| name.starts_with("ciphers/") || name.starts_with("keys/two"))
        .map(|(_, case, answer)| (method(&case.cipher, case.keys), case, answer))
}

/// What a client of the reference heard.
fn heard(case: &Case) -> Vec<u8> {
    case.hears
        .iter()
        .flat_map(|count| pattern(*count))
        .collect()
}

/// Reads an answer to the end. Gives what came, and how it went.
async fn hear(
    method: &Method,
    case: &Case,
    answer: &Answer,
    response: Vec<u8>,
    clock: fn() -> u64,
) -> (Vec<u8>, io::Result<usize>) {
    let to = to(&case.target);
    let right = self::method(&case.cipher, case.keys);
    let chance = chance_of(&right, &from_hex(&answer.request), to);
    let wire = Box::new(Wire::new(response));
    let stream = begin(method, wire, written(to), chance, clock).await;
    let mut read = Vec::new();
    let end = stream.expect("a stream").read_to_end(&mut read).await;
    (read, end)
}

#[tokio::test]
async fn a_changed_byte_is_noticed() {
    for (method, case, answer) in each_cipher() {
        let (response, right) = (from_hex(&answer.response), heard(&case));
        for at in 0..response.len() {
            let mut changed = response.clone();
            changed[at] ^= 1;
            let (read, end) = hear(&method, &case, &answer, changed, || NOW).await;
            if is_sealed(&method) {
                let why = end.expect_err("an error").to_string();
                assert!(why.starts_with("Clash Core: "), "{why}");
                assert!(why.contains("message authentication failed"), "{why}");
                assert!(right.starts_with(&read) && read.len() < right.len());
            }
        }
    }
}

#[tokio::test]
async fn a_connection_that_is_cut_short_gives_nothing_wrong() {
    for (method, case, answer) in each_cipher() {
        let (response, right) = (from_hex(&answer.response), heard(&case));
        let mut clean = 0;
        for end in 0..response.len() {
            let cut = response[..end].to_vec();
            let (read, over) = hear(&method, &case, &answer, cut, || NOW).await;
            assert!(right.starts_with(&read));
            match over {
                Ok(_) => clean += 1,
                Err(why) => assert_eq!(why.to_string(), "Clash Core: unexpected EOF"),
            }
        }
        if is_sealed(&method) {
            // Before the first byte, behind the salt, and between two chunks. The edition of 2022 has the first of
            // them in its header.
            let expected = if case.keys > 0 { 2 } else { 3 };
            assert_eq!(clean, expected, "{}", case.cipher);
        }
    }
}

#[tokio::test]
async fn another_password_opens_nothing() {
    for (method, case, answer) in each_cipher() {
        if method.kind == Kind::Plain {
            continue;
        }
        let mut other = method.clone();
        other.keys = vec![Key::new(&vec![0xee; method.keys[0].len()]).expect("a key")];
        let response = from_hex(&answer.response);
        let (read, end) = hear(&other, &case, &answer, response, || NOW).await;
        let post = Post::new(other, 0);
        let mut packet = from_hex(&answer.received.as_ref().expect("packets")[0]);
        let opened = post.read(&mut packet, NOW);
        if is_sealed(&method) {
            assert!(read.is_empty() && end.is_err(), "{}", case.cipher);
            assert!(opened.is_err(), "{}", case.cipher);
        } else {
            // Nothing tells that it is wrong. It is not what was said, though.
            assert!(!read.starts_with(&pattern(7)));
            assert!(!matches!(opened, Ok((Address::Ip(from), _)) if from == case.packets[0].to));
        }
    }
}

#[tokio::test]
async fn an_answer_has_to_be_of_now_and_for_us() {
    for (method, case, answer) in each_cipher().filter(|(method, ..)| is_2022(method)) {
        let response = from_hex(&answer.response);
        let late: fn() -> u64 = || NOW + 31;
        let (read, end) = hear(&method, &case, &answer, response.clone(), late).await;
        assert!(read.is_empty());
        assert_eq!(
            end.expect_err("an error").to_string(),
            "Clash Core: bad timestamp: received 1800000000, diff 31s"
        );
        // The same answer once more, to another request.
        let wire = Box::new(Wire::new(response));
        let address = written(to(&case.target));
        let stream = begin(&method, wire, address, other_chance(&method), || NOW).await;
        let why = stream.expect("a stream").read(&mut [0; 9]).await;
        assert_eq!(
            why.expect_err("an error").to_string(),
            "Clash Core: bad request salt"
        );
    }
}

/// With one password for both ways, what we say would open. Somebody in between could send it back.
#[tokio::test]
async fn our_own_request_is_no_answer() {
    for (method, case, answer) in each_cipher() {
        if method.kind == Kind::Plain {
            continue;
        }
        let request = from_hex(&answer.request);
        let (read, end) = hear(&method, &case, &answer, request, || NOW).await;
        assert!(read.is_empty(), "{}", case.cipher);
        assert_eq!(
            end.expect_err("an error").to_string(),
            "Clash Core: the answer is our own request"
        );
    }
}

#[tokio::test]
async fn a_stream_that_failed_stays_broken() {
    for (method, case, answer) in each_cipher().filter(|(method, ..)| is_sealed(method)) {
        let mut response = from_hex(&answer.response);
        response[method.salt] ^= 1;
        let to = to(&case.target);
        let chance = chance_of(&method, &from_hex(&answer.request), to);
        let wire = Box::new(Wire::new(response));
        let stream = begin(&method, wire, written(to), chance, || NOW).await;
        let mut stream = stream.expect("a stream");
        let why = stream.read(&mut [0; 9]).await.expect_err("an error");
        assert!(why.to_string().contains("authentication"), "{why}");
        for _ in 0..3 {
            let why = stream.read(&mut [0; 9]).await.expect_err("an error");
            assert_eq!(why.to_string(), "Clash Core: the connection is broken");
        }
    }
}

/// A server with the keys of its client, which says whatever it likes.
struct Server {
    out: Vec<u8>,
    cipher: Sealing,
    count: u64,
}

impl Server {
    /// Answers a request with this salt.
    fn new(method: &Method) -> Self {
        let salt = vec![5; method.salt];
        Self {
            cipher: sealing(method, &salt),
            out: salt,
            count: 0,
        }
    }

    fn seal(&mut self, bytes: &[u8]) {
        let mut nonce = [0; NONCE];
        nonce[..8].copy_from_slice(&self.count.to_le_bytes());
        self.count += 1;
        let start = self.out.len();
        self.out.extend(bytes);
        let tag = self.cipher.seal(&nonce, &mut self.out[start..]);
        self.out.extend(tag);
    }

    /// The first chunk of the edition of 2022, for a request with this salt, and the second one.
    fn first(&mut self, salt: &[u8], bytes: &[u8]) {
        let length = (bytes.len() as u16).to_be_bytes();
        self.seal(&[&[1], &NOW.to_be_bytes()[..], salt, &length].concat());
        self.seal(bytes);
    }

    fn chunk(&mut self, bytes: &[u8]) {
        self.seal(&(bytes.len() as u16).to_be_bytes());
        self.seal(bytes);
    }

    /// Chunks that hold these, from the first on, as the cipher has it.
    fn answer(method: &Method, asked: &[u8], chunks: &[&[u8]]) -> Vec<u8> {
        let mut server = Self::new(method);
        let mut chunks = chunks.iter();
        if is_2022(method) {
            server.first(asked, chunks.next().expect("the first"));
        }
        chunks.for_each(|bytes| server.chunk(bytes));
        server.out
    }
}

/// A connection with [`other_chance`] to a server that is the other end.
async fn opened(method: &Method, room: usize) -> (stream::Connection, DuplexStream) {
    let (ours, mut theirs) = duplex(room);
    let address = written(Address::Name("example.com", 443));
    let request = stream::request(method, address, other_chance(method), || NOW);
    let (request, made) = request.expect("a request");
    let connection = made.expect("something to encrypt").over(Box::new(ours));
    // That much is on its way already.
    theirs.flush().await.expect("a wire");
    assert!(request.len() > method.salt);
    (connection, theirs)
}

/// The two that differ in how they begin, and one without chunks.
fn kinds() -> [Method; 3] {
    [
        method("aes-128-gcm", 0),
        method("2022-blake3-aes-128-gcm", 1),
        method("aes-256-ctr", 0),
    ]
}

/// Asks once whether something came, and gives how much.
async fn look(connection: &mut stream::Connection, room: &mut [u8]) -> Option<usize> {
    poll_fn(|cx| {
        let mut room = ReadBuf::new(room);
        let read = Pin::new(&mut *connection).poll_read(cx, &mut room);
        Poll::Ready(match read {
            Poll::Ready(read) => {
                read.expect("no error");
                Some(room.filled().len())
            }
            Poll::Pending => None,
        })
    })
    .await
}

#[tokio::test]
async fn a_quiet_connection_holds_nothing() {
    for method in kinds() {
        let (mut ours, mut theirs) = opened(&method, 1 << 20).await;
        let mut room = vec![0; 1 << 16];
        assert_eq!(look(&mut ours, &mut room).await, None);
        assert_eq!(ours.holds(), (0, 0), "before anything comes");

        // Much goes both ways, and then nothing.
        ours.write_all(&pattern(100_000)).await.expect("a wire");
        ours.flush().await.expect("a wire");
        let chunk = pattern(0x3fff);
        let salt = other_chance(&method).salt;
        let answer = if is_sealed(&method) {
            Server::answer(&method, &salt, &[&chunk[..]; 5])
        } else {
            vec![5; method.salt + 5 * chunk.len()]
        };
        theirs.write_all(&answer).await.expect("a wire");
        let mut all = vec![0; 5 * chunk.len()];
        soon(ours.read_exact(&mut all)).await.expect("an answer");
        assert_eq!(look(&mut ours, &mut room).await, None);
        assert_eq!(ours.holds(), (0, 0), "after much");

        // So it is when the server is done and we are not.
        theirs.shutdown().await.expect("a wire");
        assert_eq!(look(&mut ours, &mut room).await, Some(0));
        assert_eq!(ours.holds(), (0, 0), "at the end");
    }
}

#[tokio::test]
async fn half_a_chunk_is_all_that_is_held_of_it() {
    for method in &kinds()[..2] {
        let (mut ours, mut theirs) = opened(method, 1 << 20).await;
        let salt = other_chance(method).salt;
        let answer = Server::answer(method, &salt, &[b"first", &pattern(5000)]);
        theirs
            .write_all(&answer[..answer.len() - 3000])
            .await
            .expect("a wire");
        let mut room = [0; 5];
        soon(ours.read_exact(&mut room)).await.expect("the first");
        assert_eq!(look(&mut ours, &mut room).await, None);
        assert_eq!(ours.holds(), (18 + 5000 + 16 - 3000, 0));
    }
}

/// However long the chunks of a server are and however few of them are read, and however little it reads itself.
#[tokio::test]
async fn nobody_can_make_it_hold_more_than_a_chunk() {
    for method in &kinds()[..2] {
        let (mut ours, mut theirs) = opened(method, 1 << 20).await;
        let salt = other_chance(method).salt;
        let (long, short) = (pattern(65_535), pattern(100));
        let mut chunks = vec![&long[..]; 3];
        chunks.extend([&short[..]; 3000]);
        let answer = Server::answer(method, &salt, &chunks);
        theirs.write_all(&answer).await.expect("a wire");
        let (mut most, mut read, mut room) = (0, Vec::<u8>::new(), [0; 777]);
        while read.len() < chunks.concat().len() {
            let count = look(&mut ours, &mut room).await.expect("more");
            read.extend(&room[..count]);
            most = most.max(ours.holds().0);
        }
        assert!(read == chunks.concat());
        assert!(most <= 18 + 65_535 + 16, "{most}");
    }
    for method in kinds() {
        // The other end takes a little and then nothing.
        let (mut ours, _theirs) = opened(&method, 1000).await;
        let much = pattern(1 << 20);
        let stuck = timeout(Duration::from_millis(20), ours.write_all(&much)).await;
        assert!(stuck.is_err());
        let (_, held) = ours.holds();
        assert!(held <= 33_000, "{held}");
    }
}

/// Counts how often it is asked for bytes and given some, and has no more than so many at a time.
struct Counted {
    inner: Memory,
    reads: Arc<Mutex<usize>>,
    writes: Arc<Mutex<Vec<usize>>>,
}

/// Gives what it holds as fast as it is asked for.
struct Memory {
    held: Vec<u8>,
    at: usize,
}

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        *self.reads.lock().expect("no panic") += 1;
        let Memory { held, at } = &mut self.inner;
        let count = buf.remaining().min(held.len() - *at);
        buf.put_slice(&held[*at..*at + count]);
        *at += count;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.writes.lock().expect("no panic").push(buf.len());
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Each of these is a call of the system, which costs more than to encrypt what goes with it.
#[tokio::test]
async fn a_long_chunk_is_read_and_written_in_one_go() {
    for method in kinds() {
        let chunk = pattern(0x3fff);
        let salt = other_chance(&method).salt;
        let held = if is_sealed(&method) {
            Server::answer(&method, &salt, &[&chunk[..]; 64])
        } else {
            vec![5; method.salt + 64 * chunk.len()]
        };
        let (reads, writes) = (Arc::default(), Arc::default());
        let wire = Counted {
            inner: Memory { held, at: 0 },
            reads: Arc::clone(&reads),
            writes: Arc::clone(&writes),
        };
        let address = written(Address::Name("example.com", 443));
        let chance = other_chance(&method);
        let stream = begin(&method, Box::new(wire), address, chance, || NOW).await;
        let mut stream = stream.expect("a stream");
        let mut room = vec![0; 64 * chunk.len()];
        stream.read_exact(&mut room).await.expect("an answer");
        let reads = *reads.lock().expect("no panic");
        assert!(reads <= 64 + 3, "{reads} for 64 chunks");

        // So much is passed on at once, which is one byte more than fits into a chunk before the edition of 2022.
        for _ in 0..3 {
            stream.write_all(&[7; 16 << 10]).await.expect("a wire");
        }
        // The first one was the request.
        let all = writes.lock().expect("no panic")[1..].to_vec();
        let expected = match method.kind {
            Kind::Sealed(_) => (16 << 10) + 2 * (18 + 16),
            Kind::Sealed2022(_) => (16 << 10) + 18 + 16,
            _ => 16 << 10,
        };
        assert_eq!(all, [expected; 3]);
    }
}

#[tokio::test]
async fn chunks_with_nothing_in_them_are_passed_over() {
    for method in &kinds()[..2] {
        let salt = other_chance(method).salt;
        let chunks: [&[u8]; 7] = [b"", b"", b"some", b"", b"", b"more", b""];
        let (mut ours, mut theirs) = opened(method, 1 << 20).await;
        let answer = Server::answer(method, &salt, &chunks);
        theirs.write_all(&answer).await.expect("a wire");
        let mut room = [0; 9];
        assert_eq!(look(&mut ours, &mut room).await, Some(4));
        assert_eq!(look(&mut ours, &mut room).await, Some(4));
        assert_eq!(&room[..4], b"more");
        // That is not the end.
        assert_eq!(look(&mut ours, &mut room).await, None);
        drop(theirs);
        assert_eq!(look(&mut ours, &mut room).await, Some(0));
    }
}

#[tokio::test]
async fn nothing_that_a_server_says_is_a_panic() {
    // Made up by a generator that always gives the same ones.
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut random = |count: usize| -> Vec<u8> {
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        };
        (0..count).map(|_| next()).collect()
    };
    for (cipher, keys) in ciphers() {
        let method = method(cipher, keys);
        let post = Post::new(method.clone(), 7);
        for length in (0..120).chain([1000, 20_000]) {
            let bytes = random(length);
            let address = written(Address::Name("example.com", 443));
            let wire = Box::new(Wire::new(bytes.clone()));
            let stream = begin(&method, wire, address, other_chance(&method), || NOW).await;
            let mut read = Vec::new();
            let end = stream.expect("a stream").read_to_end(&mut read).await;
            let came = post.read(&mut bytes.clone(), NOW).is_ok();
            if is_sealed(&method) {
                assert!(read.is_empty() && !came, "{cipher}");
                assert!(length <= method.salt || end.is_err(), "{cipher} {length}");
            }
        }
        // A server that has the key may be a bad one, too.
        if !is_sealed(&method) {
            continue;
        }
        for length in 0..80 {
            let mut server = Server::new(&method);
            let bytes = random(length);
            server.seal(&bytes);
            let wire = Box::new(Wire::new(server.out));
            let address = written(Address::Name("example.com", 443));
            let stream = begin(&method, wire, address, other_chance(&method), || NOW).await;
            let mut read = Vec::new();
            let end = stream.expect("a stream").read_to_end(&mut read).await;
            assert!(read.is_empty() && end.is_err(), "{cipher} {length}");
        }
    }
}

#[test]
fn a_broken_packet_is_an_error() {
    for (method, case, answer) in each_cipher() {
        let received = answer.received.as_ref().expect("packets");
        let packet = from_hex(&received[0]);
        let first = from_hex(&answer.sent.as_ref().expect("packets")[0]);
        let (session, _) = packet_chance(&method, &first);
        let post = Post::new(method.clone(), session);
        let is_sealed = is_sealed(&method);
        for at in 0..packet.len() {
            let mut changed = packet.clone();
            changed[at] ^= 1;
            let read = post.read(&mut changed, NOW);
            assert!(!is_sealed || read.is_err(), "{} {at}", case.cipher);
            let read = post.read(&mut packet[..at].to_vec(), NOW).is_err();
            assert!(!is_sealed || read, "{} {at}", case.cipher);
        }
        if is_2022(&method) {
            let next = from_hex(&received[1]);
            let why = |post: &Post, now, packet: &[u8]| {
                let read = post.read(&mut packet.to_vec(), now).map(|_| ());
                read.expect_err("an error").to_string()
            };
            for now in [NOW - 31, NOW + 31] {
                assert_eq!(
                    why(&post, now, &packet),
                    "Clash Core: bad timestamp: received 1800000000, diff 31s"
                );
            }
            // None of this keeps out the right one, which comes once.
            assert!(post.read(&mut packet.clone(), NOW).is_ok());
            let again = "Clash Core: packet id not unique";
            assert_eq!(why(&post, NOW, &packet), again);
            assert!(post.read(&mut next.clone(), NOW).is_ok());
            assert_eq!(why(&post, NOW, &packet), again);
            assert_eq!(why(&post, NOW, &next), again);
            // What we said ourselves is not from the server.
            let why = why(&post, NOW, &first);
            assert!(
                why.ends_with("expected 1, got 0") || why.ends_with("authentication failed"),
                "{why}"
            );
        } else {
            let is_ok = post.read(&mut packet.clone(), NOW).is_ok();
            assert!(is_ok, "{}", case.cipher);
        }
    }
}

/// A packet of the edition of 2022 as a server writes it, for a session of ours.
fn packet_from_server(method: &Method, now: u64, ours: u64, theirs: u64, number: u64) -> Vec<u8> {
    let mut head = [0; 16];
    head[..8].copy_from_slice(&theirs.to_be_bytes());
    head[8..].copy_from_slice(&number.to_be_bytes());
    let mut body = vec![1];
    body.extend(now.to_be_bytes());
    body.extend(ours.to_be_bytes());
    body.extend([0, 0]);
    body.extend(written(to("192.0.2.1:53")));
    body.extend(number.to_be_bytes());
    if let Some(cipher) = long(method) {
        let nonce = [3; NONCE];
        body.splice(..0, head);
        let tag = cipher.seal(&nonce, &mut body);
        return [&nonce[..], &body, &tag].concat();
    }
    let mut nonce = [0; NONCE];
    nonce[..12].copy_from_slice(&head[4..]);
    let tag = sealing(method, &head[..8]).seal(&nonce, &mut body);
    Block::new(&method.keys[0]).encrypt(&mut head);
    [&head[..], &body, &tag].concat()
}

/// Somebody who sends us what was for another session of ours must not use up those that the server may have.
#[test]
fn a_packet_for_another_session_changes_nothing() {
    for cipher in ["2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"] {
        let method = method(cipher, 1);
        let post = Post::new(method.clone(), 7);
        let read = |ours, theirs, number| {
            let mut packet = packet_from_server(&method, NOW, ours, theirs, number);
            let read = post.read(&mut packet, NOW);
            read.map(|(_, held)| held.to_vec())
                .map_err(|why| why.to_string())
        };
        assert_eq!(read(7, 1, 0), Ok(vec![0; 8]));
        for theirs in 2..9 {
            let why = Err("Clash Core: bad client session id".to_owned());
            assert_eq!(read(8, theirs, 0), why);
        }
        // The server began again once, which is its right, and not twice.
        assert!(read(7, 20, 0).is_ok());
        assert!(read(7, 1, 1).is_ok());
        let why = "Clash Core: server session changed more than once during the last minute";
        assert_eq!(read(7, 21, 0), Err(why.to_owned()));
        assert!(read(7, 20, 5).is_ok() && read(7, 20, 4).is_ok());
        assert!(read(7, 20, 4).is_err() && read(7, 1, 1).is_err());
    }
}

/// Gives packets one after the other, and then none. Keeps those that are sent.
#[derive(Clone, Default)]
struct Queue {
    held: Arc<Mutex<VecDeque<Vec<u8>>>>,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
}

const AT: &str = "192.0.2.7:8388";

impl Packets for Queue {
    fn poll_send(
        &self,
        _: &mut Context<'_>,
        packet: &[u8],
        to: SocketAddr,
    ) -> Poll<io::Result<()>> {
        assert_eq!(to, AT.parse().expect("an address"));
        self.sent.lock().expect("no panic").push(packet.to_vec());
        Poll::Ready(Ok(()))
    }

    fn poll_receive(
        &self,
        _: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        let Some(packet) = self.held.lock().expect("no panic").pop_front() else {
            return Poll::Pending;
        };
        room.put_slice(&packet);
        Poll::Ready(Ok(AT.parse().expect("an address")))
    }
}

#[tokio::test]
async fn packets_that_are_wrong_are_dropped_and_others_come() {
    let method = method("aes-128-gcm", 0);
    let post = Post::new(method.clone(), 0);
    let sealed = |from: Address<'_>, held: &[u8]| {
        let chance = packets::Chance {
            front: [3; 32],
            now: NOW,
            padding: 0,
        };
        post.write(&chance, held, from).expect("a packet")
    };
    let from: SocketAddr = "192.0.2.1:53".parse().expect("an address");
    let mut broken = sealed(Address::Ip(from), b"one");
    broken[30] ^= 1;
    let queue = Queue::default();
    queue.held.lock().expect("no panic").extend([
        broken,
        Vec::new(),
        vec![1; 9],
        sealed(Address::Name("example.com", 53), b"from a name"),
        sealed(Address::Ip(from), b"two"),
        sealed(Address::Ip(from), b""),
        sealed(Address::Ip(from), b"too long for the room"),
    ]);
    let at = AT.parse().expect("an address");
    let through = Through::new(method, Box::new(queue), at);
    let through: BoxPackets = Box::new(through);
    let mut room = [0; 4];
    for held in [&b"two"[..], b"", b"too "] {
        let came = through.receive(&mut room).await.expect("a packet");
        assert_eq!(came, (held.len(), from));
        assert_eq!(&room[..held.len()], held);
    }
    let nothing = timeout(Duration::from_millis(20), through.receive(&mut room));
    assert!(nothing.await.is_err());
}

/// Each packet has to be another one, or the keystream of two would be the same. Questions of DNS do not show how long they are.
#[tokio::test]
async fn packets_go_out_with_chance_of_their_own() {
    for (cipher, keys) in ciphers().filter(|(cipher, _)| *cipher != "none") {
        let method = method(cipher, keys);
        let queue = Queue::default();
        let at = AT.parse().expect("an address");
        let through = Through::new(method.clone(), Box::new(queue.clone()), at);
        let through: BoxPackets = Box::new(through);
        for to in ["192.0.2.1:53", "[::ffff:192.0.2.1]:443"] {
            for _ in 0..40 {
                let to = to.parse().expect("an address");
                through.send(b"question", to).await.expect("a way out");
            }
        }
        let sent = queue.sent.lock().expect("no panic").clone();
        // No part of what is made by chance is left out.
        let front = if is_2022(&method) {
            long(&method).map_or(16, |_| NONCE)
        } else {
            method.salt
        };
        let parts = sent.iter().flat_map(|packet| packet[..front].chunks(4));
        let mut parts: Vec<_> = parts.collect();
        let count = parts.len();
        parts.sort_unstable();
        parts.dedup();
        assert!(parts.len() + 1 >= count, "{cipher}");
        let lengths = |part: &[Vec<u8>]| {
            let mut all: Vec<_> = part.iter().map(Vec::len).collect();
            all.sort_unstable();
            all.dedup();
            all
        };
        let (padded, plain) = (lengths(&sent[..40]), lengths(&sent[40..]));
        assert_eq!(padded.len() > 20, is_2022(&method), "{cipher}");
        // One of IPv4 inside of IPv6 goes as the former.
        let tag = if is_sealed(&method) { TAG } else { 0 };
        let nonce = if long(&method).is_some() { NONCE } else { 0 };
        let heads = if is_2022(&method) {
            nonce + 16 + header::PACKET
        } else {
            method.salt
        };
        assert_eq!(plain, [heads + 7 + 8 + tag], "{cipher}");
        if let Some(most) = padded.last().filter(|_| is_2022(&method)) {
            assert!(*most <= plain[0] + 900 - 8, "{cipher} {most}");
        }
    }
}

/// The clock of the system, in seconds.
fn clock() -> u64 {
    let since = std::time::UNIX_EPOCH.elapsed();
    since.expect("a clock that is right").as_secs()
}

fn is_about_now(said: &[u8]) -> bool {
    clock().abs_diff(u64::from_be_bytes(said.try_into().expect("8 bytes"))) < 20
}

/// Everywhere else the time is made up.
#[tokio::test]
async fn the_time_is_that_of_the_system() {
    for (cipher, keys) in ciphers().filter(|(_, keys)| *keys > 0) {
        let (options, method) = (options(cipher, keys), method(cipher, keys));
        let (near, mut server) = Near::new().await;
        let to = Address::Name("example.com", 443);
        let mut stream = options.connect(&near, to).await.expect("a server");
        let mut request = vec![0; 2000];
        let count = server.stream.read(&mut request).await;
        assert!(count.expect("a request") > method.salt + header::REQUEST + TAG);
        let (salt, rest) = request.split_at_mut(method.salt);
        let first = &mut rest[..header::REQUEST + TAG];
        let opened = sealing(&method, salt).open(&[0; NONCE], first);
        opened.expect("a header");
        assert!(is_about_now(&first[1..9]), "{cipher}");
        let mut answer = Server::new(&method);
        let length = 2_u16.to_be_bytes();
        answer.seal(&[&[1], &clock().to_be_bytes()[..], salt, &length].concat());
        answer.seal(b"ok");
        server.stream.write_all(&answer.out).await.expect("a wire");
        let mut heard = [0; 2];
        soon(stream.read_exact(&mut heard))
            .await
            .expect("an answer");
        assert_eq!(&heard, b"ok");

        let queue = Queue::default();
        let at = AT.parse().expect("an address");
        let through = Through::new(method.clone(), Box::new(queue.clone()), at);
        let through: BoxPackets = Box::new(through);
        through.send(b"a", at).await.expect("a way out");
        let sent = queue.sent.lock().expect("no panic").remove(0);
        let (session, _) = packet_chance(&method, &sent);
        let (front, heads) = if let Some(cipher) = long(&method) {
            let mut opened = sent[NONCE..].to_vec();
            let nonce = sent[..NONCE].try_into().expect("a nonce");
            cipher.open(&nonce, &mut opened).expect("a packet");
            (opened, 16)
        } else {
            let mut head: [u8; 16] = sent[..16].try_into().expect("16 bytes");
            Block::new(&method.keys[0]).decrypt(&mut head);
            let mut nonce = [0; NONCE];
            nonce[..12].copy_from_slice(&head[4..]);
            let mut opened = sent[16..].to_vec();
            let is_open = sealing(&method, &head[..8]).open(&nonce, &mut opened);
            is_open.expect("a packet");
            (opened, 0)
        };
        assert!(is_about_now(&front[heads + 1..heads + 9]), "{cipher}");
        let come = packet_from_server(&method, clock(), session, 1, 0);
        queue.held.lock().expect("no panic").push_back(come);
        let mut room = [0; 100];
        let (count, _) = soon(through.receive(&mut room)).await.expect("a packet");
        assert_eq!(room[..count], [0; 8]);
    }
}

/// There is no room for padding from 900 bytes on.
#[tokio::test]
async fn long_packets_go_to_the_port_of_dns_as_they_are() {
    for (cipher, keys) in ciphers().filter(|(_, keys)| *keys > 0) {
        let method = method(cipher, keys);
        let queue = Queue::default();
        let at = AT.parse().expect("an address");
        let through = Through::new(method, Box::new(queue.clone()), at);
        let through: BoxPackets = Box::new(through);
        for (length, padding) in [(899, 1), (900, 0), (901, 0), (1400, 0)] {
            let held = pattern(length);
            for port in [53, 54] {
                let to = SocketAddr::from(([192, 0, 2, 1], port));
                through.send(&held, to).await.expect("a way out");
            }
            let mut sent = queue.sent.lock().expect("no panic");
            assert_eq!(sent[0].len(), sent[1].len() + padding, "{cipher} {length}");
            sent.clear();
        }
    }
}

/// Without the key somebody in between can still send back what we sent, and it would open.
#[tokio::test]
async fn our_own_packets_are_no_answers() {
    for (cipher, keys) in ciphers() {
        let method = method(cipher, keys);
        if !is_sealed(&method) {
            continue;
        }
        let queue = Queue::default();
        let at = AT.parse().expect("an address");
        let through = Through::new(method, Box::new(queue.clone()), at);
        let through: BoxPackets = Box::new(through);
        for count in 1..50 {
            through.send(&pattern(count), at).await.expect("a way out");
        }
        let sent = std::mem::take(&mut *queue.sent.lock().expect("no panic"));
        queue.held.lock().expect("no panic").extend(sent);
        let mut room = [0; 100];
        let came = timeout(Duration::from_millis(20), through.receive(&mut room)).await;
        assert!(came.is_err(), "{cipher}");
        assert!(queue.held.lock().expect("no panic").is_empty());
    }
}

/// Where nothing shows who sealed a packet, anybody who finds our port could say what they like.
#[tokio::test]
async fn without_a_seal_only_the_server_is_heard() {
    for (cipher, keys) in ciphers() {
        let method = method(cipher, keys);
        let options = options(cipher, keys);
        let (near, server) = Near::new().await;
        let packets = options.packets(&near, None).await.expect("a way out");
        let to = "192.0.2.1:53".parse().expect("an address");
        packets.send(b"a", to).await.expect("a way out");
        let mut sent = [0; 2000];
        let (count, ours) = server.packets.recv_from(&mut sent).await.expect("a packet");
        let from_server = |held: &[u8]| {
            if is_2022(&method) {
                let (session, _) = packet_chance(&method, &sent[..count]);
                return packet_from_server(&method, clock(), session, 1, held.len() as u64);
            }
            let chance = packets::Chance {
                front: [3; 32],
                now: NOW,
                padding: 0,
            };
            let post = Post::new(method.clone(), 0);
            post.write(&chance, held, Address::Ip(to))
                .expect("a packet")
        };
        let stranger = tokio::net::UdpSocket::bind("127.0.0.1:0").await;
        let stranger = stranger.expect("a port");
        let sent = stranger.send_to(&from_server(b"who"), ours).await;
        sent.expect("a way");
        let mut room = [0; 100];
        let came = timeout(Duration::from_millis(50), packets.receive(&mut room)).await;
        // A seal says enough: a server may have several addresses.
        assert_eq!(came.is_ok(), is_sealed(&method), "{cipher}");
        if !is_sealed(&method) {
            // Nothing of it is left in front of the next one.
            let sent = stranger.send_to(&from_server(b"who"), ours).await;
            sent.expect("a way");
        }
        let sent = server.packets.send_to(&from_server(b"right"), ours).await;
        sent.expect("a way");
        let (count, from) = soon(packets.receive(&mut room)).await.expect("a packet");
        assert_eq!(from, to);
        assert!(is_2022(&method) || &room[..count] == b"right", "{cipher}");
    }
}

/// The key of a session and the numbers in it make the nonce: two of the same session would have the same ones.
#[tokio::test]
async fn sessions_are_others_each_time() {
    for (cipher, keys) in ciphers().filter(|(_, keys)| *keys > 0) {
        let method = method(cipher, keys);
        let mut sessions = Vec::new();
        for _ in 0..40 {
            let queue = Queue::default();
            let at = AT.parse().expect("an address");
            let through = Through::new(method.clone(), Box::new(queue.clone()), at);
            let through: BoxPackets = Box::new(through);
            through.send(b"a", at).await.expect("a way out");
            through.send(b"b", at).await.expect("a way out");
            let sent = queue.sent.lock().expect("no panic").clone();
            let [first, second] = [0, 1].map(|at: usize| packet_chance(&method, &sent[at]).0);
            assert_eq!(first, second, "{cipher}");
            sessions.push(first);
        }
        // No byte of them is left out.
        for at in 0..8 {
            let first = sessions[0].to_be_bytes()[at];
            let is_other = |session: &u64| session.to_be_bytes()[at] != first;
            assert!(sessions.iter().any(is_other), "{cipher} {at}");
        }
    }
}

/// A salt that comes twice makes the same key, and there is no other nonce.
#[tokio::test]
async fn no_way_out_has_the_salts_of_another() {
    for (cipher, keys) in ciphers().filter(|(cipher, keys)| *keys == 0 && *cipher != "none") {
        let method = method(cipher, keys);
        let mut salts = Vec::new();
        for _ in 0..20 {
            let queue = Queue::default();
            let at = AT.parse().expect("an address");
            let through = Through::new(method.clone(), Box::new(queue.clone()), at);
            let through: BoxPackets = Box::new(through);
            for _ in 0..5 {
                through.send(b"a", at).await.expect("a way out");
            }
            let sent = queue.sent.lock().expect("no panic").clone();
            let front = method.salt.min(16);
            salts.extend(sent.iter().map(|packet| packet[..front].to_vec()));
        }
        salts.sort_unstable();
        salts.dedup();
        assert_eq!(salts.len(), 100, "{cipher}");
    }
}

#[test]
fn a_target_is_told_as_what_it_is() {
    let ip = |text: &str| Address::Ip(text.parse().expect("an address"));
    for (name, expected) in [
        ("192.0.2.1", ip("192.0.2.1:80")),
        ("2001:db8::1", ip("[2001:db8::1]:80")),
        ("[2001:db8::1]", ip("[2001:db8::1]:80")),
        ("fe80::1%en0", ip("[fe80::1]:80")),
        ("fe80::1%", Address::Name("fe80::1%", 80)),
        ("192.0.2.1%en0", Address::Name("192.0.2.1%en0", 80)),
        ("example.com", Address::Name("example.com", 80)),
    ] {
        assert_eq!(target(Address::Name(name, 80)), expected, "{name}");
    }
    assert_eq!(target(ip("192.0.2.1:80")), ip("192.0.2.1:80"));
}

#[test]
fn a_long_nonce_is_used_as_a_whole() {
    let key = Key::new(&[7; 32]).expect("a key");
    for seal in [Seal::XChaCha20, Seal::XChaCha8] {
        let cipher = Sealing::new(seal, &key);
        let sealed = |nonce: [u8; NONCE]| {
            let mut bytes = [0; 40];
            let tag = cipher.seal(&nonce, &mut bytes);
            (bytes, tag)
        };
        for at in 0..NONCE {
            let mut nonce = [1; NONCE];
            nonce[at] = 2;
            assert_ne!(sealed(nonce).0, sealed([1; NONCE]).0, "{at}");
        }
    }
}

/// Two requests with the same salt would have the same key and the same nonces, and show what is in both.
#[tokio::test]
async fn requests_have_chance_of_their_own() {
    for (cipher, keys) in ciphers().filter(|(cipher, _)| *cipher != "none") {
        let salt = method(cipher, keys).salt;
        let (options, mut salts, mut lengths) = (options(cipher, keys), Vec::new(), Vec::new());
        for _ in 0..20 {
            let (near, mut server) = Near::new().await;
            let to = Address::Name("example.com", 443);
            let _stream = options.connect(&near, to).await.expect("a server");
            let mut request = vec![0; 2000];
            let count = server.stream.read(&mut request).await.expect("a request");
            // No part of it is left out.
            salts.extend((0..salt).step_by(4).map(|at| request[at..at + 4].to_vec()));
            lengths.push(count);
        }
        let count = salts.len();
        salts.sort_unstable();
        salts.dedup();
        assert!(salts.len() + 1 >= count, "{cipher}");
        // How long the padding is.
        lengths.sort_unstable();
        lengths.dedup();
        assert_eq!(lengths.len() > 10, keys > 0, "{cipher}");
    }
}

/// The target may have to speak first.
#[tokio::test]
async fn a_request_is_not_held_back() {
    for method in kinds() {
        let (ours, mut theirs) = duplex(1 << 16);
        // It keeps what it gets until it is told to send it, as TLS does.
        let ours = Box::new(BufWriter::new(ours));
        let address = written(Address::Name("example.com", 443));
        let stream = begin(&method, ours, address, other_chance(&method), || NOW).await;
        let mut stream = stream.expect("a stream");
        let mut room = vec![0; 2000];
        assert!(soon(theirs.read(&mut room)).await.expect("a request") > method.salt);
        stream.write_all(b"hello").await.expect("a wire");
        stream.flush().await.expect("a wire");
        assert!(soon(theirs.read(&mut room)).await.expect("more") >= 5);
    }
}

/// The target may answer only once it heard all.
#[tokio::test]
async fn whoever_is_done_can_still_hear() {
    for method in kinds() {
        let (mut ours, mut theirs) = opened(&method, 1 << 16).await;
        ours.write_all(b"all").await.expect("a wire");
        ours.shutdown().await.expect("a wire");
        let mut said = Vec::new();
        let end = soon(theirs.read_to_end(&mut said)).await;
        end.expect("the end");
        assert!(said.len() >= 3);
        let salt = other_chance(&method).salt;
        let answer = if is_sealed(&method) {
            Server::answer(&method, &salt, &[b"heard"])
        } else {
            vec![5; method.salt + 5]
        };
        theirs.write_all(&answer).await.expect("a wire");
        drop(theirs);
        let mut heard = Vec::new();
        let end = soon(ours.read_to_end(&mut heard)).await;
        assert_eq!(end.expect("the end"), 5);
    }
}

/// Says that there is no way, or gives one that is broken.
struct Lost(bool);

impl Way for Lost {
    fn name(&self) -> String {
        "lost.example:8388".to_owned()
    }

    fn stream(&self) -> Opening<'_, BoxStream> {
        let is_open = self.0;
        Box::pin(async move {
            if !is_open {
                return Err(io::Error::other("nobody is there"));
            }
            Ok(Box::new(duplex(1).0) as BoxStream)
        })
    }

    fn address(&self, version: Option<IpVersion>) -> Opening<'_, SocketAddr> {
        assert!(version.is_none(), "the profile says which");
        Box::pin(async { Err(io::Error::other("no such host")) })
    }

    fn packets(&self, _: SocketAddr) -> Opening<'_, BoxPackets> {
        unreachable!("there is no address")
    }

    fn file(&self, _: &str) -> Result<std::path::PathBuf, crate::Error> {
        unreachable!("no file is needed")
    }
}

#[tokio::test]
async fn an_error_names_the_server() {
    let options = options("aes-128-gcm", 0);
    let to = Address::Name("example.com", 443);
    let why = options.connect(&Lost(false), to).await.err();
    assert_eq!(
        why.expect("an error").to_string(),
        "Clash Core: lost.example:8388 connect error: nobody is there"
    );
    let why = options.connect(&Lost(true), to).await.err();
    let why = why.expect("an error").to_string();
    assert!(
        why.starts_with("Clash Core: lost.example:8388 connect error: "),
        "{why}"
    );
    let why = options.packets(&Lost(true), None).await.err();
    assert_eq!(why.expect("an error").to_string(), "no such host");
}

/// Through all of it, as whoever makes connections uses it.
#[tokio::test]
async fn a_connection_gets_to_its_target() {
    for (cipher, keys) in ciphers() {
        let options = options(cipher, keys);
        let method = method(cipher, keys);
        let (near, mut server) = Near::new().await;
        let to = Address::Name("192.0.2.1", 443);
        let mut stream = options.connect(&near, to).await.expect("a server");
        // That came without anything being said. It is read as a server does.
        let mut request = vec![0; 2000];
        let count = server.stream.read(&mut request).await.expect("a request");
        let bytes = &mut request[..count];
        let address = [1, 192, 0, 2, 1, 1, 187];
        let (salt, rest) = bytes.split_at_mut(method.salt);
        match method.kind {
            Kind::Plain => assert_eq!(rest, address),
            Kind::Unchecked(flow) => {
                let turned = Turning::new(flow, &method.keys[0], salt, false).turn(rest);
                assert!(turned.is_some() && *rest == address, "{cipher}");
            }
            _ => {
                let cipher = sealing(&method, salt);
                let first = if keys > 0 { header::REQUEST } else { 2 };
                let (length, rest) = rest.split_at_mut(first + TAG);
                cipher.open(&[0; NONCE], length).expect("a length");
                let length =
                    usize::from(u16::from_be_bytes([length[first - 2], length[first - 1]]));
                assert_eq!(rest.len(), length + TAG);
                let mut nonce = [0; NONCE];
                nonce[0] = 1;
                cipher.open(&nonce, rest).expect("an address");
                assert!(rest.starts_with(&address));
                // Padding goes there if nothing else does.
                let padding = length - address.len();
                assert_eq!((3..=902).contains(&padding), keys > 0, "{padding}");
            }
        }
        drop(server.stream);
        assert!(stream.read(&mut [0; 9]).await.is_ok_and(|count| count == 0));

        let packets = options.packets(&near, None).await.expect("a way out");
        let to = "192.0.2.1:53".parse().expect("an address");
        packets.send(b"question", to).await.expect("a way out");
        let (count, _) = (server.packets.recv_from(&mut request))
            .await
            .expect("a packet");
        assert!(count >= 15 && (cipher == "none") == request[..count].ends_with(b"question"));
    }
}

#[tokio::test]
async fn what_is_wrong_is_refused_before_anything_is_sent() {
    let to = Address::Name("example.com", 443);
    let mut plugin = options("aes-128-gcm", 0);
    plugin.plugin = "obfs".to_owned();
    let mut over_tcp = options("aes-128-gcm", 0);
    over_tcp.udp_over_tcp = true;
    for (options, to, expected) in [
        (
            options("aes-128-gcm", 0),
            Address::Name("not a name", 80),
            "unsupported address",
        ),
        (
            options("aegis-256", 0),
            to,
            "ss example.com:8388 cipher aegis-256 is not supported yet",
        ),
        (
            plugin,
            to,
            "ss example.com:8388 plugin obfs is not supported yet",
        ),
        (
            over_tcp,
            to,
            "ss example.com:8388 udp-over-tcp is not supported yet",
        ),
    ] {
        let is_about_target = expected == "unsupported address";
        let (near, mut server) = Near::new().await;
        let why = options.connect(&near, to).await.err();
        let expected = format!("Clash Core: {expected}");
        assert_eq!(why.expect("an error").to_string(), expected);
        if !is_about_target {
            let why = options.packets(&near, None).await.err();
            assert_eq!(why.expect("an error").to_string(), expected);
        }
        drop(near);
        let count = server.stream.read(&mut [0; 9]).await;
        assert_eq!(count.expect("nothing"), 0);
    }
}

#[test]
fn packets_are_taken_if_the_profile_says_so() {
    let mut options = options("none", 0);
    assert!(options.is_spoken() && !options.takes_udp());
    options.udp = true;
    assert!(options.takes_udp());
}
