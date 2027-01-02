//! Servers of DNS for tests, over all ways that the core knows. They answer by the first label of a name.

use std::io;
use std::net::Ipv4Addr;
use std::sync::{Arc, LazyLock, Mutex};

use rcgen::{CertifiedKey, KeyPair, generate_simple_self_signed};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UdpSocket};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::PrivateKeyDer;

pub const KINDS: [(u16, &str); 10] = [
    (1, "A"),
    (2, "NS"),
    (5, "CNAME"),
    (6, "SOA"),
    (15, "MX"),
    (16, "TXT"),
    (28, "AAAA"),
    (41, "OPT"),
    (64, "SVCB"),
    (65, "HTTPS"),
];

fn kind_name(kind: u16) -> &'static str {
    let known = KINDS.iter().find(|known| known.0 == kind);
    known.map_or("?", |known| known.1)
}

/// What the servers were asked.
/// The certificate of all servers here. Nobody else knows it.
pub static MADE: LazyLock<CertifiedKey<KeyPair>> = LazyLock::new(|| {
    generate_simple_self_signed(["server.example".to_owned()]).expect("a certificate")
});

pub type Notes = Arc<Mutex<Vec<String>>>;

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}

/// Reads a name, and gives where it ends: as text, and as bytes that point nowhere.
fn read_name(message: &[u8], mut at: usize) -> (String, Vec<u8>, usize) {
    let (mut text, mut bytes, mut end) = (String::new(), Vec::new(), None);
    loop {
        let count = usize::from(message[at]);
        if count >= 0xc0 {
            end.get_or_insert(at + 2);
            at = (count & 0x3f) << 8 | usize::from(message[at + 1]);
            continue;
        }
        bytes.extend(&message[at..=at + count]);
        if count == 0 {
            break;
        }
        for &byte in &message[at + 1..=at + count] {
            match byte {
                b'.' | b' ' | b'"' | b'\\' => text.extend(['\\', char::from(byte)]),
                b'!'..=b'~' => text.push(char::from(byte)),
                _ => text.push_str(&format!("\\{byte:03}")),
            }
        }
        text.push('.');
        at += count + 1;
    }
    if text.is_empty() {
        text.push('.');
    }
    (text, bytes, end.unwrap_or(at + 1))
}

struct Record {
    name: String,
    kind: u16,
    class: u16,
    ttl: u32,
    data: Vec<u8>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Reads the questions and the records of a message, by their parts.
fn read(message: &[u8]) -> (Vec<(String, u16)>, [Vec<Record>; 3]) {
    let mut at = 12;
    let mut questions = Vec::new();
    for _ in 0..u16_at(message, 4) {
        let (name, _, end) = read_name(message, at);
        questions.push((name, u16_at(message, end)));
        at = end + 4;
    }
    let parts = [6, 8, 10].map(|count| {
        let mut records = Vec::new();
        for _ in 0..u16_at(message, count) {
            let (name, _, end) = read_name(message, at);
            let (kind, class) = (u16_at(message, end), u16_at(message, end + 2));
            let ttl =
                u32::from(u16_at(message, end + 4)) << 16 | u32::from(u16_at(message, end + 6));
            let start = end + 10;
            at = start + usize::from(u16_at(message, end + 8));
            let data = match kind {
                2 | 5 => read_name(message, start).1,
                6 => {
                    let (_, first, next) = read_name(message, start);
                    let (_, second, next) = read_name(message, next);
                    [&first, &second, &message[next..at]].concat()
                }
                15 => [&message[start..start + 2], &read_name(message, start + 2).1].concat(),
                _ => message[start..at].to_vec(),
            };
            records.push(Record {
                name,
                kind,
                class,
                ttl,
                data,
            });
        }
        records
    });
    (questions, parts)
}

/// Shows a message as the oracle does.
pub fn show(message: &[u8]) -> String {
    let bits = u16_at(message, 2);
    let mut text = format!("code {}", bits & 15);
    for (at, name) in [
        (15, "qr"),
        (10, "aa"),
        (9, "tc"),
        (8, "rd"),
        (7, "ra"),
        (5, "ad"),
        (4, "cd"),
    ] {
        if bits >> at & 1 == 1 {
            text.push(' ');
            text.push_str(name);
        }
    }
    let (questions, parts) = read(message);
    for (name, kind) in questions {
        text.push_str(&format!(" ? {name} {kind}"));
    }
    for (mark, records) in ["=", "^", "+"].iter().zip(parts) {
        for Record {
            name,
            kind,
            class,
            ttl,
            data,
        } in records
        {
            text.push_str(&format!(
                " {mark} {name} {kind} {class} {ttl} {}",
                hex(&data)
            ));
        }
    }
    text
}

fn name_bytes(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split_terminator('.') {
        out.push(label.len() as u8);
        out.extend(label.as_bytes());
    }
    out.push(0);
    out
}

/// Makes a question. `words` are the name, the kind of record, and what the client says beside.
pub fn question(words: &[String]) -> Vec<u8> {
    let kind = KINDS
        .iter()
        .find(|known| known.1 == words[1])
        .expect("a kind")
        .0;
    let has = |word: &str| words[2..].iter().any(|known| known == word);
    let own = has("own") || has("secure");
    let mut out = 4242_u16.to_be_bytes().to_vec();
    out.extend([
        u8::from(!has("alone")),
        0,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        u8::from(own),
    ]);
    let mut label = Vec::new();
    let mut rest = words[0].as_bytes();
    while let [byte, more @ ..] = rest {
        rest = more;
        match byte {
            b'\\' if rest[0].is_ascii_digit() => {
                let digits = std::str::from_utf8(&rest[..3]).expect("digits");
                label.push(digits.parse().expect("a byte"));
                rest = &rest[3..];
            }
            b'\\' => {
                label.push(rest[0]);
                rest = &rest[1..];
            }
            b'.' if label.is_empty() => {}
            b'.' => {
                out.push(label.len() as u8);
                out.append(&mut label);
            }
            byte => label.push(*byte),
        }
    }
    out.push(0);
    out.extend([kind.to_be_bytes(), [0, 1]].concat());
    if own {
        out.extend([
            0,
            0,
            41,
            16,
            0,
            0,
            0,
            if has("secure") { 0x80 } else { 0 },
            0,
            0,
            0,
        ]);
    }
    out
}

/// Answers by the name. It notes what it was asked, and by whom. Says nothing for some names.
fn look(notes: &Notes, asked: &[u8], from: &str, number: u8) -> Option<Vec<u8>> {
    let (questions, parts) = read(asked);
    let (full, kind) = &questions[0];
    let mut note = format!("{from}: {} {full}", kind_name(*kind));
    if let Some(own) = parts[2].iter().find(|record| record.kind == 41) {
        note.push_str(&format!(" own={}", hex(&own.data)));
    }
    notes.lock().expect("no panic").push(note);

    let end = read_name(asked, 12).2 + 4;
    let mut records: Vec<(Vec<u8>, u16, u32, Vec<u8>)> = Vec::new();
    let mut authority = None;
    let mut code = 0;
    let mut add =
        |ttl: u32, kind: u16, data: Vec<u8>| records.push((vec![0xc0, 12], kind, ttl, data));
    let v4 = |a: u8, b: u8, c: u8, d: u8| vec![a, b, c, d];
    let v6 = |last: u8| {
        let mut ip = vec![0; 16];
        ip[..4].copy_from_slice(&[0x20, 1, 0x0d, 0xb8]);
        ip[15] = last;
        ip
    };
    let first = full.to_lowercase();
    match (first.split('.').next().unwrap_or(""), *kind) {
        ("which", 1) => add(60, 1, v4(192, 0, 2, number)),
        ("moved", 1) if number == 1 => add(60, 1, v4(192, 0, 2, 51)),
        ("local" | "moved", 1) => add(60, 1, v4(127, 0, 0, 1)),
        ("both", 1) => {
            add(60, 1, v4(192, 0, 2, 11));
            add(30, 1, v4(192, 0, 2, 12));
        }
        ("both", 28) => add(60, 28, v6(0x11)),
        ("six", 28) => add(60, 28, v6(6)),
        ("alias", 1 | 28) => {
            add(300, 5, name_bytes("local.example."));
            if *kind == 1 {
                records.push((name_bytes("local.example."), 1, 60, v4(127, 0, 0, 1)));
            }
        }
        ("none", _) => {
            code = 3;
            let numbers = [1_u32, 2, 3, 4, 5].map(u32::to_be_bytes).concat();
            let data = [
                name_bytes("ns.example."),
                name_bytes("me.example."),
                numbers,
            ]
            .concat();
            authority = Some((name_bytes("example."), 6, 90, data));
        }
        ("fails", _) => code = 2,
        ("unwanted", _) => code = 5,
        ("many", 1) => (0..60).for_each(|last| add(60, 1, v4(198, 51, 100, last))),
        ("short", 1) => add(1, 1, v4(192, 0, 2, 21)),
        ("zero", 1) => add(0, 1, v4(192, 0, 2, 22)),
        ("abroad", 1) if number == 1 => add(60, 1, v4(203, 0, 113, 1)),
        ("abroad", 1) => add(60, 1, v4(192, 0, 2, 31)),
        ("records", 16) => add(60, 16, b"\x05hello\x09you there".to_vec()),
        ("records", 15) => add(60, 15, [vec![0, 10], name_bytes("mail.example.")].concat()),
        ("records", 65) => {
            let parts = [
                &[
                    0, 1, 0, 0, 1, 0, 6, 2, b'h', b'2', 2, b'h', b'3', 0, 4, 0, 4, 192, 0, 2, 41,
                    0, 6, 0, 16,
                ][..],
                &v6(0x41),
            ];
            add(60, 65, parts.concat());
        }
        ("silent", _) => return None,
        _ => {}
    }
    let mut out = asked[..2].to_vec();
    out.extend([0x80 | asked[2] & 1, 0x80 | code, 0, 1]);
    out.extend((records.len() as u16).to_be_bytes());
    out.extend([0, u8::from(authority.is_some()), 0, 0]);
    out.extend(&asked[12..end]);
    for (name, kind, ttl, data) in records.into_iter().chain(authority) {
        out.extend(name);
        out.extend(kind.to_be_bytes());
        out.extend([0, 1]);
        out.extend(ttl.to_be_bytes());
        out.extend((data.len() as u16).to_be_bytes());
        out.extend(data);
    }
    Some(out)
}

/// Answers questions that have their length in front.
async fn serve_stream(
    notes: Notes,
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    from: String,
    number: u8,
) -> io::Result<()> {
    loop {
        let mut asked = vec![0; usize::from(stream.read_u16().await?)];
        stream.read_exact(&mut asked).await?;
        if let Some(answer) = look(&notes, &asked, &from, number) {
            let length = (answer.len() as u16).to_be_bytes();
            stream.write_all(&[&length[..], &answer].concat()).await?;
            stream.flush().await?;
        }
    }
}

/// Finds the question in the path of a request.
fn from_path(path: &str) -> Option<Vec<u8>> {
    let text = path
        .strip_prefix("/dns-query?dns=")?
        .replace('-', "+")
        .replace('_', "/");
    Some(super::bytes(&text))
}

async fn serve_http2(notes: Notes, stream: impl AsyncRead + AsyncWrite + Unpin) -> Option<()> {
    let mut connection = h2::server::handshake(stream).await.ok()?;
    while let Some(Ok((request, mut respond))) = connection.accept().await {
        let path = request.uri().path_and_query()?.as_str().to_owned();
        let accept = request.headers().get("accept")?.to_str().ok()?;
        let answer = |status: u16| http::Response::builder().status(status).body(()).ok();
        let Some(asked) = from_path(&path) else {
            respond.send_response(answer(404)?, true).ok()?;
            continue;
        };
        let from = format!(
            "https/2 {} {accept} id={}",
            request.method(),
            u16_at(&asked, 0)
        );
        if let Some(message) = look(&notes, &asked, &from, 4) {
            let mut body = respond.send_response(answer(200)?, false).ok()?;
            body.send_data(message.into(), true).ok()?;
        }
    }
    Some(())
}

async fn serve_http1(notes: Notes, stream: impl AsyncRead + AsyncWrite + Unpin) -> Option<()> {
    let mut stream = BufReader::new(stream);
    loop {
        let (mut line, mut accept) = (String::new(), String::new());
        stream
            .read_line(&mut line)
            .await
            .ok()
            .filter(|count| *count > 0)?;
        loop {
            let mut field = String::new();
            stream
                .read_line(&mut field)
                .await
                .ok()
                .filter(|count| *count > 0)?;
            if field.trim().is_empty() {
                break;
            }
            if let Some(value) = field.strip_prefix("Accept: ") {
                value.trim().clone_into(&mut accept);
            }
        }
        let mut words = line.split(' ');
        let (method, asked) = (words.next()?, from_path(words.next()?)?);
        let from = format!("plain/1 {method} {accept} id={}", u16_at(&asked, 0));
        let message = look(&notes, &asked, &from, 5)?;
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            message.len()
        );
        stream.write_all(head.as_bytes()).await.ok()?;
        stream.write_all(&message).await.ok()?;
        stream.flush().await.ok()?;
    }
}

/// Opens one port for packets and streams.
pub async fn both() -> io::Result<(UdpSocket, TcpListener)> {
    loop {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        // Someone else may have the other one.
        if let Ok(packets) = UdpSocket::bind(listener.local_addr()?).await {
            return Ok((packets, listener));
        }
    }
}

/// Starts the servers, and one of VLESS beside them, which notes what it is asked for as they do. Gives their names and ports.
pub async fn serve(notes: &Notes) -> io::Result<Vec<(&'static str, u16)>> {
    let mut ports = vec![("vless", super::vless::serve(notes).await?)];
    for (name, number) in [("names", 1), ("others", 2)] {
        let (packets, listener) = both().await?;
        ports.push((name, listener.local_addr()?.port()));
        let own = Arc::clone(notes);
        tokio::spawn(async move {
            let mut buffer = vec![0; 65535];
            while let Ok((count, from)) = packets.recv_from(&mut buffer).await {
                if let Some(mut answer) =
                    look(&own, &buffer[..count], &format!("{name}/udp"), number)
                {
                    if answer.len() > 512 {
                        // Nothing but the question, and that there is more.
                        answer = [
                            &buffer[..2],
                            &[0x82 | buffer[2] & 1, 0x80, 0, 1, 0, 0, 0, 0, 0, 0],
                            &buffer[12..count],
                        ]
                        .concat();
                    }
                    let _ = packets.send_to(&answer, from).await;
                }
            }
        });
        let own = Arc::clone(notes);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve_stream(
                    Arc::clone(&own),
                    stream,
                    format!("{name}/tcp"),
                    number,
                ));
            }
        });
    }

    let made = &*MADE;
    let key = PrivateKeyDer::Pkcs8(made.signing_key.serialize_der().into());
    #[allow(deprecated, reason = "the core uses it as well")]
    let mut setup = ServerConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(io::Error::other)?
    .with_no_client_auth()
    .with_single_cert(vec![made.cert.der().clone()], key)
    .map_err(io::Error::other)?;
    let over_tls = TlsAcceptor::from(Arc::new(setup.clone()));
    setup.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let over_https = TlsAcceptor::from(Arc::new(setup));
    for (name, greeter) in [
        ("tls", Some(over_tls)),
        ("https", Some(over_https)),
        ("plain", None),
    ] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        ports.push((name, listener.local_addr()?.port()));
        let own = Arc::clone(notes);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (greeter, own) = (greeter.clone(), Arc::clone(&own));
                tokio::spawn(async move {
                    let Some(greeter) = greeter else {
                        return serve_http1(own, stream).await;
                    };
                    let stream = greeter.accept(stream).await.ok()?;
                    if name == "tls" {
                        serve_stream(own, stream, "tls".to_owned(), 3).await.ok()
                    } else {
                        serve_http2(own, stream).await
                    }
                });
            }
        });
    }
    Ok(ports)
}
