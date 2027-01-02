use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufWriter, DuplexStream, ReadBuf, duplex,
};
use tokio::time::timeout;

use super::{Request, Socket, frame, open};
use crate::config::proxy_options::Ws;
use crate::stream::BoxStream;

/// What mihomo v1.19.36 takes for a yes.
const YES: &[u8] =
    b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n";

fn at(path: &str) -> Ws {
    Ws {
        path: path.to_owned(),
        ..Ws::default()
    }
}

fn with(mut options: Ws, headers: &[(&str, &str)]) -> Ws {
    for (name, value) in headers {
        (options.headers).insert(name, (*value).to_owned());
    }
    options
}

fn early(path: &str, most: isize, name: &str) -> Ws {
    Ws {
        max_early_data: most,
        early_data_header_name: name.to_owned(),
        ..at(path)
    }
}

fn upgrade(path: &str, fast: bool) -> Ws {
    Ws {
        v2ray_http_upgrade: true,
        v2ray_http_upgrade_fast_open: fast,
        ..at(path)
    }
}

/// Reads a request up to its end.
async fn heard(server: &mut DuplexStream) -> String {
    let mut text = Vec::new();
    while !text.ends_with(b"\r\n\r\n") {
        text.push(server.read_u8().await.unwrap());
    }
    String::from_utf8(text).unwrap()
}

/// Reads a frame of a client: its first byte, and what it holds.
async fn framed(server: &mut DuplexStream) -> (u8, Vec<u8>) {
    let first = server.read_u8().await.unwrap();
    let length = server.read_u8().await.unwrap();
    assert!(length >= 0x80, "a client has to mask");
    let length = match length & 0x7f {
        126 => usize::from(server.read_u16().await.unwrap()),
        127 => usize::try_from(server.read_u64().await.unwrap()).unwrap(),
        length => usize::from(length),
    };
    let mut mask = [0; 4];
    server.read_exact(&mut mask).await.unwrap();
    let mut held = vec![0; length];
    server.read_exact(&mut held).await.unwrap();
    for (byte, mask) in held.iter_mut().zip(mask.iter().cycle()) {
        *byte ^= mask;
    }
    (first, held)
}

/// Opens one to a server that says yes.
async fn opened(options: &Ws) -> (BoxStream, DuplexStream) {
    let (client, mut server) = duplex(1 << 20);
    let (opened, _) = tokio::join!(open(Box::new(client), "a.test", options), async {
        let request = heard(&mut server).await;
        server.write_all(YES).await.unwrap();
        request
    });
    (opened.unwrap(), server)
}

/// What a server is asked, with the key left out. `first` is written once it is open.
async fn asked(host: &str, options: &Ws, first: &[u8]) -> String {
    let (client, mut server) = duplex(1 << 16);
    let (_, request) = tokio::join!(
        async {
            let mut stream = open(Box::new(client), host, options).await.unwrap();
            stream.write_all(first).await.unwrap();
            stream.flush().await.unwrap();
        },
        async {
            let request = heard(&mut server).await;
            // With everything said, it may be gone already.
            let _ = server.write_all(YES).await;
            request
        }
    );
    let Some((before, after)) = request.split_once("Sec-Websocket-Key: ") else {
        return request;
    };
    let (key, after) = after.split_once("\r\n").unwrap();
    let shown = if key.len() == 24 && key.ends_with("==") {
        "KEY"
    } else {
        key
    };
    format!("{before}Sec-Websocket-Key: {shown}\r\n{after}")
}

/// Why a server is refused that answers with this and goes.
async fn refused(answer: &[u8]) -> String {
    let (client, mut server) = duplex(1 << 16);
    let options = at("/");
    let (opened, ()) = tokio::join!(open(Box::new(client), "a.test", &options), async move {
        heard(&mut server).await;
        let _ = server.write_all(answer).await;
    });
    opened.err().expect("an error").to_string()
}

/// Runs a test that would wait for good if something broke.
async fn soon(test: impl Future<Output = ()>) {
    let done = timeout(Duration::from_secs(20), test).await;
    done.expect("nobody waits for good");
}

/// Requests of the reference for the same options.
#[tokio::test]
async fn requests_are_those_of_mihomo() {
    soon(async {
    const AGENT: &str = "User-Agent: Go-http-client/1.1\r\n";
    const REST: &str = "Sec-Websocket-Version: 13\r\nUpgrade: websocket\r\n";
    let plain = |path: &str| {
        format!(
            "GET {path} HTTP/1.1\r\nHost: a.test\r\n{AGENT}Connection: Upgrade\r\nSec-Websocket-Key: KEY\r\n{REST}\r\n"
        )
    };
    for (path, wanted) in [
        ("", "/"),
        ("/", "/"),
        ("chat", "/chat"),
        ("/a b?x=1 2", "/a%20b?x=1 2"),
        ("/a%2Fb/é?q=é", "/a/b/%C3%A9?q=é"),
        ("/p?z=1&ed=0&a=b%20c", "/p?a=b+c&z=1"),
        ("/p?ed=x", "/p?ed=x"),
        ("/p?ed=-1", "/p"),
        ("/p?ed=99999999999999999999", "/p?ed=99999999999999999999"),
        ("/p?ed=+7", "/p?ed=+7"),
        ("/p?ed=1_0", "/p?ed=1_0"),
        ("/p#f", "/p"),
        ("/p?", "/p"),
        ("/p??x", "/p??x"),
        ("http://h.test/x?y", "/x?y"),
        ("//h/x", "/x"),
        ("//a//b", "//b"),
        ("a:b", "/"),
        ("/p;a=(1)!'[]", "/p;a=%281%29%21%27%5B%5D"),
        ("*", "/%2A"),
        ("?a=b", "/?a=b"),
        // Bytes that are no text stay what they are.
        ("/%D6%D0", "/%D6%D0"),
        ("/a b/%d6é?%D6#%D6", "/a%20b/%D6%C3%A9?%D6"),
        ("http://h.test/%ff", "/%FF"),
        ("//h.test/%ff", "/%FF"),
        ("///%ff", "///%FF"),
        ("//h.test?/%ff", "/?/%ff"),
        ("%ff", "/%FF"),
        // That it is escaped does not matter for where it starts.
        ("%2Fchat", "/chat"),
        ("%2fchat?ed=x", "/chat?ed=x"),
        ("/p?x=%ff&ed=0", "/p?x=%FF"),
        ("/p?%d6=a+b%2B&ed=0&b=1&B&&a=%zz&b=0&c;d&=", "/p?=&B=&b=1&b=0&%D6=a+b%2B"),
    ] {
        assert_eq!(
            asked("a.test", &at(path), b"hello").await,
            plain(wanted),
            "{path}"
        );
    }

    let headers = [
        ("user-agent", " me\r\nX: y "),
        ("host", "b.test"),
        ("x-lower", " v\n"),
        ("Connection", "close"),
        ("upgrade", "h2c"),
        ("sec-websocket-key", "mine"),
        ("bad name", "x"),
        ("Content-Length", "5"),
        ("Transfer-Encoding", "chunked"),
        ("Trailer", "x"),
        ("é", "x"),
        ("Empty", ""),
        ("sec-websocket-protocol", "chat"),
        ("ABC-def", "1"),
        ("", "n"),
    ];
    assert_eq!(
        asked("a.test", &with(at("/p"), &headers), b"").await,
        "GET /p HTTP/1.1\r\nHost: b.test\r\nUser-Agent: me  X: y\r\nAbc-Def: 1\r\nConnection: Upgrade\r\nEmpty: \r\nSec-Websocket-Key: KEY\r\nSec-Websocket-Protocol: chat\r\nSec-Websocket-Version: 13\r\nUpgrade: websocket\r\nX-Lower: v\r\n\r\n"
    );
    let silent = with(at("/p"), &[("User-Agent", "")]);
    assert_eq!(
        asked("a.test", &silent, b"").await,
        plain("/p").replace(AGENT, "")
    );
    })
    .await;
}

#[tokio::test]
async fn hosts_are_those_of_mihomo() {
    soon(async {
        let wanted = |host: &str| {
            format!("GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Go-http-client/1.1\r\n")
        };
        for (said, shown) in [
            ("", "a.test"),
            (" ", ""),
            ("B.test:80", "B.test:80"),
            ("a/b", ""),
            ("a b", ""),
            ("[fe80::1%25eth0]:80", "[fe80::1]:80"),
            ("x\r\ny", ""),
            ("192.0.2.1", "192.0.2.1"),
            ("a_b.test", "a_b.test"),
            ("x!$%&'()*+,-.:;=[]_~", "x!$%&'()*+,-.:;=[]_~"),
            ("x\"", ""),
            ("x@y", ""),
        ] {
            let request = asked("a.test", &with(at(""), &[("Host", said)]), b"").await;
            assert!(request.starts_with(&wanted(shown)), "{said}: {request}");
        }
        for host in ["2001:db8::1", "fe80::1%eth0", "A.test"] {
            let request = asked(host, &at(""), b"").await;
            assert!(request.starts_with(&wanted(host)), "{host}: {request}");
        }
    })
    .await;
}

#[tokio::test]
async fn the_first_bytes_go_with_the_request() {
    soon(async {
        let first = b"\xfb\xff\xfehello";
        let has = |request: &str, path: &str, line: &str| {
            assert!(
                request.starts_with(&format!("GET {path} HTTP/1.1\r\n")) && request.contains(line),
                "{request}"
            );
        };
        let own = with(early("/p?q", 4, "x-early"), &[("X-Early", "mine")]);
        let request = asked("a.test", &own, first).await;
        has(&request, "/p?q", "\r\nX-Early: -__-aA\r\n");
        assert!(!request.contains("mine"));
        for (path, wanted) in [
            ("/p/?q", "/p/-__-aA?q"),
            ("/a%2Fb/", "/a/b/-__-aA"),
            ("", "/-__-aA"),
        ] {
            has(
                &asked("a.test", &early(path, 4, ""), first).await,
                wanted,
                "",
            );
        }
        let agent = early("", 4, "user-agent");
        let request = asked("a.test", &agent, b"hello").await;
        has(&request, "/", "\r\nUser-Agent: aGVsbA\r\n");

        // The path has a say of its own, which goes before the options.
        let protocol = |held: &str| format!("\r\nSec-Websocket-Protocol: {held}\r\n");
        for (path, wanted) in [
            ("/p?ed=2048", "/p"),
            ("/p?ed=5#f", "/p"),
            ("/p?ed=%2B7", "/p"),
            ("/p?x;y&ed=5", "/p"),
        ] {
            let request = asked("a.test", &at(path), b"hello").await;
            has(&request, wanted, &protocol("aGVsbG8"));
        }
        let both = early("/p?ed=3", 9, "x-early");
        let both = with(both, &[("Sec-WebSocket-Protocol", "chat")]);
        let request = asked("a.test", &both, b"hello").await;
        has(&request, "/p", &protocol("aGVs"));
        assert!(!request.contains("X-Early") && !request.contains("chat"));
    })
    .await;
}

#[tokio::test]
async fn what_is_left_of_the_first_bytes_waits_for_the_answer() {
    soon(async {
        let (client, mut server) = duplex(1 << 16);
        let options = early("/", 3, "x-early");
        // Nothing is asked before there is something to say.
        let stream = open(Box::new(client), "a.test", &options).await.unwrap();
        let (mut reader, mut writer) = tokio::io::split(stream);
        let reading = tokio::spawn(async move {
            let mut room = [0; 4];
            reader.read_exact(&mut room).await.map(|_| room)
        });
        tokio::task::yield_now().await;
        assert!(
            timeout(Duration::from_millis(20), server.read_u8())
                .await
                .is_err()
        );
        let writing = tokio::spawn(async move {
            writer.write_all(b"hello").await.unwrap();
            writer.flush().await.unwrap();
            writer
        });
        assert!(heard(&mut server).await.contains("\r\nX-Early: aGVs\r\n"));
        assert!(
            timeout(Duration::from_millis(20), server.read_u8())
                .await
                .is_err()
        );
        server.write_all(YES).await.unwrap();
        server.write_all(b"\x82\x04back").await.unwrap();
        let limit = Duration::from_secs(5);
        let _writer = timeout(limit, writing).await.unwrap().unwrap();
        assert_eq!(framed(&mut server).await, (0x82, b"lo".to_vec()));
        let read = timeout(limit, reading).await.unwrap().unwrap();
        assert_eq!(&read.unwrap(), b"back");
    })
    .await;
}

#[tokio::test]
async fn who_waits_for_the_first_bytes_learns_that_there_are_none() {
    soon(async {
        let (client, mut server) = duplex(64);
        let options = early("/", 3, "x-early");
        let stream = open(Box::new(client), "a.test", &options).await.unwrap();
        let (mut reader, mut writer) = tokio::io::split(stream);
        let reading = tokio::spawn(async move { reader.read(&mut [0; 4]).await });
        tokio::task::yield_now().await;
        writer.shutdown().await.unwrap();
        assert_eq!(server.read(&mut [0; 4]).await.unwrap(), 0);
        drop(server);
        let read = timeout(Duration::from_secs(5), reading).await.unwrap();
        assert_eq!(read.unwrap().unwrap(), 0);
        assert!(writer.write(b"x").await.is_err());

        // Nothing was agreed on, so that what a server says means nothing.
        for is_upgrade in [false, true] {
            let (client, mut server) = duplex(64);
            let options = Ws {
                v2ray_http_upgrade: is_upgrade,
                ..early("/", 3, "x-early")
            };
            let mut stream = open(Box::new(client), "a.test", &options).await.unwrap();
            server
                .write_all(b"HTTP/1.1 408 Late\r\n\r\n")
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
            assert_eq!(stream.read(&mut [0; 4]).await.unwrap(), 0);
            stream.flush().await.unwrap();
            stream.shutdown().await.unwrap();
        }
    })
    .await;
}

#[tokio::test]
async fn an_upgrade_has_no_frames() {
    soon(async {
    const ASKED: &str = "GET /p HTTP/1.1\r\nHost: a.test\r\nUser-Agent: Go-http-client/1.1\r\nConnection: Upgrade\r\n";
    let own = with(upgrade("/p", false), &[("Sec-WebSocket-Key", "mine")]);
    assert_eq!(
        asked("a.test", &own, b"").await,
        format!("{ASKED}Sec-Websocket-Key: mine\r\nUpgrade: websocket\r\n\r\n")
    );
    assert_eq!(
        asked("a.test", &upgrade("/p?ed=3", false), b"hello").await,
        format!("{ASKED}Sec-Websocket-Protocol: aGVs\r\nUpgrade: websocket\r\n\r\n")
    );

    let (mut stream, mut server) = opened(&upgrade("/", false)).await;
    stream.write_all(b"\x89\x00up").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut said = Vec::new();
    server.read_to_end(&mut said).await.unwrap();
    assert_eq!(said, b"\x89\x00up");
    server.write_all(b"\x88\x00down").await.unwrap();
    drop(server);
    let mut read = Vec::new();
    stream.read_to_end(&mut read).await.unwrap();
    assert_eq!(read, b"\x88\x00down");
    })
    .await;
}

#[tokio::test]
async fn a_fast_upgrade_does_not_wait() {
    soon(async {
        for options in [upgrade("/", true), upgrade("/?ed=2", true)] {
            let (client, mut server) = duplex(1 << 16);
            let mut stream = open(Box::new(client), "a.test", &options).await.unwrap();
            stream.write_all(b"hello").await.unwrap();
            stream.flush().await.unwrap();
            let is_early = heard(&mut server).await.contains("Protocol: aGU\r\n");
            let mut said = vec![0; if is_early { 3 } else { 5 }];
            server.read_exact(&mut said).await.unwrap();
            assert_eq!(said, if is_early { &b"llo"[..] } else { b"hello" });
            server.write_all(YES).await.unwrap();
            server.write_all(b"back").await.unwrap();
            let mut read = [0; 4];
            stream.read_exact(&mut read).await.unwrap();
            assert_eq!(&read, b"back");
        }

        let (client, mut server) = duplex(1 << 16);
        let options = upgrade("/", true);
        let mut stream = open(Box::new(client), "a.test", &options).await.unwrap();
        heard(&mut server).await;
        server
            .write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            .await
            .unwrap();
        for _ in 0..2 {
            let why = stream.read(&mut [0; 4]).await.unwrap_err().to_string();
            assert_eq!(why, "Clash Core: unexpected status: 403 Forbidden");
        }
    })
    .await;
}

#[tokio::test]
async fn answers_are_taken_as_in_mihomo() {
    soon(async {
        const UP: &str = "Connection: upgrade\r\nUpgrade: websocket\r\n\r\n";
        for head in [
            "HTTP/1.1 101\r\n",
            "HTTP/1.1  101 x\r\n",
            "HTTP/1.0 101 x\r\n",
            "HTTP/1.1 101 x\nconnection:UPGRADE\nUPGRADE:  WebSocket \n\n",
            "HTTP/1.1 101 x\r\nX-Info: one\r\n two\r\n\t: three\r\na b: ÿ\t\r\n",
            "HTTP/1.1 101 x\nConnection:\n upgrade\nUpgrade:\n\twebsocket\n\n",
            "HTTP/1.1 101 x\r\nX: close\r\n",
            "HTTP/1.0 101 x\nConnection: upgrade\nConnection: close\nUpgrade: websocket\n\n",
        ] {
            let (client, mut server) = duplex(1 << 16);
            let answer = if head.ends_with("\n\n") {
                head.to_owned()
            } else {
                format!("{head}{UP}")
            };
            let options = at("/");
            let (opened, ()) =
                tokio::join!(open(Box::new(client), "a.test", &options), async {
                    heard(&mut server).await;
                    // One by one, with the first frame right behind.
                    for byte in answer.as_bytes().iter().chain(b"\x82\x02hi") {
                        server.write_u8(*byte).await.unwrap();
                        tokio::task::yield_now().await;
                    }
                });
            let mut read = [0; 2];
            opened.unwrap().read_exact(&mut read).await.unwrap();
            assert_eq!(&read, b"hi");
        }
        for (answer, why) in [
        (
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".to_owned(),
            "unexpected status: 403 Forbidden",
        ),
        (
            format!("HTTP/1.1 200 OK\r\n{UP}"),
            "unexpected status: 200 OK",
        ),
        (
            "HTTP/1.1 101 x\r\n\r\n".to_owned(),
            "unexpected status: 101 x",
        ),
        (
            "HTTP/1.1 101 x\r\nConnection: upgrade\r\n\r\n".to_owned(),
            "unexpected status: 101 x",
        ),
        (
            "HTTP/1.1 101 x\r\nConnection: upgrade\r\nUpgrade: h2c\r\n\r\n".to_owned(),
            "unexpected status: 101 x",
        ),
        (
            "HTTP/1.1 101 x\r\nConnection: upgrade\r\nUpgrade: websocket\r\n \r\n\r\n".to_owned(),
            "unexpected status: 101 x",
        ),
        (
            format!("HTTP/1.1 101 x\r\nConnection: close\r\n{UP}"),
            "unexpected status: 101 x",
        ),
        (
            "HTTP/1.1 101 x\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\n"
                .to_owned(),
            "unexpected status: 101 x",
        ),
        (
            "hello\r\n\r\n".to_owned(),
            "malformed HTTP response \"hello\"",
        ),
        (
            format!("HTTP/1.1 1o1 x\r\n{UP}"),
            "malformed HTTP status code \"1o1\"",
        ),
        (
            format!("HTTP/9 101 x\r\n{UP}"),
            "malformed HTTP version \"HTTP/9\"",
        ),
        (
            format!("HTTP/1.1 101 x\r\nbad line\r\n{UP}"),
            "malformed MIME header: missing colon: \"bad line\"",
        ),
        (
            "HTTP/1.1 101 x\r\nConnection: upgrade\r\nUpgrade: websocket\r\nConnection: a, Close\r\n\r\n"
                .to_owned(),
            "unexpected status: 101 x",
        ),
        (
            format!("HTTP/1.1 403 No\r\nX: a\r\n b\r\n{UP}"),
            "unexpected status: 403 No",
        ),
        (
            format!("HTTP/1.1 101 x\r\n X: a\r\n{UP}"),
            "malformed MIME header initial line: \" X: a\"",
        ),
        (
            format!("HTTP/1.1 101 x\r\nX(: 1\r\n{UP}"),
            "malformed MIME header line: \"X(: 1\"",
        ),
        (
            format!("HTTP/1.1 101 x\r\n: x\r\n{UP}"),
            "malformed MIME header line: \": x\"",
        ),
        (
            format!("HTTP/1.1 101 x\r\nX: a\u{1}\r\n b\r\n{UP}"),
            "malformed MIME header line: \"X: a\\x01 b\"",
        ),
        ("HTTP/1.1 101 x\r\nConn".to_owned(), "unexpected EOF"),
        (String::new(), "unexpected EOF"),
    ] {
        assert_eq!(
            refused(answer.as_bytes()).await,
            format!("Clash Core: {why}"),
            "{answer}"
        );
    }
        // Nobody waits for the rest of something else.
        let (client, mut server) = duplex(1 << 16);
        let options = at("/");
        server.write_all(b"220 hello\r\n").await.unwrap();
        let opened = open(Box::new(client), "a.test", &options);
        let opened = timeout(Duration::from_secs(5), opened).await;
        let why = opened.expect("soon").err().expect("an error").to_string();
        assert_eq!(why, "Clash Core: malformed HTTP status code \"hello\"");

        // As much as there is room for, and no more.
        for (length, is_taken) in [(16 << 10, true), ((16 << 10) + 1, false)] {
            let start = "HTTP/1.1 101 x\r\nA: ";
            let rest = length - start.len() - 2 - UP.len();
            let answer = format!("{start}{}\r\n{UP}", "a".repeat(rest));
            let (client, mut server) = duplex(1 << 16);
            server.write_all(answer.as_bytes()).await.unwrap();
            let opened = open(Box::new(client), "a.test", &at("/")).await;
            assert_eq!(opened.is_ok(), is_taken, "{length}");
        }
        let endless = refused(&b"HTTP/1.1 101 x\r\nA: ".repeat(1 << 12)).await;
        assert_eq!(
            endless,
            "Clash Core: the server answers with too long a header"
        );
    })
    .await;
}

#[tokio::test]
async fn what_cannot_be_asked_is_refused() {
    soon(async {
        let why = async |host: &str, options: &Ws| {
            let (client, mut server) = duplex(64);
            let why = open(Box::new(client), host, options).await.err();
            assert_eq!(server.read(&mut [0; 1]).await.unwrap(), 0);
            why.expect("an error").to_string()
        };
        assert_eq!(
            why("a.test", &at("/%zz")).await,
            "Clash Core: parse url /%zz error: parse \"/%zz\": invalid URL escape \"%zz\""
        );
        let wide = with(at("/"), &[("Host", "b\u{fc}cher.test")]);
        assert!(why("a.test", &wide).await.contains("not supported yet"));
        assert!(
            why("b\u{fc}cher.test", &at("/"))
                .await
                .contains("not supported yet")
        );
        // The reference leaves these out, and the first bytes with them.
        for name in ["a b", "host", "Content-Length"] {
            let why = why("a.test", &early("/", 4, name)).await;
            assert!(why.contains("early-data-header-name"), "{why}");
        }
    })
    .await;
}

/// Frames that the reference writes.
#[test]
fn frames_are_those_of_mihomo() {
    let mask = [1, 2, 3, 250];
    for (length, wanted) in [
        (0, &b"\x82\x80\x01\x02\x03\xfa"[..]),
        (5, b"\x82\x85\x01\x02\x03\xfa\x06\x05\x04\xfd\x06"),
        (125, b"\x82\xfd\x01\x02\x03\xfa\x06\x05\x04\xfd\x06\x05"),
        (126, b"\x82\xfe\x00\x7e\x01\x02\x03\xfa\x06\x05\x04\xfd"),
        (65535, b"\x82\xfe\xff\xff\x01\x02\x03\xfa\x06\x05\x04\xfd"),
        (
            65536,
            b"\x82\xff\0\0\0\0\0\x01\0\0\x01\x02\x03\xfa\x06\x05\x04\xfd",
        ),
    ] {
        let mut out = Vec::new();
        frame(&mut out, 2, &vec![7; length], mask);
        assert!(out.starts_with(wanted), "{length}");
        let head = match length {
            0..=125 => 6,
            126..=65535 => 8,
            _ => 14,
        };
        assert_eq!(out.len(), head + length);
    }
    let mut out = Vec::new();
    frame(&mut out, 10, b"here?", mask);
    frame(&mut out, 8, &1000_u16.to_be_bytes(), mask);
    frame(&mut out, 8, b"", mask);
    assert_eq!(
        out,
        b"\x8a\x85\x01\x02\x03\xfa\x69\x67\x71\x9f\x3e\x88\x82\x01\x02\x03\xfa\x02\xea\x88\x80\x01\x02\x03\xfa"
    );
}

/// What the reference writes as a server: pieces, a ping between them, a text, and a frame that is masked though it
/// should not be.
const SAID: &[u8] = b"\x02\x04one \x89\x05here?\x00\x00\x80\x04two \x8a\x00\x81\x06three \x82\x84\x01\x02\x03\xfa\x67\x6d\x76\x88\x88\x05\x03\xe8bye";

#[tokio::test]
async fn frames_come_in_pieces() {
    soon(async {
        for step in [1, 2, 3, 7, SAID.len()] {
            let (mut stream, mut server) = opened(&at("/")).await;
            let said = async {
                for part in SAID.chunks(step) {
                    server.write_all(part).await.unwrap();
                    tokio::task::yield_now().await;
                }
            };
            let mut read = Vec::new();
            let (end, ()) = tokio::join!(stream.read_to_end(&mut read), said);
            end.unwrap();
            assert_eq!(read, b"one two three four", "{step}");
            assert_eq!(framed(&mut server).await, (0x8a, b"here?".to_vec()));
            assert_eq!(framed(&mut server).await, (0x88, vec![0x03, 0xe8]));
            assert_eq!(stream.read(&mut [0; 4]).await.unwrap(), 0);
            let why = stream.write(b"x").await.unwrap_err();
            assert_eq!(why.kind(), io::ErrorKind::BrokenPipe);
            // It was said already.
            stream.shutdown().await.unwrap();
            assert_eq!(server.read(&mut [0; 4]).await.unwrap(), 0);
        }
    })
    .await;
}

#[tokio::test]
async fn a_server_that_breaks_off_is_no_end() {
    soon(async {
        let end = async |said: &[u8]| {
            let (mut stream, mut server) = opened(&at("/")).await;
            server.write_all(said).await.unwrap();
            drop(server);
            let mut read = Vec::new();
            let end = stream.read_to_end(&mut read).await;
            (read, end.err().map(|why| why.to_string()))
        };
        let why = |why: &str| Some(format!("Clash Core: {why}"));
        assert_eq!(end(b"").await, (vec![], None));
        assert_eq!(end(b"\x82\x01a").await, (b"a".to_vec(), None));
        for good in [
            &b"\x88\x00"[..],
            b"\x88\x02\x03\xe8",
            b"\x88\x02\x03\xe9",
            b"\x88\x82\x01\x02\x03\xfa\x02\xea",
        ] {
            assert_eq!(end(good).await, (vec![], None), "{good:?}");
        }
        let cut = why("unexpected EOF");
        assert_eq!(end(b"\x82").await, (vec![], cut.clone()));
        assert_eq!(end(b"\x82\x7e\x00").await, (vec![], cut.clone()));
        assert_eq!(end(b"\x82\x02a").await, (b"a".to_vec(), cut.clone()));
        assert_eq!(end(b"\x02\x01a").await, (b"a".to_vec(), cut.clone()));
        assert_eq!(end(b"\x02\x01a\x88\x00").await, (b"a".to_vec(), cut));
        assert_eq!(
            end(b"\x88\x04\x03\xf0no").await,
            (vec![], why("ws closed: 1008 no"))
        );
        let long = why("websocket error: a control frame that is too long or in pieces");
        for said in [
            &b"\x08\x00"[..],
            b"\x09\x00",
            b"\x0a\x00",
            b"\x8a\x7e\x00\x7e",
        ] {
            assert_eq!(end(said).await, (vec![], long.clone()), "{said:?}");
        }
        // Nothing of these means anything, or it is longer than it can be.
        for said in [
            &b"\x83\x01a"[..],
            b"\xc2\x01a",
            b"\xa2\x01a",
            b"\x92\x01a",
            b"\x8b\x00",
            b"\x09\x00",
            b"\x89\x7e\x00\x7e",
            b"\x88\x01a",
            b"\x88\x02\x00\x01",
            // It goes on with nothing.
            b"\x80\x01a",
            b"\x00\x01a",
            b"\x82\x7f\x80\0\0\0\0\0\0\0",
        ] {
            let (read, why) = end(said).await;
            assert!(read.is_empty());
            assert!(why.is_some_and(|why| why.contains("websocket")), "{said:?}");
        }
    })
    .await;
}

#[tokio::test]
async fn a_close_is_answered_whatever_its_reason() {
    soon(async {
        for (said, answer) in [
            (&b"\x88\x04\x03\xf0no"[..], &[0x03, 0xf0][..]),
            (b"\x88\x00", &[]),
            (b"\x88\x01a", &[0x03, 0xea]),
            (b"\x88\x02\x03\xe7", &[0x03, 0xea]),
            (b"\x88\x02\x03\xeb", &[0x03, 0xeb]),
            (b"\x88\x02\x03\xec", &[0x03, 0xea]),
            (b"\x88\x02\x03\xed", &[0x03, 0xea]),
            (b"\x88\x02\x03\xee", &[0x03, 0xea]),
            (b"\x88\x02\x03\xef", &[0x03, 0xef]),
            (b"\x88\x02\x03\xf3", &[0x03, 0xf3]),
            (b"\x88\x02\x03\xf4", &[0x03, 0xea]),
            (b"\x88\x02\x03\xf7", &[0x03, 0xea]),
            (b"\x88\x02\x0b\xb7", &[0x03, 0xea]),
            (b"\x88\x02\x0b\xb8", &[0x0b, 0xb8]),
            (b"\x88\x02\x13\x87", &[0x13, 0x87]),
            (b"\x88\x02\x13\x88", &[0x13, 0x88]),
            (b"\x88\x02\xff\xff", &[0xff, 0xff]),
            // One that is masked though it should not be.
            (b"\x88\x82\x01\x02\x03\xfa\x02\xea", &[0x03, 0xe8]),
            (b"\x88\x03\x03\xe8\xff", &[0x03, 0xea]),
        ] {
            let (mut stream, mut server) = opened(&at("/")).await;
            server.write_all(said).await.unwrap();
            let _ = stream.read(&mut [0; 4]).await;
            let heard = timeout(Duration::from_secs(1), framed(&mut server)).await;
            assert_eq!(heard.expect("an answer"), (0x88, answer.to_vec()));
        }
    })
    .await;
}

/// Notes the most that anyone wanted to read at once, and how often it was told to send what it holds.
struct Greedy(DuplexStream, Arc<AtomicUsize>, Arc<AtomicUsize>);

impl AsyncRead for Greedy {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.1.fetch_max(room.remaining(), Relaxed);
        Pin::new(&mut self.0).poll_read(cx, room)
    }
}

impl AsyncWrite for Greedy {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.2.fetch_add(1, Relaxed);
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// Opens one that can be looked into.
async fn open_socket(client: BoxStream, server: &mut DuplexStream) -> Socket {
    let request = Request::new("a.test", &at("/")).unwrap();
    let mut socket = Socket::new(client, request);
    let (opened, ()) = tokio::join!(socket.ask(), async {
        heard(server).await;
        server.write_all(YES).await.unwrap();
    });
    opened.unwrap();
    socket
}

#[tokio::test]
async fn a_length_that_is_made_up_takes_no_memory() {
    soon(async {
        let (client, mut server) = duplex(1 << 16);
        let most = Arc::new(AtomicUsize::new(0));
        let client = Box::new(Greedy(client, Arc::clone(&most), Arc::default()));
        let mut socket = open_socket(client, &mut server).await;
        server
            .write_all(b"\x82\x7f\x7f\xff\xff\xff\xff\xff\xff\xffabc")
            .await
            .unwrap();
        let mut read = [0; 3];
        socket.read_exact(&mut read).await.unwrap();
        assert_eq!(&read, b"abc");
        assert!(most.load(Relaxed) <= 16 << 10);
        assert_eq!(socket.wire.out.capacity(), 0);
    })
    .await;
}

/// Who answered a ping once has nothing more to send because of it.
#[tokio::test]
async fn who_reads_does_not_send_for_nothing() {
    soon(async {
        let (client, mut server) = duplex(1 << 16);
        let flushes = Arc::new(AtomicUsize::new(0));
        let client = Box::new(Greedy(client, Arc::default(), Arc::clone(&flushes)));
        let mut socket = open_socket(client, &mut server).await;
        server.write_all(b"\x89\x01a\x82\x01b").await.unwrap();
        assert_eq!(socket.read_u8().await.unwrap(), b'b');
        assert_eq!(framed(&mut server).await, (0x8a, b"a".to_vec()));
        let before = flushes.load(Relaxed);
        for _ in 0..100 {
            server.write_all(b"\x82\x01c").await.unwrap();
            assert_eq!(socket.read_u8().await.unwrap(), b'c');
        }
        assert_eq!(flushes.load(Relaxed), before);
    })
    .await;
}

#[tokio::test]
async fn much_is_written_bit_by_bit() {
    soon(async {
        let (client, mut server) = duplex(1 << 16);
        let mut socket = open_socket(Box::new(client), &mut server).await;
        assert_eq!(socket.write(&[7; 100_000]).await.unwrap(), 16 << 10);
        assert_eq!(framed(&mut server).await, (0x82, vec![7; 16 << 10]));
        // No more than that is there at any time, though nothing goes.
        full_of(&mut socket, &[7; 100_000]).await;
        assert!(socket.wire.out.capacity() <= 14 + (16 << 10));
    })
    .await;
}

#[tokio::test]
async fn what_is_written_arrives_whole() {
    soon(async {
        let (client, mut server) = duplex(1000);
        let options = at("/");
        let (stream, _) = tokio::join!(open(Box::new(client), "a.test", &options), async {
            heard(&mut server).await;
            server.write_all(YES).await.unwrap();
        });
        let sent: Vec<u8> = (0..200_000_u32).map(|at| (at % 251) as u8).collect();
        let mut stream = stream.unwrap();
        let (_, ()) = tokio::join!(
            async {
                stream.write_all(&sent).await.unwrap();
                stream.shutdown().await.unwrap();
            },
            async {
                let mut whole = Vec::new();
                while whole.len() < sent.len() {
                    let (first, held) = framed(&mut server).await;
                    assert_eq!(first, 0x82);
                    whole.extend(held);
                }
                assert!(whole == sent);
                // That it was all is said by the end, and not by a frame.
                assert_eq!(server.read(&mut [0; 4]).await.unwrap(), 0);
            }
        );
        assert!(stream.write(b"x").await.is_err());
    })
    .await;
}

/// A server stops with what it says when it hears a `close`. Who sends no more waits for the rest all the same.
#[tokio::test]
async fn who_sends_no_more_hears_the_answer() {
    soon(async {
        let (mut stream, mut server) = opened(&at("/")).await;
        stream.write_all(b"ask").await.unwrap();
        server.write_all(b"\x89\x01a").await.unwrap();
        stream.shutdown().await.unwrap();
        assert!(stream.write(b"x").await.is_err());
        assert_eq!(framed(&mut server).await, (0x82, b"ask".to_vec()));
        assert_eq!(server.read(&mut [0; 4]).await.unwrap(), 0);
        // Nobody can be told any more that these came.
        server.write_all(b"\x89\x01b\x82\x06answer").await.unwrap();
        let mut read = [0; 6];
        stream.read_exact(&mut read).await.unwrap();
        assert_eq!(&read, b"answer");
        server.write_all(b"\x88\x02\x03\xe8").await.unwrap();
        assert_eq!(stream.read(&mut read).await.unwrap(), 0);
        stream.shutdown().await.unwrap();
    })
    .await;
}

/// Nothing may follow the last frame, and a ping that comes too late is no reason to.
#[tokio::test]
async fn no_ping_is_answered_after_the_end() {
    soon(async {
        let (client, mut server) = duplex(1000);
        let options = at("/");
        let (stream, _) = tokio::join!(open(Box::new(client), "a.test", &options), async {
            heard(&mut server).await;
            server.write_all(YES).await.unwrap();
        });
        let mut stream = stream.unwrap();
        full_of(&mut stream, &[7; 1000]).await;
        let (mut reader, mut writer) = tokio::io::split(stream);
        let ending = tokio::spawn(async move { writer.shutdown().await });
        tokio::task::yield_now().await;
        server.write_all(b"\x89\x01a\x82\x01b").await.unwrap();
        assert_eq!(reader.read_u8().await.unwrap(), b'b');
        let reading = tokio::spawn(async move { reader.read(&mut [0; 4]).await });
        let mut said = Vec::new();
        server.read_to_end(&mut said).await.unwrap();
        ending.await.unwrap().unwrap();
        reading.abort();
        let mut said = &said[..];
        while let [first, second, rest @ ..] = said {
            assert_eq!((*first, *second), (0x82, 0xfe), "1000 bytes");
            said = &rest[2 + 4 + 1000..];
        }
    })
    .await;
}

/// A server that says no reads no more, and one that says yes may speak before it reads.
#[tokio::test]
async fn an_answer_is_heard_though_nothing_can_be_sent() {
    soon(async {
        let first = [early("/", 2000, "x-early"), early("/", 2000, "")];
        let fast = [upgrade("/", true), upgrade("/?ed=2000", true)];
        for options in first.into_iter().chain(fast) {
            for is_wanted in [true, false] {
                let (client, mut server) = duplex(1000);
                let (stream, ()) =
                    tokio::join!(open(Box::new(client), "a.test", &options), async {
                        if options.max_early_data == 0 && !options.path.contains("ed=") {
                            heard(&mut server).await;
                        }
                    });
                let (mut reader, mut writer) = tokio::io::split(stream.unwrap());
                let writing = tokio::spawn(async move { writer.write_all(&[7; 9000]).await });
                tokio::task::yield_now().await;
                let back: &[u8] = if options.v2ray_http_upgrade {
                    b"back"
                } else {
                    b"\x82\x04back"
                };
                let answer = match is_wanted {
                    true => [YES, back].concat(),
                    false => b"HTTP/1.1 403 Forbidden\r\n\r\n".to_vec(),
                };
                server.write_all(&answer).await.unwrap();
                let mut read = [0; 4];
                let end = reader.read_exact(&mut read).await;
                match end {
                    Ok(_) => assert!(is_wanted && &read == b"back"),
                    Err(why) => {
                        let expected = "Clash Core: unexpected status: 403 Forbidden";
                        assert!(!is_wanted && why.to_string() == expected, "{why}");
                    }
                }
                writing.abort();
            }
        }
    })
    .await;
}

/// The one who waits for an answer hears that there was a question, and no more has to be said for that.
#[tokio::test]
async fn who_waits_hears_of_the_first_bytes() {
    soon(async {
        for options in [early("/", 9, "x-early"), upgrade("/?ed=9", true)] {
            let (client, mut server) = duplex(1 << 16);
            let stream = open(Box::new(client), "a.test", &options).await.unwrap();
            let (mut reader, mut writer) = tokio::io::split(stream);
            let reading = tokio::spawn(async move { reader.read_u8().await });
            tokio::task::yield_now().await;
            assert_eq!(writer.write(b"hello").await.unwrap(), 5);
            heard(&mut server).await;
            server.write_all(YES).await.unwrap();
            let back: &[u8] = if options.v2ray_http_upgrade {
                b"x"
            } else {
                b"\x82\x01x"
            };
            server.write_all(back).await.unwrap();
            assert_eq!(reading.await.unwrap().unwrap(), b'x');
        }
    })
    .await;
}

/// Whoever was asked may say yes before all of it came, and then nobody has to write anything for the rest to go.
#[tokio::test]
async fn who_reads_gets_the_rest_of_the_request_out() {
    soon(async {
        let mut fast = upgrade("/", true);
        fast.max_early_data = 2000;
        for options in [early("/", 2000, "x-early"), fast] {
            let (client, mut server) = duplex(1000);
            let mut stream = open(Box::new(client), "a.test", &options).await.unwrap();
            assert_eq!(stream.write(&[7; 2000]).await.unwrap(), 2000);
            server.write_all(YES).await.unwrap();
            let reading = tokio::spawn(async move { stream.read(&mut [0; 4]).await });
            assert!(heard(&mut server).await.len() > 2000);
            reading.abort();
        }
    })
    .await;
}

#[tokio::test]
async fn a_stream_that_holds_bytes_back_is_told_to_send_them() {
    soon(async {
        for options in [
            at("/"),
            early("/", 3, "x-early"),
            upgrade("/", false),
            upgrade("/", true),
            upgrade("/?ed=3", true),
        ] {
            let (client, mut server) = duplex(1 << 16);
            let client = Box::new(BufWriter::new(client));
            let serving = async {
                let request = heard(&mut server).await;
                server.write_all(YES).await.unwrap();
                // Nobody says more before this is here.
                let rest: &[u8] = if request.contains("aGVs\r\n") {
                    b"lo"
                } else {
                    b"hello"
                };
                if options.v2ray_http_upgrade {
                    let mut said = vec![0; rest.len()];
                    server.read_exact(&mut said).await.unwrap();
                    assert_eq!(said, rest);
                    return;
                }
                assert_eq!(framed(&mut server).await, (0x82, rest.to_vec()));
                server.write_all(b"\x89\x01a").await.unwrap();
                assert_eq!(framed(&mut server).await, (0x8a, b"a".to_vec()));
            };
            let asking = async {
                let mut stream = open(client, "a.test", &options).await.unwrap();
                stream.write_all(b"hello").await.unwrap();
                stream.flush().await.unwrap();
                let _ = stream.read(&mut [0; 4]).await;
                std::future::pending::<()>().await;
            };
            tokio::select! { () = serving => {} () = asking => {} }
        }
        // It may be that nobody writes anything.
        let (client, mut server) = duplex(1 << 16);
        let options = upgrade("/", true);
        let _stream = open(Box::new(BufWriter::new(client)), "a.test", &options).await;
        heard(&mut server).await;
    })
    .await;
}

#[tokio::test]
async fn nothing_overtakes_the_answer() {
    soon(async {
        // One of these says more than it can, and has to wait as if it did not.
        let quick = Ws {
            v2ray_http_upgrade_fast_open: true,
            ..early("/", 9, "x-early")
        };
        for options in [early("/", 9, "x-early"), quick] {
            let (client, mut server) = duplex(1 << 16);
            let mut stream = open(Box::new(client), "a.test", &options).await.unwrap();
            stream.write_all(b"hello").await.unwrap();
            let ending = tokio::spawn(async move { stream.shutdown().await.map(|()| stream) });
            heard(&mut server).await;
            let early = timeout(Duration::from_millis(20), server.read_u8()).await;
            assert!(early.is_err(), "{early:?}");
            server.write_all(YES).await.unwrap();
            let _stream = ending.await.unwrap().unwrap();
            assert_eq!(server.read(&mut [0; 4]).await.unwrap(), 0);
        }
        // So it is without early data.
        let (client, mut server) = duplex(1 << 16);
        let options = Ws {
            v2ray_http_upgrade_fast_open: true,
            ..at("/")
        };
        let opening = tokio::spawn(async move { open(Box::new(client), "a.test", &options).await });
        heard(&mut server).await;
        server.write_all(b"HTTP/1.1 403 No\r\n\r\n").await.unwrap();
        assert!(opening.await.unwrap().is_err());
    })
    .await;
}

#[tokio::test]
async fn nobody_knows_masks_and_keys_before() {
    soon(async {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..4 {
            let (client, mut server) = duplex(1 << 16);
            let options = at("/");
            let (stream, request) =
                tokio::join!(open(Box::new(client), "a.test", &options), async {
                    let request = heard(&mut server).await;
                    server.write_all(YES).await.unwrap();
                    request
                });
            let key = request.split_once("Sec-Websocket-Key: ").unwrap().1;
            assert!(seen.insert(key.as_bytes()[..24].to_vec()));
            let mut stream = stream.unwrap();
            for _ in 0..4 {
                stream.write_all(b"\0\0\0\0").await.unwrap();
                let mut said = [0; 10];
                server.read_exact(&mut said).await.unwrap();
                assert_eq!(said[2..6], said[6..]);
                assert!(seen.insert(said[2..6].to_vec()));
            }
        }
    })
    .await;
}

/// It is the one who writes that has to hear of it, and at once.
#[tokio::test]
async fn who_writes_hears_that_the_server_is_gone() {
    soon(async {
        for options in [at("/"), upgrade("/", false)] {
            let (mut stream, server) = opened(&options).await;
            drop(server);
            let why = stream.write(b"x").await.unwrap_err();
            assert_eq!(why.kind(), io::ErrorKind::BrokenPipe);
        }
        let (client, server) = duplex(1 << 16);
        let options = early("/", 3, "x-early");
        let mut stream = open(Box::new(client), "a.test", &options).await.unwrap();
        drop(server);
        let why = stream.write(b"x").await.unwrap_err();
        assert_eq!(why.kind(), io::ErrorKind::BrokenPipe);
    })
    .await;
}

/// Fills the way to the server, so that nothing more goes.
async fn full_of(stream: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) {
    poll_fn(|cx| {
        while Pin::new(&mut *stream).poll_write(cx, bytes).is_ready() {}
        Poll::Ready(())
    })
    .await;
}

#[tokio::test]
async fn a_writer_that_waits_is_not_forgotten_for_a_ping() {
    soon(async {
        let (client, mut server) = duplex(1000);
        let options = at("/");
        let (stream, _) = tokio::join!(open(Box::new(client), "a.test", &options), async {
            heard(&mut server).await;
            server.write_all(YES).await.unwrap();
        });
        let mut stream = stream.unwrap();
        full_of(&mut stream, &[7; 1000]).await;
        let (mut reader, mut writer) = tokio::io::split(stream);
        let writing = tokio::spawn(async move {
            writer.write_all(b"last").await.unwrap();
            writer.flush().await.unwrap();
            writer
        });
        tokio::task::yield_now().await;
        // Of many pings the last one counts.
        for at in 0..50 {
            server.write_all(&[0x89, 1, at]).await.unwrap();
        }
        let reading = tokio::spawn(async move { reader.read(&mut [0; 4]).await });
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        let (mut last, mut pongs) = (false, Vec::new());
        let all = async {
            while !last || pongs.is_empty() {
                match framed(&mut server).await {
                    (0x82, held) => last = held == b"last",
                    (0x8a, held) => pongs.push(held),
                    other => panic!("{other:?}"),
                }
            }
        };
        timeout(Duration::from_secs(5), all).await.unwrap();
        assert_eq!(pongs, [[49]]);
        timeout(Duration::from_secs(5), writing)
            .await
            .unwrap()
            .unwrap();
        reading.abort();
    })
    .await;
}

#[tokio::test]
async fn a_quiet_connection_holds_nothing() {
    soon(async {
        let (client, mut server) = duplex(1 << 16);
        let mut socket = open_socket(Box::new(client), &mut server).await;
        server.write_all(b"\x82\x02hi\x89\x01x").await.unwrap();
        socket.read_exact(&mut [0; 2]).await.unwrap();
        socket.write_all(&[7; 5000]).await.unwrap();
        socket.flush().await.unwrap();
        poll_fn(|cx| {
            let mut room = [0; 8];
            let mut room = tokio::io::ReadBuf::new(&mut room);
            let read = tokio::io::AsyncRead::poll_read(Pin::new(&mut socket), cx, &mut room);
            assert!(read.is_pending());
            Poll::Ready(())
        })
        .await;
        assert_eq!(socket.wire.out.capacity(), 0);
        assert!(socket.wire.held().is_empty());
        assert!(socket.pong.is_none() && socket.request.is_none());

        // So it is when the server is done and we are not.
        server.write_all(b"\x88\x02\x03\xe8").await.unwrap();
        assert_eq!(socket.read(&mut [0; 8]).await.unwrap(), 0);
        // Nothing is nowhere.
        assert!(socket.wire.held().as_ptr().addr() < 16);
    })
    .await;
}

#[tokio::test]
async fn frames_of_every_length_come_whole() {
    soon(async {
        let (client, mut server) = duplex(1 << 20);
        let mut socket = open_socket(Box::new(client), &mut server).await;
        for length in [125_usize, 126, 255, 256, 65_535, 65_536, 70_000] {
            let held: Vec<u8> = (0..length).map(|at| (at % 251) as u8).collect();
            let mut said = vec![0x82];
            match length {
                0..=125 => said.push(length as u8),
                126..=65_535 => {
                    said.push(126);
                    said.extend((length as u16).to_be_bytes());
                }
                _ => {
                    said.push(127);
                    said.extend((length as u64).to_be_bytes());
                }
            }
            said.extend(&held);
            // What is behind it shows that it ended where it should.
            said.extend(b"\x82\x03end");
            server.write_all(&said).await.unwrap();
            let mut read = vec![0; length + 3];
            socket.read_exact(&mut read).await.unwrap();
            assert!(read[..length] == held, "{length}");
            assert_eq!(read[length..], *b"end");
        }
    })
    .await;
}

#[tokio::test]
async fn a_ping_may_hold_something() {
    soon(async {
        let (mut stream, mut server) = opened(&at("/")).await;
        for length in [0, 1, 20, 21, 125] {
            let held = vec![7; length.into()];
            let ping = [&[0x89, length][..], &held, b"\x82\x01x"].concat();
            server.write_all(&ping).await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), b'x');
            assert_eq!(framed(&mut server).await, (0x8a, held));
        }
    })
    .await;
}

/// The stream below knows only the last one who waits. Here that is the writer, and the reader has a pong to send.
#[tokio::test]
async fn a_writer_is_not_forgotten_though_it_comes_last() {
    soon(async {
        let (client, mut server) = duplex(1000);
        let mut socket = open_socket(Box::new(client), &mut server).await;
        full_of(&mut socket, &[7; 1000]).await;
        server.write_all(b"\x89\x01a").await.unwrap();
        let (mut reader, mut writer) = tokio::io::split(socket);
        let reading = tokio::spawn(async move { reader.read(&mut [0; 4]).await });
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        let writing = tokio::spawn(async move { writer.write_all(b"last").await.map(|()| writer) });
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        while framed(&mut server).await != (0x82, b"last".to_vec()) {}
        writing.await.unwrap().unwrap();
        reading.abort();
    })
    .await;
}

/// A stream that breaks when it is told to, and says so only to who sends.
struct Refusing(DuplexStream, Arc<AtomicBool>);

impl Refusing {
    fn refuse(&self) -> io::Result<()> {
        if self.1.load(Relaxed) {
            return Err(io::ErrorKind::ConnectionReset.into());
        }
        Ok(())
    }
}

impl AsyncRead for Refusing {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, room)
    }
}

impl AsyncWrite for Refusing {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.refuse()?;
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.refuse()?;
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.refuse()?;
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn what_could_not_be_sent_is_told() {
    soon(async {
        // Nobody answers, so that nothing else ends this.
        let (near, _server) = duplex(1 << 16);
        let client = Box::new(Refusing(near, Arc::new(AtomicBool::new(true))));
        let why = open(client, "a.test", &at("/")).await.err();
        let why = why.expect("an error");
        assert_eq!(why.kind(), io::ErrorKind::ConnectionReset);

        for is_end in [false, true] {
            let (near, mut server) = duplex(1 << 16);
            let is_broken = Arc::new(AtomicBool::new(false));
            let client = Box::new(Refusing(near, Arc::clone(&is_broken)));
            let mut socket = open_socket(client, &mut server).await;
            socket.write_all(b"hello").await.unwrap();
            is_broken.store(true, Relaxed);
            let end = if is_end {
                socket.shutdown().await
            } else {
                socket.flush().await
            };
            assert_eq!(end.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
        }
    })
    .await;
}

#[tokio::test]
async fn who_writes_nothing_says_nothing() {
    soon(async {
        let (client, mut server) = duplex(1 << 16);
        let options = early("/", 9, "x-early");
        let mut stream = open(Box::new(client), "a.test", &options).await.unwrap();
        assert_eq!(stream.write(b"").await.unwrap(), 0);
        stream.write_all(b"hello").await.unwrap();
        let request = heard(&mut server).await;
        assert!(request.contains("X-Early: aGVsbG8\r\n"), "{request}");
        server.write_all(YES).await.unwrap();
        server.write_all(b"\x82\x01x").await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), b'x');
        assert_eq!(stream.write(b"").await.unwrap(), 0);
        stream.write_all(b"more").await.unwrap();
        assert_eq!(framed(&mut server).await, (0x82, b"more".to_vec()));
    })
    .await;
}
