use std::collections::BTreeSet;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter, duplex};
use tokio::time::timeout;

use super::open;
use crate::config::proxy_options::HttpTransport;

fn options(method: &str, paths: &[&str], headers: &[(&str, &[&str])]) -> HttpTransport {
    let all = |values: &[&str]| values.iter().map(|one| (*one).to_owned()).collect();
    let mut options = HttpTransport {
        method: method.to_owned(),
        path: all(paths),
        ..HttpTransport::default()
    };
    for (name, values) in headers {
        options.headers.insert(name, all(values));
    }
    options
}

/// What a server hears when `hello` and then ` more` is written.
async fn asked(host: &str, options: &HttpTransport) -> String {
    let (client, mut server) = duplex(1 << 16);
    let mut stream = open(Box::new(client), host, options).await.unwrap();
    stream.write_all(b"hello").await.unwrap();
    stream.write_all(b" more").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut heard = String::new();
    server.read_to_string(&mut heard).await.unwrap();
    heard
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
    let plain = |method: &str, path: &str, host: &str| {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Go-http-client/1.1\r\nContent-Length: 5\r\n\r\nhello more"
        )
    };
    let none = HttpTransport::default();
    assert_eq!(asked("a.test", &none).await, plain("GET", "/", "a.test"));
    for (path, wanted) in [
        ("", "/"),
        ("/", "/"),
        ("foo", "foo"),
        ("foo/", "foo/"),
        ("/a b?x=1", "/a%20b%3Fx=1"),
        ("/a%2Fb/é", "/a%252Fb/%C3%A9"),
        ("*", "*"),
        ("//x", "//x"),
        ("/#;!(", "/%23;%21%28"),
        ("a:b", "a:b"),
        ("/a\x01b\r\n", "/a%01b%0D%0A"),
    ] {
        let heard = asked("a.test", &options("", &[path], &[])).await;
        assert_eq!(heard, plain("GET", wanted, "a.test"), "{path}");
    }
    for method in ["POST", "get", "HEAD", "CONNECT", "PUT"] {
        let heard = asked("a.test", &options(method, &["/p"], &[])).await;
        assert_eq!(heard, plain(method, "/p", "a.test"));
    }
    // Go has the host where nothing is asked for.
    let heard = asked("a.test:1", &options("CONNECT", &[""], &[])).await;
    assert_eq!(heard, plain("CONNECT", "a.test:1", "a.test:1"));
    let heard = asked("a.test", &options("CONNECT", &[], &[])).await;
    assert_eq!(heard, plain("CONNECT", "/", "a.test"));
    for (name, said, wanted) in [
        ("host", "b.test", "a.test"),
        ("Host", "b.test", "b.test"),
        ("Host", "", ""),
        ("Host", "a/b", ""),
        ("Host", "[fe80::1%25eth0]:80", "[fe80::1]:80"),
    ] {
        let heard = asked("a.test", &options("", &[], &[(name, &[said])])).await;
        assert_eq!(heard, plain("GET", "/", wanted));
    }
    let heard = asked("2001:db8::1", &none).await;
    assert_eq!(heard, plain("GET", "/", "2001:db8::1"));
    let silent = options("", &[], &[("User-Agent", &[""])]);
    let wanted = plain("GET", "/", "a.test");
    let wanted = wanted.replace("User-Agent: Go-http-client/1.1\r\n", "");
    assert_eq!(asked("a.test", &silent).await, wanted);

    let headers: [(&str, &[&str]); 9] = [
        ("Host", &["b.test:1"]),
        ("user-agent", &["me"]),
        ("connection", &["close"]),
        ("Content-Length", &["99"]),
        ("content-type", &[" x\r\ny "]),
        ("Transfer-Encoding", &["chunked"]),
        ("Accept", &[]),
        ("bad name", &["x"]),
        ("Empty", &[""]),
    ];
    assert_eq!(
        asked("a.test", &options("", &[], &headers)).await,
        "GET / HTTP/1.1\r\nHost: b.test:1\r\nUser-Agent: me\r\nContent-Length: 5\r\nConnection: close\r\nContent-Type: x  y\r\nEmpty: \r\n\r\nhello more"
    );
    })
    .await;
}

#[tokio::test]
async fn each_of_several_comes_out() {
    soon(async {
        let several = options(
            "",
            &["/a", "/b", "/c"],
            &[("Host", &["x.test", "y.test"]), ("Accept", &["1", "2"])],
        );
        let mut seen = BTreeSet::new();
        // That one of twelve is missing after so many is less likely than a broken machine.
        for _ in 0..1000 {
            seen.insert(asked("a.test", &several).await);
        }
        assert_eq!(seen.len(), 12);
    })
    .await;
}

#[tokio::test]
async fn what_cannot_be_asked_is_refused() {
    soon(async {
        let refused = async |host: &str, options: &HttpTransport| {
            let (client, mut server) = duplex(64);
            let why = open(Box::new(client), host, options).await.err();
            assert_eq!(server.read(&mut [0; 1]).await.unwrap(), 0);
            why.expect("an error").to_string()
        };
        for method in ["a b", "x\r\n"] {
            let why = refused("a.test", &options(method, &[], &[])).await;
            assert!(why.starts_with("Clash Core: invalid method "), "{why}");
        }
        let wide = "b\u{fc}cher.test";
        for (host, options) in [
            (wide, HttpTransport::default()),
            ("a.test", options("", &[], &[("Host", &[wide])])),
        ] {
            let why = refused(host, &options).await;
            assert!(why.contains("not supported yet"), "{why}");
        }
    })
    .await;
}

/// What comes out of an answer, and why it ends.
async fn read(answer: &[u8], step: usize) -> (Vec<u8>, Option<String>) {
    let (client, mut server) = duplex(1 << 16);
    let options = HttpTransport::default();
    let mut stream = open(Box::new(client), "a.test", &options).await.unwrap();
    let mut read = Vec::new();
    let (end, ()) = tokio::join!(stream.read_to_end(&mut read), async move {
        for part in answer.chunks(step) {
            // It may be refused before its end.
            let _ = server.write_all(part).await;
            tokio::task::yield_now().await;
        }
    });
    (read, end.err().map(|why| why.to_string()))
}

#[tokio::test]
async fn the_answer_is_taken_off() {
    soon(async {
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n";
        let whole = [&head[..], b"back and more"].concat();
        for step in [1, 2, 7, whole.len()] {
            assert_eq!(read(&whole, step).await, (b"back and more".to_vec(), None));
        }
        // A header may go on in the next line, and have a space where none belongs.
        let long = b"HTTP/1.1 200 OK\r\nA: b\r\n c\r\n\t: d\r\nE f : \xff\t\r\n\r\nx";
        assert_eq!(read(long, 64).await, (b"x".to_vec(), None));
        for good in ["101 x", "204 x", "299 x"] {
            let good = format!("HTTP/1.1 {good}\r\n\r\nx");
            assert_eq!(read(good.as_bytes(), 64).await, (b"x".to_vec(), None));
        }
        let bare = read(b"HTTP/1.1 200\nA: b\n\nx", 64).await;
        assert_eq!(bare, (b"x".to_vec(), None));
        assert_eq!(read(head, 64).await, (vec![], None));
        for length in 0..head.len() {
            let why = Some("Clash Core: unexpected EOF".to_owned());
            assert_eq!(read(&head[..length], 64).await, (vec![], why), "{length}");
        }
    })
    .await;
}

#[tokio::test]
async fn a_server_that_says_no_is_heard() {
    soon(async {
        for (answer, why) in [
            (
                "HTTP/1.1 404 Not Found\r\n\r\nx",
                "unexpected status: 404 Not Found",
            ),
            ("HTTP/1.1 300 Many\r\n\r\n", "unexpected status: 300 Many"),
            (
                "HTTP/1.1 302 Found\r\nLocation: /\r\n\r\n",
                "unexpected status: 302 Found",
            ),
            ("hello\r\n\r\nx", "malformed HTTP response \"hello\""),
            (
                "SSH-2.0 200 x\r\n\r\n",
                "malformed HTTP version \"SSH-2.0\"",
            ),
            (
                "HTTP/1.1 2000 x\r\n\r\n",
                "malformed HTTP status code \"2000\"",
            ),
            (
                "HTTP/1.1 2x0 OK\r\n\r\n",
                "malformed HTTP status code \"2x0\"",
            ),
            (
                "HTTP/1.1 200 OK\r\nbad\r\n\r\nx",
                "malformed MIME header: missing colon: \"bad\"",
            ),
            (
                "HTTP/1.1 200 OK\r\n A: b\r\n\r\nx",
                "malformed MIME header initial line: \" A: b\"",
            ),
            (
                "HTTP/1.1 200 OK\r\nA(: b\r\n\r\nx",
                "malformed MIME header line: \"A(: b\"",
            ),
            (
                "HTTP/1.1 200 OK\r\n: b\r\n\r\nx",
                "malformed MIME header line: \": b\"",
            ),
            (
                "HTTP/1.1 200 OK\r\nA: b\u{1}\r\n\r\nx",
                "malformed MIME header line: \"A: b\\x01\"",
            ),
        ] {
            let wanted = (vec![], Some(format!("Clash Core: {why}")));
            assert_eq!(read(answer.as_bytes(), 64).await, wanted);
        }
        // As much as there is room for, and no more.
        for (length, is_taken) in [(16 << 10, true), ((16 << 10) + 1, false)] {
            let rest = "a".repeat(length - "HTTP/1.1 200 OK\r\nA: \r\n\r\n".len());
            let answer = format!("HTTP/1.1 200 OK\r\nA: {rest}\r\n\r\nx");
            let (_, why) = read(answer.as_bytes(), 1 << 15).await;
            assert_eq!(why.is_none(), is_taken, "{length}");
        }
        let endless = b"HTTP/1.1 200 OK\r\nA: ".repeat(1 << 11);
        let (_, why) = read(&endless, 1 << 12).await;
        assert!(why.is_some_and(|why| why.contains("too long")));
    })
    .await;
}

#[tokio::test]
async fn something_else_is_no_reason_to_wait() {
    soon(async {
        let (client, mut server) = duplex(1 << 16);
        let options = HttpTransport::default();
        let mut stream = open(Box::new(client), "a.test", &options).await.unwrap();
        server.write_all(b"SSH-2.0-x\r\n").await.unwrap();
        let read = timeout(Duration::from_secs(5), stream.read(&mut [0; 4])).await;
        let why = read.expect("soon").unwrap_err().to_string();
        assert_eq!(why, "Clash Core: malformed HTTP response \"SSH-2.0-x\"");
    })
    .await;
}

#[tokio::test]
async fn a_stream_that_holds_bytes_back_is_told_to_send_them() {
    soon(async {
        let (client, mut server) = duplex(1 << 16);
        let client = Box::new(BufWriter::new(client));
        let options = HttpTransport::default();
        let mut stream = open(client, "a.test", &options).await.unwrap();
        // Writing nothing does not use up the request.
        assert_eq!(stream.write(b"").await.unwrap(), 0);
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        let mut heard = Vec::new();
        while !heard.ends_with(b"Content-Length: 5\r\n\r\nhello") {
            heard.push(server.read_u8().await.unwrap());
        }
        // Who is gone is noticed when something is written.
        drop(server);
        stream.write_all(&[7; 1 << 16]).await.unwrap_err();
    })
    .await;
}

/// As Go has it: the map that it goes through has no order, and the last one stays.
#[tokio::test]
async fn names_that_are_the_same_are_one() {
    soon(async {
        let headers: [(&str, &[&str]); 5] = [
            ("accept", &["1", "2"]),
            ("Accept", &["3"]),
            ("ACCEPT", &[]),
            ("user-agent", &["a"]),
            ("User-Agent", &["b"]),
        ];
        let options = options("", &[], &headers);
        let mut seen = BTreeSet::new();
        for _ in 0..200 {
            let heard = asked("a.test", &options).await;
            let fields: Vec<_> = heard.split("\r\n").skip(2).take(3).collect();
            let [
                "User-Agent: a" | "User-Agent: b",
                "Content-Length: 5",
                accept,
            ] = fields[..]
            else {
                panic!("{heard}")
            };
            assert_eq!(heard.matches("Accept").count(), 1);
            seen.insert(accept.to_owned());
            seen.insert(fields[0].to_owned());
        }
        assert_eq!(seen.len(), 3 + 2);
    })
    .await;
}

#[tokio::test]
async fn the_first_bytes_are_announced_whole() {
    soon(async {
        let (client, mut server) = duplex(1 << 20);
        let options = HttpTransport::default();
        let mut stream = open(Box::new(client), "a.test", &options).await.unwrap();
        stream.write_all(&[7; 100_000]).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut heard = Vec::new();
        server.read_to_end(&mut heard).await.unwrap();
        let end = heard.windows(4).position(|part| part == b"\r\n\r\n");
        let (head, body) = heard.split_at(end.expect("a head") + 4);
        let head = String::from_utf8_lossy(head);
        assert!(head.contains("\r\nContent-Length: 100000\r\n"), "{head}");
        assert_eq!(body.len(), 100_000);

        // What follows goes bit by bit.
        let (client, _server) = duplex(1 << 20);
        let mut stream = open(Box::new(client), "a.test", &options).await.unwrap();
        assert_eq!(stream.write(&[7; 100_000]).await.unwrap(), 100_000);
        assert_eq!(stream.write(&[7; 100_000]).await.unwrap(), 16 << 10);
    })
    .await;
}

/// What nobody takes is not held for long: a writer waits for what it wrote before.
#[tokio::test]
async fn a_writer_waits_for_the_server() {
    soon(async {
        let (client, _server) = duplex(1000);
        let options = HttpTransport::default();
        let mut stream = open(Box::new(client), "a.test", &options).await.unwrap();
        for is_taken in [true, false, false] {
            let writing = timeout(Duration::from_millis(20), stream.write(&[7; 5000]));
            assert_eq!(writing.await.is_ok(), is_taken);
        }
    })
    .await;
}

#[tokio::test]
async fn much_arrives_whole() {
    soon(async {
        let (client, mut server) = duplex(1000);
        let options = HttpTransport::default();
        let mut stream = open(Box::new(client), "a.test", &options).await.unwrap();
        let sent: Vec<u8> = (0..200_000_u32).map(|at| (at % 251) as u8).collect();
        let mut heard = Vec::new();
        let (_, read) = tokio::join!(
            async {
                stream.write_all(&sent).await.unwrap();
                stream.shutdown().await.unwrap();
            },
            server.read_to_end(&mut heard)
        );
        read.unwrap();
        let start = heard.windows(4).position(|part| part == b"\r\n\r\n");
        assert!(heard[start.expect("a head") + 4..] == sent);
    })
    .await;
}
