//! HTTP/1.1 in front of the first bytes: one request and one answer, and after them the bytes as they are.
//!
//! What differs from the reference, on purpose: it takes whatever the server answers for a yes. Here an answer that is no
//! HTTP, has a status from 300 on, or breaks off is an error, and so is one of more than [`LONGEST`] bytes. A `method`
//! that is none is refused, too, and so is a host with letters beyond ASCII: the reference writes it as punycode, which
//! takes tables that are not here.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::config::proxy_options::HttpTransport;
use crate::proxies::wire::{Wire, broken, cut_short};
use crate::rules::text::quote;
use crate::stream::BoxStream;
use crate::tls::random;
use crate::url::Url;

/// How much is sent at once.
const MOST: usize = 16 << 10;

/// How long the head of an answer may be.
const LONGEST: usize = 16 << 10;

/// Wraps a stream. `host` is the server as the profile has it, or the name that TLS asked for.
///
/// Nothing is sent before the first bytes are written, as they are the body of the request.
///
/// # Errors
/// Returns what is wrong with the options. What the server says instead of yes comes when something is read.
#[allow(
    clippy::unused_async,
    reason = "all transports are opened in the same way"
)]
pub async fn open(stream: BoxStream, host: &str, options: &HttpTransport) -> io::Result<BoxStream> {
    Ok(Box::new(Disguise {
        wire: Wire::new(stream),
        request: Some(Request::new(host, options)?),
        is_answered: false,
    }))
}

/// Picks one by chance.
pub(super) fn pick<T>(all: &[T]) -> Option<&T> {
    let mut bytes = [0; 8];
    random(&mut bytes);
    let at = u64::from_ne_bytes(bytes).checked_rem(all.len() as u64)?;
    all.get(usize::try_from(at).ok()?)
}

/// Writes a path as Go does that was not read as a URL: nothing in it is escaped yet.
pub(super) fn escaped(path: &str) -> String {
    if path == "*" {
        return path.to_owned();
    }
    let mut url = Url::default();
    let is_whole = path.is_empty() || path.starts_with('/');
    url.path = if is_whole {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    let mut path = url.path_and_query();
    if !is_whole {
        path.remove(0);
    }
    path
}

/// Refuses a host that would have to be written in other letters.
pub(super) fn only_ascii(host: &str) -> io::Result<()> {
    if host.is_ascii() {
        return Ok(());
    }
    let why = "a host with letters beyond ASCII is not supported yet";
    Err(io::Error::new(io::ErrorKind::Unsupported, why))
}

/// Whether Go takes a text for a host in a request.
pub(super) fn is_host(host: &str) -> bool {
    let is_letter =
        |byte: u8| byte.is_ascii_alphanumeric() || b"!$%&'()*+,-.:;=[]_~".contains(&byte);
    host.bytes().all(is_letter)
}

/// A host as Go writes it into a request: without a zone, and empty if it is none.
fn clean(host: &str) -> String {
    if !is_host(host) {
        return String::new();
    }
    let zone = || {
        let end = host.starts_with('[').then(|| host.rfind(']'))??;
        Some((host[..end].rfind('%')?, end))
    };
    match zone() {
        Some((start, end)) => format!("{}{}", &host[..start], &host[end..]),
        None => host.to_owned(),
    }
}

/// Whether a text is a word that HTTP takes for a method or the name of a header.
fn is_word(text: &str) -> bool {
    let is_letter = |byte: u8| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte);
    !text.is_empty() && text.bytes().all(is_letter)
}

/// Writes the name of a header as Go does.
fn canonical(name: &str) -> String {
    let mut starts = true;
    let letter = |c: char| {
        let c = if starts {
            c.to_ascii_uppercase()
        } else {
            c.to_ascii_lowercase()
        };
        starts = c == '-';
        c
    };
    name.chars().map(letter).collect()
}

/// What the server is asked, with all that is left to chance decided.
struct Request {
    method: String,
    path: String,
    host: String,
    agent: String,
    /// Sorted by their names.
    headers: Vec<(String, String)>,
}

impl Request {
    fn new(host: &str, options: &HttpTransport) -> io::Result<Self> {
        let method = match options.method.as_str() {
            "" => "GET",
            method if is_word(method) => method,
            method => {
                let why = format!("invalid method {}", quote(method));
                return Err(broken(why));
            }
        };
        let path = pick(&options.path).map_or("/", String::as_str);
        // Only as it is written here, as in the reference.
        let own = options.headers.get("Host").and_then(|all| pick(all));
        let host = own.map_or(host, String::as_str);
        only_ascii(host)?;

        let mut agent = "Go-http-client/1.1".to_owned();
        let mut headers: Vec<(String, String)> = Vec::new();
        for (name, values) in options.headers.iter() {
            let Some(value) = pick(values).filter(|_| is_word(name)) else {
                continue;
            };
            match canonical(name) {
                name if name == "User-Agent" => agent.clone_from(value),
                // Go writes these by itself, if at all.
                name if ["Host", "Content-Length", "Transfer-Encoding", "Trailer"]
                    .contains(&name.as_str()) => {}
                name => {
                    headers.retain(|(other, _)| *other != name);
                    headers.push((name, value.clone()));
                }
            }
        }
        headers.sort();
        Ok(Self {
            method: method.to_owned(),
            path: escaped(path),
            host: clean(host),
            agent,
            headers,
        })
    }

    /// Writes it in front of its body.
    fn write(&self, out: &mut Vec<u8>, body: &[u8]) {
        let (method, path, host) = (&self.method, &self.path, &self.host);
        let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
        let mut add = |name: &str, value: &str| {
            let value = value.replace(['\r', '\n'], " ");
            let value = value.trim_matches([' ', '\t']);
            head.push_str(&format!("{name}: {value}\r\n"));
        };
        if !self.agent.is_empty() {
            add("User-Agent", &self.agent);
        }
        add("Content-Length", &body.len().to_string());
        for (name, value) in &self.headers {
            add(name, value);
        }
        head.push_str("\r\n");
        out.reserve_exact(head.len() + body.len());
        out.extend_from_slice(head.as_bytes());
        out.extend_from_slice(body);
    }
}

/// Where the head of an answer ends, once all of it is there.
fn end_of(answer: &[u8]) -> Option<usize> {
    let mut end = 0;
    for line in answer.split_inclusive(|byte| *byte == b'\n') {
        end += line.len();
        if matches!(line, b"\n" | b"\r\n") {
            return Some(end);
        }
    }
    None
}

/// Reads the first line of an answer. Gives the code, and that with what is said about it.
fn status(first: &str) -> io::Result<(&str, &str)> {
    let status = first.split_once(' ').map(|(version, status)| {
        let status = status.trim_start_matches(' ');
        (version, status, status.split(' ').next())
    });
    let Some((version, status, Some(code))) = status else {
        let why = format!("malformed HTTP response {}", quote(first));
        return Err(broken(why));
    };
    if !version.starts_with("HTTP/") {
        let why = format!("malformed HTTP version {}", quote(version));
        return Err(broken(why));
    }
    if code.len() != 3 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        let why = format!("malformed HTTP status code {}", quote(code));
        return Err(broken(why));
    }
    Ok((code, status))
}

/// Looks whether an answer is a yes.
fn check(answer: &[u8]) -> io::Result<()> {
    let text = String::from_utf8_lossy(answer);
    let mut lines = text.lines();
    let (code, status) = status(lines.next().unwrap_or_default())?;
    let broken_line = lines.find(|line| !line.is_empty() && !line.contains(':'));
    if let Some(line) = broken_line {
        let why = format!("malformed MIME header: missing colon: {}", quote(line));
        return Err(broken(why));
    }
    if code >= "300" {
        return Err(broken(format!("unexpected status: {status}")));
    }
    Ok(())
}

struct Disguise {
    wire: Wire,
    /// What goes in front of the first bytes.
    request: Option<Request>,
    /// Whether the head of the answer was taken off.
    is_answered: bool,
}

impl Disguise {
    fn poll_answer(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let held = self.wire.held();
            if let Some(end) = end_of(held) {
                check(&held[..end])?;
                self.wire.skip(end);
                self.is_answered = true;
                return Poll::Ready(Ok(()));
            }
            let length = held.len();
            if length >= LONGEST {
                let why = "the server answers with too long a header";
                return Poll::Ready(Err(broken(why)));
            }
            if let Some(end) = held.iter().position(|byte| *byte == b'\n') {
                // Something else may say no more than that, and wait.
                let first = held[..end].strip_suffix(b"\r").unwrap_or(&held[..end]);
                status(&String::from_utf8_lossy(first))?;
            }
            if !ready!(self.wire.poll_fill(cx, length + 1))? {
                return Poll::Ready(Err(cut_short()));
            }
        }
    }
}

impl AsyncRead for Disguise {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.is_answered {
            ready!(self.poll_answer(cx))?;
        }
        if room.remaining() > 0 && ready!(self.wire.poll_fill(cx, 1))? {
            let held = self.wire.held();
            let count = held.len().min(room.remaining());
            room.put_slice(&held[..count]);
            self.wire.skip(count);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Disguise {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.wire.poll_send(cx))?;
        let part = &buf[..buf.len().min(MOST)];
        match self.request.take() {
            Some(request) => request.write(&mut self.wire.out, part),
            None => self.wire.out.extend_from_slice(part),
        }
        match self.wire.poll_send(cx) {
            Poll::Ready(Err(why)) => Poll::Ready(Err(why)),
            _ => Poll::Ready(Ok(part.len())),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.wire.poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.wire.poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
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
                    "HTTP/1.1 200 OK\r\nbad\r\n\r\nx",
                    "malformed MIME header: missing colon: \"bad\"",
                ),
            ] {
                let wanted = (vec![], Some(format!("Clash Core: {why}")));
                assert_eq!(read(answer.as_bytes(), 64).await, wanted);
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
            stream.write_all(b"hello").await.unwrap();
            stream.flush().await.unwrap();
            let mut heard = Vec::new();
            while !heard.ends_with(b"\r\n\r\nhello") {
                heard.push(server.read_u8().await.unwrap());
            }
            // Who is gone is noticed when something is written.
            drop(server);
            stream.write_all(&[7; 1 << 16]).await.unwrap_err();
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
}
