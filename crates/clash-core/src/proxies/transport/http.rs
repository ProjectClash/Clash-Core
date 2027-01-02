//! HTTP/1.1 in front of the first bytes: one request and one answer, and after them the bytes as they are.
//!
//! What differs from the reference, on purpose: it takes whatever the server answers for a yes. Here an answer that is no
//! HTTP, has a status from 300 on, or breaks off is an error, and so is one of more than [`LONGEST`] bytes. A `method`
//! that is none is refused, too, and so is a host with letters beyond ASCII: the reference writes it as punycode, which
//! takes tables that are not here.

use std::collections::BTreeMap;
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

        // Names that are the same but for their case are one. Which value stays is left to chance there.
        let mut headers: BTreeMap<String, Vec<&String>> = BTreeMap::new();
        for (name, values) in options.headers.iter() {
            let Some(value) = pick(values).filter(|_| is_word(name)) else {
                continue;
            };
            headers.entry(canonical(name)).or_default().push(value);
        }
        // Go writes these by itself, if at all.
        for name in ["Host", "Content-Length", "Transfer-Encoding", "Trailer"] {
            headers.remove(name);
        }
        let agent = headers.remove("User-Agent");
        let agent = agent.and_then(|all| pick(&all).map(|one| (*one).clone()));
        let one = |(name, all): (String, Vec<&String>)| Some((name, (*pick(&all)?).clone()));
        let host = clean(host);
        Ok(Self {
            method: method.to_owned(),
            path: match path {
                "" if method == "CONNECT" => host.clone(),
                path => escaped(path),
            },
            host,
            agent: agent.unwrap_or_else(|| "Go-http-client/1.1".to_owned()),
            headers: headers.into_iter().filter_map(one).collect(),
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
    for (at, line) in lines.take_while(|line| !line.is_empty()).enumerate() {
        // One may go on in the next lines, which start with a space then.
        let goes_on = line.starts_with([' ', '\t']);
        let why = match line.split_once(':') {
            _ if goes_on && at == 0 => "malformed MIME header initial line",
            None if !goes_on => "malformed MIME header: missing colon",
            // A space in a name is let through, as in Go.
            Some((name, _)) if !goes_on && !is_word(&name.replace(' ', "-")) => {
                "malformed MIME header line"
            }
            _ if line.chars().any(|c| c.is_ascii_control() && c != '\t') => {
                "malformed MIME header line"
            }
            _ => continue,
        };
        return Err(broken(format!("{why}: {}", quote(line))));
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
        let mut part = &buf[..buf.len().min(MOST)];
        match self.request.take() {
            Some(request) => {
                // The request says how long its body is, and that is all of the first bytes.
                part = buf;
                request.write(&mut self.wire.out, part);
            }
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
mod tests;
