//! HTTP/1 as far as a proxy has to know it: heads, and where bodies end.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::stream::Peekable;

/// How long a head may be.
const MAX_HEAD: usize = 1 << 20;
/// How much of a body is passed on at once.
const PART: usize = 16 * 1024;

/// The first line and the fields of a message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Head {
    /// The three parts of the first line. The last may be empty in an answer.
    pub line: [String; 3],
    pub fields: Vec<(String, Vec<u8>)>,
}

/// Where a body ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Body {
    None,
    Length(u64),
    /// With whether fields are announced that come after it.
    Chunked {
        has_trailer: bool,
    },
    /// With the connection.
    UntilClose,
}

fn broken(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

impl Head {
    /// Reads a head. Gives nothing if the connection ends before its first byte.
    pub async fn read<S: AsyncRead + Unpin>(stream: &mut Peekable<S>) -> io::Result<Option<Self>> {
        let mut looked = 0;
        let end = loop {
            let held = stream.held();
            if let Some(end) = end_of_head(held, looked) {
                break end;
            }
            looked = held.len().saturating_sub(3);
            if held.len() > MAX_HEAD {
                return Err(broken("the head is too long"));
            }
            let is_empty = held.is_empty();
            if stream.more().await? == 0 {
                return if is_empty {
                    Ok(None)
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                };
            }
        };
        let bytes = stream.take_held(end);
        Self::parse(&bytes).map(Some)
    }

    fn parse(bytes: &[u8]) -> io::Result<Self> {
        let mut lines = bytes
            .split(|byte| *byte == b'\n')
            .map(|line| line.strip_suffix(b"\r").unwrap_or(line));
        let first =
            std::str::from_utf8(lines.next().unwrap_or_default()).map_err(|_| broken("no text"))?;
        let mut parts = first.splitn(3, ' ').map(str::to_owned);
        let (Some(one), Some(two)) = (parts.next(), parts.next()) else {
            return Err(broken("malformed first line"));
        };
        let mut head = Self {
            line: [one, two, parts.next().unwrap_or_default()],
            fields: Vec::new(),
        };
        for line in lines.take_while(|line| !line.is_empty()) {
            // A lone return could pass for the end of a line elsewhere, and what follows for a field of its own.
            let is_odd = |byte: &u8| byte.is_ascii_control() && *byte != b'\t';
            if line.iter().any(is_odd) {
                return Err(broken("malformed field"));
            }
            if let ([b' ' | b'\t', ..], Some((_, value))) = (line, head.fields.last_mut()) {
                // An old way to write one value on several lines.
                value.push(b' ');
                value.extend(line.trim_ascii());
                continue;
            }
            let colon = line.iter().position(|byte| *byte == b':');
            let (name, value) = line.split_at(colon.ok_or_else(|| broken("malformed field"))?);
            if name.is_empty() || !name.iter().all(|byte| is_token(*byte) || *byte == b' ') {
                return Err(broken("malformed field"));
            }
            let name = String::from_utf8_lossy(name).into_owned();
            head.fields.push((name, value[1..].trim_ascii().to_vec()));
        }
        Ok(head)
    }

    /// Whether the first line is one of a request. What is odd in it may mean something else to the next one who reads it.
    pub fn is_request(&self) -> bool {
        let [method, _, version] = &self.line;
        let is_version = matches!(version.as_bytes(), [b'H', b'T', b'T', b'P', b'/', a, b'.', b]
            if a.is_ascii_digit() && b.is_ascii_digit());
        is_version && !method.is_empty() && method.bytes().all(is_token)
    }

    /// Whether no name of a field has a space in it.
    pub fn has_plain_names(&self) -> bool {
        !self.fields.iter().any(|(name, _)| name.contains(' '))
    }

    /// The first value of a field, or nothing.
    pub fn get(&self, name: &str) -> &str {
        let found = self
            .fields
            .iter()
            .find(|(known, _)| known.eq_ignore_ascii_case(name));
        found
            .and_then(|(_, value)| std::str::from_utf8(value).ok())
            .unwrap_or_default()
    }

    /// Whether there is a field of this name.
    pub fn has(&self, name: &str) -> bool {
        self.fields
            .iter()
            .any(|(known, _)| known.eq_ignore_ascii_case(name))
    }

    /// Whether a list in a field has a word.
    pub fn lists(&self, name: &str, word: &str) -> bool {
        let values = self
            .fields
            .iter()
            .filter(|(known, _)| known.eq_ignore_ascii_case(name));
        values
            .filter_map(|(_, value)| std::str::from_utf8(value).ok())
            .flat_map(|value| value.split(','))
            .any(|one| one.trim().eq_ignore_ascii_case(word))
    }

    pub fn remove(&mut self, name: &str) {
        self.fields
            .retain(|(known, _)| !known.eq_ignore_ascii_case(name));
    }

    pub fn set(&mut self, name: &str, value: impl Into<Vec<u8>>) {
        self.remove(name);
        self.fields.push((name.to_owned(), value.into()));
    }

    /// Takes out what is meant for a proxy alone.
    pub fn remove_proxy_fields(&mut self) {
        for name in [
            "Proxy-Connection",
            "Proxy-Authenticate",
            "Proxy-Authorization",
        ] {
            self.remove(name);
        }
    }

    /// Takes out what is meant for the next station alone, and what `Connection` names.
    pub fn remove_hop_fields(&mut self) {
        self.remove_proxy_fields();
        let named = self.get("Connection").to_owned();
        for name in [
            "TE",
            "Trailers",
            "Transfer-Encoding",
            "Upgrade",
            "Connection",
        ] {
            self.remove(name);
        }
        for name in named.split(',') {
            self.remove(name.trim());
        }
    }

    /// Whether the version is at least 1.1. An answer has its version in front.
    pub fn is_new(&self, version: &str) -> bool {
        version != "HTTP/1.0" && version != "HTTP/0.9"
    }

    /// Whether the connection ends with this message.
    pub fn closes(&self, version: &str) -> bool {
        if self.is_new(version) {
            self.lists("Connection", "close")
        } else {
            !self.lists("Connection", "keep-alive")
        }
    }

    fn body(&self, version: &str) -> io::Result<Option<Body>> {
        let values = |wanted: &'static str| {
            (self.fields.iter()).filter(move |(name, _)| name.eq_ignore_ascii_case(wanted))
        };
        let mut codings = values("Transfer-Encoding");
        // Before 1.1 there was no such thing, and who sends it does not mean it.
        if let Some((_, coding)) = codings.next().filter(|_| self.is_new(version)) {
            return if coding.eq_ignore_ascii_case(b"chunked") && codings.next().is_none() {
                let has_trailer = !self.get("Trailer").is_empty();
                Ok(Some(Body::Chunked { has_trailer }))
            } else {
                Err(broken("unsupported transfer encoding"))
            };
        }
        let mut lengths = values("Content-Length");
        let Some((_, first)) = lengths.next() else {
            return Ok(None);
        };
        // Two lengths that differ are a way to smuggle a request past a proxy.
        let is_number = !first.is_empty() && first.iter().all(u8::is_ascii_digit);
        let number = std::str::from_utf8(first)
            .ok()
            .and_then(|text| text.parse().ok());
        match number.filter(|_| is_number && lengths.all(|(_, other)| other == first)) {
            Some(length) => Ok(Some(Body::Length(length))),
            None => Err(broken("bad Content-Length")),
        }
    }

    /// Where the body of a request ends.
    pub fn request_body(&self) -> io::Result<Body> {
        Ok(match self.body(&self.line[2])? {
            None | Some(Body::Length(0)) => Body::None,
            Some(body) => body,
        })
    }

    /// Whether this is the head of an answer.
    fn is_answer(&self) -> bool {
        self.line[0].starts_with("HTTP/")
            && self.line[1].len() == 3
            && self.line[1].bytes().all(|byte| byte.is_ascii_digit())
    }

    /// Reads the head of an answer, which has to be there.
    pub async fn read_answer<S: AsyncRead + Unpin>(stream: &mut Peekable<S>) -> io::Result<Self> {
        let head = Self::read(stream).await?;
        head.filter(Self::is_answer)
            .ok_or_else(|| broken("no answer of HTTP"))
    }

    /// Where the body of an answer ends.
    pub fn answer_body(&self, method: &str) -> io::Result<Body> {
        let status = self.line[1].as_str();
        if method == "HEAD" || status.starts_with('1') || status == "204" || status == "304" {
            return Ok(Body::None);
        }
        Ok(self.body(&self.line[0])?.unwrap_or(Body::UntilClose))
    }

    pub fn write(&self) -> Vec<u8> {
        let mut out = self.line.join(" ").into_bytes();
        out.extend(b"\r\n");
        for (name, value) in &self.fields {
            out.extend(name.as_bytes());
            out.extend(b": ");
            out.extend(value);
            out.extend(b"\r\n");
        }
        out.extend(b"\r\n");
        out
    }
}

fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// Finds the end of the empty line behind the fields.
fn end_of_head(bytes: &[u8], from: usize) -> Option<usize> {
    let mut breaks = (from..bytes.len()).filter(|at| bytes[*at] == b'\n');
    breaks.find_map(|at| match &bytes[at + 1..] {
        [b'\n', ..] => Some(at + 2),
        [b'\r', b'\n', ..] => Some(at + 3),
        _ => None,
    })
}

/// Holds no more than so many bytes.
pub struct Limited {
    pub bytes: Vec<u8>,
    room: usize,
}

impl Limited {
    pub fn new(room: usize) -> Self {
        Self {
            bytes: Vec::new(),
            room,
        }
    }

    pub fn add(&mut self, more: &[u8]) -> io::Result<()> {
        if more.len() > self.room {
            return Err(io::Error::other("the message is too long"));
        }
        self.room -= more.len();
        self.bytes.extend(more);
        Ok(())
    }
}

impl AsyncWrite for Limited {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(self.add(bytes).map(|()| bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Reads a body of `room` bytes at most, without the marks between chunks.
pub async fn read_body<R>(from: &mut Peekable<R>, body: Body, room: usize) -> io::Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut held = Limited::new(room);
    pass_body(from, &mut held, body, false).await?;
    Ok(held.bytes)
}

/// Passes a body on. Chunks are cut anew, and of what stands behind the last one only the fields that the head
/// announces are kept.
pub async fn copy_body<R, W>(from: &mut Peekable<R>, to: &mut W, body: Body) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    pass_body(from, to, body, true).await
}

/// How long the fields behind a body may be.
const TRAILER: usize = 1 << 14;

/// Whether a line is a field that may stand behind a body: one that says nothing of where the body ends.
fn may_trail(line: &[u8]) -> bool {
    let Some(at) = line.iter().position(|byte| *byte == b':') else {
        return false;
    };
    let name = &line[..at];
    let is_barred = |barred: &str| name.eq_ignore_ascii_case(barred.as_bytes());
    let barred = ["Transfer-Encoding", "Content-Length", "Trailer"];
    !name.is_empty() && name.iter().copied().all(is_token) && !barred.into_iter().any(is_barred)
}

async fn pass_body<R, W>(
    from: &mut Peekable<R>,
    to: &mut W,
    body: Body,
    as_chunks: bool,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    match body {
        Body::None => {}
        Body::Length(length) => copy_part(from, to, length, false).await?,
        Body::UntilClose => {
            let mut buffer = vec![0; PART];
            loop {
                match from.read(&mut buffer).await? {
                    0 => break,
                    count => to.write_all(&buffer[..count]).await?,
                }
            }
        }
        Body::Chunked { has_trailer } => {
            loop {
                let line = read_line(from).await?;
                let size = line
                    .split(|byte| *byte == b';')
                    .next()
                    .unwrap_or_default()
                    .trim_ascii();
                let is_size =
                    !size.is_empty() && size.len() <= 16 && size.iter().all(u8::is_ascii_hexdigit);
                let size = std::str::from_utf8(size).ok().filter(|_| is_size);
                let size = size.and_then(|size| u64::from_str_radix(size, 16).ok());
                match size.ok_or_else(|| broken("malformed chunk"))? {
                    0 => break,
                    size => copy_part(from, to, size, as_chunks).await?,
                }
                if !read_line(from).await?.is_empty() {
                    return Err(broken("malformed chunk"));
                }
            }
            let mut end = Limited::new(TRAILER);
            end.add(b"0\r\n")?;
            loop {
                let line = read_line(from).await?;
                if line.is_empty() {
                    break;
                }
                if has_trailer && may_trail(&line) {
                    end.add(&[&line, &b"\r\n"[..]].concat())?;
                }
            }
            end.add(b"\r\n")?;
            if as_chunks {
                to.write_all(&end.bytes).await?;
            }
        }
    }
    to.flush().await
}

async fn copy_part<R, W>(
    from: &mut Peekable<R>,
    to: &mut W,
    length: u64,
    as_chunks: bool,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0; PART.min(usize::try_from(length).unwrap_or(PART))];
    let mut left = length;
    while left > 0 {
        let most = buffer.len().min(usize::try_from(left).unwrap_or(PART));
        let count = from.read(&mut buffer[..most]).await?;
        if count == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        left -= count as u64;
        if as_chunks {
            to.write_all(format!("{count:x}\r\n").as_bytes()).await?;
        }
        to.write_all(&buffer[..count]).await?;
        if as_chunks {
            to.write_all(b"\r\n").await?;
        }
    }
    Ok(())
}

async fn read_line<R: AsyncRead + Unpin>(from: &mut Peekable<R>) -> io::Result<Vec<u8>> {
    loop {
        if let Some(at) = from.held().iter().position(|byte| *byte == b'\n') {
            let mut line = from.take_held(at + 1);
            line.truncate(at);
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(line);
        }
        if from.held().len() > 4096 {
            return Err(broken("the line is too long"));
        }
        if from.more().await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Body, copy_body};
    use crate::stream::Peekable;

    #[tokio::test]
    async fn what_stands_behind_a_body_says_nothing_of_its_end() {
        let sent = b"0\r\nX-Sum: 7\r\nContent-Length: 5\r\ntransfer-encoding: chunked\r\nTrailer: x\r\nno field\r\n: x\r\n\r\n";
        for (has_trailer, wanted) in [(true, &b"0\r\nX-Sum: 7\r\n\r\n"[..]), (false, b"0\r\n\r\n")]
        {
            let (mut from, mut to) = (Peekable::new(&sent[..]), Vec::new());
            let body = Body::Chunked { has_trailer };
            copy_body(&mut from, &mut to, body).await.unwrap();
            assert_eq!(to, wanted);
        }
    }
}
