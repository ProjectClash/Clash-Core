//! Asks web servers, over HTTP/1.1 and HTTP/2.

use std::io::{self, Write};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use h2::client::SendRequest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::geo::{self, FetchError, Host};
use crate::http1::{Body, Head, Limited, read_body};
use crate::stream::{BoxStream, Peekable};
use crate::tls::{Client, Trust};
use crate::url::Url;

/// What is asked for.
pub struct Request<'a> {
    pub method: &'a str,
    pub url: &'a Url,
    /// Sent beside `Host`.
    pub fields: Vec<(String, Vec<u8>)>,
}

/// What comes back.
#[derive(Debug)]
pub struct Answer {
    pub status: u16,
    pub fields: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
}

impl Answer {
    /// The first value of a field, or nothing.
    pub fn get(&self, name: &str) -> &str {
        (self.fields.iter())
            .find(|(known, _)| known.eq_ignore_ascii_case(name))
            .map_or("", |(_, value)| std::str::from_utf8(value).unwrap_or(""))
    }
}

/// A connection to a server that can be used again.
pub enum Link {
    /// Takes one request at a time.
    One(Peekable<BoxStream>),
    /// Takes many.
    Many(SendRequest<Bytes>),
}

impl Link {
    /// Takes a stream to a server that speaks HTTP/2 or not.
    pub async fn new(stream: BoxStream, is_many: bool) -> io::Result<Self> {
        if !is_many {
            return Ok(Self::One(Peekable::new(stream)));
        }
        let (sender, connection) = h2::client::Builder::new()
            .enable_push(false)
            .handshake(stream)
            .await
            .map_err(io::Error::other)?;
        // It ends with the last request, once nobody holds the link.
        tokio::spawn(connection);
        Ok(Self::Many(sender))
    }

    /// Asks, and reads the whole answer of `room` bytes at most. Tells whether the link can be used again.
    pub async fn ask(&mut self, request: &Request<'_>, room: usize) -> io::Result<(Answer, bool)> {
        match self {
            Self::One(stream) => ask_one(stream, request, room).await,
            Self::Many(sender) => Ok((ask_many(sender.clone(), request, room).await?, true)),
        }
    }
}

/// Sends a request, and reads the head of the answer.
async fn ask_for_head(stream: &mut Peekable<BoxStream>, request: &Request<'_>) -> io::Result<Head> {
    let mut head = Head {
        line: [
            request.method.to_owned(),
            request.url.path_and_query(),
            "HTTP/1.1".to_owned(),
        ],
        fields: vec![("Host".to_owned(), request.url.host.clone().into_bytes())],
    };
    head.fields.extend(request.fields.iter().cloned());
    stream.write_all(&head.write()).await?;
    stream.flush().await?;
    loop {
        let head = Head::read_answer(stream).await?;
        if !(head.line[1].starts_with('1') && head.line[1] != "101") {
            return Ok(head);
        }
    }
}

async fn ask_one(
    stream: &mut Peekable<BoxStream>,
    request: &Request<'_>,
    room: usize,
) -> io::Result<(Answer, bool)> {
    let head = ask_for_head(stream, request).await?;
    let kind = head.answer_body(request.method)?;
    let ends_by_itself = !matches!(kind, crate::http1::Body::UntilClose);
    let body = read_body(stream, kind, room).await?;
    let answer = Answer {
        status: head.line[1].parse().unwrap_or(0),
        body,
        fields: Vec::new(),
    };
    let stays = ends_by_itself && !head.closes(&head.line[0]);
    Ok((
        Answer {
            fields: head.fields,
            ..answer
        },
        stays,
    ))
}

async fn ask_many(
    sender: SendRequest<Bytes>,
    request: &Request<'_>,
    room: usize,
) -> io::Result<Answer> {
    let failed = io::Error::other::<h2::Error>;
    let url = request.url;
    let mut asked = http::Request::builder()
        .method(request.method)
        .uri(format!(
            "{}://{}{}",
            url.scheme,
            url.host,
            url.path_and_query()
        ))
        .version(http::Version::HTTP_2);
    for (name, value) in &request.fields {
        asked = asked.header(name.as_str(), value.as_slice());
    }
    let asked = asked.body(()).map_err(io::Error::other)?;
    let mut sender = sender.ready().await.map_err(failed)?;
    let (answer, _) = sender.send_request(asked, true).map_err(failed)?;
    let (head, mut stream) = answer.await.map_err(failed)?.into_parts();
    let mut body = Limited::new(room);
    while let Some(part) = stream.data().await {
        let part = part.map_err(failed)?;
        body.add(&part)?;
        stream
            .flow_control()
            .release_capacity(part.len())
            .map_err(failed)?;
    }
    let fields = (head.headers.iter())
        .map(|(name, value)| (name.to_string(), value.as_bytes().to_vec()))
        .collect();
    Ok(Answer {
        status: head.status.as_u16(),
        fields,
        body: body.bytes,
    })
}

/// How long a file may take.
const PATIENCE: Duration = Duration::from_secs(90);
/// How often a server may point elsewhere.
const HOPS: usize = 10;
/// How long a file may be.
const LARGEST: usize = 1 << 30;

/// Gets files from the web by itself, for as long as no core runs that could. Names are looked up by the system.
#[derive(Clone, Copy, Debug, Default)]
pub struct DirectWeb;

impl Host for DirectWeb {
    fn fetch(&self, request: &geo::Request, out: &mut dyn Write) -> Result<(), FetchError> {
        let failed = |why: &dyn ToString| FetchError::NoAnswer(why.to_string());
        // Whoever asks may be at work for a runtime, which must not wait for another one.
        let body = std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                let fetched = runtime.block_on(async { timeout(PATIENCE, fetch(request)).await });
                fetched.unwrap_or_else(|_| Err(io::Error::other("context deadline exceeded")))
            });
            worker
                .join()
                .unwrap_or_else(|_| Err(io::Error::other("the download broke")))
        });
        let body = body.map_err(|why| failed(&why))?;
        out.write_all(&body)
            .map_err(|why| FetchError::CutShort(why.to_string()))
    }
}

/// The field of a request that tells a server who asks.
pub fn login_field(name: &str, password: &str) -> (String, Vec<u8>) {
    let login = crate::base64::encode(format!("{name}:{password}").as_bytes());
    let value = format!("Basic {login}").into_bytes();
    ("Authorization".to_owned(), value)
}

async fn fetch(request: &geo::Request) -> io::Result<Vec<u8>> {
    let mut url = Url::parse(&request.url).map_err(io::Error::other)?;
    let mut fields = Vec::new();
    if !request.user_agent.is_empty() {
        fields.push((
            "User-Agent".to_owned(),
            request.user_agent.clone().into_bytes(),
        ));
    }
    if let Some((name, password)) = &request.login {
        fields.push(login_field(name, password));
    }
    for _ in 0..=HOPS {
        let is_plain = url.scheme == "http";
        let port = match url.port() {
            "" if is_plain => 80,
            "" => 443,
            port => port.parse().map_err(io::Error::other)?,
        };
        let stream: BoxStream = Box::new(TcpStream::connect((url.name(), port)).await?);
        let mut link = if is_plain {
            Link::new(stream, false).await?
        } else {
            let client =
                Client::new(Trust::default(), &[b"h2", b"http/1.1"]).map_err(io::Error::other)?;
            let stream = client.connect(url.name(), stream).await?;
            let speaks_h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
            Link::new(Box::new(stream), speaks_h2).await?
        };
        let asked = Request {
            method: "GET",
            url: &url,
            fields: fields.clone(),
        };
        let (answer, _) = link.ask(&asked, LARGEST).await?;
        let place = answer.get("Location");
        if !matches!(answer.status, 301 | 302 | 303 | 307 | 308) || place.is_empty() {
            return Ok(answer.body);
        }
        let next = url.join(place).map_err(io::Error::other)?;
        if !may_know_login(&url, &next) {
            fields.retain(|(name, _)| name != "Authorization");
        }
        url = next;
    }
    Err(io::Error::other(format!("stopped after {HOPS} redirects")))
}

/// A file that comes piece by piece, over a connection of its own.
pub struct Coming {
    /// The status, as in `404`.
    pub status: String,
    head: Head,
    stream: Peekable<BoxStream>,
    body: Left,
}

/// What is left of a body.
enum Left {
    /// So many bytes, and then there is nothing more.
    Bytes(u64),
    /// So many bytes of a chunk, and then other chunks.
    Chunk(u64),
    /// Chunks, of which the first was not seen yet.
    Chunks,
    UntilClose,
}

/// How much of a file is read at once.
const PIECE: usize = 64 << 10;
/// How long a line between chunks may be, and how many may stand behind the last one.
const LINE: usize = 4096;
const LINES_BEHIND: usize = 100;

fn broken(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

/// Asks for a file, and follows where servers point. `open` connects to a server, and is asked for each of them, so that none is
/// reached another way. HTTP/1.1 is all that is spoken, as in the reference, which offers nothing else here. No error says where
/// the file is, as its address may hold a key.
pub async fn fetch_by<F>(
    mut open: impl FnMut(String, u16) -> F,
    url: &str,
    mut fields: Vec<(String, Vec<u8>)>,
) -> io::Result<Coming>
where
    F: Future<Output = io::Result<BoxStream>>,
{
    let no_url = |_| io::Error::other(crate::url::NO_URL);
    let mut url = Url::parse(url).map_err(no_url)?;
    if url.user.is_some() {
        // It stays for other pages of the same server.
        fields.retain(|(name, _)| !name.eq_ignore_ascii_case("Authorization"));
        let password = url.password().unwrap_or_default();
        fields.push(login_field(url.user_name(), password));
    }
    for _ in 0..HOPS {
        let is_plain = url.scheme == "http";
        if !is_plain && url.scheme != "https" {
            return Err(io::Error::other("unsupported protocol scheme"));
        }
        if url.host.is_empty() {
            return Err(io::Error::other("no Host in request URL"));
        }
        let port = match url.port() {
            "" if is_plain => 80,
            "" => 443,
            port => port.parse().map_err(|_| broken("invalid port"))?,
        };
        let stream = open(url.name().to_owned(), port).await?;
        let stream: BoxStream = if is_plain {
            stream
        } else {
            let client = Client::new(Trust::default(), &[]).map_err(io::Error::other)?;
            Box::new(client.connect(url.name(), stream).await?)
        };
        let mut stream = Peekable::new(stream);
        let mut asked = fields.clone();
        let is_login = |(name, _): &(String, Vec<u8>)| name.eq_ignore_ascii_case("Authorization");
        if url.user.is_some() && !asked.iter().any(is_login) {
            let password = url.password().unwrap_or_default();
            asked.push(login_field(url.user_name(), password));
        }
        // What stands for the port may be missing behind the colon.
        let mut shown = url.clone();
        shown.host = url.host.trim_end_matches(':').to_owned();
        let request = Request {
            method: "GET",
            url: &shown,
            fields: asked,
        };
        let head = ask_for_head(&mut stream, &request).await?;
        let place = head.get("Location");
        if !matches!(&*head.line[1], "301" | "302" | "303" | "307" | "308") || place.is_empty() {
            let body = match head.answer_body("GET")? {
                Body::None => Left::Bytes(0),
                Body::Length(length) => Left::Bytes(length),
                Body::Chunked { .. } => Left::Chunks,
                Body::UntilClose => Left::UntilClose,
            };
            return Ok(Coming {
                status: head.line[1].clone(),
                head,
                stream,
                body,
            });
        }
        let next = url.join(place).map_err(no_url)?;
        if !may_know_login(&url, &next) {
            fields.retain(|(name, _)| !is_secret(name));
        }
        url = next;
    }
    Err(io::Error::other(format!("stopped after {HOPS} redirects")))
}

/// Whether a field tells who asks, by its name.
fn is_secret(name: &str) -> bool {
    let secret = [
        "Authorization",
        "Cookie",
        "Cookie2",
        "Proxy-Authorization",
        "Www-Authenticate",
    ];
    secret.iter().any(|one| name.eq_ignore_ascii_case(one))
}

impl Coming {
    /// The first value of a field, or nothing.
    pub fn get(&self, name: &str) -> &str {
        self.head.get(name)
    }

    /// How long the file is, if the server says so.
    pub fn length(&self) -> Option<u64> {
        match self.body {
            Left::Bytes(length) => Some(length),
            _ => None,
        }
    }

    /// Waits for the next piece. Gives none at the end, and an error if that is not the end that was announced.
    pub async fn next(&mut self) -> io::Result<Option<Bytes>> {
        loop {
            let (most, is_whole) = match self.body {
                Left::Bytes(0) => return Ok(None),
                Left::Bytes(left) | Left::Chunk(left) if left > 0 => (left, false),
                Left::Bytes(_) | Left::UntilClose => (u64::MAX, true),
                Left::Chunk(_) | Left::Chunks => {
                    if matches!(self.body, Left::Chunk(_)) && !self.line().await?.is_empty() {
                        return Err(broken("malformed chunk"));
                    }
                    let line = self.line().await?;
                    let size = line.split(|byte| *byte == b';').next();
                    let size = size.unwrap_or_default().trim_ascii();
                    let is_size =
                        (1..=15).contains(&size.len()) && size.iter().all(u8::is_ascii_hexdigit);
                    let size = std::str::from_utf8(size).ok().filter(|_| is_size);
                    let size = size.and_then(|size| u64::from_str_radix(size, 16).ok());
                    match size.ok_or_else(|| broken("malformed chunk"))? {
                        0 => {
                            self.read_behind().await?;
                            self.body = Left::Bytes(0);
                        }
                        size => self.body = Left::Chunk(size),
                    }
                    continue;
                }
            };
            let most = usize::try_from(most).unwrap_or(PIECE).min(PIECE);
            let mut piece = BytesMut::with_capacity(most);
            let mut limited = (&mut self.stream).take(most as u64);
            let count = limited.read_buf(&mut piece).await?;
            if count == 0 {
                return if is_whole {
                    Ok(None)
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                };
            }
            if let Left::Bytes(left) | Left::Chunk(left) = &mut self.body {
                *left -= count as u64;
            }
            return Ok(Some(piece.freeze()));
        }
    }

    /// Reads what may stand behind the last chunk.
    async fn read_behind(&mut self) -> io::Result<()> {
        for _ in 0..LINES_BEHIND {
            if self.line().await?.is_empty() {
                return Ok(());
            }
        }
        Err(broken("malformed chunk"))
    }

    /// Reads a line, without its end.
    async fn line(&mut self) -> io::Result<Vec<u8>> {
        loop {
            if let Some(at) = self.stream.held().iter().position(|byte| *byte == b'\n') {
                let mut line = self.stream.take_held(at + 1);
                line.pop();
                line.pop_if(|last| *last == b'\r');
                return Ok(line);
            }
            if self.stream.held().len() > LINE {
                return Err(broken("the line is too long"));
            }
            if self.stream.more().await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }
}

/// Whether the login goes on to where a server points. It is for that server alone, and never for everyone to read.
fn may_know_login(from: &Url, to: &Url) -> bool {
    to.name() == from.name() && (to.scheme == from.scheme || to.scheme == "https")
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    use super::{DirectWeb, may_know_login};
    use crate::geo::{Host, Request};
    use crate::url::Url;

    #[test]
    fn a_login_is_not_for_everyone_to_read() {
        let may = |from: &str, to: &str| {
            let read = |text: &str| Url::of_request(text).unwrap();
            may_know_login(&read(from), &read(to))
        };
        assert!(may("https://one.example/a", "https://one.example/b"));
        assert!(may("http://one.example/a", "http://one.example/b"));
        assert!(may("http://one.example/a", "https://one.example/a"));
        assert!(!may("https://one.example/a", "http://one.example/a"));
        assert!(!may("https://one.example/a", "https://other.example/a"));
    }

    #[test]
    fn a_login_is_not_for_another_host() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let mut asked = Vec::new();
            for answer in [
                format!("302 Found\r\nLocation: http://localhost:{port}/b"),
                "200 OK".to_owned(),
            ] {
                let (stream, _) = listener.accept().unwrap();
                let mut stream = BufReader::new(stream);
                let mut head = String::new();
                while !head.ends_with("\r\n\r\n") {
                    stream.read_line(&mut head).unwrap();
                }
                asked.push(head.contains("Authorization"));
                let answer = format!("HTTP/1.1 {answer}\r\nContent-Length: 0\r\n\r\n");
                stream.get_mut().write_all(answer.as_bytes()).unwrap();
            }
            asked
        });
        let request = Request {
            url: format!("http://127.0.0.1:{port}/a"),
            login: Some(("me".to_owned(), "pw".to_owned())),
            user_agent: String::new(),
        };
        DirectWeb.fetch(&request, &mut Vec::new()).unwrap();
        assert_eq!(server.join().unwrap(), [true, false]);
    }

    #[test]
    fn a_file_is_followed_to_where_it_is() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let mut asked = Vec::new();
            for answer in [
                "302 Found\r\nLocation: ../b?c=d\r\nContent-Length: 0",
                "200 OK\r\nTransfer-Encoding: chunked",
            ] {
                let (stream, _) = listener.accept().unwrap();
                let mut stream = BufReader::new(stream);
                let mut head = String::new();
                while !head.ends_with("\r\n\r\n") {
                    stream.read_line(&mut head).unwrap();
                }
                asked.push(head);
                write!(
                    stream.get_mut(),
                    "HTTP/1.1 {answer}\r\n\r\n2\r\nhe\r\n3;x\r\nllo\r\n0\r\n\r\n"
                )
                .unwrap();
            }
            asked
        });
        let request = Request {
            url: format!("http://127.0.0.1:{port}/x/a"),
            login: Some(("me".to_owned(), "pw".to_owned())),
            user_agent: "test".to_owned(),
        };
        let mut out = Vec::new();
        DirectWeb.fetch(&request, &mut out).unwrap();
        assert_eq!(out, b"hello");
        let asked = server.join().unwrap();
        let fields = format!(
            "Host: 127.0.0.1:{port}\r\nUser-Agent: test\r\nAuthorization: Basic bWU6cHc=\r\n\r\n"
        );
        assert_eq!(asked[0], format!("GET /x/a HTTP/1.1\r\n{fields}"));
        assert_eq!(asked[1], format!("GET /b?c=d HTTP/1.1\r\n{fields}"));
    }
}
