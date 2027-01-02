//! Asks web servers, over HTTP/1.1 and HTTP/2.

use std::io::{self, Write};
use std::pin::Pin;
use std::time::Duration;

use bytes::Bytes;
use h2::client::SendRequest;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::geo::{self, FetchError, Host};
use crate::gzip;
use crate::http1::{Head, Limited, read_body};
use crate::stream::{BoxStream, Peekable};
use crate::tls::{Client, Trust};
use crate::url::{self, Url};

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
    /// The status with its usual words.
    pub fn shown_status(&self) -> String {
        let known = http::StatusCode::from_u16(self.status).ok();
        let words = known
            .and_then(|status| status.canonical_reason())
            .unwrap_or("");
        format!("{} {words}", self.status).trim_end().to_owned()
    }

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

async fn ask_one(
    stream: &mut Peekable<BoxStream>,
    request: &Request<'_>,
    room: usize,
) -> io::Result<(Answer, bool)> {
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
    let head = loop {
        let head = Head::read_answer(stream).await?;
        if !(head.line[1].starts_with('1') && head.line[1] != "101") {
            break head;
        }
    };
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

/// A connection that is on its way.
pub type Opening<'a> = Pin<Box<dyn Future<Output = io::Result<BoxStream>> + Send + 'a>>;

/// Makes connections to web servers.
pub trait Way: Send + Sync {
    /// Makes one.
    fn open<'a>(&'a self, host: &'a str, port: u16) -> Opening<'a>;
}

/// Goes out by itself, and lets the system find names.
struct BySystem;

impl Way for BySystem {
    fn open<'a>(&'a self, host: &'a str, port: u16) -> Opening<'a> {
        Box::pin(async move {
            let stream: BoxStream = Box::new(TcpStream::connect((host, port)).await?);
            Ok(stream)
        })
    }
}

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

async fn fetch(request: &geo::Request) -> io::Result<Vec<u8>> {
    let mut fields = Vec::new();
    if !request.user_agent.is_empty() {
        let name = request.user_agent.clone().into_bytes();
        fields.push(("User-Agent".to_owned(), name));
    }
    fields.extend(
        request
            .login
            .as_ref()
            .map(|(name, password)| login(name, password)),
    );
    Ok(get(&BySystem, &request.url, fields, LARGEST).await?.body)
}

/// The field that says who asks.
pub fn login(name: &str, password: &str) -> (String, Vec<u8>) {
    let login = crate::base64::encode(format!("{name}:{password}").as_bytes());
    (
        "Authorization".to_owned(),
        format!("Basic {login}").into_bytes(),
    )
}

/// Asks for a page over connections that go one way, and follows where servers point.
pub async fn get(
    way: &impl Way,
    url: &str,
    mut fields: Vec<(String, Vec<u8>)>,
    room: usize,
) -> io::Result<Answer> {
    let no_url = |_: String| io::Error::other(url::NO_URL);
    let mut url = Url::parse(url).map_err(no_url)?;
    if !fields
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("Accept-Encoding"))
    {
        fields.push(("Accept-Encoding".to_owned(), b"gzip".to_vec()));
    }
    for _ in 0..=HOPS {
        let is_plain = url.scheme == "http";
        if !is_plain && url.scheme != "https" {
            let scheme = &url.scheme;
            return Err(io::Error::other(format!(
                "unsupported protocol scheme \"{scheme}\""
            )));
        }
        let port = match url.port() {
            "" if is_plain => 80,
            "" => 443,
            port => port.parse().map_err(io::Error::other)?,
        };
        let stream = way.open(url.name(), port).await?;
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
        let (mut answer, _) = link.ask(&asked, room).await?;
        if answer.get("Content-Encoding").eq_ignore_ascii_case("gzip") && !answer.body.is_empty() {
            let body = gzip::read(&answer.body, room);
            answer.body = body.ok_or_else(|| io::Error::other("gzip: invalid header"))?;
        }
        let place = answer.get("Location");
        if !matches!(answer.status, 301 | 302 | 303 | 307 | 308) || place.is_empty() {
            return Ok(answer);
        }
        let next = url.join(place).map_err(no_url)?;
        if !may_know_login(&url, &next) {
            fields.retain(|(name, _)| !name.eq_ignore_ascii_case("Authorization"));
        }
        url = next;
    }
    Err(io::Error::other(format!("stopped after {HOPS} redirects")))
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
            "Host: 127.0.0.1:{port}\r\nUser-Agent: test\r\nAuthorization: Basic bWU6cHc=\r\n\
             Accept-Encoding: gzip\r\n\r\n"
        );
        assert_eq!(asked[0], format!("GET /x/a HTTP/1.1\r\n{fields}"));
        assert_eq!(asked[1], format!("GET /b?c=d HTTP/1.1\r\n{fields}"));
    }
}
