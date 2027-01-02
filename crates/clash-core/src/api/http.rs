//! What clients of the API ask, and how they are answered.

use std::io;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use super::feed::Feed;
use super::{Door, routes, socket};
use crate::http1::{Body, Head, read_body};
use crate::stream::{Peekable, Stream};
use crate::time;
use crate::url::{Query, unescape_path};

/// How much a client may send with a request. A profile may be long.
const LARGEST: usize = 64 << 20;
/// How much is read of what nobody wants to know.
const SHORT: u64 = 256 << 10;
/// How long a connection may stay open while nothing is asked.
const IDLE: Duration = Duration::from_secs(300);

/// What a client asks.
pub struct Asked {
    pub head: Head,
    /// The parts of the path, not escaped any more. The last is empty if there is a slash at the end.
    pub path: Vec<String>,
    pub query: Query,
    pub body: Vec<u8>,
}

impl Asked {
    pub fn method(&self) -> &str {
        &self.head.line[0]
    }

    /// Whether the client wants to go on as a WebSocket.
    pub fn is_socket(&self) -> bool {
        self.head.get("Upgrade") == "websocket"
    }
}

/// What a client gets.
pub struct Whole {
    pub status: u16,
    pub fields: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

impl Whole {
    pub fn empty(status: u16) -> Self {
        Self {
            status,
            fields: Vec::new(),
            body: Vec::new(),
        }
    }

    pub fn json(status: u16, value: &Value) -> Self {
        let mut body = value.to_string().into_bytes();
        body.push(b'\n');
        Self::bytes(status, "application/json", body)
    }

    /// Says what went wrong.
    pub fn error(status: u16, why: &str) -> Self {
        Self::json(status, &json!({"message": why}))
    }

    pub fn text(status: u16, text: &str) -> Self {
        Self::bytes(
            status,
            "text/plain; charset=utf-8",
            text.as_bytes().to_vec(),
        )
    }

    pub fn bytes(status: u16, kind: &str, body: Vec<u8>) -> Self {
        Self {
            status,
            fields: vec![("Content-Type", kind.to_owned())],
            body,
        }
    }
}

/// An answer.
pub enum Reply {
    /// It is all there.
    Whole(Whole),
    /// A file, with its length.
    File(Whole, tokio::fs::File, u64),
    /// It goes on for as long as the client listens.
    Feed(Feed),
}

impl From<Whole> for Reply {
    fn from(whole: Whole) -> Self {
        Self::Whole(whole)
    }
}

/// Writes the head of an answer.
fn head(status: u16, fields: &[(&'static str, String)], length: Option<u64>) -> Head {
    let known = http::StatusCode::from_u16(status).ok();
    let words = known
        .and_then(|status| status.canonical_reason())
        .unwrap_or("");
    let mut head = Head {
        line: ["HTTP/1.1".to_owned(), status.to_string(), words.to_owned()],
        fields: Vec::with_capacity(fields.len() + 2),
    };
    for (name, value) in fields {
        head.fields
            .push(((*name).to_owned(), value.clone().into_bytes()));
    }
    head.set("Date", time::for_http(SystemTime::now()));
    if let Some(length) = length.filter(|_| status != 204 && status != 304) {
        head.set("Content-Length", length.to_string());
    }
    head
}

/// Answers what comes over a connection, one request after the other.
pub async fn serve<S: Stream>(door: &Arc<Door>, stream: S) -> io::Result<()> {
    let mut stream = Peekable::new(stream);
    loop {
        let read = timeout(IDLE, Head::read(&mut stream)).await?;
        let read = match read {
            Ok(None) => return Ok(()),
            Ok(Some(read)) => split(read),
            Err(why) if why.kind() == io::ErrorKind::InvalidData => None,
            Err(why) => return Err(why),
        };
        let Some((mut asked, body)) = read else {
            let refused = Whole::text(400, "400 Bad Request");
            return write(&mut stream, &refused, true, false).await;
        };
        let version = asked.head.line[2].clone();
        let mut closes = asked.head.closes(&version);
        let mut fields = Vec::new();
        let early = before(door, &asked, &mut fields);
        let mut reply = if let Some(early) = early {
            // Nobody listens to the rest of what was asked. If it is long, that takes longer than a new connection.
            match body {
                Body::None => {}
                Body::Length(length) if length <= SHORT => {
                    drop(read_body(&mut stream, body, LARGEST).await?)
                }
                _ => closes = true,
            }
            Reply::Whole(early)
        } else {
            if asked.head.lists("Expect", "100-continue") && body != Body::None {
                stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
                stream.flush().await?;
            }
            let Ok(sent) = read_body(&mut stream, body, LARGEST).await else {
                let refused = Whole::text(400, "400 Bad Request");
                return write(&mut stream, &refused, true, false).await;
            };
            asked.body = sent;
            routes::answer(door, &asked).await
        };
        let is_head = asked.method() == "HEAD";
        match &mut reply {
            Reply::Whole(whole) => {
                whole.fields.extend(fields);
                write(&mut stream, whole, closes, is_head).await?;
            }
            Reply::File(whole, file, length) => {
                whole.fields.extend(fields);
                let mut head = head(whole.status, &whole.fields, Some(*length));
                if closes {
                    head.set("Connection", "close");
                }
                stream.write_all(&head.write()).await?;
                if !is_head {
                    tokio::io::copy(&mut file.take(*length), &mut stream).await?;
                }
                stream.flush().await?;
            }
            Reply::Feed(feed) if asked.is_socket() => match socket::accept(&asked) {
                Ok(accepted) => {
                    stream.write_all(&accepted.write()).await?;
                    stream.flush().await?;
                    return socket::serve(stream, feed).await;
                }
                Err(mut refused) => {
                    refused.fields.extend(fields);
                    write(&mut stream, &refused, closes, false).await?;
                }
            },
            Reply::Feed(feed) => {
                fields.push(("Content-Type", "application/json".to_owned()));
                return follow(&mut stream, feed, &fields, asked.head.is_new(&version)).await;
            }
        }
        if closes {
            return Ok(());
        }
    }
}

/// Reads what is asked from its head.
fn split(head: Head) -> Option<(Asked, Body)> {
    let body = head.request_body().ok()?;
    if matches!(body, Body::Length(length) if length > LARGEST as u64) {
        return None;
    }
    let place = head.line[1].clone();
    if !head.is_request() || !head.line[2].starts_with("HTTP/1.") || !head.has_plain_names() {
        return None;
    }
    // Some write the whole address.
    let place = match place.split_once("://") {
        Some((_, rest)) if !place.starts_with('/') => rest.find('/').map_or("/", |at| &rest[at..]),
        _ => &*place,
    };
    let (path, query) = place.split_once('?').unwrap_or((place, ""));
    let path = path.strip_prefix('/')?.split('/').map(unescape_path);
    let asked = Asked {
        path: path.collect::<Result<_, _>>().ok()?,
        query: Query::parse(query).0,
        head,
        body: Vec::new(),
    };
    Some((asked, body))
}

async fn write<S: Stream>(
    stream: &mut Peekable<S>,
    whole: &Whole,
    closes: bool,
    is_head: bool,
) -> io::Result<()> {
    let mut head = head(whole.status, &whole.fields, Some(whole.body.len() as u64));
    if closes {
        head.set("Connection", "close");
    }
    let mut bytes = head.write();
    if !is_head {
        bytes.extend(&whole.body);
    }
    stream.write_all(&bytes).await?;
    stream.flush().await
}

/// Sends what comes, piece by piece, until the client goes.
async fn follow<S: Stream>(
    stream: &mut Peekable<S>,
    feed: &mut Feed,
    fields: &[(&'static str, String)],
    has_chunks: bool,
) -> io::Result<()> {
    let mut head = head(200, fields, None);
    if has_chunks {
        head.set("Transfer-Encoding", "chunked");
    } else {
        head.set("Connection", "close");
    }
    stream.write_all(&head.write()).await?;
    stream.flush().await?;
    loop {
        let piece = tokio::select! {
            piece = feed.next() => piece,
            // Nothing else is to come from the client. It may only go.
            more = stream.more() => match more? {
                0 => return Ok(()),
                _ => continue,
            },
        };
        let Some(piece) = piece else { break };
        let bytes = if has_chunks {
            format!("{:x}\r\n{piece}\r\n", piece.len())
        } else {
            piece
        };
        stream.write_all(bytes.as_bytes()).await?;
        stream.flush().await?;
    }
    if has_chunks {
        stream.write_all(b"0\r\n\r\n").await?;
    }
    stream.flush().await
}

/// Does what comes before every answer: web pages of others are kept away, and whoever does not know the secret. Gives
/// an answer if that is all there is to say.
fn before(door: &Door, asked: &Asked, fields: &mut Vec<(&'static str, String)>) -> Option<Whole> {
    let head = &asked.head;
    let origin = head.has("Origin").then(|| head.get("Origin"));
    let cors = &door.wanted.cors;
    let allows = |origin: &str| {
        let origin = origin.to_lowercase();
        cors.allow_origins.is_empty()
            || cors.allow_origins.iter().any(|allowed| {
                let allowed = allowed.to_lowercase();
                match allowed.split_once('*') {
                    Some((start, end)) => {
                        origin.len() >= start.len() + end.len()
                            && origin.starts_with(start)
                            && origin.ends_with(end)
                    }
                    None => origin == allowed,
                }
            })
    };
    let is_everyone =
        cors.allow_origins.is_empty() || cors.allow_origins.iter().any(|one| one == "*");
    let shown = |origin: &str| {
        if is_everyone {
            "*".to_owned()
        } else {
            origin.to_owned()
        }
    };
    let knows = |method: &str| {
        let method = method.to_uppercase();
        matches!(
            &*method,
            "OPTIONS" | "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
        )
    };
    let wanted = head.get("Access-Control-Request-Method");
    if let (Some(origin), "OPTIONS", false) = (origin, asked.method(), wanted.is_empty()) {
        // A browser asks whether a page may ask.
        let mut answer = Whole::empty(200);
        for name in [
            "Origin",
            "Access-Control-Request-Method",
            "Access-Control-Request-Headers",
        ] {
            answer.fields.push(("Vary", name.to_owned()));
        }
        let names: Vec<_> = (head.get("Access-Control-Request-Headers").split(','))
            .map(|name| canonical(name.trim()))
            .filter(|name| !name.is_empty())
            .collect();
        let is_known =
            |name: &String| matches!(&**name, "Content-Type" | "Authorization" | "Origin");
        if !allows(origin) || !knows(wanted) || !names.iter().all(is_known) {
            return Some(answer);
        }
        let mut add = |name, value| answer.fields.push((name, value));
        add("Access-Control-Allow-Origin", shown(origin));
        add("Access-Control-Allow-Methods", wanted.to_uppercase());
        if !names.is_empty() {
            add("Access-Control-Allow-Headers", names.join(", "));
        }
        if cors.allow_private_network
            && head.get("Access-Control-Request-Private-Network") == "true"
        {
            add("Access-Control-Allow-Private-Network", "true".to_owned());
        }
        add("Access-Control-Max-Age", "300".to_owned());
        return Some(answer);
    }
    fields.push(("Vary", "Origin".to_owned()));
    if let Some(origin) = origin.filter(|origin| allows(origin) && knows(asked.method())) {
        fields.push(("Access-Control-Allow-Origin", shown(origin)));
    }
    let secret = &door.wanted.secret;
    if !door.is_guarded || secret.is_empty() || routes::is_open(door, asked) {
        return None;
    }
    let token = asked.query.get("token");
    let is_known = if asked.is_socket() && !token.is_empty() {
        // A browser cannot add a field to the request for a WebSocket.
        is_same(token, secret)
    } else {
        let parts = head.get("Authorization").split_once(' ');
        parts.is_some_and(|(kind, token)| kind == "Bearer" && is_same(token, secret))
    };
    (!is_known).then(|| {
        let mut refused = Whole::error(401, "Unauthorized");
        refused.fields.append(fields);
        refused
    })
}

/// Compares two texts. How long that takes does not tell where they differ.
fn is_same(one: &str, other: &str) -> bool {
    let differs = one
        .bytes()
        .zip(other.bytes())
        .fold(0, |all, (one, other)| all | (one ^ other));
    one.len() == other.len() && std::hint::black_box(differs) == 0
}

/// The name of a field as it is usually written: `Content-Type`.
fn canonical(name: &str) -> String {
    let parts = name.split('-').map(|part| {
        let (first, rest) = part.split_at_checked(1).unwrap_or((part, ""));
        first.to_uppercase() + &rest.to_lowercase()
    });
    parts.collect::<Vec<_>>().join("-")
}

#[cfg(test)]
mod tests {
    use super::{canonical, is_same};

    #[test]
    fn names_and_secrets_are_compared() {
        assert_eq!(canonical("content-TYPE"), "Content-Type");
        assert_eq!(canonical("x--y"), "X--Y");
        assert!(is_same("abc", "abc") && is_same("", ""));
        for wrong in ["", "ab", "abcd", "abd", "xbc"] {
            assert!(!is_same(wrong, "abc"), "{wrong}");
        }
    }
}
