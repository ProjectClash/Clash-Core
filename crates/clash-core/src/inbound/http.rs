//! HTTP: `CONNECT`, and requests for whole addresses.

use std::io;
use std::pin::pin;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use super::{Client, join::join, relay};
use crate::base64::{Letters, decode, encode};
use crate::http1::{Body, Head, copy_body};
use crate::net::split_host_port;
use crate::rules::Inbound;
use crate::stream::{BoxStream, Peekable};
use crate::tunnel::Guard;
use crate::url::Url;

/// A connection to a server that may take more requests.
struct Server {
    address: (String, u16),
    user: String,
    stream: Peekable<BoxStream>,
    guard: Guard,
}

impl Server {
    /// Whether the server still waits for a request, as far as is known without asking it.
    async fn is_open(&mut self) -> bool {
        tokio::select! {
            biased;
            // Someone else ended the connection.
            () = self.guard.open.closed() => false,
            // The server ended it, or says what nobody asked for.
            _ = self.stream.more() => false,
            () = std::future::ready(()) => true,
        }
    }
}

pub async fn serve(client: &Client, mut stream: Peekable<TcpStream>) -> io::Result<()> {
    let mut is_trusted = client.users.is_empty();
    let mut server: Option<Server> = None;
    loop {
        if let Some(kept) = &server
            && stream.held().is_empty()
        {
            let is_closed = tokio::select! {
                more = stream.more() => {
                    more?;
                    false
                }
                () = kept.guard.open.closed() => true,
            };
            if is_closed {
                server = None;
            }
        }
        let Some(mut request) = Head::read(&mut stream).await? else {
            return Ok(());
        };
        let [method, address, version] = request.line.clone();
        if !request.is_request() {
            return Ok(());
        }
        let stays = request
            .get("Proxy-Connection")
            .trim()
            .eq_ignore_ascii_case("keep-alive");
        let (refused, user) = log_in(client, &request);
        if refused.is_none() {
            is_trusted = true;
        }
        if let Some(status) = refused.filter(|_| !is_trusted) {
            if refuse(&mut stream, &request, status, stays).await? {
                continue;
            }
            return Ok(());
        }

        if method == "CONNECT" {
            let url = Url::of_request(&format!("http://{address}")).map_err(io::Error::other)?;
            let port = match url.port() {
                "" => Ok(80),
                port => port.parse::<u16>(),
            };
            stream
                .write_all(format!("{version} 200 Connection established\r\n\r\n").as_bytes())
                .await?;
            let Ok(port) = port else { return Ok(()) };
            let name = url.name().trim_end_matches('.');
            let session = client.session(Inbound::Https, name, port, &user);
            relay(client, session, stream).await;
            return Ok(());
        }

        let url = Url::of_request(&address).map_err(io::Error::other)?;
        let is_upgrade = request.lists("Connection", "Upgrade");
        let host = match request.get("Host") {
            "" => &url.host,
            host => host,
        };
        let host = host.strip_suffix(":80").unwrap_or(host).to_owned();
        if is_upgrade && host.is_empty() {
            return Ok(());
        }
        // An upgrade goes by its host alone.
        if !is_upgrade && (url.scheme.is_empty() || host.is_empty()) {
            if refuse(&mut stream, &request, "400 Bad Request", stays).await? {
                continue;
            }
            return Ok(());
        }
        let (name, port) = match split_host_port(&host) {
            // The reference does without a port in an upgrade as well, but not with an empty one.
            Ok((name, "")) if !is_upgrade => (name, Some(80)),
            Ok((name, port)) => (name, number(port)),
            Err(_) => (host.trim_matches(['[', ']']), Some(80)),
        };
        if is_upgrade && port.is_none() {
            return Ok(());
        }
        let target = (name.to_owned(), port.unwrap_or_default());

        let body = request.request_body()?;
        let closes = request.closes(&version);
        if is_upgrade {
            request.remove_proxy_fields();
        } else {
            request.remove_hop_fields();
            if let Some((name, password)) = &url.user
                && request.get("Authorization").is_empty()
            {
                let login = format!("{name}:{}", password.as_deref().unwrap_or_default());
                let login = encode(login.as_bytes());
                request.set("Authorization", format!("Basic {login}"));
            }
        }
        request.remove("Content-Length");
        request.set("Host", host.as_bytes());
        match body {
            Body::Length(length) => request.set("Content-Length", length.to_string()),
            Body::Chunked { .. } => request.set("Transfer-Encoding", "chunked"),
            _ if ["POST", "PUT", "PATCH"].contains(&&*method) => request.set("Content-Length", "0"),
            _ => {}
        }
        if closes && !is_upgrade {
            request.set("Connection", "close");
        }
        request.line = [method.clone(), url.path_and_query(), "HTTP/1.1".to_owned()];

        // A field with an odd name could be read in two ways. `https:` is refused, as parity/README.md says.
        let is_plain = if is_upgrade {
            ["", "http", "ws"].contains(&&*url.scheme)
        } else {
            url.scheme == "http"
        };
        let may_go = is_plain && port.is_some() && request.has_plain_names();
        let mut kept = server
            .take_if(|_| may_go)
            .filter(|server| server.address == target && server.user == user);
        if let Some(server) = &mut kept
            && !server.is_open().await
        {
            kept = None;
        }
        // The server may close it at this very moment. Only what changes nothing can be sent again.
        let is_repeatable = body == Body::None && REPEATABLE.contains(&&*method);
        let (mut sent, mut is_new) = (None, kept.is_none());
        if let Some(mut kept) = kept {
            match ask(&mut stream, &mut kept, &request, body).await {
                Ok(answered) => sent = Some((kept, answered)),
                Err(Broken::Client(why)) => return Err(why),
                Err(Broken::Server) => is_new = is_repeatable,
            }
        }
        if is_new && may_go {
            let session = client.session(Inbound::Http, &target.0, target.1, &user);
            if let Some((guard, opened)) = client.hub.now().open(session).await {
                let mut opened = Server {
                    address: target,
                    user,
                    stream: Peekable::new(opened),
                    guard,
                };
                match ask(&mut stream, &mut opened, &request, body).await {
                    Ok(answered) => sent = Some((opened, answered)),
                    Err(Broken::Client(why)) => return Err(why),
                    Err(Broken::Server) => {}
                }
            }
        }
        // An answer without a clear end is none.
        let sent = sent.and_then(|(opened, (head, is_all))| {
            let body = head.answer_body(&method).ok()?;
            Some((opened, head, body, is_all))
        });
        let Some((mut opened, mut head, answer_body, is_all)) = sent else {
            if is_upgrade && may_go {
                return Ok(());
            }
            answer(&mut stream, &version, "502 Bad Gateway", stays).await?;
            // It is not known how much of the body is still on its way.
            if !stays || body != Body::None {
                return Ok(());
            }
            continue;
        };
        if is_upgrade {
            return upgrade(stream, opened, head).await;
        }

        let body = answer_body;
        let server_closes = head.closes(&head.line[0]) || body == Body::UntilClose;
        head.remove_hop_fields();
        let has_length = matches!(body, Body::Length(length) if length > 0);
        // What the server did not wait for is in the way of the next request.
        let is_end = !is_all || !(stays && has_length) && (server_closes || !stays);
        // Two lengths, or both kinds of an end, could be read in two ways.
        match body {
            Body::Chunked { .. } => {
                head.remove("Content-Length");
                head.set("Transfer-Encoding", "chunked");
            }
            Body::Length(length) => head.set("Content-Length", length.to_string()),
            _ => {}
        }
        if is_end {
            head.set("Connection", "close");
        } else {
            head.set("Proxy-Connection", "keep-alive");
            head.set("Connection", "keep-alive");
            head.set("Keep-Alive", "timeout=4");
        }
        let (mut reader, mut writer) = stream.split();
        writer.write_all(&head.write()).await?;
        tokio::select! {
            biased;
            // Once all of it is there, whatever ends the connection to the server is nothing to the client.
            copied = copy_body(&mut opened.stream, &mut writer, body) => copied?,
            () = gone(&mut reader), if is_all => return Ok(()),
            () = opened.guard.open.closed() => return Ok(()),
        }
        let ahead = reader.take_held(usize::MAX);
        drop((reader, writer));
        stream.rejoin(ahead);
        if is_end {
            return Ok(());
        }
        if !server_closes && !closes {
            server = Some(opened);
        }
    }
}

/// Reads a port, which is digits alone.
fn number(port: &str) -> Option<u16> {
    let is_number = port.bytes().all(|byte| byte.is_ascii_digit());
    port.parse().ok().filter(|_| is_number)
}

enum Broken {
    Client(io::Error),
    Server,
}

/// Whether a body broke off, or is none, and that not because of the server.
fn is_of_client(why: &io::Error) -> bool {
    matches!(
        why.kind(),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::InvalidData
    )
}

/// Requests that change nothing, so that they do no harm if they come twice.
const REPEATABLE: [&str; 4] = ["GET", "HEAD", "OPTIONS", "TRACE"];
/// How long a server may take to say that it wants the body.
const WANTS_BODY: Duration = Duration::from_secs(1);
/// How much of a connection that was upgraded is held on its way through, for each direction.
const UPGRADED: usize = 8 * 1024;
/// How much a client may send ahead before it is not listened to.
const AHEAD: usize = 1 << 16;

/// Waits until a client leaves. Holds what it sends ahead.
async fn gone<S: AsyncRead + Unpin>(client: &mut Peekable<S>) {
    while matches!(client.more().await, Ok(count) if count > 0) {
        if client.held().len() > AHEAD {
            return std::future::pending().await;
        }
    }
}

/// Reads the head of an answer. Those that only say that it takes a while are left out.
async fn last_answer<S: AsyncRead + Unpin>(server: &mut Peekable<S>) -> Result<Head, Broken> {
    loop {
        let head = Head::read_answer(server)
            .await
            .map_err(|_| Broken::Server)?;
        if !head.line[1].starts_with('1') || head.line[1] == "101" {
            return Ok(head);
        }
    }
}

/// Sends a request and waits for the head of the answer, unless the client leaves. Tells whether all of the body was
/// sent: a server may answer before that.
async fn ask(
    client: &mut Peekable<TcpStream>,
    server: &mut Server,
    request: &Head,
    body: Body,
) -> Result<(Head, bool), Broken> {
    let server = &mut server.stream;
    let sent = async {
        server.write_all(&request.write()).await?;
        server.flush().await
    };
    sent.await.map_err(|_: io::Error| Broken::Server)?;
    if request.lists("Expect", "100-continue") && body != Body::None {
        // The server decides whether it wants the body. One that says nothing may not know of this.
        if let Ok(head) = timeout(WANTS_BODY, Head::read_answer(server)).await {
            let head = head.map_err(|_| Broken::Server)?;
            if !head.line[1].starts_with('1') {
                return Ok((head, false));
            }
        }
        client
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .map_err(Broken::Client)?;
    }
    if body != Body::None {
        let (mut reader, mut writer) = server.split();
        let answered = {
            let mut sent = pin!(copy_body(client, &mut writer, body));
            tokio::select! {
                biased;
                sent = &mut sent => Err(sent),
                head = last_answer(&mut reader) => Ok(head?),
            }
        };
        let is_all = match answered {
            Ok(head) => {
                let held = reader.take_held(usize::MAX);
                drop((reader, writer));
                server.rejoin(held);
                return Ok((head, false));
            }
            Err(Ok(())) => writer.flush().await.is_ok(),
            // What the client sends makes no sense, or it left in the middle.
            Err(Err(why)) if is_of_client(&why) => return Err(Broken::Client(why)),
            Err(Err(_)) => false,
        };
        let held = reader.take_held(usize::MAX);
        drop((reader, writer));
        server.rejoin(held);
        if !is_all {
            // The server takes no more. There may be an answer all the same.
            return tokio::select! {
                biased;
                head = last_answer(server) => Ok((head?, false)),
                () = gone(client) => Err(Broken::Client(io::ErrorKind::UnexpectedEof.into())),
            };
        }
    }
    let head = tokio::select! {
        head = last_answer(server) => head?,
        () = gone(client) => return Err(Broken::Client(io::ErrorKind::UnexpectedEof.into())),
    };
    Ok((head, true))
}

/// Passes on the answer to an upgrade, and after that whatever both sides say.
async fn upgrade(
    mut client: Peekable<TcpStream>,
    mut server: Server,
    mut head: Head,
) -> io::Result<()> {
    head.remove_proxy_fields();
    client.write_all(&head.write()).await?;
    if head.line[1] != "101" {
        let body = head.answer_body("GET")?;
        return copy_body(&mut server.stream, &mut client, body).await;
    }
    tokio::select! {
        () = join(&mut client, server.stream, UPGRADED) => {}
        () = server.guard.open.closed() => {}
    }
    Ok(())
}

/// Finds who is asking. Gives what the client is refused with, too.
fn log_in(client: &Client, request: &Head) -> (Option<&'static str>, String) {
    let login = request.get("Proxy-Authorization");
    let login = login
        .split_at_checked(6)
        .filter(|(kind, _)| kind.eq_ignore_ascii_case("Basic "));
    let login = login.map(|(_, login)| login).unwrap_or_default();
    if login.is_empty() && !client.users.is_empty() {
        return (Some("407 Proxy Authentication Required"), String::new());
    }
    let read = decode(login.as_bytes(), Letters::Standard, true)
        .ok()
        .map(crate::base64::to_text);
    let (user, password) = read
        .as_deref()
        .and_then(|login| login.split_once(':'))
        .unwrap_or_default();
    if client.users.is_empty() || client.users.knows(user, password) {
        return (None, user.to_owned());
    }
    (client.hub.now())
        .log
        .info(|| format!("Auth failed from {}", client.from));
    (Some("403 Forbidden"), user.to_owned())
}

/// Answers a request that goes nowhere. Tells whether another one may follow.
async fn refuse(
    stream: &mut Peekable<TcpStream>,
    request: &Head,
    status: &str,
    stays: bool,
) -> io::Result<bool> {
    // What the client sent along is in the way of its next request.
    let body = request.request_body()?;
    // A client that asks first may send its body now, or not. Nobody could tell it from the next request.
    let stays = stays && !request.lists("Expect", "100-continue");
    answer(stream, &request.line[2], status, stays).await?;
    if stays {
        copy_body(stream, &mut tokio::io::sink(), body).await?;
    } else {
        // The system would take the answer back if something came that nobody reads.
        stream.shutdown().await?;
        let _ = timeout(WANTS_BODY, copy_body(stream, &mut tokio::io::sink(), body)).await;
    }
    Ok(stays)
}

/// Answers in place of a server.
async fn answer(
    stream: &mut Peekable<TcpStream>,
    version: &str,
    status: &str,
    stays: bool,
) -> io::Result<()> {
    let mut text = format!("{version} {status}\r\n");
    if status.starts_with("407") {
        text.push_str("Proxy-Authenticate: Basic\r\n");
    }
    text.push_str(if stays {
        "Proxy-Connection: keep-alive\r\nConnection: keep-alive\r\nKeep-Alive: timeout=4\r\n"
    } else {
        "Connection: close\r\n"
    });
    text.push_str("Content-Length: 0\r\n\r\n");
    stream.write_all(text.as_bytes()).await
}
