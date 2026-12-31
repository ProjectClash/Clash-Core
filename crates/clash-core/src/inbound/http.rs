//! HTTP: `CONNECT`, and requests for whole addresses.

use std::io;

use tokio::io::{AsyncWriteExt, copy_bidirectional};
use tokio::net::TcpStream;

use super::{Client, relay};
use crate::base64::{Letters, decode};
use crate::http1::{Body, Head, copy_body};
use crate::net::split_host_port;
use crate::rules::Inbound;
use crate::stream::{BoxStream, Peekable};
use crate::tunnel::Guard;
use crate::url::Url;

/// A connection to a server that may take more requests.
struct Server<'a> {
    address: (String, u16),
    user: String,
    stream: Peekable<BoxStream>,
    guard: Guard<'a>,
}

pub async fn serve(client: &Client, mut stream: Peekable<TcpStream>) -> io::Result<()> {
    let mut is_trusted = client.users.is_empty();
    let mut server: Option<Server<'_>> = None;
    loop {
        let Some(mut request) = Head::read(&mut stream).await? else {
            return Ok(());
        };
        let [method, address, version] = request.line.clone();
        if !version.starts_with("HTTP/") {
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
            // What the client sent along is in the way of its next request.
            let body = request.request_body()?;
            answer(&mut stream, &version, status, stays).await?;
            if !stays {
                return Ok(());
            }
            copy_body(&mut stream, &mut tokio::io::sink(), body).await?;
            continue;
        }

        if method == "CONNECT" {
            let url = Url::of_request(&format!("http://{address}")).map_err(io::Error::other)?;
            let port = url.port().parse().unwrap_or(80);
            stream
                .write_all(format!("{version} 200 Connection established\r\n\r\n").as_bytes())
                .await?;
            let session = client.session(Inbound::Https, url.name(), port, &user);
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
        if url.scheme.is_empty() || host.is_empty() {
            let body = request.request_body()?;
            answer(&mut stream, &version, "400 Bad Request", stays).await?;
            if !stays {
                return Ok(());
            }
            copy_body(&mut stream, &mut tokio::io::sink(), body).await?;
            continue;
        }
        let target = match split_host_port(&host) {
            Ok((name, port)) => (name.to_owned(), port.parse().unwrap_or(0)),
            Err(_) => (host.trim_matches(['[', ']']).to_owned(), 80),
        };

        let body = request.request_body()?;
        let closes = request.closes(&version);
        if is_upgrade {
            request.remove_proxy_fields();
        } else {
            request.remove_hop_fields();
        }
        request.remove("Content-Length");
        request.set("Host", host.as_bytes());
        match body {
            Body::Length(length) => request.set("Content-Length", length.to_string()),
            Body::Chunked => request.set("Transfer-Encoding", "chunked"),
            _ if ["POST", "PUT", "PATCH"].contains(&&*method) => request.set("Content-Length", "0"),
            _ => {}
        }
        if closes && !is_upgrade {
            request.set("Connection", "close");
        }
        request.line = [method.clone(), url.path_and_query(), "HTTP/1.1".to_owned()];

        let kept = server
            .take()
            .filter(|server| server.address == target && server.user == user);
        let sent = match kept {
            // The server may have closed it in the meantime. Only a request without a body can be sent again.
            Some(mut kept) if body == Body::None => {
                match ask(&mut stream, &mut kept, &request, body).await {
                    Ok(head) => Some((kept, head)),
                    Err(Broken::Client(why)) => return Err(why),
                    Err(Broken::Server) => None,
                }
            }
            _ => None,
        };
        let sent = match sent {
            Some(sent) => Some(sent),
            // A field with an odd name could be read in two ways. `https:` is not spoken yet.
            None if url.scheme == "http" && request.has_plain_names() => {
                let session = client.session(Inbound::Http, &target.0, target.1, &user);
                match client.tunnel.open(session).await {
                    None => None,
                    Some((guard, opened)) => {
                        let mut opened = Server {
                            address: target,
                            user,
                            stream: Peekable::new(opened),
                            guard,
                        };
                        match ask(&mut stream, &mut opened, &request, body).await {
                            Ok(head) => Some((opened, head)),
                            Err(Broken::Client(why)) => return Err(why),
                            Err(Broken::Server) => None,
                        }
                    }
                }
            }
            None => None,
        };
        let Some((mut opened, mut head)) = sent else {
            if is_upgrade {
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

        let body = head.answer_body(&method)?;
        let server_closes = head.closes(&head.line[0]) || body == Body::UntilClose;
        head.remove_hop_fields();
        let has_length = matches!(body, Body::Length(length) if length > 0);
        let is_end = !(stays && has_length) && (server_closes || !stays);
        if body == Body::Chunked {
            head.set("Transfer-Encoding", "chunked");
        }
        if is_end {
            head.set("Connection", "close");
        } else {
            head.set("Proxy-Connection", "keep-alive");
            head.set("Connection", "keep-alive");
            head.set("Keep-Alive", "timeout=4");
        }
        stream.write_all(&head.write()).await?;
        tokio::select! {
            copied = copy_body(&mut opened.stream, &mut stream, body) => copied?,
            () = opened.guard.open.closed() => return Ok(()),
        }
        if is_end {
            return Ok(());
        }
        if !server_closes && !closes {
            server = Some(opened);
        }
    }
}

enum Broken {
    Client(io::Error),
    Server,
}

/// Sends a request and waits for the head of the answer, unless the client leaves.
async fn ask(
    client: &mut Peekable<TcpStream>,
    server: &mut Server<'_>,
    request: &Head,
    body: Body,
) -> Result<Head, Broken> {
    let server = &mut server.stream;
    server
        .write_all(&request.write())
        .await
        .map_err(|_| Broken::Server)?;
    if request.lists("Expect", "100-continue") {
        // The server decides whether it wants the body.
        let head = Head::read_answer(server)
            .await
            .map_err(|_| Broken::Server)?;
        if head.line[1] != "100" {
            return Ok(head);
        }
        client
            .write_all(&head.write())
            .await
            .map_err(Broken::Client)?;
    }
    // An error may be on either side. If it is the server's, there may be an answer all the same.
    let _ = copy_body(client, server, body).await;
    loop {
        let head = tokio::select! {
            head = Head::read_answer(server) => head,
            left = client.more() => match left {
                Ok(0) => return Err(Broken::Client(io::ErrorKind::UnexpectedEof.into())),
                Err(why) => return Err(Broken::Client(why)),
                // It is ahead with its next request.
                Ok(_) => Head::read_answer(server).await,
            },
        };
        let head = head.map_err(|_| Broken::Server)?;
        // These only say that the answer takes a while.
        if !head.line[1].starts_with('1') || head.line[1] == "101" {
            return Ok(head);
        }
    }
}

/// Passes on the answer to an upgrade, and after that whatever both sides say.
async fn upgrade(
    mut client: Peekable<TcpStream>,
    mut server: Server<'_>,
    mut head: Head,
) -> io::Result<()> {
    head.remove_proxy_fields();
    client.write_all(&head.write()).await?;
    if head.line[1] != "101" {
        let body = head.answer_body("GET")?;
        return copy_body(&mut server.stream, &mut client, body).await;
    }
    tokio::select! {
        _ = copy_bidirectional(&mut client, &mut server.stream) => {}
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
    client
        .tunnel
        .log
        .info(|| format!("Auth failed from {}", client.from));
    (Some("403 Forbidden"), user.to_owned())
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
