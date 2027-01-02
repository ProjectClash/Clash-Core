//! WebSockets, as far as the API needs them: it sends texts, and clients only say that they go.

use std::io;

use sha1::{Digest, Sha1};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf, split};
use tokio::sync::mpsc;

use super::feed::Feed;
use super::http::{Asked, Whole};
use crate::http1::Head;
use crate::stream::{Peekable, Stream};

/// What both ends add to the key, so that nobody answers by accident.
const SALT: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

const TEXT: u8 = 1;
const CLOSE: u8 = 8;
const PING: u8 = 9;
const PONG: u8 = 10;

/// Agrees to go on as a WebSocket.
///
/// # Errors
/// Returns what to say to a client that does not ask for it as it should.
pub fn accept(asked: &Asked) -> Result<Head, Whole> {
    let refuse =
        |status, why: &str| Err(Whole::text(status, &format!("handshake error: bad {why}")));
    let head = &asked.head;
    if asked.method() != "GET" {
        return refuse(405, "HTTP request method");
    }
    if !head.is_new(&head.line[2]) {
        return refuse(505, "HTTP protocol version");
    }
    if !head.get("Connection").to_lowercase().contains("upgrade") {
        return refuse(400, "Connection header");
    }
    let key = head.get("Sec-WebSocket-Key");
    if key.len() != 24 {
        return refuse(400, "Sec-WebSocket-Key header");
    }
    match head.get("Sec-WebSocket-Version") {
        "13" => {}
        "" => return refuse(400, "Sec-WebSocket-Version header"),
        _ => {
            return refuse(426, "Sec-WebSocket-Version header").map_err(|mut refused| {
                refused
                    .fields
                    .push(("Sec-WebSocket-Version", "13".to_owned()));
                refused
            });
        }
    }
    let answer =
        crate::base64::encode(&Sha1::new().chain_update(key).chain_update(SALT).finalize());
    let field = |name: &str, value: &str| (name.to_owned(), value.as_bytes().to_vec());
    Ok(Head {
        line: ["HTTP/1.1", "101", "Switching Protocols"].map(str::to_owned),
        fields: vec![
            field("Connection", "Upgrade"),
            field("Sec-Websocket-Accept", &answer),
            field("Upgrade", "websocket"),
        ],
    })
}

/// Writes one message.
fn message(kind: u8, bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![0x80 | kind];
    if bytes.len() < 126 {
        out.push(bytes.len() as u8);
    } else if let Ok(length) = u16::try_from(bytes.len()) {
        out.push(126);
        out.extend(length.to_be_bytes());
    } else {
        out.push(127);
        out.extend((bytes.len() as u64).to_be_bytes());
    }
    out.extend(bytes);
    out
}

/// Sends what comes, until either end goes.
pub async fn serve<S: Stream>(stream: Peekable<S>, feed: &mut Feed) -> io::Result<()> {
    let (reader, writer) = split(stream);
    // What the client is told beside: that it was heard.
    let (sender, answers) = mpsc::channel(4);
    tokio::select! {
        heard = listen(reader, sender) => heard,
        sent = send(writer, feed, answers) => sent,
    }
}

async fn send<S: Stream>(
    mut writer: WriteHalf<Peekable<S>>,
    feed: &mut Feed,
    mut answers: mpsc::Receiver<Vec<u8>>,
) -> io::Result<()> {
    loop {
        let bytes = tokio::select! {
            piece = feed.next() => match piece {
                Some(piece) => message(TEXT, piece.as_bytes()),
                None => return writer.shutdown().await,
            },
            Some(answer) = answers.recv() => answer,
        };
        writer.write_all(&bytes).await?;
        writer.flush().await?;
        if bytes[0] == 0x80 | CLOSE {
            return writer.shutdown().await;
        }
    }
}

/// Hears what the client says. It ends with the connection.
async fn listen<S: Stream>(
    mut reader: ReadHalf<Peekable<S>>,
    answers: mpsc::Sender<Vec<u8>>,
) -> io::Result<()> {
    loop {
        let (kind, second) = (reader.read_u8().await? & 15, reader.read_u8().await?);
        let length = match second & 127 {
            126 => u64::from(reader.read_u16().await?),
            127 => reader.read_u64().await?,
            length => u64::from(length),
        };
        let mut mask = [0; 4];
        if second & 128 != 0 {
            reader.read_exact(&mut mask).await?;
        }
        if kind < CLOSE {
            // Nobody listens to that.
            let mut rest = (&mut reader).take(length);
            tokio::io::copy(&mut rest, &mut tokio::io::sink()).await?;
            continue;
        }
        if length > 125 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut bytes = vec![0; length as usize];
        reader.read_exact(&mut bytes).await?;
        for (byte, mask) in bytes.iter_mut().zip(mask.iter().cycle()) {
            *byte ^= mask;
        }
        let answer = match kind {
            CLOSE => message(CLOSE, &bytes),
            PING => message(PONG, &bytes),
            _ => continue,
        };
        if answers.send(answer).await.is_err() {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::message;

    #[test]
    fn long_messages_have_long_lengths() {
        assert_eq!(message(1, b"hi"), [0x81, 2, b'h', b'i']);
        assert_eq!(message(1, &[0; 126])[..4], [0x81, 126, 0, 126]);
        assert_eq!(
            message(1, &[0; 65536])[..10],
            [0x81, 127, 0, 0, 0, 0, 0, 1, 0, 0]
        );
    }
}
