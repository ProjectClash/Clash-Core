//! A client of the API, as the oracle has one.

use std::io;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;

const PATIENCE: Duration = Duration::from_secs(7);

/// Whether a text has digits and marks where a pattern has `0` and those marks.
fn looks_like(text: &str, pattern: &str) -> bool {
    text.len() == pattern.len()
        && text
            .bytes()
            .zip(pattern.bytes())
            .all(|(one, wanted)| match wanted {
                b'0' => one.is_ascii_digit(),
                b'x' => one.is_ascii_digit() || (b'a'..=b'f').contains(&one),
                _ => one == wanted,
            })
}

/// Puts a word in the place of what differs each time.
fn steady(key: &str, value: Value) -> Value {
    match value {
        Value::Object(fields) => {
            let fields = fields.into_iter();
            fields
                .map(|(key, value)| (key.clone(), steady(&key, value)))
                .collect()
        }
        Value::Array(all) => {
            let mut all: Vec<_> = all.into_iter().map(|one| steady(key, one)).collect();
            if key == "connections" {
                // They are on the list in no order.
                all.sort_by_key(Value::to_string);
            }
            all.into()
        }
        Value::String(text) => {
            let is_moment = text
                .get(..19)
                .is_some_and(|start| looks_like(start, "0000-00-00T00:00:00"));
            let word = if looks_like(&text, "xxxxxxxx-xxxx-4xxx-xxxx-xxxxxxxxxxxx") {
                "<id>"
            } else if looks_like(&text, "00:00:00") {
                "<time>"
            } else if key == "sourcePort" {
                "<port>"
            } else if is_moment {
                match &text[..4] {
                    "0001" => "<0001>",
                    "1970" => "<1970>",
                    _ => "<time>",
                }
            } else {
                return text.into();
            };
            word.into()
        }
        Value::Number(number)
            if key == "memory"
                || matches!(key, "delay" | "inuse") && number.as_f64() > Some(0.0) =>
        {
            "<some>".into()
        }
        other => other,
    }
}

/// Writes JSON with its keys in order. What is no JSON stays as it is.
fn in_order(path: &str, body: &[u8]) -> String {
    let Ok(value) = serde_json::from_slice(body) else {
        return String::from_utf8_lossy(body).into_owned();
    };
    // The answer to a test names proxies and their delays.
    let key = if path.contains("/delay") { "delay" } else { "" };
    let mut value = match value {
        Value::Object(fields) if key == "delay" => fields
            .into_iter()
            .map(|(name, value)| (name, steady(key, value)))
            .collect(),
        value => steady("", value),
    };
    if let Some(all) = value.get_mut("proxies").and_then(Value::as_array_mut)
        && path.starts_with("/group")
    {
        // The reference gives them in another order each time.
        all.sort_by_key(|one| one["name"].as_str().map(str::to_owned));
    }
    value.to_string()
}

struct Answer {
    stream: BufReader<TcpStream>,
    line: String,
    fields: Vec<String>,
}

impl Answer {
    fn get(&self, name: &str) -> &str {
        let find = |field: &'_ String| {
            field
                .strip_prefix(name)
                .and_then(|rest| rest.strip_prefix(": "))
                .map(str::len)
        };
        let found = self
            .fields
            .iter()
            .find_map(|field| find(field).map(|length| &field[field.len() - length..]));
        found.unwrap_or("")
    }

    /// Shows the head without what differs each time.
    fn about(&self) -> String {
        let line = self.line.strip_prefix("HTTP/1.1 ").unwrap_or(&self.line);
        let is_steady = |field: &&String| {
            ![
                "date: ",
                "content-length: ",
                "last-modified: ",
                "transfer-encoding: chunked",
            ]
            .iter()
            .any(|start| field.starts_with(start))
        };
        let fields = self.fields.iter().filter(is_steady).cloned();
        std::iter::once(line.to_owned())
            .chain(fields)
            .collect::<Vec<_>>()
            .join(" | ")
    }

    async fn line(&mut self) -> io::Result<String> {
        let mut line = String::new();
        self.stream.read_line(&mut line).await?;
        if !line.ends_with('\n') {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(line.trim_end_matches(['\r', '\n']).to_owned())
    }

    async fn chunk(&mut self) -> io::Result<Vec<u8>> {
        let size = usize::from_str_radix(&self.line().await?, 16).map_err(io::Error::other)?;
        let mut piece = vec![0; size + 2];
        self.stream.read_exact(&mut piece).await?;
        piece.truncate(size);
        Ok(piece)
    }

    async fn frame(&mut self) -> io::Result<Vec<u8>> {
        let kind = self.stream.read_u8().await?;
        let length = match self.stream.read_u8().await? {
            126 => u64::from(self.stream.read_u16().await?),
            127 => self.stream.read_u64().await?,
            length => u64::from(length),
        };
        if kind != 0x81 {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let mut piece = vec![0; usize::try_from(length).map_err(io::Error::other)?];
        self.stream.read_exact(&mut piece).await?;
        Ok(piece)
    }
}

/// Opens a connection to the API and sends a request: `GET /path`, a body, and more fields.
async fn call(port: u16, step: &[String]) -> io::Result<Answer> {
    let (method, path) = step[0].split_once(' ').expect("a method and a path");
    let mut request = format!("{method} {path} HTTP/1.1\r\nHost: api\r\n");
    let body = step.get(1).map_or("", String::as_str);
    if !body.is_empty() {
        request += &format!("Content-Length: {}\r\n", body.len());
    }
    for field in step.iter().skip(2) {
        request += &format!("{field}\r\n");
    }
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
    stream
        .write_all(format!("{request}\r\n{body}").as_bytes())
        .await?;
    let mut answer = Answer {
        stream: BufReader::new(stream),
        line: String::new(),
        fields: Vec::new(),
    };
    answer.line = answer.line().await?;
    loop {
        let line = answer.line().await?;
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':').unwrap_or((&line, ""));
        answer
            .fields
            .push(format!("{}: {}", name.to_lowercase(), value.trim()));
    }
    answer.fields.sort_unstable();
    Ok(answer)
}

fn path_of(step: &str) -> &str {
    step.split_once(' ').map_or("", |(_, path)| path)
}

/// Asks once and shows the whole answer.
pub async fn ask(port: u16, step: &[String]) -> String {
    let asked = async {
        let mut answer = call(port, step).await?;
        let mut body = Vec::new();
        if answer.get("transfer-encoding") == "chunked" {
            loop {
                let chunk = answer.chunk().await?;
                if chunk.is_empty() {
                    break;
                }
                body.extend(chunk);
            }
        } else if !step[0].starts_with("HEAD ") && !answer.line.contains(" 204 ") {
            body = vec![0; answer.get("content-length").parse().unwrap_or(0)];
            answer.stream.read_exact(&mut body).await?;
        }
        Ok::<_, io::Error>(format!(
            "{} | {}",
            answer.about(),
            in_order(path_of(&step[0]), &body)
        ))
    };
    let shown = timeout(PATIENCE, asked).await;
    shown.map_or_else(
        |_| "<waits>".to_owned(),
        |shown| shown.unwrap_or_else(|_| "<ends>".to_owned()),
    )
}

/// Listens for so many lines, or frames of a WebSocket.
pub async fn listen(
    port: u16,
    path: &str,
    count: usize,
    fields: &[String],
    is_socket: bool,
) -> String {
    let mut step = vec![format!("GET {path}"), String::new()];
    if is_socket {
        let own = [
            "Upgrade: websocket",
            "Connection: Upgrade",
            "Sec-WebSocket-Version: 13",
            "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==",
        ];
        step.extend(own.map(str::to_owned));
    }
    step.extend(fields.iter().cloned());
    let Ok(Ok(mut answer)) = timeout(PATIENCE, call(port, &step)).await else {
        return "<ends>".to_owned();
    };
    let mut lines = vec![answer.about()];
    for _ in 0..count {
        let piece = async {
            if is_socket {
                answer.frame().await
            } else {
                answer.chunk().await
            }
        };
        let Ok(Ok(piece)) = timeout(PATIENCE, piece).await else {
            lines.push("<ends>".to_owned());
            break;
        };
        lines.push(in_order(path, &piece));
    }
    lines.join(" | ")
}
