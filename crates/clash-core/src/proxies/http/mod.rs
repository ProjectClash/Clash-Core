//! Proxies of HTTP, which are asked for a tunnel with `CONNECT`.

use std::io;

use tokio::io::AsyncWriteExt;

use crate::config::proxy_options::Http;
use crate::http1::Head;
use crate::proxies::address::Address;
use crate::proxies::tls;
use crate::proxies::wire::broken;
use crate::stream::{BoxStream, Peekable};

/// What the profile says about TLS, if the server wants it.
pub fn tls(options: &Http) -> Option<tls::Options<'_>> {
    options.tls.then(|| tls::Options {
        name: match &*options.sni {
            "" => &options.server,
            name => name,
        },
        protocols: &[],
        skip_cert_verify: options.skip_cert_verify,
        name_cert_verify: &options.name_cert_verify,
        fingerprint: &options.fingerprint,
        certificate: &options.certificate,
        private_key: &options.private_key,
    })
}

/// What is asked for.
fn request(options: &Http, to: Address<'_>) -> Vec<u8> {
    let to = to.to_string();
    let mut fields = vec![
        ("Host", to.as_str()),
        ("User-Agent", "Go-http-client/1.1"),
        ("Proxy-Connection", "Keep-Alive"),
    ];
    let login = format!("{}:{}", options.username, options.password);
    let login = format!("Basic {}", crate::base64::encode(login.as_bytes()));
    let login = (!options.username.is_empty() && !options.password.is_empty())
        .then_some(("Proxy-Authorization", login.as_str()));
    let own = options.headers.iter().map(|(name, value)| (name, &**value));
    for (name, value) in own.chain(login) {
        // The same letters count as the same field, and others do not.
        match fields.iter_mut().find(|(known, _)| *known == name) {
            Some(field) => field.1 = value,
            None => fields.push((name, value)),
        }
    }
    let mut text = format!("CONNECT {to} HTTP/1.1\r\n");
    for (name, value) in fields {
        text += &format!("{name}: {value}\r\n");
    }
    (text + "\r\n").into_bytes()
}

/// Asks a server for a connection to a target.
///
/// # Errors
/// Returns what the server said instead of yes.
pub async fn connect(
    options: &Http,
    mut stream: BoxStream,
    to: Address<'_>,
) -> io::Result<BoxStream> {
    stream.write_all(&request(options, to)).await?;
    stream.flush().await?;
    let mut answer = Peekable::new(&mut stream);
    let head = Head::read_answer(&mut answer).await?;
    // The target may have said something already.
    let held = answer.take_held(usize::MAX);
    let [_, status, words] = &head.line;
    match status.parse::<u16>() {
        Ok(200) if held.is_empty() => Ok(stream),
        Ok(200) => {
            let mut stream = Peekable::new(stream);
            stream.rejoin(held);
            Ok(Box::new(stream))
        }
        Ok(407) => Err(broken("HTTP need auth")),
        Ok(405) => Err(broken("CONNECT method not allowed by proxy")),
        Ok(500..) => Err(broken(format!("{status} {words}").trim_end())),
        _ => Err(broken(format!("can not connect remote err code: {status}"))),
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::{connect, request};
    use crate::config::proxy_options::Http;
    use crate::proxies::address::Address;

    const TO: Address<'_> = Address::Name("example.com", 443);

    #[test]
    fn a_tunnel_is_asked_for_as_in_mihomo() {
        let mut options = Http {
            username: "me".to_owned(),
            ..Http::default()
        };
        // Without a password there is no login.
        assert_eq!(
            String::from_utf8(request(&options, TO)).unwrap(),
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\
             User-Agent: Go-http-client/1.1\r\nProxy-Connection: Keep-Alive\r\n\r\n"
        );
        options.password = "pw".to_owned();
        for (name, value) in [
            ("Host", "other.example"),
            ("host", "third.example"),
            ("Proxy-Authorization", "none"),
        ] {
            options.headers.insert(name, value.to_owned());
        }
        let to = Address::Ip("[2001:db8::1]:80".parse().unwrap());
        let asked = String::from_utf8(request(&options, to)).unwrap();
        assert!(asked.starts_with("CONNECT [2001:db8::1]:80 HTTP/1.1\r\nHost: other.example\r\n"));
        assert!(asked.contains("\r\nhost: third.example\r\n"));
        assert!(asked.contains("\r\nProxy-Authorization: Basic bWU6cHc=\r\n"));
        assert!(!asked.contains("none"));
    }

    #[tokio::test]
    async fn what_the_server_says_decides() {
        for (said, expected) in [
            ("HTTP/1.1 200 OK\r\n\r\n", Ok("")),
            (
                "HTTP/1.0 200 Connection established\r\nX: y\r\n\r\nearly",
                Ok("early"),
            ),
            ("HTTP/1.1 407 No\r\n\r\n", Err("HTTP need auth")),
            (
                "HTTP/1.1 405 No\r\n\r\n",
                Err("CONNECT method not allowed by proxy"),
            ),
            ("HTTP/1.1 502 Bad Gateway\r\n\r\n", Err("502 Bad Gateway")),
            (
                "HTTP/1.1 302 Found\r\n\r\n",
                Err("can not connect remote err code: 302"),
            ),
        ] {
            let (near, mut far) = tokio::io::duplex(1 << 12);
            far.write_all(said.as_bytes()).await.unwrap();
            let connected = connect(&Http::default(), Box::new(near), TO).await;
            match expected {
                Ok(early) => {
                    let mut stream = connected.expect("a stream");
                    far.write_all(b"more").await.unwrap();
                    let mut heard = vec![0; early.len() + 4];
                    stream.read_exact(&mut heard).await.unwrap();
                    assert_eq!(heard, [early.as_bytes(), b"more"].concat());
                }
                Err(why) => assert_eq!(
                    connected.err().expect("an error").to_string(),
                    format!("Clash Core: {why}")
                ),
            }
        }
        for said in ["", "HTTP/1.1 200", "nonsense\r\n\r\n", "SSH-2.0-x\r\n\r\n"] {
            let (near, mut far) = tokio::io::duplex(1 << 12);
            far.write_all(said.as_bytes()).await.unwrap();
            far.shutdown().await.unwrap();
            let connected = connect(&Http::default(), Box::new(near), TO).await;
            assert!(connected.is_err(), "{said}");
        }
    }
}
