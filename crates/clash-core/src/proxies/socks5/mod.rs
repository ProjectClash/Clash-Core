//! Proxies of SOCKS5.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Mutex, PoisonError};
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadBuf};

use crate::Error;
use crate::config::proxy_options::Socks5;
use crate::error::error;
use crate::packets::{BoxPackets, Packets};
use crate::proxies::address::Address;
use crate::proxies::tls;
use crate::proxies::wire::{self, broken};
use crate::stream::{BoxStream, Nothing};

const CONNECT: u8 = 1;
const ASSOCIATE: u8 = 3;

/// What the profile says about TLS, if the server wants it.
pub fn tls(options: &Socks5) -> Option<tls::Options<'_>> {
    options.tls.then(|| tls::Options {
        name: &options.server,
        protocols: &[],
        skip_cert_verify: options.skip_cert_verify,
        name_cert_verify: &options.name_cert_verify,
        fingerprint: &options.fingerprint,
        certificate: &options.certificate,
        private_key: &options.private_key,
    })
}

/// Refuses a name or a password that SOCKS5 has no room for.
///
/// # Errors
/// Returns which.
pub fn check(options: &Socks5) -> Result<(), Error> {
    for (what, text) in [
        ("username", &options.username),
        ("password", &options.password),
    ] {
        if text.len() > 255 {
            return error(format!("the {what} is longer than 255 bytes"));
        }
    }
    Ok(())
}

/// Greets a server and asks it for something. Gives whether it does it, and the address it names.
async fn ask(
    options: &Socks5,
    stream: &mut BoxStream,
    command: u8,
    to: Address<'_>,
) -> io::Result<(bool, Vec<u8>)> {
    async fn part<const N: usize>(stream: &mut BoxStream) -> io::Result<[u8; N]> {
        let mut bytes = [0; N];
        stream.read_exact(&mut bytes).await?;
        Ok(bytes)
    }
    let has_login = !options.username.is_empty();
    stream
        .write_all(&[5, 1, if has_login { 2 } else { 0 }])
        .await?;
    stream.flush().await?;
    let [version, method] = part(stream).await?;
    if version != 5 {
        return Err(broken("SOCKS version error"));
    }
    match method {
        0 => {}
        2 if has_login => {
            let mut login = vec![1];
            for text in [&options.username, &options.password] {
                let length = u8::try_from(text.len());
                login.push(length.map_err(|_| broken("the login is too long"))?);
                login.extend(text.as_bytes());
            }
            stream.write_all(&login).await?;
            stream.flush().await?;
            let [_, status] = part(stream).await?;
            if status != 0 {
                return Err(broken("rejected username/password"));
            }
        }
        2 => return Err(broken("auth failed")),
        _ => return Err(broken("SOCKS need auth")),
    }
    let mut asked = vec![5, command, 0];
    to.write_any(&mut asked).map_err(broken)?;
    stream.write_all(&asked).await?;
    stream.flush().await?;
    let [_, reply, _, family] = part(stream).await?;
    let mut bound = vec![family];
    let rest = match family {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let [length] = part(stream).await?;
            bound.push(length);
            usize::from(length) + 2
        }
        _ => return Err(broken("invalid address")),
    };
    let start = bound.len();
    bound.resize(start + rest, 0);
    stream.read_exact(&mut bound[start..]).await?;
    Ok((reply == 0, bound))
}

/// Asks a server for a connection to a target.
///
/// # Errors
/// Returns why the server takes nothing from us.
pub async fn connect(
    options: &Socks5,
    mut stream: BoxStream,
    to: Address<'_>,
) -> io::Result<BoxStream> {
    let (is_open, _) = ask(options, &mut stream, CONNECT, to).await?;
    if !is_open {
        // The server works, but the target does not. To ask again at once would not help.
        return Ok(Box::new(Nothing));
    }
    Ok(stream)
}

/// Asks a server to pass packets on. Gives where it wants them. Its address may be one of all zeros, which stands for
/// that of the server.
///
/// # Errors
/// Returns why the server does not.
pub async fn associate(
    options: &Socks5,
    mut stream: BoxStream,
) -> io::Result<(BoxStream, SocketAddr)> {
    let any = Address::Ip(SocketAddr::from(([0; 4], 0)));
    let asked = ask(options, &mut stream, ASSOCIATE, any).await;
    let wrong = |why: io::Error| {
        let text = why.to_string();
        let text = text.strip_prefix("Clash Core: ").unwrap_or(&text);
        broken(format!("client hanshake error: {text}"))
    };
    let (is_open, bound) = asked.map_err(wrong)?;
    if !is_open {
        return Err(broken("the server passes no packets on"));
    }
    match Address::read(&mut &*bound) {
        Ok(Address::Ip(at)) => Ok((stream, at)),
        _ => Err(broken("invalid UDP bind address")),
    }
}

/// Packets that go through a server for as long as the connection that asked for it is there.
struct Through {
    inner: BoxPackets,
    at: SocketAddr,
    connection: Mutex<BoxStream>,
}

/// Sends packets through a server, to where it wants them.
pub fn packets(inner: BoxPackets, at: SocketAddr, connection: BoxStream) -> BoxPackets {
    Box::new(Through {
        inner,
        at,
        connection: Mutex::new(connection),
    })
}

/// Reads who sent a packet, and what it holds.
fn read(packet: &[u8]) -> Option<(SocketAddr, &[u8])> {
    // The third byte counts the pieces of a packet in several.
    let mut rest = packet.strip_prefix(&[0, 0, 0])?;
    match Address::read(&mut rest) {
        Ok(Address::Ip(from)) => Some((from, rest)),
        _ => None,
    }
}

impl Packets for Through {
    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        packet: &[u8],
        to: SocketAddr,
    ) -> Poll<io::Result<()>> {
        let mut out = Vec::with_capacity(3 + 19 + packet.len());
        out.extend([0; 3]);
        Address::Ip(to).write_any(&mut out).map_err(broken)?;
        out.extend(packet);
        self.inner.poll_send(cx, &out, self.at)
    }

    fn poll_receive(
        &self,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        let received = wire::poll_receive(&self.inner, cx, room, |packet| {
            let whole = packet.as_ptr_range();
            read(packet).map(|(from, held)| (from, wire::place(held, &whole)))
        });
        if received.is_ready() {
            return received;
        }
        let mut connection = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        loop {
            let mut said = [0; 64];
            let mut said = ReadBuf::new(&mut said);
            let read = ready!(Pin::new(&mut **connection).poll_read(cx, &mut said));
            if read.is_err() || said.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    use super::{associate, connect, read};
    use crate::config::proxy_options::Socks5;
    use crate::proxies::address::Address;

    const TO: Address<'_> = Address::Name("a.test", 443);

    fn options(username: &str) -> Socks5 {
        Socks5 {
            username: username.to_owned(),
            password: "pw".to_owned(),
            ..Socks5::default()
        }
    }

    /// A server that reads and says what a script has: pairs of what comes and what is said then.
    fn server(script: &[(&'static [u8], &'static [u8])]) -> DuplexStream {
        let script = script.to_vec();
        let (near, mut far) = tokio::io::duplex(1 << 12);
        tokio::spawn(async move {
            for (comes, said) in script {
                let mut heard = vec![0; comes.len()];
                far.read_exact(&mut heard).await.unwrap();
                assert_eq!(heard, comes);
                far.write_all(said).await.unwrap();
            }
        });
        near
    }

    const ASKED: &[u8] = b"\x05\x01\x00\x03\x06a.test\x01\xbb";

    #[tokio::test]
    async fn a_server_is_asked_with_and_without_a_login() {
        const YES: &[u8] = b"\x05\x00\x00\x01\0\0\0\0\0\0hello";
        for (username, script) in [
            (
                "",
                &[(&b"\x05\x01\x00"[..], &b"\x05\x00"[..]), (ASKED, YES)][..],
            ),
            (
                "me",
                &[
                    (b"\x05\x01\x02", b"\x05\x02"),
                    (b"\x01\x02me\x02pw", b"\x01\x00"),
                    (ASKED, YES),
                ],
            ),
            // It may be content without one.
            ("me", &[(b"\x05\x01\x02", b"\x05\x00"), (ASKED, YES)]),
        ] {
            let near = Box::new(server(script));
            let mut stream = connect(&options(username), near, TO).await.unwrap();
            let mut heard = [0; 5];
            stream.read_exact(&mut heard).await.unwrap();
            assert_eq!(&heard, b"hello");
        }
    }

    #[tokio::test]
    async fn what_a_server_refuses_is_an_error() {
        for (username, script, why) in [
            (
                "",
                &[(&b"\x05\x01\x00"[..], &b"\x04\x00"[..])][..],
                "SOCKS version error",
            ),
            ("", &[(b"\x05\x01\x00", b"\x05\xff")], "SOCKS need auth"),
            ("", &[(b"\x05\x01\x00", b"\x05\x02")], "auth failed"),
            (
                "me",
                &[
                    (b"\x05\x01\x02", b"\x05\x02"),
                    (b"\x01\x02me\x02pw", b"\x01\x01"),
                ],
                "rejected username/password",
            ),
        ] {
            let near = Box::new(server(script));
            let refused = connect(&options(username), near, TO).await;
            assert_eq!(
                refused.err().expect("an error").to_string(),
                format!("Clash Core: {why}")
            );
        }
        // The server works, and its target does not.
        let script = &[
            (&b"\x05\x01\x00"[..], &b"\x05\x00"[..]),
            (ASKED, b"\x05\x05\x00\x01\0\0\0\0\0\0"),
        ];
        let near = Box::new(server(script));
        let mut stream = connect(&options(""), near, TO).await.unwrap();
        assert_eq!(stream.read(&mut [0; 9]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn an_answer_that_is_cut_short_is_an_error() {
        let whole = b"\x05\x00\x05\x00\x00\x03\x04host\x00\x01";
        for end in 0..whole.len() {
            let (near, mut far) = tokio::io::duplex(1 << 12);
            far.write_all(&whole[..end]).await.unwrap();
            far.shutdown().await.unwrap();
            let refused = connect(&options(""), Box::new(near), TO).await;
            assert!(refused.is_err(), "{end}");
        }
        let (near, mut far) = tokio::io::duplex(1 << 12);
        far.write_all(whole).await.unwrap();
        // A name is no place to send packets to.
        let refused = associate(&options(""), Box::new(near)).await;
        let why = refused.err().expect("an error").to_string();
        assert_eq!(why, "Clash Core: invalid UDP bind address");
    }

    #[test]
    fn packets_that_are_none_are_dropped() {
        let whole = b"\x00\x00\x00\x01\xc0\x00\x02\x01\x00\x35held";
        let from = "192.0.2.1:53".parse().unwrap();
        assert_eq!(read(whole), Some((from, &b"held"[..])));
        assert_eq!(read(&whole[..10]), Some((from, &b""[..])));
        for end in 0..10 {
            assert_eq!(read(&whole[..end]), None, "{end}");
        }
        for broken in [
            &b"\x00\x01\x00\x01\xc0\x00\x02\x01\x00\x35held"[..],
            b"\x00\x00\x01\x01\xc0\x00\x02\x01\x00\x35held",
            b"\x00\x00\x00\x03\x04host\x00\x35held",
        ] {
            assert_eq!(read(broken), None);
        }
    }
}
