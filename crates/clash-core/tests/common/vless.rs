//! A server of VLESS for tests, with nothing around it. Whatever a target is called, it is on this machine.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::OwnedReadHalf;
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use super::names::Notes;

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;

/// Reads a port and the address or name behind it.
async fn read_target(stream: &mut OwnedReadHalf) -> io::Result<(String, u16)> {
    let port = stream.read_u16().await?;
    let name = match stream.read_u8().await? {
        1 => IpAddr::from(stream.read_u32().await?.to_be_bytes()).to_string(),
        2 => {
            let mut name = vec![0; usize::from(stream.read_u8().await?)];
            stream.read_exact(&mut name).await?;
            String::from_utf8(name).map_err(io::Error::other)?
        }
        3 => IpAddr::from(stream.read_u128().await?.to_be_bytes()).to_string(),
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    Ok((name, port))
}

async fn serve_one(notes: Notes, stream: TcpStream) -> io::Result<()> {
    let note = |line: String| notes.lock().expect("no panic").push(line);
    let own = stream.local_addr()?.port();
    let (mut reader, mut writer) = stream.into_split();
    loop {
        // The version, the user, and how many additions there are.
        let mut head = [0; 18];
        reader.read_exact(&mut head).await?;
        if reader.read_u8().await? != 1 {
            break;
        }
        let (name, port) = read_target(&mut reader).await?;
        note(format!("vless/tcp {name}"));
        if port == own {
            // It is its own target. A chain of any length takes one connection that way.
            writer.write_all(&[0, 0]).await?;
            continue;
        }
        let (mut from_target, mut to_target) =
            TcpStream::connect((LOCAL, port)).await?.into_split();
        writer.write_all(&[0, 0]).await?;
        let up = tokio::spawn(async move {
            tokio::io::copy(&mut reader, &mut to_target).await?;
            to_target.shutdown().await
        });
        tokio::io::copy(&mut from_target, &mut writer).await?;
        up.abort();
        return Ok(());
    }
    // Packets, each in a frame.
    writer.write_all(&[0, 0]).await?;
    let socket = std::sync::Arc::new(UdpSocket::bind((LOCAL, 0)).await?);
    let back = std::sync::Arc::clone(&socket);
    let down = tokio::spawn(async move {
        let mut room = vec![0; 65535];
        loop {
            let (count, from) = back.recv_from(&mut room).await?;
            let mut frame = vec![0, 12, 0, 0, 2, 1, 2];
            frame.extend(from.port().to_be_bytes());
            frame.extend([1, 127, 0, 0, 1]);
            frame.extend((count as u16).to_be_bytes());
            frame.extend(&room[..count]);
            writer.write_all(&frame).await?;
        }
        #[allow(unreachable_code, reason = "it says what goes wrong")]
        Ok::<_, io::Error>(())
    });
    let served = async {
        loop {
            let length = usize::from(reader.read_u16().await?);
            let mut head = [0; 5];
            reader.read_exact(&mut head).await?;
            let (name, port) = read_target(&mut reader).await?;
            let held = match name.parse() {
                Ok(IpAddr::V4(_)) => 7,
                _ => 19,
            };
            // The first one has the number of the client behind its target, if that is known.
            let mut more = vec![0; length - head.len() - held];
            reader.read_exact(&mut more).await?;
            let mut packet = vec![0; usize::from(reader.read_u16().await?)];
            reader.read_exact(&mut packet).await?;
            if head[2] == 1 {
                let numbered = if more.is_empty() { "" } else { " numbered" };
                note(format!("vless/udp {name}{numbered}"));
            }
            let to = SocketAddr::from((LOCAL, port));
            socket.send_to(&packet, to).await?;
        }
    };
    let served: io::Result<()> = served.await;
    down.abort();
    served
}

/// Listens on a port below those that a system gives out, whose bytes are no text. Some systems give them out one after the other,
/// and of eight in a row one is no good for `traffic.rs`, which has as many servers with this one.
async fn listen() -> TcpListener {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    // Another run of tests at the same time starts elsewhere.
    let start = std::process::id().wrapping_mul(1009);
    loop {
        let port = start.wrapping_add(NEXT.fetch_add(1, Relaxed)) % 6000;
        let port = 20_000 + u16::try_from(port).expect("less than 6000");
        if port & 0x80 != 0
            && let Ok(listener) = TcpListener::bind((LOCAL, port)).await
        {
            return listener;
        }
    }
}

/// Starts it, and gives its port.
pub async fn serve(notes: &Notes) -> io::Result<u16> {
    let listener = listen().await;
    let port = listener.local_addr()?.port();
    let notes = Notes::clone(notes);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve_one(Notes::clone(&notes), stream));
        }
    });
    Ok(port)
}
