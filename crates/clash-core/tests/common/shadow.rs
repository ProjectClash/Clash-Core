//! A server of Shadowsocks for the scripts, with the cipher that leaves everything as it is. Whatever a target is called,
//! it is on this machine. See `shadow.go` of the oracle.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

/// Takes a note of who was asked for: `tcp` or `udp`, and the target.
pub type Note = Arc<dyn Fn(&str, &str) + Send + Sync>;

/// Reads the address in front of what a client sends.
async fn target<R: AsyncRead + Unpin>(from: &mut R) -> io::Result<(String, u16)> {
    let name = match from.read_u8().await? {
        1 => Ipv4Addr::from(from.read_u32().await?).to_string(),
        4 => format!("[{}]", Ipv6Addr::from(from.read_u128().await?)),
        3 => {
            let mut name = vec![0; usize::from(from.read_u8().await?)];
            from.read_exact(&mut name).await?;
            String::from_utf8_lossy(&name).into_owned()
        }
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    Ok((name, from.read_u16().await?))
}

async fn serve_stream(note: Note, mut client: TcpStream) -> io::Result<()> {
    let (name, port) = target(&mut client).await?;
    note("tcp", &format!("{name}:{port}"));
    let mut target = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
    copy_bidirectional(&mut client, &mut target).await?;
    Ok(())
}

async fn serve_packets(note: Note, packets: Arc<UdpSocket>) -> io::Result<()> {
    let mut buffer = vec![0; 65535];
    let mut ways: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
    loop {
        let (count, from) = packets.recv_from(&mut buffer).await?;
        let mut rest = &buffer[..count];
        let Ok((name, port)) = target(&mut rest).await else {
            continue;
        };
        note("udp", &format!("{name}:{port}"));
        let way = if let Some(way) = ways.get(&from) {
            Arc::clone(way)
        } else {
            let way = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?);
            ways.insert(from, Arc::clone(&way));
            let (back, own) = (Arc::clone(&packets), Arc::clone(&way));
            tokio::spawn(async move {
                let mut answer = vec![0; 65535];
                while let Ok((count, source)) = own.recv_from(&mut answer).await {
                    let port = source.port().to_be_bytes();
                    let whole = [&[1, 127, 0, 0, 1][..], &port, &answer[..count]].concat();
                    let _ = back.send_to(&whole, from).await;
                }
            });
            way
        };
        way.send_to(rest, (Ipv4Addr::LOCALHOST, port)).await?;
    }
}

/// Serves a port.
pub fn serve(packets: UdpSocket, listener: TcpListener, note: &Note) {
    let own = Arc::clone(note);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve_stream(Arc::clone(&own), stream));
        }
    });
    tokio::spawn(serve_packets(Arc::clone(note), Arc::new(packets)));
}
