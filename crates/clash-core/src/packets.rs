//! Ways out for packets.

use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};

use tokio::io::{Interest, ReadBuf};
use tokio::net::UdpSocket;

/// Sends packets to any target, and gets those that come back.
pub trait Packets: Send + Sync {
    /// Sends one.
    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        packet: &[u8],
        to: SocketAddr,
    ) -> Poll<io::Result<()>>;

    /// Waits for one, and tells where it comes from. What does not fit in `room` is lost.
    fn poll_receive(
        &self,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>>;
}

/// Packets that go somewhere.
pub type BoxPackets = Box<dyn Packets>;

impl dyn Packets {
    /// Sends one.
    pub async fn send(&self, packet: &[u8], to: SocketAddr) -> io::Result<()> {
        poll_fn(|cx| self.poll_send(cx, packet, to)).await
    }

    /// Waits for one. Gives how long it is and where it comes from.
    pub async fn receive(&self, room: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut room = ReadBuf::new(room);
        let from = poll_fn(|cx| self.poll_receive(cx, &mut room)).await?;
        Ok((room.filled().len(), from))
    }
}

/// Packets for one target, for which the system tells if nobody is there.
pub struct Connected {
    socket: Arc<UdpSocket>,
    to: SocketAddr,
    /// On Linux whoever waits for a packet does not learn of an error.
    failed: Mutex<Pin<Box<dyn Future<Output = io::Error> + Send>>>,
}

impl Connected {
    pub async fn new(socket: UdpSocket, to: SocketAddr) -> io::Result<Self> {
        socket.connect(to).await?;
        let socket = Arc::new(socket);
        let own = Arc::clone(&socket);
        let failed = async move {
            let look = || own.take_error()?.ok_or(io::ErrorKind::WouldBlock.into());
            let failed = own.async_io(Interest::ERROR, look).await;
            failed.unwrap_or_else(|why| why)
        };
        Ok(Self {
            socket,
            to,
            failed: Mutex::new(Box::pin(failed)),
        })
    }
}

impl Packets for Connected {
    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        packet: &[u8],
        _: SocketAddr,
    ) -> Poll<io::Result<()>> {
        ready!(self.socket.poll_send(cx, packet))?;
        Poll::Ready(Ok(()))
    }

    fn poll_receive(
        &self,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        if let Poll::Ready(received) = self.socket.poll_recv(cx, room) {
            return Poll::Ready(received.map(|()| self.to));
        }
        let mut failed = self.failed.lock().unwrap_or_else(PoisonError::into_inner);
        failed.as_mut().poll(cx).map(Err)
    }
}

/// Packets that go out by themselves, with something that lasts as long as the socket.
pub struct Direct<T>(
    pub UdpSocket,
    #[allow(dead_code, reason = "it is there to be dropped")] pub T,
);

impl<T: Send + Sync> Packets for Direct<T> {
    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        packet: &[u8],
        to: SocketAddr,
    ) -> Poll<io::Result<()>> {
        ready!(self.0.poll_send_to(cx, packet, to))?;
        Poll::Ready(Ok(()))
    }

    fn poll_receive(
        &self,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        let from = ready!(self.0.poll_recv_from(cx, room))?;
        Poll::Ready(Ok(SocketAddr::new(from.ip().to_canonical(), from.port())))
    }
}
