//! Packets, each in a frame that says where it goes or comes from.

use std::error;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::ops::Range;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Wake, Waker, ready};

use tokio::io::ReadBuf;

use super::stream::write_address;
use crate::Error;
use crate::packets::Packets;
use crate::proxies::address::{Address, Broken};
use crate::proxies::user::Client;
use crate::proxies::wire::{Wire, broken};
use crate::stream::BoxStream;

/// The target that says to a server: every packet has its own.
pub const MAGIC: Address<'static> = Address::Name("sp.packet-addr.v2fly.arpa", 443);

/// How frames look.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    /// Those of Xray's multiplexing, all in one session. The first one has the number of the client, if it is known.
    Xudp,
    /// The address in front of the packet, and the length of both in front of that.
    PacketAddr,
}

/// What a server sent.
enum Frame {
    /// It is not all there: so many bytes are needed to go on.
    Short(usize),
    /// How long it is, and the packet in it if there is one, with who sent it if that is known.
    Whole(usize, Option<(Option<SocketAddr>, Range<usize>)>),
}

/// Reads an address of so many bytes.
fn read_ip<const N: usize>(bytes: &[u8], what: &'static str) -> Result<IpAddr, Broken>
where
    IpAddr: From<[u8; N]>,
{
    let ip = bytes.first_chunk::<N>();
    let ip = ip.ok_or(Broken::Short(what, !bytes.is_empty()))?;
    Ok(IpAddr::from(*ip).to_canonical())
}

/// Reads a port and an address. There is none if it is the name of a host.
fn read_address(bytes: &[u8]) -> Result<Option<SocketAddr>, Broken> {
    let (port, rest) =
        (bytes.split_first_chunk()).ok_or(Broken::Short("port", !bytes.is_empty()))?;
    let (family, rest) = rest.split_first().ok_or(Broken::Short("", false))?;
    let ip = match family {
        1 => read_ip::<4>(rest, "ipv4 address")?,
        3 => read_ip::<16>(rest, "ipv6 address")?,
        2 => {
            let (length, rest) = rest.split_first().ok_or(Broken::Short("fqdn", false))?;
            let name = rest.get(..usize::from(*length));
            let name = name.ok_or(Broken::Short("fqdn", !rest.is_empty()))?;
            let name = std::str::from_utf8(name).unwrap_or_default();
            let inside = name
                .strip_prefix('[')
                .and_then(|name| name.strip_suffix(']'));
            match inside.unwrap_or(name).parse::<IpAddr>() {
                Ok(ip) => ip.to_canonical(),
                Err(_) => return Ok(None),
            }
        }
        family => return Err(Broken::Family(*family)),
    };
    Ok(Some(SocketAddr::new(ip, u16::from_be_bytes(*port))))
}

fn length(bytes: &[u8]) -> Option<usize> {
    let bytes = bytes.first_chunk()?;
    Some(u16::from_be_bytes(*bytes).into())
}

impl Encoding {
    /// Writes a packet behind what is there, or nothing if it is too long. `client` is for the first one.
    fn write(
        self,
        is_first: bool,
        client: Option<Client>,
        packet: &[u8],
        to: SocketAddr,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        let too_long = |_| Error("the packet is too long".to_owned());
        let wrong = |why: Broken| Error(why.to_string());
        let to = SocketAddr::new(to.ip().to_canonical(), to.port());
        match self {
            Self::Xudp => {
                let length = u16::try_from(packet.len()).map_err(too_long)?;
                // The session, whether the frame begins it, that a packet follows, and that it is one of UDP.
                let mut head = vec![0, 0, if is_first { 1 } else { 2 }, 1, 2];
                write_address(Address::Ip(to), &mut head).map_err(wrong)?;
                head.extend(client.filter(|_| is_first).into_iter().flatten());
                out.extend((head.len() as u16).to_be_bytes());
                out.extend(head);
                out.extend(length.to_be_bytes());
            }
            Self::PacketAddr => {
                let head = 3 + if to.is_ipv4() { 4 } else { 16 };
                let length = u16::try_from(head + packet.len()).map_err(too_long)?;
                out.extend(length.to_be_bytes());
                match to.ip() {
                    IpAddr::V4(ip) => {
                        out.push(1);
                        out.extend(ip.octets());
                    }
                    IpAddr::V6(ip) => {
                        out.push(2);
                        out.extend(ip.octets());
                    }
                }
                out.extend(to.port().to_be_bytes());
            }
        }
        out.extend(packet);
        Ok(())
    }

    /// Reads the frame that is in front.
    fn read(self, bytes: &[u8]) -> Result<Frame, Error> {
        match self {
            Self::Xudp => read_xudp(bytes),
            Self::PacketAddr => read_packet_addr(bytes).map_err(|why| Error(why.to_string())),
        }
    }
}

fn read_xudp(bytes: &[u8]) -> Result<Frame, Error> {
    let wrong = |why: &str| Err(Error(why.to_owned()));
    let &[a, b, _, _, status, option, ..] = bytes else {
        return Ok(Frame::Short(6));
    };
    match status {
        1 => return wrong("unexpected frame new"),
        2 | 4 => {}
        3 => return wrong("EOF"),
        status => return wrong(&format!("unexpected frame: {status}")),
    }
    if option & 2 != 0 {
        return wrong("remote closed");
    }
    let head = 2 + usize::from(u16::from_be_bytes([a, b]));
    if head < 6 {
        return wrong("the frame is too short");
    }
    let Some(rest) = bytes.get(6..head) else {
        return Ok(Frame::Short(head));
    };
    let from = match rest {
        // It says nothing new, or only that the server is there.
        [] => None,
        _ if status == 4 => None,
        // What kind of packet it is, then the address. What may be behind that is of no use here.
        [_, address @ ..] => read_address(address).map_err(|why| Error(why.to_string()))?,
    };
    if option & 1 == 0 {
        return Ok(Frame::Whole(head, None));
    }
    let start = head + 2;
    let Some(length) = length(&bytes[head..]) else {
        return Ok(Frame::Short(start));
    };
    let end = start + length;
    if bytes.len() < end {
        return Ok(Frame::Short(end));
    }
    // What comes with a sign of life is no packet. Mihomo hands it on as one from nowhere.
    let packet = (status == 2).then_some((from, start..end));
    Ok(Frame::Whole(end, packet))
}

fn read_packet_addr(bytes: &[u8]) -> Result<Frame, Broken> {
    let Some(length) = length(bytes) else {
        return Ok(Frame::Short(2));
    };
    let end = 2 + length;
    let Some(held) = bytes.get(2..end) else {
        return Ok(Frame::Short(end));
    };
    let (family, rest) = held.split_first().ok_or(Broken::Short("", false))?;
    let (ip, size) = match family {
        1 => (read_ip::<4>(rest, "ipv4 address")?, 4),
        2 => (read_ip::<16>(rest, "ipv6 address")?, 16),
        family => return Err(Broken::Family(*family)),
    };
    let rest = &rest[size..];
    let port = rest.first_chunk();
    let port = port.ok_or(Broken::Short("port", !rest.is_empty()))?;
    let from = SocketAddr::new(ip, u16::from_be_bytes(*port));
    Ok(Frame::Whole(end, Some((Some(from), 2 + 1 + size + 2..end))))
}

/// Says that nothing will come any more, whatever the reason. Whoever listens goes on after any other kind of error, and
/// there is no next frame to be found behind a broken one.
fn over(why: impl Into<Box<dyn error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, why)
}

struct State {
    wire: Wire,
    /// Where the first packet went.
    first: Option<SocketAddr>,
    /// Whether something may be on its way to the stream still.
    is_sending: bool,
    /// Who waits for that to send the next packet.
    senders: Vec<Waker>,
    /// Who listens. That one gets out what a sender left.
    receiver: Option<Waker>,
}

/// Adds someone to those who wait, unless it is there.
fn note(waker: &Waker, all: &mut Vec<Waker>) {
    if !all.iter().any(|other| other.will_wake(waker)) {
        all.push(waker.clone());
    }
}

/// Wakes everyone who waits.
struct All(Vec<Waker>);

impl Wake for All {
    fn wake(self: Arc<Self>) {
        self.0.iter().for_each(Waker::wake_by_ref);
    }
}

impl State {
    /// Gets what was written on its way, for whoever waits. Once that fails it always does.
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.is_sending {
            return Poll::Ready(Ok(()));
        }
        // A stream knows only who asked last, and that one may be gone by the time it goes on.
        let mut all = self.senders.clone();
        if let Some(receiver) = &self.receiver {
            note(receiver, &mut all);
        }
        let waker = match &all[..] {
            [] => cx.waker().clone(),
            [one] => one.clone(),
            _ => Waker::from(Arc::new(All(all))),
        };
        let done = ready!(self.wire.poll_flush(&mut Context::from_waker(&waker)));
        self.is_sending = done.is_err();
        self.senders.drain(..).for_each(Waker::wake);
        Poll::Ready(done)
    }
}

/// Packets in the frames of a stream. Any number may send, and one listens. A packet is taken as soon as those before it
/// are gone. What of it does not go at once goes before the next one, or while someone listens, as the core always does.
pub struct Framed {
    encoding: Encoding,
    /// By what the server knows the client again.
    client: Option<Client>,
    state: Mutex<State>,
}

impl Framed {
    pub fn new(stream: BoxStream, encoding: Encoding, client: Option<Client>) -> Self {
        let state = State {
            wire: Wire::new(stream),
            first: None,
            is_sending: false,
            senders: Vec::new(),
            receiver: None,
        };
        Self {
            encoding,
            client,
            state: Mutex::new(state),
        }
    }
}

impl Packets for Framed {
    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        packet: &[u8],
        to: SocketAddr,
    ) -> Poll<io::Result<()>> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let state = &mut *state;
        if state.is_sending {
            note(cx.waker(), &mut state.senders);
            ready!(state.poll_flush(cx))?;
        }
        let is_first = state.first.is_none();
        let written = self
            .encoding
            .write(is_first, self.client, packet, to, &mut state.wire.out);
        written.map_err(|why| broken(why.0))?;
        if is_first {
            state.first = Some(SocketAddr::new(to.ip().to_canonical(), to.port()));
            // The server is asked now, so that there can be an answer.
            if let Some(receiver) = &state.receiver {
                receiver.wake_by_ref();
            }
        }
        state.is_sending = true;
        match state.poll_flush(cx) {
            Poll::Ready(done) => Poll::Ready(done),
            Poll::Pending => Poll::Ready(Ok(())),
        }
    }

    fn poll_receive(
        &self,
        cx: &mut Context<'_>,
        room: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let state = &mut *state;
        state.receiver = Some(cx.waker().clone());
        let Some(first) = state.first else {
            // To read would send the request, which goes with the first packet.
            return Poll::Pending;
        };
        // What came can be read even if nothing can be sent any more. Whoever sends hears of that.
        let _ = state.poll_flush(cx);
        loop {
            let held = state.wire.held();
            match self.encoding.read(held).map_err(over)? {
                Frame::Short(count) => match ready!(state.wire.poll_fill(cx, count)) {
                    Ok(true) => {}
                    Ok(false) => return Poll::Ready(Err(over(Error("EOF".to_owned())))),
                    Err(why) => return Poll::Ready(Err(over(why))),
                },
                Frame::Whole(length, None) => state.wire.skip(length),
                Frame::Whole(length, Some((from, packet))) => {
                    let count = packet.len().min(room.remaining());
                    room.put_slice(&held[packet][..count]);
                    state.wire.skip(length);
                    // A name tells nothing here.
                    return Poll::Ready(Ok(from.unwrap_or(first)));
                }
            }
        }
    }
}
