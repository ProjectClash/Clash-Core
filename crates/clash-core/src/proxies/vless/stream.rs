//! Connections: a request goes in front of the first bytes, and an answer comes in front of those of the target.

use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Sleep, sleep};

use crate::proxies::address::{Address, Broken};
use crate::proxies::user::Id;
use crate::proxies::wire::{broken, cut_short};
use crate::stream::BoxStream;

const VERSION: u8 = 0;
/// How much of the first bytes goes with the request.
const ROOM: usize = 16 << 10;
/// How long a request waits for the first bytes, as in mihomo. A server that speaks first has to be asked without them.
const PATIENCE: Duration = Duration::from_millis(200);

/// What a server is asked for.
#[derive(Clone, Copy)]
pub enum Asked<'a> {
    /// A connection to a target.
    Stream(Address<'a>),
    /// Packets, each behind its length, for one target.
    Packets(Address<'a>),
    /// Frames, which name their targets themselves.
    Frames,
}

/// Writes where something goes, the port first.
pub fn write_address(to: Address<'_>, out: &mut Vec<u8>) -> Result<(), Broken> {
    match to {
        Address::Ip(to) => {
            out.extend(to.port().to_be_bytes());
            match to.ip().to_canonical() {
                IpAddr::V4(ip) => {
                    out.push(1);
                    out.extend(ip.octets());
                }
                IpAddr::V6(ip) => {
                    out.push(3);
                    out.extend(ip.octets());
                }
            }
        }
        Address::Name(name, port) => {
            let length = u8::try_from(name.len()).map_err(|_| Broken::Unsupported)?;
            if length == 0 {
                return Err(Broken::Unsupported);
            }
            out.extend(port.to_be_bytes());
            out.extend([2, length]);
            out.extend(name.as_bytes());
        }
    }
    Ok(())
}

/// Writes what goes in front.
pub fn request(user: &Id, what: Asked<'_>) -> io::Result<Vec<u8>> {
    let mut out = vec![VERSION];
    out.extend(user);
    // Only a flow has additions.
    out.push(0);
    let (command, to) = match what {
        Asked::Stream(to) => (1, Some(to)),
        Asked::Packets(to) => (2, Some(to)),
        Asked::Frames => (3, None),
    };
    out.push(command);
    if let Some(to) = to {
        write_address(to, &mut out).map_err(broken)?;
    }
    Ok(out)
}

/// What comes next from the server.
enum Answer {
    /// The version, and how long the additions are. So many bytes of it are there.
    Head([u8; 2], usize),
    /// So many bytes that mean nothing without a flow.
    Additions(usize),
    /// What the target says.
    Read,
}

pub struct Connection {
    stream: BoxStream,
    /// The request and what goes with it. Nothing once it is gone.
    out: Vec<u8>,
    sent: usize,
    /// Whether someone writes, who sends the request then. Only one can wait for that at a time.
    writes: bool,
    /// How long whoever only reads waits before the request goes alone.
    patience: Option<Pin<Box<Sleep>>>,
    answer: Answer,
}

impl Connection {
    pub fn new(stream: BoxStream, request: Vec<u8>) -> Self {
        Self {
            stream,
            out: request,
            sent: 0,
            writes: false,
            patience: None,
            answer: Answer::Head([0; 2], 0),
        }
    }

    /// Sends the request, if it is not gone yet.
    fn poll_request(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.out.len() {
            let part = &self.out[self.sent..];
            let count = ready!(Pin::new(&mut self.stream).poll_write(cx, part))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += count;
        }
        Poll::Ready(Ok(()))
    }

    /// Sends the request without anything behind it, if nobody wrote for a while.
    fn poll_alone(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let patience = (self.patience).get_or_insert_with(|| Box::pin(sleep(PATIENCE)));
        if self.sent == 0 {
            ready!(patience.as_mut().poll(cx));
        }
        ready!(self.poll_request(cx))?;
        ready!(Pin::new(&mut self.stream).poll_flush(cx))?;
        self.out = Vec::new();
        Poll::Ready(Ok(()))
    }

    /// Reads what is in front of the bytes of the target. Gives whether there are any: a server that does not reach the
    /// target hangs up instead.
    fn poll_answer(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        loop {
            let mut skipped = [0; 255];
            let (part, is_first) = match &mut self.answer {
                Answer::Head(head, count) => (&mut head[*count..], *count == 0),
                Answer::Additions(left) => (&mut skipped[..*left], false),
                Answer::Read => return Poll::Ready(Ok(true)),
            };
            let mut part = ReadBuf::new(part);
            ready!(Pin::new(&mut self.stream).poll_read(cx, &mut part))?;
            let count = match part.filled().len() {
                0 if is_first => return Poll::Ready(Ok(false)),
                0 => return Poll::Ready(Err(cut_short())),
                count => count,
            };
            let left = match &mut self.answer {
                Answer::Head(_, held) if *held + count < 2 => {
                    *held += count;
                    continue;
                }
                Answer::Head([version, _], _) if *version != VERSION => {
                    return Poll::Ready(Err(broken("unexpected response version")));
                }
                Answer::Head([_, length], _) => usize::from(*length),
                Answer::Additions(left) => *left - count,
                Answer::Read => 0,
            };
            self.answer = match left {
                0 => Answer::Read,
                left => Answer::Additions(left),
            };
        }
    }
}

impl AsyncRead for Connection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.writes
            && !this.out.is_empty()
            && let Poll::Ready(Err(why)) = this.poll_alone(cx)
        {
            return Poll::Ready(Err(why));
        }
        if this.out.is_empty() {
            this.patience = None;
        }
        if !matches!(this.answer, Answer::Read) && !ready!(this.poll_answer(cx))? {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Connection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if !this.out.is_empty() {
            if this.writes {
                ready!(this.poll_request(cx))?;
                this.out = Vec::new();
            } else {
                this.writes = true;
                let count = buf.len().min(ROOM);
                this.out.extend(&buf[..count]);
                // What does not go now goes with the next bytes, or when all has to.
                if let Poll::Ready(sent) = this.poll_request(cx) {
                    sent?;
                    this.out = Vec::new();
                }
                return Poll::Ready(Ok(count));
            }
        }
        Pin::new(&mut this.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.writes = true;
        ready!(self.poll_request(cx))?;
        self.out = Vec::new();
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.writes = true;
        ready!(self.poll_request(cx))?;
        self.out = Vec::new();
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
