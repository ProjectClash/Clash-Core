//! A relay with nothing in it but the calls of the system that a relay needs: what a core can come to, and not get past. It
//! speaks as much of SOCKS5 as the clients here do, and knows no rules. Its threads, their memory and their pipes are there
//! before a connection comes, so that none of it is measured.

use std::io::{self, PipeReader, PipeWriter, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

use rustix::event::{PollFd, PollFlags, poll};
use rustix::pipe::{SpliceFlags, fcntl_getpipe_size, fcntl_setpipe_size, splice};

use crate::core::PORT;
use crate::load::{CLIENTS, SPREAD};
use crate::{MANY, Result};

/// How much is read at once. More makes no difference here, and less takes more calls.
const PIECE: usize = 128 * 1024;
/// How much a pipe holds that carries much, which is as much as anyone may have, like with mihomo, and one that does not. All
/// pipes of a user together have a limit, which is 64 MiB on most systems.
const HELD: usize = 1 << 20;
const SPARE: usize = 1 << 12;

/// How bytes get from one connection to the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    /// Into this program and out of it again, as on every system.
    Copy,
    /// Within the system, through a pipe, which only Linux can.
    Splice,
}

impl Way {
    pub const ALL: [Self; 2] = [Self::Copy, Self::Splice];

    pub fn name(self) -> &'static str {
        match self {
            Self::Copy => "copy",
            Self::Splice => "splice",
        }
    }
}

/// Is a relay until the program is ended.
pub fn serve(way: &str) -> Result<()> {
    let way = Way::ALL.into_iter().find(|one| one.name() == way);
    let way = way.ok_or("no such relay")?;
    // Who gets through at one address finds the others as well.
    let listeners = (1..=SPREAD)
        .map(|last| TcpListener::bind((Ipv4Addr::new(127, 0, 0, last as u8), PORT)))
        .collect::<io::Result<Vec<_>>>()?;
    let mut all = Vec::new();
    for (at, listener) in listeners.into_iter().enumerate() {
        // All that carry data at the same time go to the first address.
        let many = if at == 0 { MANY } else { 0 };
        all.extend(listen(listener, way, many + 2 * CLIENTS)?);
    }
    for one in all {
        one.join().map_err(|_| "a relay broke")?;
    }
    Ok(())
}

/// Has as many threads wait for connections as there can be at the same time. Each does one after the other.
pub fn listen(
    listener: TcpListener,
    way: Way,
    count: usize,
) -> Result<Vec<thread::JoinHandle<()>>> {
    let listener = Arc::new(listener);
    (0..count)
        .map(|_| {
            let listener = Arc::clone(&listener);
            let mut hands = Hands::new(way)?;
            Ok(thread::spawn(move || {
                for client in listener.incoming().flatten() {
                    // The client notices what goes wrong. What is left in a pipe is not for the next one.
                    if hands.answer(client).is_err() {
                        match Hands::new(way) {
                            Ok(new) => hands = new,
                            Err(_) => break,
                        }
                    }
                }
            }))
        })
        .collect()
}

/// What a thread carries bytes with.
enum Hands {
    Copy(Vec<u8>),
    Splice {
        end: PipeReader,
        start: PipeWriter,
        /// How much the pipe holds now.
        held: usize,
    },
}

impl Hands {
    fn new(way: Way) -> io::Result<Self> {
        Ok(match way {
            Way::Copy => Self::Copy(vec![0; PIECE]),
            Way::Splice => {
                let (end, start) = io::pipe()?;
                let held = resized(&start, SPARE)?;
                Self::Splice { end, start, held }
            }
        })
    }

    /// Passes on what a client has for its target, both ways, until both are done. What one of them does not take holds up
    /// the other way as well, which is no matter here, as all loads have but one.
    fn answer(&mut self, mut client: TcpStream) -> io::Result<()> {
        client.set_nodelay(true)?;
        client.read_exact(&mut [0; 3])?;
        client.write_all(&[5, 0])?;
        let mut request = [0; 10];
        client.read_exact(&mut request)?;
        let [5, 1, 0, 1, a, b, c, d, high, low] = request else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        let port = u16::from_be_bytes([high, low]);
        let target = TcpStream::connect((Ipv4Addr::new(a, b, c, d), port))?;
        target.set_nodelay(true)?;
        client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;

        let ends = [&client, &target];
        let mut is_open = [true; 2];
        while is_open != [false; 2] {
            // Once there is only one left, reading waits for it.
            let mut has_more = is_open;
            if is_open == [true; 2] {
                let mut asked = ends.map(|end| PollFd::new(end, PollFlags::IN));
                poll(&mut asked, None)?;
                has_more = asked.map(|one| !one.revents().is_empty());
            }
            for (at, other) in [(0, 1), (1, 0)] {
                if is_open[at] && has_more[at] && self.pass(ends[at], ends[other])? == 0 {
                    is_open[at] = false;
                    ends[other].shutdown(Shutdown::Write)?;
                }
            }
        }
        self.rest()
    }

    /// Passes on what is there, and says how much that was.
    fn pass(&mut self, mut from: &TcpStream, mut to: &TcpStream) -> io::Result<usize> {
        match self {
            Self::Copy(piece) => {
                let count = from.read(piece)?;
                to.write_all(&piece[..count])?;
                Ok(count)
            }
            Self::Splice { end, start, held } => {
                let count = splice(from, None, &*start, None, HELD, SpliceFlags::MOVE)?;
                let mut left = count;
                while left > 0 {
                    left -= splice(&*end, None, to, None, left, SpliceFlags::MOVE)?;
                }
                // There may be more than it can hold.
                if count == *held && *held < HELD {
                    *held = resized(start, HELD)?;
                }
                Ok(count)
            }
        }
    }

    /// Gives back what the next connection may not need.
    fn rest(&mut self) -> io::Result<()> {
        if let Self::Splice { start, held, .. } = self
            && *held > SPARE
        {
            *held = resized(start, SPARE)?;
        }
        Ok(())
    }
}

/// Has a pipe hold so much, and says how much it holds then. Who has many pipes already gets no larger ones.
fn resized(pipe: &PipeWriter, size: usize) -> io::Result<usize> {
    let _ = fcntl_setpipe_size(pipe, size);
    Ok(fcntl_getpipe_size(pipe)?)
}
