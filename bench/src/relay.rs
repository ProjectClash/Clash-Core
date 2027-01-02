//! A relay with nothing in it but the calls of the system that a relay needs: what a core can come to, and not get past. It
//! speaks as much of SOCKS5 as the clients here do, knows no rules and has threads in plenty.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::thread;

use rustix::pipe::{SpliceFlags, fcntl_setpipe_size, splice};

use crate::Result;
use crate::core::PORT;
use crate::load::SPREAD;

/// How much is read at once. More makes no difference here, and less takes more calls.
const PIECE: usize = 128 * 1024;
/// How much a pipe holds.
const HELD: usize = 1 << 20;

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
    let mut all = Vec::new();
    for last in 1..=SPREAD {
        let listener = TcpListener::bind((Ipv4Addr::new(127, 0, 0, last as u8), PORT))?;
        all.push(thread::spawn(move || {
            for client in listener.incoming().flatten() {
                thread::spawn(move || answer(client, way));
            }
        }));
    }
    for one in all {
        one.join().map_err(|_| "a relay broke")?;
    }
    Ok(())
}

/// Passes on what a client has for its target, both ways, until both are done.
pub fn answer(mut client: TcpStream, way: Way) -> io::Result<()> {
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
    let (from, to) = (client.try_clone()?, target.try_clone()?);
    let up = thread::spawn(move || pass(from, to, way));
    pass(target, client, way)?;
    up.join().unwrap_or(Ok(()))
}

fn pass(mut from: TcpStream, mut to: TcpStream, way: Way) -> io::Result<()> {
    match way {
        Way::Copy => {
            let mut piece = vec![0; PIECE];
            while let count @ 1.. = from.read(&mut piece)? {
                to.write_all(&piece[..count])?;
            }
        }
        Way::Splice => {
            // One thread for both ends: Linux holds on to a pipe while it waits for bytes to put into it.
            let (end, start) = io::pipe()?;
            // As much as anyone may have, like mihomo.
            fcntl_setpipe_size(&start, HELD)?;
            while let mut left @ 1.. = splice(&from, None, &start, None, HELD, SpliceFlags::MOVE)? {
                while left > 0 {
                    left -= splice(&end, None, &to, None, left, SpliceFlags::MOVE)?;
                }
            }
        }
    }
    to.shutdown(Shutdown::Write)
}
