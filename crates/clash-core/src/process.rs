//! Finds the program that a connection comes from.

use std::net::SocketAddr;

use crate::rules::Network;

/// Who a connection belongs to.
#[derive(Debug, PartialEq, Eq)]
pub struct Owner {
    pub uid: u32,
    /// Where the program is.
    pub path: String,
}

impl Owner {
    /// The name of the program.
    pub fn name(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or_default()
    }
}

/// Whether this system can be asked.
pub const IS_KNOWN: bool = cfg!(target_os = "linux");

/// Finds the program that has a connection from `from`.
pub async fn find(network: Network, from: SocketAddr) -> Result<Owner, String> {
    #[cfg(target_os = "linux")]
    {
        // It goes through many small files.
        let found = tokio::task::spawn_blocking(move || linux::find(network, from)).await;
        found.unwrap_or_else(|why| Err(why.to_string()))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (network, from);
        Err("it is not supported on this system yet".to_owned())
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::fs;
    use std::net::{IpAddr, SocketAddr};
    use std::os::unix::fs::MetadataExt;

    use super::{Network, Owner};

    pub fn find(network: Network, from: SocketAddr) -> Result<Owner, String> {
        let ip = from.ip().to_canonical();
        let name = match network {
            Network::Tcp => "tcp",
            Network::Udp => "udp",
        };
        // A socket of IPv6 may speak IPv4, too.
        let lists = [name.to_owned(), format!("{name}6")];
        let found = lists.iter().find_map(|list| {
            let text = fs::read_to_string(format!("/proc/net/{list}")).ok()?;
            text.lines()
                .skip(1)
                .find_map(|line| owner_of(line, SocketAddr::new(ip, from.port()), network))
        });
        let (uid, socket) = found.ok_or("process not found")?;
        let path = path_of(uid, &format!("socket:[{socket}]")).unwrap_or_default();
        Ok(Owner { uid, path })
    }

    /// Reads a line of the list of sockets: the user and the number of the socket, if it is the one from `from`.
    fn owner_of(line: &str, from: SocketAddr, network: Network) -> Option<(u32, u64)> {
        let mut words = line.split_ascii_whitespace();
        let (ip, port) = words.nth(1)?.split_once(':')?;
        let port = u16::from_str_radix(port, 16).ok()?;
        let ip = address(ip)?;
        // One for packets may be open on every address.
        let is_same = ip == from.ip() || network == Network::Udp && ip.is_unspecified();
        if port != from.port() || !is_same {
            return None;
        }
        // The other end, the state, the queues, the timer and the repeats are between.
        let uid = words.nth(5)?.parse().ok()?;
        // A connection that is over is on the list for a while, and nobody has it. Another may have its port by then.
        let socket = words.nth(1)?.parse().ok().filter(|socket| *socket != 0)?;
        Some((uid, socket))
    }

    /// Reads an address, which is written as the numbers that this machine has in memory.
    fn address(text: &str) -> Option<IpAddr> {
        let words: Option<Vec<u8>> = (0..text.len() / 8)
            .map(|at| u32::from_str_radix(text.get(at * 8..at * 8 + 8)?, 16).ok())
            .collect::<Option<Vec<_>>>()
            .map(|words| words.into_iter().flat_map(u32::to_ne_bytes).collect());
        let bytes = words?;
        let v4 = <[u8; 4]>::try_from(bytes.as_slice()).map(IpAddr::from);
        let ip = v4.or_else(|_| <[u8; 16]>::try_from(bytes.as_slice()).map(IpAddr::from));
        Some(ip.ok()?.to_canonical())
    }

    /// Finds the program of a user that has a socket open.
    fn path_of(uid: u32, socket: &str) -> Option<String> {
        let all = fs::read_dir("/proc").ok()?.flatten();
        let mut own = all.filter(|entry| {
            let name = entry.file_name();
            name.as_encoded_bytes().iter().all(u8::is_ascii_digit)
                && entry.metadata().is_ok_and(|entry| entry.uid() == uid)
        });
        own.find_map(|entry| {
            let mut files = fs::read_dir(entry.path().join("fd")).ok()?.flatten();
            files
                .find(|file| fs::read_link(file.path()).is_ok_and(|to| to.as_os_str() == socket))?;
            let path = fs::read_link(entry.path().join("exe")).ok()?;
            Some(path.to_string_lossy().into_owned())
        })
    }

    #[cfg(test)]
    mod tests {
        use std::net::{TcpListener, TcpStream, UdpSocket};

        use super::{Network, find, owner_of};

        #[test]
        fn a_connection_that_is_over_is_nobodys() {
            let line = |state: &str, uid: u32, socket: u64| {
                let ip = u32::from_ne_bytes([127, 0, 0, 1]);
                format!(
                    " 0: {ip:08X}:1F90 {ip:08X}:0050 {state} 00000000:00000000 00:00000000 00000000 {uid} 0 {socket} 1"
                )
            };
            let from = ([127, 0, 0, 1], 8080).into();
            let owner = |line: &str| owner_of(line, from, Network::Tcp);
            assert_eq!(owner(&line("06", 0, 0)), None);
            assert_eq!(owner(&line("01", 7, 9)), Some((7, 9)));
        }

        #[test]
        fn our_own_connection_is_ours() {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let owner = find(Network::Tcp, stream.local_addr().unwrap()).unwrap();
            let own = std::env::current_exe().unwrap();
            assert_eq!(owner.path, own.to_string_lossy());
            assert_eq!(own.file_name().unwrap().to_string_lossy(), owner.name());

            let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
            let port = socket.local_addr().unwrap().port();
            let owner = find(Network::Udp, ([127, 0, 0, 1], port).into()).unwrap();
            assert_eq!(owner.path, own.to_string_lossy());
            assert!(find(Network::Tcp, ([127, 0, 0, 1], 1).into()).is_err());
        }
    }
}
