//! What the system knows about names: its file of hosts, and the servers it asks.

use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

/// How long the file of hosts is taken to be the same.
const HOSTS_LAST: Duration = Duration::from_secs(5);
/// The same for the servers.
const SERVERS_LAST: Duration = Duration::from_secs(300);

#[cfg(windows)]
const HOSTS: &str = r"C:\Windows\System32\drivers\etc\hosts";
#[cfg(not(windows))]
const HOSTS: &str = "/etc/hosts";

#[derive(Default)]
struct Hosts {
    looked: Option<Instant>,
    /// When the file was changed, and how long it is.
    seen: Option<(SystemTime, u64)>,
    names: Arc<HashMap<String, Vec<IpAddr>>>,
}

/// The addresses that the file of hosts has for a name.
pub fn hosts(name: &str) -> Vec<IpAddr> {
    static KNOWN: LazyLock<Mutex<Hosts>> = LazyLock::new(Mutex::default);
    let mut known = KNOWN.lock().unwrap_or_else(PoisonError::into_inner);
    if (known.looked).is_none_or(|looked| looked.elapsed() > HOSTS_LAST) {
        known.looked = Some(Instant::now());
        let seen = fs::metadata(HOSTS)
            .and_then(|file| Ok((file.modified()?, file.len())))
            .ok();
        if seen.is_none() || seen != known.seen {
            known.seen = seen;
            let text = fs::read(HOSTS).unwrap_or_default();
            known.names = Arc::new(read_hosts(&String::from_utf8_lossy(&text)));
        }
    }
    let names = Arc::clone(&known.names);
    drop(known);
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    names.get(&name).cloned().unwrap_or_default()
}

fn read_hosts(text: &str) -> HashMap<String, Vec<IpAddr>> {
    let mut names: HashMap<String, Vec<IpAddr>> = HashMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default();
        let mut words = line.split_ascii_whitespace();
        let Some(Ok(address)) = words.next().map(crate::net::address) else {
            continue;
        };
        for name in words {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            names
                .entry(name)
                .or_default()
                .push(address.ip.to_canonical());
        }
    }
    names
}

/// Finds the servers that the system asks.
#[derive(Debug, Default)]
pub struct Servers(Mutex<Option<(Instant, Vec<String>)>>);

impl Servers {
    /// The servers. The last ones known are kept if there are none now.
    pub fn all(&self) -> Vec<String> {
        let mut known = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if (known.as_ref()).is_none_or(|(looked, _)| looked.elapsed() > SERVERS_LAST) {
            let text = fs::read(Path::new("/etc/resolv.conf")).unwrap_or_default();
            let found = read_servers(&String::from_utf8_lossy(&text));
            if !found.is_empty() {
                *known = Some((Instant::now(), found));
            }
        }
        known.as_ref().map_or_else(Vec::new, |(_, all)| all.clone())
    }

    /// Looks again next time. The network may have changed.
    pub fn forget(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

/// Finds the addresses. One that only counts behind an interface names it.
fn read_servers(text: &str) -> Vec<String> {
    (text.lines())
        .filter_map(|line| {
            let mut words = line.split_ascii_whitespace();
            (words.next() == Some("nameserver")).then(|| words.next())?
        })
        .filter_map(|word| {
            let address = crate::net::address(word).ok()?;
            let ip = address.ip.to_canonical();
            Some(match address.zone {
                Some(zone) => format!("{ip}%{zone}"),
                None => ip.to_string(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::{read_hosts, read_servers};

    #[test]
    fn the_file_of_hosts_is_read() {
        let names = read_hosts(
            "192.0.2.1 One.example one # two\n#192.0.2.9 one\nx one\n2001:db8::1\tone\n",
        );
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        assert_eq!(names["one"], [ip("192.0.2.1"), ip("2001:db8::1")]);
        assert_eq!(names["one.example"], [ip("192.0.2.1")]);
        assert_eq!(names.len(), 2);
    }

    #[test]
    fn servers_are_found() {
        let text = "# nameserver 192.0.2.9\nsearch example\nnameserver 192.0.2.1\n nameserver  2001:db8::1 x\nnameserver\nnameserver fe80::1%en0\n";
        let all = read_servers(text);
        assert_eq!(all, ["192.0.2.1", "2001:db8::1", "fe80::1%en0"]);
    }
}
