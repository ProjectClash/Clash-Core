//! What the system knows about names: its file of hosts, and the servers it asks.

use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

#[cfg(test)]
use super::message::Message;
#[cfg(test)]
use network::Network;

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
#[derive(Debug)]
pub struct Servers(
    Mutex<Option<(Instant, Vec<String>)>>,
    #[cfg(test)] Option<Pretended>,
);

impl Default for Servers {
    fn default() -> Self {
        Self(
            Mutex::default(),
            #[cfg(test)]
            PRETENDED.with_borrow(Clone::clone),
        )
    }
}

impl Servers {
    /// The servers. The last ones known are kept if there are none now.
    pub fn all(&self) -> Vec<String> {
        #[cfg(test)]
        if let Some(pretended) = &self.1 {
            return pretended.network.lock().unwrap().servers().to_vec();
        }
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

/// What a test has in place of the system.
#[cfg(test)]
#[derive(Clone, Debug)]
pub struct Pretended {
    network: Arc<Mutex<Network>>,
    #[allow(dead_code, reason = "nothing asks for it yet")]
    is_alone: bool,
}

#[cfg(test)]
impl Pretended {
    /// Has this thread, and what it makes, see a network that nobody knows the servers of.
    pub fn start(is_alone: bool) -> Self {
        let eyes = tests::Seen::default();
        eyes.change(|seen| seen.places = vec![tests::place("pdp_ip0", "192.0.2.9", 32)]);
        let pretended = Self {
            network: Arc::new(Mutex::new(Network::new(Box::new(eyes)))),
            is_alone,
        };
        PRETENDED.set(Some(pretended.clone()));
        pretended
    }
}

/// Has the app say a server to a network that is pretended.
#[cfg(test)]
pub fn hand_over_in(pretended: &Pretended, interface: &str, server: &str) {
    let mut network = pretended.network.lock().unwrap();
    network.hand_over(interface, &[server.to_owned()]);
}

#[cfg(test)]
thread_local! {
    static PRETENDED: std::cell::RefCell<Option<Pretended>> = const { std::cell::RefCell::new(None) };
}

/// The servers of the network in use.
#[cfg(test)]
mod network {
    use std::fmt;
    use std::net::IpAddr;

    use crate::net::Address;

    /// An address of this machine, and the interface that has it.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Place {
        pub interface: String,
        pub ip: IpAddr,
        /// How many bits of it are the network.
        pub bits: u8,
    }

    /// What the system tells of the network at this moment.
    #[allow(dead_code, reason = "nothing asks for all of it yet")]
    pub trait Eyes: fmt::Debug + Send {
        /// Whether anything may have changed since the last time this was asked. True the first time.
        fn has_changed(&mut self) -> bool;
        /// The addresses of all interfaces.
        fn places(&mut self) -> Vec<Place>;
        /// The servers that the system would ask. With a tunnel up these are the tunnel's.
        fn servers(&mut self) -> Vec<Address>;
        /// The address of this machine that packets to another one are sent from, if there is a way there.
        fn own_address(&mut self, to: IpAddr) -> Option<IpAddr>;
    }

    /// Knows the servers as they were at first.
    #[derive(Debug)]
    pub struct Network(Box<dyn Eyes>, Vec<String>);

    impl Network {
        pub fn new(eyes: Box<dyn Eyes>) -> Self {
            Self(eyes, Vec::new())
        }

        pub fn servers(&mut self) -> &[String] {
            if self.1.is_empty() {
                let all = self.0.servers().into_iter();
                self.1 = all.map(|one| one.ip.to_string()).collect();
            }
            &self.1
        }

        pub fn look_again(&mut self) {}

        pub fn hand_over(&mut self, _: &str, _: &[String]) {}
    }
}

#[cfg(test)]
fn is_nearby(_: &str) -> bool {
    false
}

#[cfg(test)]
type Found = (u16, u32, Vec<u8>);

#[cfg(test)]
fn answer_with(question: &Message, _: u8, _: &[Found]) -> Result<Message, String> {
    Ok(Message::nothing_for(question))
}

#[cfg(test)]
fn address_of(_: &[u8; 128]) -> Option<(IpAddr, u32)> {
    None
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::{Arc, Mutex};

    use super::network::{Eyes, Network, Place};
    use super::{address_of, answer_with, is_nearby, read_hosts, read_servers};
    use crate::dns::message::{A, CNAME, Message, Piece};
    use crate::net::Address;

    /// A system whose network a test changes.
    #[derive(Clone, Debug, Default)]
    pub struct Seen(Arc<Mutex<World>>);

    #[derive(Debug, Default)]
    pub struct World {
        pub places: Vec<Place>,
        servers: Vec<&'static str>,
        /// Which of our addresses leads to others. The last one is for all that are not named.
        ways: Vec<(&'static str, &'static str)>,
        is_told: bool,
        looks: usize,
    }

    impl Seen {
        /// Changes the world, and has the system tell of it.
        pub fn change(&self, how: impl FnOnce(&mut World)) {
            let mut world = self.0.lock().unwrap();
            how(&mut world);
            world.is_told = true;
        }

        fn looks(&self) -> usize {
            std::mem::take(&mut self.0.lock().unwrap().looks)
        }
    }

    impl Eyes for Seen {
        fn has_changed(&mut self) -> bool {
            std::mem::take(&mut self.0.lock().unwrap().is_told)
        }

        fn places(&mut self) -> Vec<Place> {
            let mut world = self.0.lock().unwrap();
            world.looks += 1;
            world.places.clone()
        }

        fn servers(&mut self) -> Vec<Address> {
            let world = self.0.lock().unwrap();
            let all = world.servers.iter().map(|text| crate::net::address(text));
            all.map(Result::unwrap).collect()
        }

        fn own_address(&mut self, to: IpAddr) -> Option<IpAddr> {
            let world = self.0.lock().unwrap();
            let is_there = |other: &str| other == "*" || other.parse::<IpAddr>().unwrap() == to;
            let (_, own) = world.ways.iter().find(|(other, _)| is_there(other))?;
            let own: IpAddr = own.parse().unwrap();
            (own.is_ipv4() == to.is_ipv4()).then_some(own)
        }
    }

    pub fn place(interface: &str, ip: &str, bits: u8) -> Place {
        Place {
            interface: interface.to_owned(),
            ip: ip.parse().unwrap(),
            bits,
        }
    }

    const NONE: [&str; 0] = [];

    fn wifi() -> Vec<Place> {
        vec![
            place("lo0", "127.0.0.1", 8),
            place("en0", "fe80::9", 64),
            place("en0", "192.0.2.5", 24),
            // Systems have such tunnels of their own.
            place("utun0", "fe80::7", 64),
        ]
    }

    fn cellular() -> Vec<Place> {
        vec![
            place("lo0", "127.0.0.1", 8),
            place("pdp_ip0", "198.51.100.7", 32),
        ]
    }

    /// Adds our own tunnel, the server of which is the one that the system tells from now on.
    fn with_tunnel(mut places: Vec<Place>) -> Vec<Place> {
        places.push(place("utun4", "203.0.113.1", 30));
        places
    }

    /// A network of Wi-Fi with one server.
    fn on_wifi() -> (Seen, Network) {
        let seen = Seen::default();
        seen.change(|world| {
            world.places = wifi();
            world.servers = vec!["192.0.2.1"];
            world.ways = vec![("*", "192.0.2.5")];
        });
        let network = Network::new(Box::new(seen.clone()));
        (seen, network)
    }

    /// The same once our tunnel is up. What we send ourselves goes around it.
    fn behind_tunnel() -> (Seen, Network) {
        let (seen, network) = on_wifi();
        seen.change(|world| {
            world.places = with_tunnel(wifi());
            world.servers = vec!["203.0.113.2"];
        });
        (seen, network)
    }

    fn texts(all: &[&str]) -> Vec<String> {
        all.iter().map(|text| (*text).to_owned()).collect()
    }

    #[test]
    fn servers_change_when_the_network_does() {
        let (seen, mut network) = on_wifi();
        // They were read before anyone asked.
        assert_eq!(seen.looks(), 1);
        for _ in 0..3 {
            assert_eq!(network.servers(), ["192.0.2.1"]);
        }
        assert_eq!(seen.looks(), 0);
        seen.change(|world| world.servers = vec!["192.0.2.2", "192.0.2.3", "192.0.2.2"]);
        assert_eq!(network.servers(), ["192.0.2.2", "192.0.2.3"]);
        seen.change(|world| {
            world.places = cellular();
            world.servers = vec!["198.51.100.1"];
            world.ways = vec![("*", "198.51.100.7")];
        });
        assert_eq!(network.servers(), ["198.51.100.1"]);
        assert_eq!(seen.looks(), 2);
        // Someone else may notice it, too.
        network.look_again();
        network.servers();
        assert_eq!(seen.looks(), 1);
    }

    #[test]
    fn without_servers_there_are_none_until_the_next_look() {
        let (seen, mut network) = on_wifi();
        seen.change(|world| world.servers = vec!["0.0.0.0"]);
        assert_eq!(network.servers(), NONE);
        // The system told of the change before all was in place.
        seen.0.lock().unwrap().servers = vec!["192.0.2.2"];
        assert_eq!(network.servers(), ["192.0.2.2"]);
        seen.looks();
        network.servers();
        assert_eq!(seen.looks(), 0);
    }

    #[test]
    fn servers_of_our_tunnel_are_never_asked() {
        let (seen, mut network) = behind_tunnel();
        assert_eq!(network.servers(), ["192.0.2.1"]);
        // Another network: what the system tells is still the tunnel's, and nobody knows others.
        seen.change(|world| {
            world.places = with_tunnel(cellular());
            world.servers = vec!["203.0.113.200"];
            world.ways = vec![("*", "198.51.100.7")];
        });
        assert_eq!(network.servers(), NONE);
        seen.looks();
        network.servers();
        assert_eq!(seen.looks(), 0, "nothing new can be found");
        // The first one is back.
        seen.change(|world| {
            world.places = with_tunnel(wifi());
            world.ways = vec![("*", "192.0.2.5")];
        });
        assert_eq!(network.servers(), ["192.0.2.1"]);
        // Without the tunnel the system is believed again.
        seen.change(|world| {
            world.places = wifi();
            world.servers = vec!["192.0.2.8"];
        });
        assert_eq!(network.servers(), ["192.0.2.8"]);
    }

    #[test]
    fn another_network_is_told_by_its_addresses() {
        let other = |places: Vec<Place>| {
            let (seen, mut network) = behind_tunnel();
            seen.change(|world| world.places = with_tunnel(places));
            network.servers().is_empty()
        };
        let and = |mut places: Vec<Place>, more: Place| {
            places.push(more);
            places
        };
        assert!(!other(wifi()));
        // The same interface in another network.
        assert!(other(vec![place("en0", "192.0.2.6", 24)]));
        assert!(other(vec![place("en0", "2001:db8::5", 64)]));
        assert!(other(vec![place("en0", "fe80::9", 64)]));
        // A cable goes before, and cellular does not.
        assert!(other(and(wifi(), place("en5", "198.51.100.5", 24))));
        assert!(!other(and(wifi(), place("en5", "169.254.1.5", 16))));
        assert!(!other(and(wifi(), place("pdp_ip0", "198.51.100.7", 32))));
        // An address of the other kind comes later, and then tells networks apart as well.
        let (seen, mut network) = behind_tunnel();
        for (ip, is_same) in [
            ("2001:db8::5", true),
            ("2001:db8::6", true),
            ("2001:db8:1::5", false),
        ] {
            let places = and(wifi(), place("en0", ip, 64));
            seen.change(|world| world.places = with_tunnel(places));
            assert_eq!(!network.servers().is_empty(), is_same, "{ip}");
        }
    }

    /// Wi-Fi may keep its address while the system goes over to cellular.
    #[test]
    fn another_network_is_told_by_the_way_out() {
        let (seen, mut network) = behind_tunnel();
        seen.change(|world| {
            world.places.extend(cellular());
            world.ways = vec![("*", "198.51.100.7")];
        });
        assert_eq!(network.servers(), NONE);
        // Where our own sockets go through the tunnel, they do not tell.
        seen.change(|world| world.ways = vec![("*", "203.0.113.1")]);
        assert_eq!(network.servers(), ["192.0.2.1"]);
    }

    #[test]
    fn servers_behind_another_vpn_are_left_out() {
        let (seen, mut network) = on_wifi();
        seen.change(|world| {
            world.places.push(place("ipsec0", "203.0.113.9", 24));
            world.servers = vec!["198.51.100.53", "203.0.113.53", "192.0.2.1"];
            world.ways = vec![("198.51.100.53", "203.0.113.9"), ("*", "192.0.2.5")];
        });
        // It came up while we ran, so that it may be ours.
        assert_eq!(network.servers(), ["192.0.2.1"]);
        // It was there before us.
        let mut network = Network::new(Box::new(seen.clone()));
        assert_eq!(network.servers(), ["192.0.2.1"]);
        seen.change(|world| world.servers = vec!["198.51.100.53"]);
        assert_eq!(network.servers(), NONE);
    }

    #[test]
    fn a_server_on_the_link_keeps_its_interface() {
        let (seen, mut network) = on_wifi();
        seen.change(|world| world.servers = vec!["fe80::1", "fe80::1%en1", "fe80::1%utun0"]);
        assert_eq!(network.servers(), ["fe80::1%en0", "fe80::1%en1"]);
        // It may be the only thing that a network has.
        seen.change(|world| {
            world.places = vec![place("en0", "fe80::9", 64)];
            world.servers = vec!["fe80::1%en0"];
            world.ways.clear();
        });
        assert_eq!(network.servers(), ["fe80::1%en0"]);
        seen.change(|world| world.places = with_tunnel(vec![place("en0", "fe80::9", 64)]));
        assert_eq!(network.servers(), ["fe80::1%en0"]);
        seen.change(|world| world.places = with_tunnel(cellular()));
        assert_eq!(network.servers(), NONE);
        network.hand_over("en0", &texts(&["fe80::2"]));
        seen.change(|world| world.places = with_tunnel(wifi()));
        assert_eq!(network.servers(), ["fe80::2%en0"]);
    }

    #[test]
    fn the_app_tells_the_servers_behind_the_tunnel() {
        let (seen, mut network) = behind_tunnel();
        network.servers();
        seen.change(|world| {
            world.places = with_tunnel(cellular());
            world.ways = vec![("*", "198.51.100.7")];
        });
        let told = [
            "203.0.113.2",
            "no address",
            "0.0.0.0",
            "198.51.100.1",
            "198.51.100.1",
        ];
        network.hand_over("pdp_ip0", &texts(&told));
        assert_eq!(network.servers(), ["198.51.100.1"]);
        // The same interface gets another one.
        network.hand_over("pdp_ip0", &texts(&["198.51.100.2"]));
        assert_eq!(network.servers(), ["198.51.100.2"]);
        // They belong to that network only, and the first one is known.
        seen.change(|world| {
            world.places = with_tunnel(wifi());
            world.ways = vec![("*", "192.0.2.5")];
        });
        assert_eq!(network.servers(), ["192.0.2.1"]);
        network.hand_over("en0", &texts(&["192.0.2.3"]));
        assert_eq!(network.servers(), ["192.0.2.3"]);
        // The app does not know them any more.
        network.hand_over("en0", &[]);
        assert_eq!(network.servers(), ["192.0.2.1"]);
        network.hand_over("utun4", &texts(&["192.0.2.4"]));
        assert_eq!(network.servers(), ["192.0.2.1"]);
    }

    #[test]
    fn the_app_helps_where_the_system_tells_nothing() {
        let (seen, mut network) = on_wifi();
        seen.change(|world| world.servers.clear());
        assert_eq!(network.servers(), NONE);
        network.hand_over("en0", &texts(&["192.0.2.3"]));
        assert_eq!(network.servers(), ["192.0.2.3"]);
        seen.change(|world| world.places = with_tunnel(wifi()));
        assert_eq!(network.servers(), ["192.0.2.3"]);
    }

    #[test]
    fn a_server_on_this_machine_is_for_any_network() {
        let (seen, mut network) = on_wifi();
        seen.change(|world| {
            world.servers = vec!["127.0.0.1"];
            world.ways = vec![("127.0.0.1", "127.0.0.1")];
        });
        assert_eq!(network.servers(), ["127.0.0.1"]);
        seen.change(|world| world.places = with_tunnel(cellular()));
        assert_eq!(network.servers(), ["127.0.0.1"]);
        // With another one beside it the network counts.
        seen.change(|world| {
            world.places = wifi();
            world.servers = vec!["127.0.0.1", "192.0.2.1"];
            world.ways.push(("*", "192.0.2.5"));
        });
        assert_eq!(network.servers(), ["127.0.0.1", "192.0.2.1"]);
        seen.change(|world| world.places = with_tunnel(cellular()));
        assert_eq!(network.servers(), NONE);
    }

    #[test]
    fn names_that_only_count_nearby_are_known() {
        for name in [
            "local",
            "Printer.LOCAL.",
            "a b.printer.local",
            "1.254.169.in-addr.arpa",
            "254.169.in-addr.arpa",
            "1.0.8.e.f.ip6.arpa",
            "0.9.E.F.ip6.arpa",
            "a.e.f.ip6.arpa",
            "1.b.e.f.ip6.arpa",
            r"a\\.local",
        ] {
            assert!(is_nearby(name), "{name}");
        }
        for name in [
            "",
            "localhost",
            "nonlocal",
            "local.example",
            "1.254.170.in-addr.arpa",
            "1254.169.in-addr.arpa",
            "c.e.f.ip6.arpa",
            "18.e.f.ip6.arpa",
            r"a\.local",
            "é.example",
        ] {
            assert!(!is_nearby(name), "{name}");
        }
    }

    #[test]
    fn what_the_system_found_is_an_answer() {
        let question = Message::question("printer.local", A);
        let found = [(A, 120, vec![192, 0, 2, 7]), (A, 60, vec![192, 0, 2, 8])];
        let answer = answer_with(&question, 0, &found).unwrap();
        assert!(answer.is_response && answer.id == question.id);
        assert_eq!(answer.questions, question.questions);
        let all: Vec<_> = answer.addresses().map(|ip| ip.to_string()).collect();
        assert_eq!(all, ["192.0.2.7", "192.0.2.8"]);
        assert_eq!(answer.answers[1].ttl, 60);
        assert_eq!(answer.answers[1].name, "printer.local.");
        let alias = (CNAME, 9, b"\x01b\x05local\0".to_vec());
        let answer = answer_with(&question, 0, &[alias]).unwrap();
        assert_eq!(answer.answers[0].data, [Piece::Name("b.local.".to_owned())]);
        assert_eq!(answer_with(&question, 3, &[]).unwrap().code, 3);
        assert!(answer_with(&question, 0, &[(A, 1, vec![1])]).is_err());
    }

    #[test]
    fn addresses_of_the_system_are_read() {
        let mut bytes = [0; 128];
        bytes[..8].copy_from_slice(&[16, 2, 0, 53, 192, 0, 2, 1]);
        assert_eq!(address_of(&bytes), Some(([192, 0, 2, 1].into(), 0)));
        bytes[..4].copy_from_slice(&[28, 30, 0, 53]);
        bytes[4..8].fill(0);
        bytes[8..24].copy_from_slice(&"fe80::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
        bytes[24..28].copy_from_slice(&7_u32.to_ne_bytes());
        assert_eq!(address_of(&bytes), Some(("fe80::1".parse().unwrap(), 7)));
        assert_eq!(address_of(&[0; 128]), None);
    }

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
