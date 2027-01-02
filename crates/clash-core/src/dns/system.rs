//! What the system knows about names: its file of hosts, the servers it asks, and the names that only count nearby.
//!
//! On Apple systems the servers are those of the network in use. Their public functions tell them as long as no tunnel is up,
//! and with a tunnel they only tell its own. So they are read before, and after a change of the network the app says them by
//! [`hand_over`]: it is the one way that works on all of these systems and that an app of the store may take. What the system
//! keeps for each interface (`SCDynamicStore`) can be read by programs for macOS only, and is not used.

use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
#[cfg(not(target_vendor = "apple"))]
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

#[cfg(any(test, target_vendor = "apple"))]
use network::Network;
#[cfg(target_vendor = "apple")]
#[allow(unused_imports, reason = "the app reaches it once `Hub` passes it on")]
pub use network::hand_over;

use super::message::Message;

/// How long the file of hosts is taken to be the same.
const HOSTS_LAST: Duration = Duration::from_secs(5);
/// The same for the servers.
#[cfg(not(target_vendor = "apple"))]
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
pub struct Servers(Source);

#[derive(Debug)]
enum Source {
    /// The file that names them, and when it was read.
    #[cfg(not(target_vendor = "apple"))]
    File(Mutex<Option<(Instant, Vec<String>)>>),
    /// The network in use, which all share.
    #[cfg(any(test, target_vendor = "apple"))]
    Network(Arc<Mutex<Network>>),
}

impl Default for Servers {
    fn default() -> Self {
        #[cfg(test)]
        if let Some(network) = pretended(|pretended| Arc::clone(&pretended.network)) {
            return Self(Source::Network(network));
        }
        #[cfg(target_vendor = "apple")]
        return Self(Source::Network(network::shared()));
        #[cfg(not(target_vendor = "apple"))]
        Self(Source::File(Mutex::default()))
    }
}

impl Servers {
    /// The servers. Of a file, the last ones known are kept if there are none now. Of a network that nobody can say them of,
    /// there are none.
    pub fn all(&self) -> Vec<String> {
        match &self.0 {
            #[cfg(not(target_vendor = "apple"))]
            Source::File(known) => {
                let mut known = known.lock().unwrap_or_else(PoisonError::into_inner);
                if (known.as_ref()).is_none_or(|(looked, _)| looked.elapsed() > SERVERS_LAST) {
                    let text = fs::read(Path::new("/etc/resolv.conf")).unwrap_or_default();
                    let found = read_servers(&String::from_utf8_lossy(&text));
                    if !found.is_empty() {
                        *known = Some((Instant::now(), found));
                    }
                }
                known.as_ref().map_or_else(Vec::new, |(_, all)| all.clone())
            }
            #[cfg(any(test, target_vendor = "apple"))]
            Source::Network(network) => {
                let mut network = network.lock().unwrap_or_else(PoisonError::into_inner);
                network.servers().to_vec()
            }
        }
    }

    /// Looks again next time. The network may have changed.
    pub fn forget(&self) {
        match &self.0 {
            #[cfg(not(target_vendor = "apple"))]
            Source::File(known) => *known.lock().unwrap_or_else(PoisonError::into_inner) = None,
            #[cfg(any(test, target_vendor = "apple"))]
            Source::Network(network) => {
                let mut network = network.lock().unwrap_or_else(PoisonError::into_inner);
                network.look_again();
            }
        }
    }
}

/// What a test has in place of the system.
#[cfg(test)]
#[derive(Clone)]
pub struct Pretended {
    network: Arc<Mutex<Network>>,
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

#[cfg(test)]
fn pretended<T>(what: impl FnOnce(&Pretended) -> T) -> Option<T> {
    PRETENDED.with_borrow(|pretended| pretended.as_ref().map(what))
}

/// Whether the system tells which network is in use. Then it also finds the names that only count nearby.
pub fn knows_network() -> bool {
    #[cfg(test)]
    if pretended(|_| ()).is_some() {
        return true;
    }
    cfg!(target_vendor = "apple")
}

/// Whether no other program can listen on this machine for us, as on a phone. In a simulator those of the Mac do.
pub fn is_alone() -> bool {
    #[cfg(test)]
    if let Some(is_alone) = pretended(|pretended| pretended.is_alone) {
        return is_alone;
    }
    cfg!(all(
        target_vendor = "apple",
        not(target_os = "macos"),
        not(target_abi = "macabi"),
        not(target_abi = "sim")
    ))
}

/// Whether a name only counts nearby, so that no server knows it: RFC 6762, sections 3 and 4.
pub fn is_nearby(name: &str) -> bool {
    const ZONES: [&str; 6] = [
        "local",
        "254.169.in-addr.arpa",
        "8.e.f.ip6.arpa",
        "9.e.f.ip6.arpa",
        "a.e.f.ip6.arpa",
        "b.e.f.ip6.arpa",
    ];
    let name = name.trim_end_matches('.').as_bytes();
    ZONES.iter().any(|zone| {
        let Some(at) = name.len().checked_sub(zone.len()) else {
            return false;
        };
        let (front, end) = name.split_at(at);
        if !end.eq_ignore_ascii_case(zone.as_bytes()) {
            return false;
        }
        // A dot behind a backslash is a part of its label.
        let is_dot = |front: &[u8]| {
            let slashes = front.iter().rev().take_while(|byte| **byte == b'\\');
            slashes.count() % 2 == 0
        };
        front.is_empty() || front.strip_suffix(b".").is_some_and(is_dot)
    })
}

/// Has the system find a name that only counts nearby.
#[cfg(target_vendor = "apple")]
pub async fn ask_nearby(question: &Message) -> Result<Message, String> {
    apple::ask(question).await
}

#[cfg(not(target_vendor = "apple"))]
#[expect(clippy::unused_async, reason = "it waits on Apple systems")]
pub async fn ask_nearby(_: &Message) -> Result<Message, String> {
    Err("this system does not look nearby".to_owned())
}

/// A record as the system gives it: its kind, how long it is good for, and its data as on the wire.
#[cfg(any(test, target_vendor = "apple"))]
type Found = (u16, u32, Vec<u8>);

/// Makes an answer of what the system found. The name that was asked for stands in front of every record.
#[cfg(any(test, target_vendor = "apple"))]
fn answer_with(question: &Message, code: u8, found: &[Found]) -> Result<Message, String> {
    let name = question.questions.first().map(|asked| &asked.name);
    let name = name.ok_or("should have one question at least")?;
    let mut answer = Message::nothing_for(question);
    answer.code = code;
    for (kind, ttl, data) in found {
        // A message with this one record, which has no name.
        let mut bytes = vec![0, 0, 0x80, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0];
        bytes.extend(kind.to_be_bytes());
        bytes.extend(super::message::INTERNET.to_be_bytes());
        bytes.extend(ttl.to_be_bytes());
        let length = u16::try_from(data.len()).map_err(|_| "dns: bad rdata")?;
        bytes.extend(length.to_be_bytes());
        bytes.extend(data);
        let read = Message::read(&bytes).map_err(|why| why.0.to_owned())?;
        answer
            .answers
            .extend(read.answers.into_iter().map(|mut record| {
                record.name.clone_from(name);
                record
            }));
    }
    Ok(answer)
}

/// The servers of the network in use.
#[cfg(any(test, target_vendor = "apple"))]
mod network {
    use std::fmt;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    #[cfg(target_vendor = "apple")]
    use std::sync::{Arc, Mutex, PoisonError, Weak};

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

    /// Whether an interface is the end of a tunnel. Apple gives these names to what its `NEPacketTunnelProvider`, IPsec and PPP
    /// open. No public function tells it otherwise: cellular is a link between two points, too.
    fn is_tunnel(interface: &str) -> bool {
        ["utun", "ipsec", "ppp", "tun", "tap"]
            .iter()
            .any(|kind| interface.starts_with(kind))
    }

    fn is_link_local(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => ip.is_link_local(),
            IpAddr::V6(ip) => ip.is_unicast_link_local(),
        }
    }

    /// Whether others can be reached from an address, and not only those on the same link.
    fn leads_out(ip: IpAddr) -> bool {
        !ip.is_loopback() && !ip.is_unspecified() && !is_link_local(ip)
    }

    fn network_of(ip: IpAddr, bits: u8) -> IpAddr {
        match ip {
            IpAddr::V4(ip) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(bits.min(32)));
                Ipv4Addr::from_bits(ip.to_bits() & mask.unwrap_or(0)).into()
            }
            IpAddr::V6(ip) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(bits.min(128)));
                Ipv6Addr::from_bits(ip.to_bits() & mask.unwrap_or(0)).into()
            }
        }
    }

    impl Place {
        /// Whether an address is on the same link by its bits.
        fn holds(&self, ip: IpAddr) -> bool {
            self.bits > 0
                && self.ip.is_ipv4() == ip.is_ipv4()
                && network_of(self.ip, self.bits) == network_of(ip, self.bits)
        }

        /// What stays the same as long as the network does. Of an IPv6 address the last half changes each day.
        fn mark(&self) -> IpAddr {
            match self.ip {
                IpAddr::V4(_) => self.ip,
                IpAddr::V6(_) => network_of(self.ip, 64),
            }
        }
    }

    /// A server.
    #[derive(Debug)]
    struct Server {
        ip: IpAddr,
        /// The address with the interface that it only counts behind, if it does.
        text: String,
        /// The interface that our own sockets took to it when it was told.
        way: Option<String>,
    }

    /// Servers, and the network that they belong to.
    #[derive(Debug)]
    struct Known {
        servers: Vec<Server>,
        /// The interface that leads to the network.
        interface: String,
        /// The marks of its addresses.
        marks: Vec<IpAddr>,
        /// The interfaces of Ethernet and Wi-Fi that led out as well.
        beside: Vec<String>,
    }

    impl Known {
        fn new(servers: Vec<Server>, interface: String, places: &[Place]) -> Self {
            Self {
                servers,
                marks: marks_of(&interface, places),
                beside: wide_ones(places),
                interface,
            }
        }

        fn texts(&self) -> Vec<String> {
            self.servers.iter().map(|one| one.text.clone()).collect()
        }

        /// Whether the network is still the one in use.
        fn is_in_use(&mut self, places: &[Place]) -> bool {
            let mut own = places.iter().filter(|at| at.interface == self.interface);
            let Some(one) = own.next() else {
                return false;
            };
            if one.ip.is_loopback() || own.any(|at| at.ip.is_loopback()) {
                return true;
            }
            // The system prefers these to cellular, and one that was not there before may be preferred to this one.
            let is_new = |one: &String| *one != self.interface && !self.beside.contains(one);
            if wide_ones(places).iter().any(is_new) {
                return false;
            }
            let now = marks_of(&self.interface, places);
            if now.is_empty() {
                // It may have been told of before it got its address.
                return self.marks.is_empty();
            }
            for v4 in [true, false] {
                let of_kind = |ip: &&IpAddr| ip.is_ipv4() == v4;
                let mut before = self.marks.iter().filter(of_kind).peekable();
                let mut after = now.iter().filter(of_kind).peekable();
                if before.peek().is_some()
                    && after.peek().is_some()
                    && !before.any(|ip| now.contains(ip))
                {
                    return false;
                }
            }
            if !self.marks.is_empty() && !self.marks.iter().any(|ip| now.contains(ip)) {
                return false;
            }
            // Addresses of one kind may come later than those of the other.
            for v4 in [true, false] {
                if !self.marks.iter().any(|ip| ip.is_ipv4() == v4) {
                    self.marks
                        .extend(now.iter().filter(|ip| ip.is_ipv4() == v4));
                }
            }
            true
        }
    }

    fn marks_of(interface: &str, places: &[Place]) -> Vec<IpAddr> {
        let of_it = places.iter().filter(|at| at.interface == interface);
        of_it
            .filter(|at| leads_out(at.ip))
            .map(Place::mark)
            .collect()
    }

    /// The interfaces of Ethernet and Wi-Fi that lead out.
    fn wide_ones(places: &[Place]) -> Vec<String> {
        let wide = places.iter().filter(|at| at.interface.starts_with("en"));
        let mut all: Vec<_> = wide
            .filter(|at| leads_out(at.ip))
            .map(|at| at.interface.clone())
            .collect();
        all.dedup();
        all
    }

    /// Whether an address is in the network of a tunnel, and no other interface is nearer to it.
    fn is_of_tunnel(ip: IpAddr, places: &[Place]) -> bool {
        // Every interface has the network of these. Which one counts is said with them.
        if is_link_local(ip) {
            return false;
        }
        let near = places.iter().filter(|at| at.holds(ip));
        near.max_by_key(|at| at.bits)
            .is_some_and(|at| is_tunnel(&at.interface))
    }

    /// Whether an interface may be a tunnel that names go through. A link to a Mac that debugs a phone looks like one, and only has
    /// an address for that link.
    fn may_take_names(at: &Place) -> bool {
        let is_for_link = matches!(at.ip, IpAddr::V6(ip) if ip.is_unique_local());
        is_tunnel(&at.interface) && leads_out(at.ip) && !is_for_link
    }

    /// Whether a server is on the same link as this machine, or on it. No tunnel needs to be asked for the way.
    fn is_next_to_us(ip: IpAddr, places: &[Place]) -> bool {
        let mut near = places.iter().filter(|at| !is_tunnel(&at.interface));
        ip.is_loopback() || is_link_local(ip) || near.any(|at| at.holds(ip))
    }

    fn shown(ip: IpAddr, zone: Option<&str>) -> String {
        zone.map_or_else(|| ip.to_string(), |zone| format!("{ip}%{zone}"))
    }

    /// Knows the servers of the network in use.
    #[derive(Debug)]
    pub struct Network {
        eyes: Box<dyn Eyes>,
        /// Whether to look again, whatever the system says.
        is_stale: bool,
        /// The tunnels that were up when the system was believed last. With another one it tells the servers of that.
        tunnels: Option<Vec<Place>>,
        /// What the system told before there was a tunnel of ours.
        read: Option<Known>,
        /// What the app told.
        handed: Option<Known>,
        now: Vec<String>,
    }

    impl Network {
        /// Reads the servers at once, as a tunnel may be up later.
        pub fn new(eyes: Box<dyn Eyes>) -> Self {
            let mut network = Self {
                eyes,
                is_stale: true,
                tunnels: None,
                read: None,
                handed: None,
                now: Vec::new(),
            };
            network.servers();
            network
        }

        /// The servers, or none if nobody can say them.
        pub fn servers(&mut self) -> &[String] {
            // Both are to be asked, or the change would be noticed twice.
            if self.eyes.has_changed() | self.is_stale {
                self.is_stale = false;
                self.look();
            }
            &self.now
        }

        pub fn look_again(&mut self) {
            self.is_stale = true;
        }

        fn look(&mut self) {
            let places = self.eyes.places();
            let tunnels = places
                .iter()
                .filter(|at| is_tunnel(&at.interface) && leads_out(at.ip));
            let tunnels: Vec<_> = tunnels.cloned().collect();
            let is_known =
                |tunnel| (self.tunnels.as_ref()).is_none_or(|known| known.contains(tunnel));
            if tunnels.iter().all(is_known) {
                self.tunnels = Some(tunnels);
                let is_behind = places.iter().any(may_take_names);
                self.read = self.read(&places, is_behind);
                if let (Some(read), false) = (&self.read, is_behind) {
                    self.now = read.texts();
                    self.handed = None;
                    return;
                }
                self.settle(&places);
                // The network may be about to come up, so that the next question looks again.
                self.is_stale = self.now.is_empty() && !is_behind;
                return;
            }
            self.settle(&places);
        }

        /// Takes the servers that belong to the network in use. The app knows better than what was read.
        fn settle(&mut self, places: &[Place]) {
            let (mut handed, mut read) = (self.handed.take(), self.read.take());
            let mut known = handed.iter_mut().chain(&mut read);
            let known = known.find_map(|known| {
                let holds = known.is_in_use(places) && !self.is_elsewhere(known, places);
                holds.then(|| known.texts())
            });
            self.now = known.unwrap_or_default();
            (self.handed, self.read) = (handed, read);
        }

        /// Whether our own sockets take another way to a server than they did. They may tell though the addresses do not: Wi-Fi can
        /// keep its address while the system goes over to cellular.
        fn is_elsewhere(&mut self, known: &Known, places: &[Place]) -> bool {
            known.servers.iter().any(|one| {
                let Some(way) = &one.way else { return false };
                let now = self.interface_to(one.ip, places);
                now.is_some_and(|now| now != *way && !is_tunnel(&now))
            })
        }

        fn interface_to(&mut self, to: IpAddr, places: &[Place]) -> Option<String> {
            if to.is_ipv6() && is_link_local(to) {
                return None;
            }
            let own = self.eyes.own_address(to)?;
            let at = places.iter().find(|at| at.ip == own)?;
            Some(at.interface.clone())
        }

        /// Asks the system. Leaves out what belongs to a tunnel or is reached through one. With a tunnel up the system may tell
        /// the servers of that, of which there is no telling where they are. Then only those next to us are believed.
        fn read(&mut self, places: &[Place], is_behind: bool) -> Option<Known> {
            let mut servers: Vec<Server> = Vec::new();
            let mut interfaces = Vec::new();
            for Address { ip, zone } in self.eyes.servers() {
                let ip = ip.to_canonical();
                // Where there is no server, the system names no address, or this machine, where a phone has none.
                if ip.is_unspecified()
                    || ip.is_multicast()
                    || ip.is_loopback() && super::is_alone()
                    || is_of_tunnel(ip, places)
                    || is_behind && !is_next_to_us(ip, places)
                {
                    continue;
                }
                let interface = if let (IpAddr::V6(_), true) = (ip, is_link_local(ip)) {
                    // It only counts behind an interface. If none is named, it is the one that leads out.
                    let Some(interface) = zone.map(String::from).or_else(|| self.way_out(places))
                    else {
                        continue;
                    };
                    interface
                } else {
                    // Where there is no way, asking would fail.
                    let Some(interface) = self.interface_to(ip, places) else {
                        continue;
                    };
                    interface
                };
                if is_tunnel(&interface) {
                    continue;
                }
                let zone = ip.is_ipv6() && is_link_local(ip);
                let text = shown(ip, zone.then_some(&interface));
                if !servers.iter().any(|one| one.text == text) {
                    let way = Some(interface.clone());
                    servers.push(Server { ip, text, way });
                }
                interfaces.push((ip.is_loopback(), interface));
            }
            // One on this machine says nothing about the network.
            let (_, interface) = interfaces.into_iter().min_by_key(|(is_own, _)| *is_own)?;
            Some(Known::new(servers, interface, places))
        }

        /// The interface that leads to the world. Nothing is sent to these addresses, which nobody has.
        fn way_out(&mut self, places: &[Place]) -> Option<String> {
            let far = [
                Ipv4Addr::new(192, 0, 2, 1).into(),
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into(),
            ];
            far.into_iter()
                .find_map(|far| self.interface_to(far, places))
        }

        /// Takes the servers of the interface in use from the app.
        pub fn hand_over(&mut self, interface: &str, all: &[String]) {
            let places = self.eyes.places();
            let mut servers: Vec<Server> = Vec::new();
            for address in all.iter().filter_map(|text| crate::net::address(text).ok()) {
                let ip = address.ip.to_canonical();
                if ip.is_unspecified()
                    || ip.is_multicast()
                    || ip.is_loopback() && super::is_alone()
                    || is_tunnel(address.zone.as_deref().unwrap_or(interface))
                    || is_of_tunnel(ip, &places)
                {
                    continue;
                }
                let zone = (ip.is_ipv6() && is_link_local(ip))
                    .then(|| address.zone.as_deref().unwrap_or(interface));
                let text = shown(ip, zone);
                if !servers.iter().any(|one| one.text == text) {
                    let way = self.interface_to(ip, &places);
                    let way = way.filter(|way| !is_tunnel(way));
                    servers.push(Server { ip, text, way });
                }
            }
            self.handed =
                (!servers.is_empty()).then(|| Known::new(servers, interface.to_owned(), &places));
            self.look();
        }
    }

    /// The network, as long as anyone asks for it. A profile that takes over from another one finds what was read before the
    /// tunnel was up.
    #[cfg(target_vendor = "apple")]
    static SHARED: Mutex<Weak<Mutex<Network>>> = Mutex::new(Weak::new());

    #[cfg(target_vendor = "apple")]
    pub fn shared() -> Arc<Mutex<Network>> {
        let mut shared = SHARED.lock().unwrap_or_else(PoisonError::into_inner);
        shared.upgrade().unwrap_or_else(|| {
            let eyes = Box::new(super::apple::System::new());
            let network = Arc::new(Mutex::new(Network::new(eyes)));
            *shared = Arc::downgrade(&network);
            network
        })
    }

    /// Takes the servers of the interface in use from the app, which has to call this whenever the network changes while the
    /// tunnel is up, and when the same interface gets others. They hold until the network changes again. With none the app
    /// says that it does not know them either. `interface` is the name that `NWPath` has for it, such as `en0`.
    #[cfg(target_vendor = "apple")]
    #[allow(dead_code, reason = "the app reaches it once `Hub` passes it on")]
    pub fn hand_over(interface: &str, servers: &[String]) {
        // Without a profile at work there is no tunnel yet, and the system tells them itself.
        let shared = SHARED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .upgrade();
        if let Some(network) = shared {
            let mut network = network.lock().unwrap_or_else(PoisonError::into_inner);
            network.hand_over(interface, servers);
        }
    }
}

/// What Apple systems tell by functions that Apple documents.
#[cfg(target_vendor = "apple")]
#[allow(unsafe_code, reason = "functions of the system")]
mod apple {
    use std::ffi::{CStr, CString, c_char, c_int, c_void};
    use std::io;
    use std::mem::MaybeUninit;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
    use std::os::fd::{AsRawFd, BorrowedFd, RawFd};
    use std::ptr;

    use tokio::io::Interest;
    use tokio::io::unix::AsyncFd;

    use super::network::{Eyes, Place};
    use super::{Found, Message, address_of, answer_with};
    use crate::dns::message::{INTERNET, SUCCESS};
    use crate::net::Address;

    /// `kNotifySCNetworkChange` of `<notify_keys.h>`: "changes in the system configuration managed by the system configuration
    /// server", which holds the addresses and the servers of all networks.
    const NETWORK_CHANGE: &CStr = c"com.apple.system.config.network_change";

    // `<notify.h>`, in every program.
    unsafe extern "C" {
        fn notify_register_check(name: *const c_char, token: *mut c_int) -> u32;
        fn notify_check(token: c_int, is_posted: *mut c_int) -> u32;
        fn notify_cancel(token: c_int) -> u32;
    }

    /// `struct __res_state` of `<resolv.h>` has 568 bytes at most, and grew by 8 once. Nobody here looks inside.
    #[repr(C, align(16))]
    struct Resolver([u8; 4096]);

    /// `union res_sockaddr_union`, the size of which is fixed by its member `__space`.
    #[repr(C, align(8))]
    #[derive(Clone, Copy)]
    struct Server([u8; 128]);

    /// `MAXNS`.
    const MOST_SERVERS: usize = 3;

    // `<resolv.h>`, which gives its functions these names.
    #[link(name = "resolv")]
    unsafe extern "C" {
        #[link_name = "res_9_ninit"]
        fn res_ninit(state: *mut Resolver) -> c_int;
        #[link_name = "res_9_getservers"]
        fn res_getservers(state: *mut Resolver, servers: *mut Server, room: c_int) -> c_int;
        #[link_name = "res_9_ndestroy"]
        fn res_ndestroy(state: *mut Resolver);
    }

    fn servers() -> Vec<(IpAddr, u32)> {
        let mut state = Box::new(Resolver([0; 4096]));
        let mut all = [Server([0; 128]); MOST_SERVERS];
        // SAFETY: the state is larger than what the function fills, is zero as it has to be, and stays where it is.
        if unsafe { res_ninit(&raw mut *state) } != 0 {
            return Vec::new();
        }
        // SAFETY: the state was made above, and there is room for as many servers as are said.
        let count =
            unsafe { res_getservers(&raw mut *state, all.as_mut_ptr(), MOST_SERVERS as c_int) };
        // SAFETY: the state was made above and is not used any more. This gives back what it holds.
        unsafe { res_ndestroy(&raw mut *state) };
        let count = usize::try_from(count).unwrap_or(0);
        all.iter()
            .take(count)
            .filter_map(|server| address_of(&server.0))
            .collect()
    }

    /// Looks at the system that this runs on.
    #[derive(Debug)]
    pub struct System {
        /// Told of changes. Without one there is a change each time.
        token: Option<c_int>,
    }

    impl System {
        pub fn new() -> Self {
            let mut token = 0;
            // SAFETY: the name ends with a zero, and the token is written before this comes back.
            let status = unsafe { notify_register_check(NETWORK_CHANGE.as_ptr(), &raw mut token) };
            Self {
                token: (status == 0).then_some(token),
            }
        }
    }

    impl Drop for System {
        fn drop(&mut self) {
            if let Some(token) = self.token {
                // SAFETY: the token is ours, and nobody uses it after this.
                unsafe { notify_cancel(token) };
            }
        }
    }

    impl Eyes for System {
        /// "Check is set to true the first time `notify_check` is called for a token. Subsequent calls set check to true when
        /// notifications have been posted." It only looks at memory that is shared, so every question can ask.
        fn has_changed(&mut self) -> bool {
            let (Some(token), mut is_posted) = (self.token, 1) else {
                return true;
            };
            // SAFETY: the token is registered, and the answer is written before this comes back.
            let status = unsafe { notify_check(token, &raw mut is_posted) };
            status != 0 || is_posted != 0
        }

        fn places(&mut self) -> Vec<Place> {
            let all = if_addrs::get_if_addrs().unwrap_or_default();
            let place = |one: if_addrs::Interface| Place {
                ip: one.ip(),
                bits: match one.addr {
                    if_addrs::IfAddr::V4(at) => at.prefixlen,
                    if_addrs::IfAddr::V6(at) => at.prefixlen,
                },
                interface: one.name,
            };
            all.into_iter().map(place).collect()
        }

        fn servers(&mut self) -> Vec<Address> {
            let all = if_addrs::get_if_addrs().unwrap_or_default();
            let name_of = |scope: u32| {
                let mut all = all.iter().filter(|_| scope != 0);
                let one = all.find(|one| one.index == Some(scope));
                one.map(|one| one.name.as_str().into())
            };
            let address = |(ip, scope)| Address {
                ip,
                zone: name_of(scope),
            };
            servers().into_iter().map(address).collect()
        }

        fn own_address(&mut self, to: IpAddr) -> Option<IpAddr> {
            let any: IpAddr = match to {
                IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
                IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
            };
            let socket = UdpSocket::bind((any, 0)).ok()?;
            // For packets this sends nothing, and only finds the way.
            socket.connect((to, 53)).ok()?;
            Some(socket.local_addr().ok()?.ip())
        }
    }

    type Service = *mut c_void;
    type Reply = extern "C" fn(
        Service,
        u32,
        u32,
        i32,
        *const c_char,
        u16,
        u16,
        u16,
        *const c_void,
        u32,
        *mut c_void,
    );

    // `<dns_sd.h>`, in every program.
    unsafe extern "C" {
        fn DNSServiceQueryRecord(
            service: *mut Service,
            flags: u32,
            interface: u32,
            name: *const c_char,
            kind: u16,
            class: u16,
            reply: Reply,
            context: *mut c_void,
        ) -> i32;
        fn DNSServiceRefSockFD(service: Service) -> c_int;
        fn DNSServiceProcessResult(service: Service) -> i32;
        fn DNSServiceRefDeallocate(service: Service);
    }

    /// `kDNSServiceFlagsMoreComing`, `kDNSServiceFlagsAdd` and `kDNSServiceFlagsReturnIntermediates`. The last one is for
    /// being told that there is nothing, too.
    const MORE_COMING: u32 = 1;
    const ADD: u32 = 2;
    const SAY_NOTHING_TOO: u32 = 0x1000;
    /// `kDNSServiceErr_NoSuchName` and `kDNSServiceErr_NoSuchRecord`.
    const NO_SUCH_NAME: i32 = -65538;
    const NO_SUCH_RECORD: i32 = -65554;
    /// The code of an answer for a name that is not there.
    const NAME_ERROR: u8 = 3;
    /// The kind of question that any record answers.
    const ANY: u16 = 255;

    /// What was told so far.
    struct Heard {
        kind: u16,
        found: Vec<Found>,
        why: i32,
        /// Whether the rest is on its way.
        has_more: bool,
    }

    extern "C" fn hear(
        _: Service,
        flags: u32,
        _: u32,
        why: i32,
        _: *const c_char,
        kind: u16,
        _: u16,
        length: u16,
        data: *const c_void,
        ttl: u32,
        heard: *mut c_void,
    ) {
        // SAFETY: this is what `Query::new` gave. It lives as long as the query, and only `Query::hear`, which holds the query
        // alone, has this called.
        let heard = unsafe { &mut *heard.cast::<Heard>() };
        heard.has_more = flags & MORE_COMING != 0;
        if why != 0 {
            heard.why = why;
            return;
        }
        // An alias is told on the way to what it leads to.
        if data.is_null() || heard.kind != ANY && heard.kind != kind {
            return;
        }
        // SAFETY: without an error the system gives so many bytes, for as long as this runs.
        let data = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), length.into()) }.to_vec();
        heard
            .found
            .retain(|(other, _, old)| *other != kind || *old != data);
        if flags & ADD != 0 {
            heard.found.push((kind, ttl, data));
        }
    }

    /// A question that the system looks into until this is dropped.
    struct Query {
        service: Service,
        heard: *mut Heard,
    }

    // SAFETY: the header binds a service to a thread only if it was given to a dispatch queue, which is not done here. Whoever
    // has the query is the only one with both pointers.
    unsafe impl Send for Query {}

    impl Query {
        fn new(name: &CStr, kind: u16) -> Result<Self, i32> {
            let mut service = ptr::null_mut();
            let heard = Box::into_raw(Box::new(Heard {
                kind,
                found: Vec::new(),
                why: 0,
                has_more: false,
            }));
            // SAFETY: the name ends with a zero, and what was heard lives until after the service is gone.
            let why = unsafe {
                DNSServiceQueryRecord(
                    &raw mut service,
                    SAY_NOTHING_TOO,
                    0,
                    name.as_ptr(),
                    kind,
                    INTERNET,
                    hear,
                    heard.cast(),
                )
            };
            if why != 0 {
                // SAFETY: "the callback is never invoked and the DNSServiceRef is not initialized", so that nobody else has it.
                drop(unsafe { Box::from_raw(heard) });
                return Err(why);
            }
            Ok(Self { service, heard })
        }

        fn socket(&self) -> RawFd {
            // SAFETY: the service is there until this is dropped.
            unsafe { DNSServiceRefSockFD(self.service) }
        }

        /// Takes in what the system said. Waits for it if it said nothing.
        fn hear(&mut self) -> Result<&Heard, i32> {
            // SAFETY: the service is there until this is dropped, and nobody else uses it.
            match unsafe { DNSServiceProcessResult(self.service) } {
                // SAFETY: the callback, which also writes there, has come back, and is not called again while this is borrowed.
                0 => Ok(unsafe { &*self.heard }),
                why => Err(why),
            }
        }
    }

    impl Drop for Query {
        fn drop(&mut self) {
            // SAFETY: nobody uses the service after this. It calls nobody back any more, and only then is what was heard let go,
            // which came from a box.
            unsafe {
                DNSServiceRefDeallocate(self.service);
                drop(Box::from_raw(self.heard));
            }
        }
    }

    /// The socket of a query, which the query closes.
    struct Socket(RawFd);

    impl AsRawFd for Socket {
        fn as_raw_fd(&self) -> RawFd {
            self.0
        }
    }

    impl Socket {
        /// Whether there is something to read. Leaves it there.
        fn look(&self) -> io::Result<()> {
            /// `MSG_PEEK | MSG_DONTWAIT` of `<sys/socket.h>`.
            const LOOK: c_int = 0x2 | 0x80;
            // SAFETY: the query, which has the socket, is dropped after this.
            let socket = unsafe { BorrowedFd::borrow_raw(self.0) };
            let socket = socket2::SockRef::from(&socket);
            match socket.recv_with_flags(&mut [MaybeUninit::uninit()], LOOK)? {
                0 => Err(io::ErrorKind::UnexpectedEof.into()),
                _ => Ok(()),
            }
        }
    }

    /// Asks the system's own service, which knows what is nearby by multicast, and keeps to what the user allows the app.
    pub async fn ask(question: &Message) -> Result<Message, String> {
        let asked = question.questions.first();
        let asked = asked.ok_or("should have one question at least")?;
        if asked.class != INTERNET {
            return Ok(Message::nothing_for(question));
        }
        let name = CString::new(asked.name.as_str()).map_err(|why| why.to_string())?;
        let (kind, shown) = (asked.kind, |why: i32| {
            format!("the system does not find names: {why}")
        });
        // It waits for another program.
        let query = tokio::task::spawn_blocking(move || Query::new(&name, kind)).await;
        let mut query = query.map_err(|why| why.to_string())?.map_err(shown)?;
        let socket = query.socket();
        if socket < 0 {
            return Err("the system does not find names".to_owned());
        }
        // SAFETY: the query keeps the socket open and the same. It was there before this, so that it is dropped after it.
        let socket = unsafe { AsyncFd::register_with_interest(Socket(socket), Interest::READABLE) };
        let socket = socket.map_err(|why| why.to_string())?;
        loop {
            let mut ready = socket.readable().await.map_err(|why| why.to_string())?;
            match ready.try_io(|socket| socket.get_ref().look()) {
                Err(_) => continue,
                Ok(looked) => looked.map_err(|why| why.to_string())?,
            }
            let heard = query.hear().map_err(shown)?;
            match heard.why {
                0 if heard.has_more || heard.found.is_empty() => {}
                0 => return answer_with(question, SUCCESS, &heard.found),
                NO_SUCH_RECORD => return answer_with(question, SUCCESS, &[]),
                NO_SUCH_NAME => return answer_with(question, NAME_ERROR, &[]),
                why => return Err(shown(why)),
            }
        }
    }
}

/// Reads a `sockaddr` of an Apple system, and gives the number of the interface that it names, or 0.
#[cfg(any(test, target_vendor = "apple"))]
fn address_of(bytes: &[u8; 128]) -> Option<(IpAddr, u32)> {
    const INET: u8 = 2;
    const INET6: u8 = 30;
    let part = |at: usize, count: usize| &bytes[at..at + count];
    match bytes[1] {
        INET => Some((<[u8; 4]>::try_from(part(4, 4)).ok()?.into(), 0)),
        INET6 => {
            let ip = <[u8; 16]>::try_from(part(8, 16)).ok()?;
            let scope = <[u8; 4]>::try_from(part(24, 4)).ok()?;
            Some((ip.into(), u32::from_ne_bytes(scope)))
        }
        _ => None,
    }
}

/// Finds the addresses. One that only counts behind an interface names it.
#[cfg(any(test, not(target_vendor = "apple")))]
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
        // One that has a wider network does not have what is next to us.
        seen.change(|world| world.places.push(place("utun5", "192.0.2.200", 16)));
        let mut network = Network::new(Box::new(seen.clone()));
        assert_eq!(network.servers(), ["192.0.2.1"]);
        seen.change(|world| world.servers = vec!["198.51.100.53"]);
        assert_eq!(network.servers(), NONE);
    }

    #[test]
    fn servers_behind_several_interfaces_stay() {
        let mut places = wifi();
        places.push(place("en5", "198.51.100.5", 24));
        let all = ["127.0.0.1", "192.0.2.1", "198.51.100.1"];
        let (seen, mut network) = on_wifi();
        seen.change(|world| {
            world.places.clone_from(&places);
            world.servers = all.to_vec();
            world.ways = vec![
                ("127.0.0.1", "127.0.0.1"),
                ("198.51.100.1", "198.51.100.5"),
                ("*", "192.0.2.5"),
            ];
        });
        assert_eq!(network.servers(), all);
        // Only our tunnel is new.
        seen.change(|world| {
            world.places = with_tunnel(places);
            world.servers = vec!["203.0.113.2"];
        });
        assert_eq!(network.servers(), all);
    }

    /// The core may be started anew while its tunnel stays.
    #[test]
    fn a_tunnel_that_was_there_first_is_not_believed() {
        let seen = Seen::default();
        seen.change(|world| {
            world.places = with_tunnel(wifi());
            world.servers = vec!["203.0.113.200"];
            world.ways = vec![("*", "192.0.2.5")];
        });
        let mut network = Network::new(Box::new(seen.clone()));
        assert_eq!(network.servers(), NONE);
        // To look again would find the same.
        seen.looks();
        network.servers();
        assert_eq!(seen.looks(), 0);
        network.hand_over("en0", &texts(&["192.0.2.3"]));
        assert_eq!(network.servers(), ["192.0.2.3"]);
        // It may be another VPN, which leaves names to the network. Then the server is next to us.
        seen.change(|world| world.servers = vec!["192.0.2.1", "203.0.113.200"]);
        assert_eq!(network.servers(), ["192.0.2.3"], "the app knows better");
        let mut network = Network::new(Box::new(seen.clone()));
        assert_eq!(network.servers(), ["192.0.2.1"]);
        // This machine and the link are as near. An interface of which the network is not known holds nothing.
        seen.change(|world| {
            world.places.push(place("en7", "192.0.2.77", 0));
            world.servers = vec!["127.0.0.1", "fe80::1", "203.0.113.200"];
            world.ways.insert(0, ("127.0.0.1", "127.0.0.1"));
        });
        let mut network = Network::new(Box::new(seen.clone()));
        assert_eq!(network.servers(), ["127.0.0.1", "fe80::1%en0"]);
        // What a phone talks to its Mac through has such an address, and no names.
        seen.change(|world| {
            world.places = wifi();
            world.places.push(place("utun3", "fd00::1", 64));
            world.servers = vec!["203.0.113.200"];
        });
        let mut network = Network::new(Box::new(seen));
        assert_eq!(network.servers(), ["203.0.113.200"]);
    }

    #[test]
    fn what_the_app_told_ends_with_the_network() {
        let (seen, mut network) = behind_tunnel();
        network.hand_over("en0", &texts(&["192.0.2.3"]));
        // Wi-Fi keeps its address while the system goes over to cellular.
        seen.change(|world| {
            world.places.extend(cellular());
            world.ways = vec![("*", "198.51.100.7")];
        });
        assert_eq!(network.servers(), NONE);
        // The app may know of another interface than the one that our own sockets take.
        network.hand_over("en0", &texts(&["192.0.2.4"]));
        assert_eq!(network.servers(), ["192.0.2.4"]);
        // A way through the tunnel says nothing of the network.
        seen.change(|world| world.ways = vec![("*", "203.0.113.1")]);
        network.hand_over("en0", &texts(&["192.0.2.3"]));
        seen.change(|world| world.ways = vec![("*", "192.0.2.5")]);
        assert_eq!(network.servers(), ["192.0.2.3"]);
    }

    #[test]
    fn a_server_on_the_link_keeps_its_interface() {
        let (seen, mut network) = on_wifi();
        seen.change(|world| world.servers = vec!["fe80::1", "fe80::1%en1", "fe80::1%utun0"]);
        assert_eq!(network.servers(), ["fe80::1%en0", "fe80::1%en1"]);
        // One of IPv4 names none, as the routes know it.
        seen.change(|world| world.servers = vec!["169.254.1.53"]);
        assert_eq!(network.servers(), ["169.254.1.53"]);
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
        // What the system tells later is newer.
        seen.change(|world| {
            world.places = wifi();
            world.servers = vec!["192.0.2.1"];
        });
        assert_eq!(network.servers(), ["192.0.2.1"]);
        seen.change(|world| world.places = with_tunnel(wifi()));
        assert_eq!(network.servers(), ["192.0.2.1"]);
    }

    /// The system names the device itself where it has no server.
    #[test]
    fn a_phone_has_no_server_of_its_own() {
        let (seen, mut network) = on_wifi();
        for (is_alone, servers) in [
            (false, vec!["127.0.0.1", "192.0.2.1"]),
            (true, vec!["192.0.2.1"]),
        ] {
            let _pretended = super::Pretended::start(is_alone);
            seen.change(|world| {
                world.servers = vec!["127.0.0.1", "192.0.2.1"];
                world.ways = vec![("127.0.0.1", "127.0.0.1"), ("*", "192.0.2.5")];
            });
            assert_eq!(network.servers(), servers);
        }
    }

    #[test]
    fn a_server_on_this_machine_is_for_any_network() {
        let (seen, mut network) = on_wifi();
        seen.change(|world| {
            world.servers = vec!["127.0.0.1"];
            world.ways = vec![("127.0.0.1", "127.0.0.1")];
        });
        assert_eq!(network.servers(), ["127.0.0.1"]);
        for mut places in [cellular(), wifi()] {
            places.push(place("en5", "198.51.100.5", 24));
            seen.change(|world| world.places = with_tunnel(places));
            assert_eq!(network.servers(), ["127.0.0.1"]);
        }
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

    /// Asks the system that this runs on.
    #[cfg(target_vendor = "apple")]
    #[test]
    fn the_system_tells_of_its_network() {
        let mut system = super::apple::System::new();
        assert!(system.has_changed());
        assert!(!system.has_changed(), "nobody is told of a change");
        let places = system.places();
        let own = places
            .iter()
            .find(|at| at.ip == IpAddr::from([127, 0, 0, 1]));
        assert_eq!(own.map(|at| (&*at.interface, at.bits)), Some(("lo0", 8)));
        assert_eq!(
            system.own_address([127, 0, 0, 1].into()),
            Some([127, 0, 0, 1].into())
        );
        // A file says the same there, for programs that know no other way.
        let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") else {
            return;
        };
        let mut all: Vec<_> = system
            .servers()
            .iter()
            .map(|one| one.ip.to_string())
            .collect();
        let mut wanted = read_servers(&text);
        wanted
            .iter_mut()
            .for_each(|one| one.truncate(one.find('%').unwrap_or(one.len())));
        wanted.truncate(3);
        all.sort();
        wanted.sort();
        assert_eq!(all, wanted);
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
