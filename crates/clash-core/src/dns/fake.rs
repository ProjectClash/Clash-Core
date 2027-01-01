//! Made-up addresses: a client gets one at once, and the core finds the name again when the client connects to it.

use std::net::IpAddr;

use crate::config::FakeIpRange;
use crate::lru::Lru;

/// Hands out the addresses of a network, one for each name.
#[derive(Debug)]
pub struct Pool {
    range: FakeIpRange,
    /// The first and the last address of the network, and the one that was given out last.
    first: u128,
    last: u128,
    at: u128,
    /// Whether every address was given out once, so that each further one is taken from another name.
    is_round: bool,
    names: Lru<IpAddr, String>,
    addresses: Lru<String, IpAddr>,
}

impl Pool {
    pub fn new(range: FakeIpRange, room: usize) -> Self {
        let (address, width) = match range.address {
            IpAddr::V4(ip) => (u128::from(ip.to_bits()), 32),
            IpAddr::V6(ip) => (ip.to_bits(), 128),
        };
        let hosts = u128::MAX
            .checked_shr(128 - (width - u32::from(range.bits)))
            .unwrap_or(0);
        let network = address & !hosts;
        Self {
            range,
            // The network itself and the first three of its addresses are for others, such as the tunnel.
            first: network + 4,
            last: network | hosts,
            at: network + 3,
            is_round: false,
            names: Lru::new(room),
            addresses: Lru::new(room),
        }
    }

    fn address(&self, bits: u128) -> IpAddr {
        match self.range.address {
            IpAddr::V4(_) => IpAddr::V4((bits as u32).into()),
            IpAddr::V6(_) => IpAddr::V6(bits.into()),
        }
    }

    /// The address of a name. It gets one if it has none.
    pub fn address_for(&mut self, name: &str) -> IpAddr {
        let name = name.to_lowercase();
        if let Some(&ip) = self.addresses.get(&name) {
            self.names.get(&ip);
            return ip;
        }
        self.at += 1;
        if self.at >= self.last {
            self.is_round = true;
            self.at = self.first;
        }
        let ip = self.address(self.at);
        if (self.is_round || self.names.has(&ip))
            && let Some(old) = self.names.take(&ip)
        {
            self.addresses.take(&old);
        }
        self.names.put(ip, name.clone());
        self.addresses.put(name, ip);
        ip
    }

    /// The name that an address was made up for.
    pub fn name_of(&mut self, ip: IpAddr) -> Option<String> {
        let name = self.names.get(&ip)?.clone();
        self.addresses.get(&name);
        Some(name)
    }

    /// Whether an address is one of those that are made up.
    pub fn holds(&self, ip: IpAddr) -> bool {
        let bits = match (ip, self.range.address) {
            (IpAddr::V4(ip), IpAddr::V4(_)) => u128::from(ip.to_bits()),
            (IpAddr::V6(ip), IpAddr::V6(_)) => ip.to_bits(),
            _ => return false,
        };
        // The gateway and the last address are not.
        bits >= self.first - 4 && bits < self.last && bits != self.first - 3
    }

    /// Forgets all names.
    pub fn clear(&mut self) {
        self.names.clear();
        self.addresses.clear();
        self.is_round = false;
        self.at = self.first - 1;
    }

    /// Goes on where another one is. The names are taken over; the place only if both have the same network.
    pub fn go_on_from(&mut self, old: &Self) {
        for (ip, name) in old.names.iter() {
            self.names.put(*ip, name.clone());
        }
        for (name, ip) in old.addresses.iter() {
            self.addresses.put(name.clone(), *ip);
        }
        if (self.first, self.last) == (old.first, old.last) {
            (self.at, self.is_round) = (old.at, old.is_round);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::Pool;
    use crate::config::FakeIpRange;

    fn pool(address: &str, bits: u8, room: usize) -> Pool {
        let address = address.parse().unwrap();
        Pool::new(FakeIpRange { address, bits }, room)
    }

    #[test]
    fn each_name_gets_an_address() {
        let mut pool = pool("192.0.2.1", 28, 10);
        let ip = |last: u8| IpAddr::from([192, 0, 2, last]);
        assert_eq!(pool.address_for("a.example"), ip(4));
        assert_eq!(pool.address_for("B.example"), ip(5));
        assert_eq!(pool.address_for("A.Example"), ip(4));
        assert_eq!(pool.name_of(ip(5)).as_deref(), Some("b.example"));
        assert_eq!(pool.name_of(ip(6)), None);
        let held: Vec<_> = (0..=255).filter(|last| pool.holds(ip(*last))).collect();
        assert_eq!(held, [&[0][..], &(2..15).collect::<Vec<_>>()].concat());
        assert!(!pool.holds("2001:db8::1".parse().unwrap()));
        pool.clear();
        assert_eq!(pool.address_for("c.example"), ip(4));
    }

    #[test]
    fn addresses_are_given_out_again() {
        let mut pool = pool("2001:db8::", 125, 10);
        let ip = |last: u8| -> IpAddr { format!("2001:db8::{last}").parse().unwrap() };
        for (name, last) in [("a", 4), ("b", 5), ("c", 6), ("d", 4), ("b", 5), ("a", 5)] {
            assert_eq!(pool.address_for(name), ip(last), "{name}");
        }
        assert_eq!(pool.name_of(ip(4)).as_deref(), Some("d"));
    }

    #[test]
    fn a_pool_goes_on() {
        let mut old = pool("192.0.2.0", 24, 10);
        old.address_for("a");
        let mut same = pool("192.0.2.0", 24, 10);
        same.go_on_from(&old);
        assert_eq!(same.address_for("b"), IpAddr::from([192, 0, 2, 5]));
        let mut other = pool("198.51.100.0", 24, 10);
        other.go_on_from(&old);
        assert_eq!(other.address_for("b"), IpAddr::from([198, 51, 100, 4]));
        assert_eq!(other.address_for("a"), IpAddr::from([192, 0, 2, 4]));
    }
}
