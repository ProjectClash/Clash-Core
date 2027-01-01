//! A set of address ranges.

use std::net::IpAddr;

/// Ranges that neither touch nor overlap, in order, so that one search finds the only one that may hold an address.
#[derive(Debug, Default)]
pub struct AddressSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
    /// How many networks were added.
    pub count: usize,
}

impl AddressSet {
    /// Adds a network. `bits` must not be more than the address has.
    pub fn insert(&mut self, network: IpAddr, bits: u8) {
        self.count += 1;
        match network {
            IpAddr::V4(ip) => {
                let host = u32::MAX.checked_shr(bits.into()).unwrap_or(0);
                self.v4.push((ip.to_bits() & !host, ip.to_bits() | host));
            }
            IpAddr::V6(ip) => {
                let host = u128::MAX.checked_shr(bits.into()).unwrap_or(0);
                self.v6.push((ip.to_bits() & !host, ip.to_bits() | host));
            }
        }
    }

    /// Adds the addresses from `first` to `last`, if there are any.
    pub fn insert_range(&mut self, first: IpAddr, last: IpAddr) {
        match (first, last) {
            (IpAddr::V4(a), IpAddr::V4(b)) if a <= b => self.v4.push((a.to_bits(), b.to_bits())),
            (IpAddr::V6(a), IpAddr::V6(b)) if a <= b => self.v6.push((a.to_bits(), b.to_bits())),
            _ => {}
        }
    }

    /// Brings the ranges in order. Has to be called after the last one is added.
    pub fn finish(mut self) -> Self {
        merge(&mut self.v4, |end| end.checked_add(1));
        merge(&mut self.v6, |end| end.checked_add(1));
        self
    }

    /// Tells whether the address is in the set. An IPv4 one written as IPv6 counts as IPv6, as it does in mihomo.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => holds(&self.v4, ip.to_bits()),
            IpAddr::V6(ip) => holds(&self.v6, ip.to_bits()),
        }
    }
}

fn merge<T: Ord + Copy>(ranges: &mut Vec<(T, T)>, after: impl Fn(T) -> Option<T>) {
    ranges.sort_unstable();
    ranges.dedup_by(|next, last| {
        let joins = after(last.1).is_none_or(|after| next.0 <= after);
        if joins {
            last.1 = last.1.max(next.1);
        }
        joins
    });
    ranges.shrink_to_fit();
}

fn holds<T: Ord + Copy>(ranges: &[(T, T)], value: T) -> bool {
    let after = ranges.partition_point(|&(first, _)| first <= value);
    after > 0 && value <= ranges[after - 1].1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_that_touch_become_one() {
        let ip = |text: &str| text.parse::<IpAddr>().expect(text);
        let mut set = AddressSet::default();
        for (network, bits) in [
            ("192.0.2.128", 25),
            ("192.0.2.0", 25),
            ("192.0.2.7", 32),
            ("255.255.255.255", 32),
            ("::", 0),
            ("2001:db8::", 32),
        ] {
            set.insert(ip(network), bits);
        }
        set.insert_range(ip("192.0.2.9"), ip("192.0.2.1"));
        set.insert_range(ip("192.0.2.9"), ip("2001:db8::"));
        let set = set.finish();
        assert_eq!((set.v4.len(), set.v6.len()), (2, 1));
        assert!(set.contains(ip("192.0.2.0")) && set.contains(ip("192.0.2.255")));
        assert!(!set.contains(ip("198.51.100.0")) && !set.contains(ip("0.0.0.0")));
        assert!(set.contains(ip("ffff::")));
    }
}
