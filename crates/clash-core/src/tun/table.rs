//! Finds what belongs to a packet. This is done for each one, so it has to be quick.

use std::hash::{BuildHasher, Hash, Hasher, RandomState};
use std::net::{IpAddr, SocketAddr};

/// Names a connection for as long as it is there. None that comes later has the same name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Id {
    number: u64,
    place: u32,
}

/// Things with names.
#[derive(Debug)]
pub(super) struct Table<T> {
    places: Vec<Option<(u64, T)>>,
    free: Vec<u32>,
    last: u64,
}

impl<T> Table<T> {
    pub(super) fn new() -> Self {
        Self {
            places: Vec::new(),
            free: Vec::new(),
            last: 0,
        }
    }

    pub(super) fn len(&self) -> usize {
        self.places.len() - self.free.len()
    }

    /// Keeps something, and names it.
    pub(super) fn insert(&mut self, new: T) -> Id {
        self.last += 1;
        let place = self.free.pop().unwrap_or_else(|| {
            self.places.push(None);
            // There is never room for so many.
            (self.places.len() - 1) as u32
        });
        self.places[place as usize] = Some((self.last, new));
        Id {
            number: self.last,
            place,
        }
    }

    pub(super) fn get(&self, id: Id) -> Option<&T> {
        let (number, found) = self.places.get(id.place as usize)?.as_ref()?;
        (*number == id.number).then_some(found)
    }

    pub(super) fn get_mut(&mut self, id: Id) -> Option<&mut T> {
        let (number, found) = self.places.get_mut(id.place as usize)?.as_mut()?;
        (*number == id.number).then_some(found)
    }

    pub(super) fn remove(&mut self, id: Id) -> Option<T> {
        self.get(id)?;
        let (_, found) = self.places[id.place as usize].take()?;
        self.free.push(id.place);
        Some(found)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (Id, &T)> {
        (self.places.iter().zip(0..)).filter_map(|(found, place)| {
            let (number, found) = found.as_ref()?;
            Some((
                Id {
                    number: *number,
                    place,
                },
                found,
            ))
        })
    }
}

/// Both ends of a connection, in a form that is quickly compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Ends {
    from: u128,
    to: u128,
    ports: u32,
}

impl Ends {
    pub(super) fn new(from: SocketAddr, to: SocketAddr) -> Self {
        // An address of IPv4 is as it is written in IPv6. No packet has one of those.
        let number = |ip| match ip {
            IpAddr::V4(ip) => 0xffff << 32 | u128::from(u32::from(ip)),
            IpAddr::V6(ip) => u128::from(ip),
        };
        Self {
            from: number(from.ip()),
            to: number(to.ip()),
            ports: u32::from(from.port()) << 16 | u32::from(to.port()),
        }
    }
}

impl Hash for Ends {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for ip in [self.from, self.to] {
            state.write_u64((ip >> 64) as u64);
            state.write_u64(ip as u64);
        }
        state.write_u64(self.ports.into());
    }
}

/// Makes the numbers by which [`Ends`] are found. The usual ones take longer than all else that is done with a packet.
/// These cannot be guessed either by who does not know the secret, and nobody outside ever sees one.
#[derive(Clone, Copy, Debug)]
pub(super) struct Quick {
    start: u64,
    factor: u64,
    last: u64,
}

impl Quick {
    pub(super) fn new() -> Self {
        let secret = RandomState::new();
        Self {
            start: secret.hash_one(0),
            factor: secret.hash_one(1) | 1,
            last: secret.hash_one(2) | 1,
        }
    }
}

impl BuildHasher for Quick {
    type Hasher = Self;

    fn build_hasher(&self) -> Self {
        *self
    }
}

impl Hasher for Quick {
    /// Once more, as the ports come last and differ little. With one secret in a hundred what comes of them would
    /// not reach the highest bits, by which the map tells its places apart.
    fn finish(&self) -> u64 {
        fold(self.start, self.last)
    }

    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.write_u64((*byte).into());
        }
    }

    fn write_u64(&mut self, number: u64) {
        self.start = fold(self.start ^ number, self.factor);
    }
}

/// Mixes the bits of both: each has a part in the lower or the upper half of the product, which are put together.
fn fold(one: u64, other: u64) -> u64 {
    let product = u128::from(one) * u128::from(other);
    product as u64 ^ (product >> 64) as u64
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::hash::BuildHasher;
    use std::net::{IpAddr, SocketAddr};

    use super::{Ends, Quick, Table};

    #[test]
    fn a_name_is_never_given_twice() {
        let mut table = Table::new();
        let (one, two) = (table.insert('a'), table.insert('b'));
        assert_eq!((table.get(one), table.get(two)), (Some(&'a'), Some(&'b')));
        assert_eq!(table.remove(one), Some('a'));
        assert_eq!((table.remove(one), table.len()), (None, 1));
        // It lies where the first one was, and is not taken for it.
        let three = table.insert('c');
        assert_eq!(three.place, one.place);
        assert_eq!(table.get(one), None);
        assert_eq!(table.get_mut(one), None);
        assert_eq!(table.remove(one), None);
        assert_eq!(table.get_mut(three), Some(&mut 'c'));
        let all: Vec<_> = table.iter().collect();
        assert_eq!(all, [(three, &'c'), (two, &'b')]);
        assert_eq!(table.len(), 2);
    }

    /// Programs take one port after the other, for a few servers.
    #[test]
    fn ends_that_are_alike_lie_apart() {
        // One of the secrets with which the ports alone would leave many places empty.
        let bad = Quick {
            start: 0x2d4d_e979_b560_315c,
            factor: 0xbcf3_5b6d_b5f3_ba41,
            last: 0x9e37_79b9_7f4a_7c15,
        };
        for quick in (0..8).map(|_| Quick::new()).chain([bad]) {
            for (from, to) in [
                ("192.0.2.1", "198.51.100."),
                ("2001:db8::1", "2001:db8::2:"),
            ] {
                let from: IpAddr = from.parse().unwrap();
                let to = [1, 2, 3, 4].map(|last| format!("{to}{last}").parse::<IpAddr>().unwrap());
                let (mut low, mut high) = (vec![0; 1 << 12], [0; 1 << 7]);
                let mut all = HashSet::new();
                for port in 49152..=u16::MAX {
                    for to in to {
                        let from = SocketAddr::new(from, port);
                        let number = quick.hash_one(Ends::new(from, SocketAddr::new(to, 443)));
                        low[number as usize % (1 << 12)] += 1;
                        high[(number >> 57) as usize] += 1;
                        all.insert(number);
                    }
                }
                // By chance there are 16 and 512 in each.
                assert_eq!(all.len(), 1 << 16);
                assert!(low.iter().all(|count| *count < 55), "{low:?}");
                let wanted = 340..720;
                assert!(high.iter().all(|count| wanted.contains(count)), "{high:?}");
            }
        }
    }
}
