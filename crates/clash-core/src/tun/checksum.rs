//! The sum that packets carry, so that whoever gets one can tell whether it arrived as it was sent.

use std::net::IpAddr;

/// A sum that is not complete yet.
#[derive(Clone, Copy, Debug, Default)]
pub struct Sum(u64);

impl Sum {
    /// Adds bytes. Each call starts at an even place, so only the last one may get an odd number of them.
    #[must_use]
    pub fn with(mut self, bytes: &[u8]) -> Self {
        // Two bytes may be the wrong way round in all of them if they are so in the sum, too. This is the longest part of
        // writing a packet, and processors add many such pairs at once if nothing has to be turned.
        let (pairs, last) = bytes.as_chunks::<2>();
        // So many fit in the sum, whatever they are.
        for pairs in pairs.chunks(1 << 16) {
            let pairs = pairs
                .iter()
                .map(|pair| u32::from(u16::from_ne_bytes(*pair)));
            self.0 += u64::from(u16::from_be(fold(pairs.sum::<u32>().into())));
        }
        if let [last] = last {
            self.0 += u64::from(*last) << 8;
        }
        self
    }

    /// Adds what TCP, UDP and ICMPv6 take from the head of the packet around them: the addresses, the protocol and the
    /// length of what the sum is about.
    #[must_use]
    pub fn with_around(self, source: IpAddr, target: IpAddr, protocol: u8, length: usize) -> Self {
        let mut sum = match (source, target) {
            (IpAddr::V4(source), IpAddr::V4(target)) => {
                self.with(&source.octets()).with(&target.octets())
            }
            // Of two kinds of addresses there is no packet. The sum is then just wrong.
            _ => self.with_v6(source).with_v6(target),
        };
        sum.0 += length as u64 + u64::from(protocol);
        sum
    }

    fn with_v6(self, ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(ip) => self.with(&ip.octets()),
            IpAddr::V6(ip) => self.with(&ip.octets()),
        }
    }

    /// The sum as it is written into a packet. Of a packet that holds its own sum it is 0.
    #[must_use]
    pub fn finish(self) -> u16 {
        !fold(self.0)
    }
}

/// What does not fit in two bytes is added once more.
fn fold(mut sum: u64) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

#[cfg(test)]
mod tests {
    use super::Sum;

    #[test]
    fn sums_are_as_in_the_standard() {
        // The example of RFC 1071.
        let bytes = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(Sum::default().with(&bytes).finish(), !0xddf2);
        // The head of a packet, with its sum and without.
        let mut head = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0xb8, 0x61, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        assert_eq!(Sum::default().with(&head).finish(), 0);
        head[10..12].fill(0);
        assert_eq!(Sum::default().with(&head).finish(), 0xb861);
    }

    #[test]
    fn a_sum_does_not_depend_on_how_it_is_cut() {
        let bytes: Vec<u8> = (0..=255).chain(0..=250).collect();
        let whole = Sum::default().with(&bytes).finish();
        for at in (0..bytes.len()).step_by(2) {
            let (one, two) = bytes.split_at(at);
            assert_eq!(Sum::default().with(one).with(two).finish(), whole, "{at}");
        }
        // The slow way, by the book.
        let slow = bytes.chunks(2).fold(0_u32, |sum, pair| {
            let sum = sum + u32::from(pair[0]) * 256 + pair.get(1).map_or(0, |&low| low.into());
            (sum & 0xffff) + (sum >> 16)
        });
        assert_eq!(u32::from(whole), !slow & 0xffff);
    }

    #[test]
    fn many_bytes_do_not_run_over() {
        // Each pair adds nothing in the end. Only the last one tells whether something was lost.
        let mut bytes = vec![0xff; 1 << 20];
        bytes.extend([0x12, 0x34]);
        assert_eq!(Sum::default().with(&bytes).finish(), !0x1234);
    }
}
