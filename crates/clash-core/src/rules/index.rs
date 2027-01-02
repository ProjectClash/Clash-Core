//! A list of rules that finds the first match without trying each of them.
//!
//! Rules that compare a whole domain, the end of one or a network are found through a table, and those with keywords
//! in one pass over the name. All others are tried one by one, but only those that stand before the best match the
//! tables gave. What comes out, and what is asked for on the way, is what trying every rule in order gives.

use std::collections::HashSet;
use std::net::IpAddr;
use std::ops::Range;
use std::sync::Arc;

use super::matcher::{Matcher, Query, Side};
use super::{Connection, Lists, Looked, Need, Rule};

/// The rules of a profile, or one of its `sub-rules`, in their order.
#[derive(Debug, Default)]
pub struct RuleList {
    rules: Box<[Rule]>,
    table: Table,
    /// Which kinds of networks there are, so that no other is looked for.
    networks: Box<[(Side, bool, u8)]>,
    /// The rules in the table that ask for the address of the host, and after them those that are in no table.
    listed: Box<[u32]>,
    /// How many of them ask.
    asking: u32,
    /// The rules on keywords, if there are more than a [`HANDFUL`].
    keywords: Option<Box<Keywords>>,
}

/// So many keywords are tried one by one, as tables for them would hold more than the rules themselves need.
const HANDFUL: usize = 5;

impl RuleList {
    /// Prepares the rules for being searched.
    #[must_use]
    pub fn new(rules: Vec<Rule>) -> Self {
        let mut rules = rules.into_boxed_slice();
        let mut targets: HashSet<Arc<str>> = HashSet::new();
        let (mut listed, mut others, mut keywords) = (Vec::new(), Vec::new(), Vec::new());
        let mut networks = HashSet::new();
        for (at, rule) in rules.iter_mut().enumerate() {
            match targets.get(&rule.target) {
                Some(target) => rule.target = Arc::clone(target),
                None => drop(targets.insert(Arc::clone(&rule.target))),
            }
            if let Some((side, network, bits)) = rule.matcher.prefix() {
                if side == (Side::Destination { resolve: true }) {
                    listed.push(at as u32);
                }
                networks.insert((side, network.is_ipv4(), bits));
            } else if matches!(rule.matcher, Matcher::DomainKeyword) && !rule.payload.is_empty() {
                keywords.push(at as u32);
            } else if !matches!(rule.matcher, Matcher::Domain | Matcher::DomainSuffix) {
                others.push(at as u32);
            }
        }
        let count = rules.len() - others.len() - keywords.len();
        let mut table = Table::with_room_for(count);
        for (at, rule) in rules.iter().enumerate() {
            if let Some((side, network, bits)) = rule.matcher.prefix() {
                table.insert(network_hash(side, network, bits), at);
            } else if matches!(rule.matcher, Matcher::Domain | Matcher::DomainSuffix) {
                table.insert(domain_hash(&rule.payload), at);
            }
        }
        if keywords.len() <= HANDFUL {
            others.append(&mut keywords);
            others.sort_unstable();
        }
        let asking = listed.len() as u32;
        listed.append(&mut others);
        let keywords = (!keywords.is_empty()).then(|| Box::new(Keywords::new(&rules, &keywords)));
        Self {
            rules,
            table,
            networks: networks.into_iter().collect(),
            listed: listed.into(),
            asking,
            keywords,
        }
    }

    /// The rules in their order.
    #[must_use]
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Finds the first rule from the one numbered `from` on that matches, and where it sends the connection.
    ///
    /// # Errors
    /// Returns what a rule has to know first and `looked` does not say was looked up. See [`Rule::apply`].
    pub fn find<'a>(
        &'a self,
        from: usize,
        connection: &Connection,
        looked: Looked,
        lists: &'a Lists,
    ) -> Result<Option<(usize, &'a str)>, Need> {
        let host = connection.rule_host();
        self.search(from, Query::new(connection, &host, looked, lists))
    }

    pub(super) fn search<'a>(
        &'a self,
        from: usize,
        query: Query<'_, 'a>,
    ) -> Result<Option<(usize, &'a str)>, Need> {
        let mut best = self.rules.len();
        self.search_domains(from, query.host, &mut best);
        let (asking, others) = self.listed.split_at(self.asking as usize);
        let mut ask = self.rules.len();
        if !query.looked.address {
            let next = asking.partition_point(|&at| (at as usize) < from);
            ask = asking.get(next).map_or(ask, |&at| at as usize);
        }
        self.search_networks(from, query, &mut best);

        let mut end = best.min(ask);
        let mut others = &others[others.partition_point(|&at| (at as usize) < from)..];
        let mut keywords =
            (self.keywords.as_ref()).filter(|keywords| keywords.may_be_in(from, end));
        loop {
            // The name is only gone through once no rule before the first keyword matches.
            let before = keywords.map_or(others.len(), |keywords| {
                others.partition_point(|&at| at < keywords.first)
            });
            for &at in &others[..before] {
                let at = at as usize;
                if at >= end {
                    break;
                }
                if let Some(target) = self.rules[at].target_of(query)? {
                    return Ok(Some((at, target)));
                }
            }
            let Some(keywords) = keywords.take() else {
                break;
            };
            others = &others[before..];
            end = keywords.find(&self.rules, query.host, from, end);
        }
        if end == ask && ask < self.rules.len() {
            return Err(Need::Address);
        }
        Ok(self.rules.get(end).map(|rule| (end, rule.target())))
    }

    fn search_domains(&self, from: usize, host: &str, best: &mut usize) {
        if self.table.is_empty() || host.is_empty() {
            return;
        }
        // From the end to the start, so that the hash of a longer part goes on from that of the shorter one.
        let mut hash = DOMAIN;
        let bytes = host.as_bytes();
        for at in (0..bytes.len()).rev() {
            hash = add(hash, bytes[at]);
            if at > 0 && bytes[at - 1] != b'.' {
                continue;
            }
            self.table.find(finish(hash), from, best, |found| {
                let rule = &self.rules[found];
                let kind = match rule.matcher {
                    Matcher::DomainSuffix => true,
                    Matcher::Domain => at == 0,
                    _ => false,
                };
                kind && rule.payload.as_bytes() == &bytes[at..]
            });
        }
    }

    fn search_networks(&self, from: usize, query: Query<'_, '_>, best: &mut usize) {
        for &(side, is_v4, bits) in &self.networks {
            // One that has to be looked up first is left out: the search asks for it before it gets there.
            let Ok(Some(ip)) = query.address(side) else {
                continue;
            };
            if ip.is_ipv4() != is_v4 {
                continue;
            }
            let ip = first_bits(ip, bits);
            self.table
                .find(network_hash(side, ip, bits), from, best, |found| {
                    let prefix = self.rules[found].matcher.prefix();
                    prefix.is_some_and(|(of, network, length)| {
                        of == side && length == bits && first_bits(network, bits) == ip
                    })
                });
        }
    }
}

fn first_bits(ip: IpAddr, bits: u8) -> IpAddr {
    match ip {
        IpAddr::V4(ip) => {
            let host = u32::MAX.checked_shr(bits.into()).unwrap_or(0);
            IpAddr::V4((ip.to_bits() & !host).into())
        }
        IpAddr::V6(ip) => {
            let host = u128::MAX.checked_shr(bits.into()).unwrap_or(0);
            IpAddr::V6((ip.to_bits() & !host).into())
        }
    }
}

const DOMAIN: u64 = 0xcbf2_9ce4_8422_2325;

/// One step of FNV-1a: a profile decides what is in the table, so nobody else gains by making hashes meet.
fn add(hash: u64, byte: u8) -> u64 {
    (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
}

/// Spreads the bits: the table looks at the upper ones.
fn finish(hash: u64) -> u64 {
    (hash ^ hash >> 32).wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

fn domain_hash(domain: &str) -> u64 {
    finish(domain.bytes().rev().fold(DOMAIN, add))
}

fn network_hash(side: Side, network: IpAddr, bits: u8) -> u64 {
    let side = match side {
        Side::Source => 1,
        Side::Destination { resolve: false } => 2,
        Side::Destination { resolve: true } => 3,
    };
    let start = add(add(!DOMAIN, side), bits);
    finish(match first_bits(network, bits) {
        IpAddr::V4(ip) => ip.octets().into_iter().fold(start, add),
        IpAddr::V6(ip) => ip.octets().into_iter().fold(start, add),
    })
}

/// Numbers of rules by hash. Those with one hash stand in the order they were put in.
#[derive(Debug, Default)]
struct Table {
    /// The lower half of the hash and the number, counted from 1; or two zeros. Two thirds at most are taken.
    slots: Box<[(u32, u32)]>,
}

impl Table {
    fn with_room_for(count: usize) -> Self {
        let size = match count {
            0 => 0,
            _ => (count + count / 2 + 1).next_power_of_two(),
        };
        Self {
            slots: vec![(0, 0); size].into(),
        }
    }

    fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    fn slots_from(&self, hash: u64) -> impl Iterator<Item = usize> {
        let mask = self.slots.len() - 1;
        let start = (hash >> 32) as usize & mask;
        (0..=mask).map(move |step| (start + step) & mask)
    }

    fn insert(&mut self, hash: u64, number: usize) {
        let free = self.slots_from(hash).find(|&at| self.slots[at].1 == 0);
        if let Some(at) = free {
            self.slots[at] = (hash as u32, number as u32 + 1);
        }
    }

    /// Lowers `best` to the first number from `from` on that has this hash and is the right one.
    fn find(&self, hash: u64, from: usize, best: &mut usize, is_it: impl Fn(usize) -> bool) {
        for at in self.slots_from(hash) {
            let (tag, number) = self.slots[at];
            if number == 0 {
                return;
            }
            let number = number as usize - 1;
            #[cfg(test)]
            super::matcher::tests::TRIED.with(|tried| tried.set(tried.get() + 1));
            if tag == hash as u32 && (from..*best).contains(&number) && is_it(number) {
                // Another one like it only comes later.
                *best = number;
                return;
            }
        }
    }
}

/// Finds all keywords in one pass over a name, however many there are.
///
/// Of each keyword a few bytes in a row are looked for, its gram. There are as few sizes of grams as the keywords allow,
/// so that the pass takes one look for each byte and size. Where a name has a gram, the words for it say which rules may
/// match, and only those are compared. In a file each of these looks would be a page at most, as would the start of the
/// words, the words, the rule and its keyword for a gram that is there.
#[derive(Debug)]
struct Keywords {
    /// For each place the grams that belong there, as two bits for each one. Most of a name ends here.
    filter: Box<[u64]>,
    /// For each place where its words begin, and after the last one where they end.
    starts: Box<[u32]>,
    /// The number of a rule in the lower bits, as many as `number` has, and above it a part of the hash of the keyword.
    /// Those of a place are sorted, so a rule from a number on is found without going through those before it.
    words: Box<[u32]>,
    number: u32,
    /// The first and the last of the rules.
    first: u32,
    last: u32,
    /// A bit for each size that grams have, the lowest for one byte.
    sizes: u8,
}

/// The most bytes of a keyword that are looked at without comparing it, and so the largest gram.
const WINDOW: usize = 8;

impl Keywords {
    /// So many keywords there are for each place at most, and more than half as many.
    const CROWD: usize = 6;

    /// Takes the numbers of rules on keywords, none of which is empty.
    fn new(rules: &[Rule], numbers: &[u32]) -> Self {
        let keyword = |number: u32| rules[number as usize].payload.as_bytes();
        let mut lengths = [0; WINDOW + 1];
        for &number in numbers {
            lengths[keyword(number).len().min(WINDOW)] += 1;
        }
        let sizes = gram_sizes(&lengths);
        let places = numbers.len().div_ceil(Self::CROWD).next_power_of_two();
        let number_bits = u32::MAX >> (rules.len() as u32).leading_zeros();

        let mut filter = vec![0; places];
        let mut crowds = vec![0_u32; places];
        let mut words = Vec::with_capacity(numbers.len());
        for &number in numbers {
            let keyword = keyword(number);
            let most = keyword.len().min(WINDOW);
            // The largest size that is not longer than the keyword.
            let size = (sizes & (u8::MAX >> (WINDOW - most))).ilog2() as usize + 1;
            let length = most - (most - size) % 2;
            // Any part of a long keyword will do, so it goes where the fewest are. If that is all the same, its end is
            // taken, which is the quickest to compare.
            let (mut fewest, mut chosen) = (u32::MAX, 0);
            for part in keyword.windows(length).rev() {
                let window = part.iter().fold(0, push);
                let crowd = crowds[place(gram_hash(window, size), places)];
                if crowd < fewest {
                    (fewest, chosen) = (crowd, window);
                }
            }
            let hash = gram_hash(chosen, size);
            let at = place(hash, places);
            crowds[at] += 1;
            filter[at] |= 1 << first_bit(hash) | 1 << second_bit(hash);
            let word = tag(chosen, length, number_bits) | number;
            words.push((at as u64) << 32 | u64::from(word));
        }
        words.sort_unstable();

        let mut start = 0;
        let start_of = |crowd: u32| {
            start += crowd;
            start - crowd
        };
        Self {
            filter: filter.into(),
            starts: (crowds.into_iter().chain([0])).map(start_of).collect(),
            words: words.into_iter().map(|word| word as u32).collect(),
            number: number_bits,
            first: numbers.first().copied().unwrap_or_default(),
            last: numbers.last().copied().unwrap_or_default(),
            sizes,
        }
    }

    /// Whether any of the rules stands from `from` on and before `end`, by the first and the last of them.
    fn may_be_in(&self, from: usize, end: usize) -> bool {
        (self.first as usize) < end && from <= self.last as usize
    }

    /// The first rule from `from` on whose keyword is in the name, or `end` if none before that is.
    fn find(&self, rules: &[Rule], host: &str, from: usize, mut end: usize) -> usize {
        let bytes = host.as_bytes();
        let begin = match bytes.first_chunk::<WINDOW>() {
            Some(bytes) => u64::from_be_bytes(*bytes),
            None => (0..WINDOW).fold(0, |window, at| push(window, bytes.get(at).unwrap_or(&0))),
        };
        let filter = &*self.filter;
        let mut sizes = self.sizes;
        while sizes != 0 {
            let size = sizes.trailing_zeros() as usize + 1;
            sizes &= sizes - 1;
            let Some(rest) = bytes.get(size - 1..) else {
                break;
            };
            // All but the last byte of the first gram, in two steps, as for one byte nothing is left.
            let mut window = begin >> 8 >> (64 - 8 * size);
            for (at, byte) in rest.iter().enumerate() {
                window = push(window, byte);
                let hash = gram_hash(window, size);
                let place = place(hash, filter.len());
                let grams = filter[place];
                #[cfg(test)]
                super::matcher::tests::TRIED.with(|tried| tried.set(tried.get() + 1));
                if (grams & 1 << first_bit(hash) != 0) & (grams & 1 << second_bit(hash) != 0) {
                    let name = (host, size + at);
                    end = self.compare(rules, name, window, size, place, from..end);
                }
            }
        }
        end
    }

    /// Compares the keywords that may have the last bytes of `window` as their gram. Of the name `seen` bytes were gone
    /// through. Returns the first rule in the range that matches, or its end.
    #[inline(never)]
    fn compare(
        &self,
        rules: &[Rule],
        (host, seen): (&str, usize),
        window: u64,
        size: usize,
        place: usize,
        Range { start, mut end }: Range<usize>,
    ) -> usize {
        let words = &self.words[self.starts[place] as usize..self.starts[place + 1] as usize];
        for length in (size..=seen.min(WINDOW)).step_by(2) {
            let tag = tag(window, length, self.number);
            let next = words.partition_point(|&word| {
                #[cfg(test)]
                super::matcher::tests::TRIED.with(|tried| tried.set(tried.get() + 1));
                word < tag | start as u32
            });
            for &word in &words[next..] {
                let number = (word & self.number) as usize;
                if word & !self.number != tag || number >= end {
                    break;
                }
                #[cfg(test)]
                super::matcher::tests::TRIED.with(|tried| tried.set(tried.get() + 1));
                let keyword = &*rules[number].payload;
                if host.as_bytes()[..seen].ends_with(keyword.as_bytes())
                    || keyword.len() > length && host.contains(keyword)
                {
                    end = number;
                    break;
                }
            }
        }
        end
    }
}

/// Chooses the sizes of the grams by how many keywords there are of each length, the last one being for all from
/// [`WINDOW`] on.
///
/// The more keywords there are, the longer a gram has to be to be rare in names. Two bytes are enough for 8 keywords, and
/// each byte more for 16 times as many: measured, about there it costs as much to compare more as to go through the name
/// once more. Keywords that are too short for that get a size of their own, which is chosen in the same way.
fn gram_sizes(lengths: &[usize; WINDOW + 1]) -> u8 {
    let (mut sizes, mut longest) = (0, WINDOW);
    while longest > 0 {
        let left: usize = lengths[1..=longest].iter().sum();
        let bits = (2 * left).next_power_of_two().trailing_zeros() as usize;
        let least = (bits.div_ceil(4) + 1).min(longest);
        // As long as the shortest one allows.
        if let Some(size) = (least..=longest).find(|&size| lengths[size] > 0) {
            sizes |= 1 << (size - 1);
        }
        longest = least - 1;
    }
    sizes
}

/// Adds a byte to the last ones of a text, which lie in a number with the latest one lowest.
fn push(window: u64, byte: &u8) -> u64 {
    window << 8 | u64::from(*byte)
}

fn last_bytes(window: u64, count: usize) -> u64 {
    window & u64::MAX >> (64 - 8 * count)
}

/// The upper bits depend on all bytes of the gram, so they say where it belongs, and those below them mark it there.
fn gram_hash(window: u64, size: usize) -> u64 {
    last_bytes(window, size).wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

/// Where a gram belongs among so many places, which are a power of two.
fn place(hash: u64, places: usize) -> usize {
    (hash >> 40) as usize & (places - 1)
}

fn first_bit(hash: u64) -> u64 {
    hash >> 28 & 63
}

fn second_bit(hash: u64) -> u64 {
    hash >> 34 & 63
}

/// The hash of so many bytes of a keyword, where the bits for the number of its rule are left free.
fn tag(window: u64, length: usize, number: u32) -> u32 {
    (last_bytes(window, length).wrapping_mul(0xd6e8_feb8_6659_fd93) >> 32) as u32 & !number
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geo::Geo;
    use crate::rules::Network;
    use crate::rules::matcher::tests::tried;

    /// The order of what a random list matches and asks for has to be that of its rules.
    #[test]
    fn a_search_gives_what_trying_every_rule_gives() {
        let mut state = 3_u32;
        let mut random = |below: usize| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (state >> 16) as usize % below
        };
        let mut lists = Lists::default();
        let sub = [
            "DOMAIN,a.example,X",
            "DOMAIN-SUFFIX,b.example,PASS-RULE",
            "IP-CIDR,192.0.2.0/25,Y",
        ];
        let sub = sub.map(|line| Rule::parse(line, &Geo::default()).expect(line));
        lists
            .sub_rules
            .insert("sub".to_owned(), RuleList::new(sub.into()));
        let domains = [
            "a.example",
            "b.example",
            "x.a.example",
            "example",
            "aa.example",
            ".a.example",
        ];
        let networks = [
            "192.0.2.0/24",
            "192.0.2.0/25",
            "192.0.2.128/25",
            "192.0.2.7/32",
            "0.0.0.0/0",
            "::/0",
            "2001:db8::/32",
        ];
        let options = ["", ",no-resolve", ",src"];
        let addresses = [
            None,
            Some("192.0.2.7"),
            Some("192.0.2.200"),
            Some("2001:db8::1"),
            Some("198.51.100.1"),
        ];
        let address = |at: usize| addresses[at].map(|ip| ip.parse().expect(ip));
        for _ in 0..400 {
            let rules: Vec<_> = (0..random(30))
                .map(|_| {
                    let target = ["A", "B", "PASS-RULE"][random(3)];
                    let line = match random(12) {
                        0..=2 => format!("DOMAIN,{},{target}", domains[random(6)]),
                        3..=5 => format!("DOMAIN-SUFFIX,{},{target}", domains[random(6)]),
                        6..=8 => format!(
                            "IP-CIDR,{},{target}{}",
                            networks[random(7)],
                            options[random(3)]
                        ),
                        9 => format!("PROCESS-NAME,curl,{target}"),
                        10 => "SUB-RULE,(NETWORK,tcp),sub".to_owned(),
                        _ => format!("DOMAIN-KEYWORD,aa,{target}"),
                    };
                    Rule::parse(&line, &Geo::default()).expect(&line)
                })
                .collect();
            let list = RuleList::new(rules);
            for _ in 0..40 {
                let connection = Connection {
                    host: [
                        "",
                        "a.example",
                        "x.a.example",
                        "b.example",
                        "aa.example",
                        "X.B.example",
                    ][random(6)]
                    .to_owned(),
                    src_ip: address(random(5)),
                    dst_ip: address(random(5)),
                    process: ["", "curl"][random(2)].to_owned(),
                    ..Connection::default()
                };
                let looked = Looked {
                    address: random(2) == 0,
                    process: random(2) == 0,
                };
                let from = random(list.rules().len() + 1);
                let one_by_one =
                    list.rules()
                        .iter()
                        .enumerate()
                        .skip(from)
                        .find_map(|(at, rule)| {
                            rule.apply(&connection, looked, &lists)
                                .map(|target| target.map(|target| (at, target)))
                                .transpose()
                        });
                let found = list.find(from, &connection, looked, &lists);
                assert_eq!(
                    found,
                    one_by_one.transpose(),
                    "{connection:?} {looked:?} {from} {list:?}"
                );
            }
        }
    }

    #[test]
    fn a_long_list_tries_no_more_rules_than_a_short_one() {
        let tries = |count: u32| {
            let line = |n: u32| match n % 3 {
                0 => format!("DOMAIN-SUFFIX,n{n}.example,A"),
                1 => format!("DOMAIN,n{n}.example,A"),
                _ => format!(
                    "IP-CIDR,{}/28,A,no-resolve",
                    std::net::Ipv4Addr::from(n << 4)
                ),
            };
            let rules = (0..count).map(|n| Rule::parse(&line(n), &Geo::default()).expect("a rule"));
            let list = RuleList::new(rules.collect());
            let connection = Connection {
                host: "www.nowhere.example".to_owned(),
                dst_ip: Some("255.0.0.1".parse().expect("an address")),
                ..Connection::default()
            };
            let (before, lists) = (tried(), Lists::default());
            let found = list.find(0, &connection, Looked::default(), &lists);
            assert_eq!(found, Ok(None));
            tried() - before
        };
        // A few more or less, as places of the table meet by chance.
        assert!(tries(100_000) <= tries(100) + 10, "{}", tries(100_000));
    }

    /// A rule on a keyword, which may be empty, as a profile cannot write it.
    fn keyword(payload: &str, target: &str) -> Rule {
        Rule {
            payload: payload.into(),
            target: target.into(),
            matcher: Matcher::DomainKeyword,
        }
    }

    /// However many keywords there are, a name is gone through once, with a few looks for each of its bytes.
    #[test]
    fn many_keywords_try_no_more_rules_than_few() {
        // Some share a start, some an end, and some both.
        let shapes: [fn(usize) -> String; 5] = [
            |n| format!("keyword{n}"),
            |n| format!("{n}keyword"),
            |n| format!("key{n}word"),
            |n| format!("{n:05}"),
            |n| format!("{:x}", n.wrapping_mul(0x9e37_79b9_7f4a_7c15)),
        ];
        for shape in shapes {
            let tries = |count: usize, host: &str, from: usize, place: Option<usize>| {
                let rules = (0..count).map(|n| keyword(&shape(n), "A")).collect();
                let (list, lists) = (RuleList::new(rules), Lists::default());
                let connection = Connection {
                    host: host.to_owned(),
                    ..Connection::default()
                };
                let before = tried();
                let found = list.find(from, &connection, Looked::default(), &lists);
                assert_eq!(found, Ok(place.map(|at| (at, "A"))), "{host} from {from}");
                tried() - before
            };
            let last = shape(99_999);
            for (host, from, place) in [
                ("www.nowhere.example".to_owned(), 0, None),
                ("key.word.keyword.example".to_owned(), 0, None),
                (format!("www.{last}.example"), 12_000, Some(99_999)),
                (format!("www.{last}.example"), 100_000, None),
            ] {
                let tries = tries(100_000, &host, from, place);
                let most = 8 * host.len();
                assert!(tries <= most, "{host} from {from}: {tries} of {most}");
            }
        }
    }

    /// One keyword may come very often, and each time be passed over.
    #[test]
    fn a_keyword_that_comes_again_is_found_from_any_number_on() {
        let rules = (0..100_000).map(|n| keyword(["again", "other"][n % 2], "PASS"));
        let (list, lists) = (RuleList::new(rules.collect()), Lists::default());
        let connection = Connection {
            host: "once.again.example".to_owned(),
            ..Connection::default()
        };
        for from in [0, 1, 2, 49_999, 77_777, 99_997, 99_998, 99_999] {
            let before = tried();
            let found = list.find(from, &connection, Looked::default(), &lists);
            let next = from.next_multiple_of(2);
            let place = (next < 100_000).then_some((next, "PASS"));
            assert_eq!(found, Ok(place), "{from}");
            let tries = tried() - before;
            assert!(tries <= 8 * 18, "{from}: {tries}");
        }
    }

    /// Keywords that overlap, lie within each other, come twice, are empty or hold bytes beyond ASCII, among other rules.
    #[test]
    fn keywords_give_what_trying_every_rule_gives() {
        let mut state = 98_u64;
        let mut random = |below: usize| {
            state = state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            (state >> 33) as usize % below
        };
        let mut lists = Lists::default();
        let sub = ["ab", "b", "é", "a"];
        let sub = sub.iter().enumerate();
        let sub = sub.map(|(at, word)| keyword(word, ["X", "PASS-RULE"][at % 2]));
        lists
            .sub_rules
            .insert("sub".to_owned(), RuleList::new(sub.collect()));
        // The more letters there are, the longer the words have to be to lie within each other.
        let letters = [
            &["a", "b"][..],
            &["a", "b", "c", ".", "-", "1", "é"],
            &["ab", "ß", "例", "\0", "x", "\u{10ffff}", "abcdefgh"],
        ];
        let (mut hits, mut misses) = (0, 0);
        for round in 0..600 {
            let letters = letters[random(3)];
            let longest = [3, 6, 20][random(3)];
            let mut word = |most: usize| -> String {
                let count = random(most + 1);
                (0..count).map(|_| letters[random(letters.len())]).collect()
            };
            let words: Vec<String> = (0..60).map(|_| word(longest)).collect();
            let hosts: Vec<String> = (0..20).map(|_| word(40)).collect();
            let empty = random(4) == 0;
            let count = [0, 1, 2, 5, 20, 300][random(6)];
            let rules: Vec<_> = (0..count)
                .map(|_| {
                    let target = ["A", "B", "PASS-RULE"][random(3)];
                    let line = match random(40) {
                        0 => format!("PROCESS-NAME,curl,{target}"),
                        1 => "SUB-RULE,(NETWORK,tcp),sub".to_owned(),
                        2 => format!("IP-CIDR,192.0.2.0/24,{target}"),
                        3 => format!("DOMAIN,{},{target}", hosts[random(20)]),
                        _ => {
                            let word = &words[random(60)];
                            let word = if empty || !word.is_empty() {
                                word
                            } else {
                                "no"
                            };
                            return keyword(word, target);
                        }
                    };
                    Rule::parse(&line, &Geo::default()).unwrap_or_else(|_| keyword("a", target))
                })
                .collect();
            let list = RuleList::new(rules);
            for host in hosts.iter().map(String::as_str).chain(["", "a", "AB.É"]) {
                let connection = Connection {
                    host: host.to_owned(),
                    dst_ip: [None, Some([192, 0, 2, 1].into())][random(2)],
                    process: ["", "curl"][random(2)].to_owned(),
                    ..Connection::default()
                };
                let looked = Looked {
                    address: random(4) > 0,
                    process: random(4) > 0,
                };
                // As whoever passes rules over does it, from wherever it starts.
                let mut from = random(list.rules().len() + 1) * random(2);
                loop {
                    let one_by_one = (from..list.rules().len()).find_map(|at| {
                        let target = list.rules()[at].apply(&connection, looked, &lists);
                        target.map(|target| Some((at, target?))).transpose()
                    });
                    let found = list.find(from, &connection, looked, &lists);
                    assert_eq!(
                        found,
                        one_by_one.transpose(),
                        "round {round}: {connection:?} {looked:?} {from} {list:?}"
                    );
                    match found {
                        Ok(Some((at, _))) => from = at + 1,
                        _ => break misses += 1,
                    }
                    hits += 1;
                }
            }
        }
        assert!(hits > 100_000 && misses > 10_000, "{hits} {misses}");
    }

    /// Going through a name costs more than one rule does, so it waits until a rule on a keyword may be the one.
    #[test]
    fn a_name_is_only_gone_through_for_keywords_that_may_come_first() {
        let parse = |line: &str| Rule::parse(line, &Geo::default()).expect(line);
        let mut rules = vec![parse("NETWORK,udp,A"), parse("DOMAIN,a.example,B")];
        rules.extend((0..100).map(|n| keyword(&format!("word{n}"), "C")));
        rules.push(parse("NETWORK,tcp,D"));
        let (list, lists) = (RuleList::new(rules), Lists::default());
        let (tcp, udp) = (Network::Tcp, Network::Udp);
        for (network, host, from, place, most) in [
            (udp, "www.example", 0, 0, 1),
            (tcp, "a.example", 0, 1, 10),
            (tcp, "www.word99.example", 102, 102, 10),
            (tcp, "www.word99.example", 101, 101, 60),
            (udp, "www.word0.example", 2, 2, 60),
        ] {
            let connection = Connection {
                network,
                host: host.to_owned(),
                ..Connection::default()
            };
            let before = tried();
            let found = list.find(from, &connection, Looked::default(), &lists);
            let tries = tried() - before;
            assert_eq!(found.map(|found| found.map(|(at, _)| at)), Ok(Some(place)));
            assert!(tries <= most, "{host} from {from}: {tries} of {most}");
        }
    }

    /// A name of so many letters, always the same for a seed.
    fn letters(seed: u64, length: usize) -> String {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut letter = || {
            state = state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            char::from(b'a' + (state >> 33) as u8 % 26)
        };
        (0..length).map(|_| letter()).collect()
    }

    /// What a search of a list finds, and how much it looks at.
    fn search(list: &RuleList, host: &str, from: usize) -> (Option<usize>, usize) {
        let connection = Connection {
            host: host.to_owned(),
            ..Connection::default()
        };
        let (before, lists) = (tried(), Lists::default());
        let found = list.find(from, &connection, Looked::default(), &lists);
        let found = found.expect("nothing is asked for");
        (found.map(|(at, _)| at), tried() - before)
    }

    /// A rule that stands first is found as soon as if it were the only one, however few or long the others are.
    #[test]
    fn a_keyword_that_comes_first_is_all_that_is_tried() {
        for count in 1..=40 {
            let words: Vec<_> = (0..count).map(|n| letters(n, 6)).collect();
            let list = RuleList::new(words.iter().map(|word| keyword(word, "A")).collect());
            for length in [0, 1, 10, 26, 27, 58, 59, 60, 100, 244] {
                let host = letters(77, length) + &words[0];
                // More than once, if places that may have it are looked at again.
                let (found, tries) = search(&list, &host, 0);
                assert!(found == Some(0) && tries <= 3, "{count} {host}: {tries}");
            }
        }
    }

    /// For few keywords, names of each length from none to more than the DNS allows, and matches in each place of both.
    #[test]
    fn few_keywords_give_what_trying_each_gives() {
        for count in 1..=45 {
            // From one byte on, and each third one is only in part in the names.
            let words: Vec<_> = (0..count)
                .map(|n| letters(n, 1 + n as usize * 7 % 29))
                .collect();
            let list = RuleList::new(words.iter().map(|word| keyword(word, "A")).collect());
            for length in 0..300 {
                let word = &words[length % words.len()];
                let part = &word[..word.len() - usize::from(length % 3 == 0)];
                let mut host = letters(length as u64 + count * 1000, length);
                if part.len() <= length {
                    let places = length + 1 - part.len();
                    let at = length * 7 % places;
                    host.replace_range(at..at + part.len(), part);
                }
                for from in [0, length % (words.len() + 1)] {
                    let mut rules = words.iter().enumerate().skip(from);
                    let first = rules.find(|(_, word)| host.contains(word.as_str()));
                    let found = search(&list, &host, from).0;
                    assert_eq!(found, first.map(|(at, _)| at), "{host} {from} {words:?}");
                }
            }
        }
    }

    /// Where rules of another kind stand between those on keywords, none is tried before its turn.
    #[test]
    fn few_keywords_wait_for_the_rules_before_them() {
        let other = |network| Rule::parse(network, &Geo::default()).expect("a rule");
        for length in [10, 30, 100, 250] {
            let word = |n: u64| keyword(&letters(n, 6), "A");
            let mut rules = vec![other("NETWORK,udp,B"), word(0), other("NETWORK,tcp,C")];
            rules.extend((1..30).map(word));
            let list = RuleList::new(rules);
            assert_eq!(search(&list, &letters(99, length), 0), (Some(2), 3));
        }
    }

    /// A name may have what is looked for of a keyword and not the keyword, and that of thousands of rules.
    #[test]
    fn a_keyword_is_compared_once_however_many_rules_there_are_on_it() {
        let words = ["abcdefgh-one", "two-abcdefgh"];
        let list = RuleList::new((0..20_000).map(|n| keyword(words[n % 2], "A")).collect());
        for (host, from, place) in [
            ("www.abcdefgh.example", 0, None),
            ("one-abcdefgh-two.example", 0, None),
            ("one-abcdefgh-two.example", 9_999, None),
            ("two-abcdefgh.example", 9_999, Some(9_999)),
            ("two-abcdefgh.example", 10_000, Some(10_001)),
            ("two-abcdefgh-one.example", 10_000, Some(10_000)),
            ("two-abcdefgh.example", 19_999, Some(19_999)),
            ("abcdefgh-one.example", 19_999, None),
        ] {
            let (found, tries) = search(&list, host, from);
            assert_eq!(found, place, "{host} {from}");
            let most = host.len() + 40;
            assert!(tries <= most, "{host} {from}: {tries} of {most}");
        }
    }

    /// Keywords that end alike belong in different places, and a name that ends like them has to have more in common with
    /// one than that.
    #[test]
    fn keywords_with_a_common_end_do_not_crowd() {
        let two = |n: u64| letters(n, 2);
        let list = RuleList::new(
            (0..1000)
                .map(|n| keyword(&(two(n) + "common"), "A"))
                .collect(),
        );
        let others = (1000..3000).map(|n| two(n) + "common");
        let others = others.filter(|host| search(&list, host, 0).0.is_none());
        let tries: Vec<_> = others.map(|host| search(&list, &host, 0).1).collect();
        // One look for the only gram that such a name has, and a few more for one of some twenty names.
        let (all, names) = (tries.iter().sum::<usize>(), tries.len());
        assert!(names > 100 && all <= 2 * names, "{all} for {names} names");
    }

    /// The looks inside of places count, too: they get more when the marks of a place let all through, when grams are so short
    /// that most names have them, or when more keywords belong in a place.
    #[test]
    fn most_of_a_name_ends_at_the_marks() {
        let looks = |count: u64, shortest: u64, length: usize| {
            let rules = (0..count).map(|n| keyword(&letters(n, (shortest + n % 9) as usize), "A"));
            let list = RuleList::new(rules.collect());
            let names = (0..500).map(|n| search(&list, &letters(1_000_000 + n, length), 0));
            names.map(|(_, tries)| tries).sum::<usize>() / 5
        };
        for (count, shortest, length, most) in [
            (40, 4, 50, 3_200),
            (40, 4, 200, 14_450),
            (41, 4, 50, 6_000),
            (1000, 5, 50, 5_150),
            (20_000, 6, 50, 5_350),
        ] {
            let looks = looks(count, shortest, length);
            assert!(
                looks <= most,
                "{count}: {looks} looks for 100 names, of {most}"
            );
        }
    }

    /// Each keyword takes the number of its rule, and 2 to 4 bytes that find it. A handful takes its numbers alone.
    #[test]
    fn keywords_hold_little_more_than_their_numbers() {
        for count in [0, 1, 5, 6, 7, 100, 1000, 1537, 60_000] {
            let rules = (0..count).map(|n| keyword(&format!("{n}word{n}"), "A"));
            let list = RuleList::new(rules.collect());
            let listed = size_of_val(&*list.listed);
            let Some(keywords) = list.keywords else {
                assert!(count <= 5 && listed == 4 * count, "{count}: {listed}");
                continue;
            };
            let head = size_of::<Keywords>();
            let held = size_of_val(&*keywords.filter)
                + size_of_val(&*keywords.starts)
                + size_of_val(&*keywords.words);
            let most = 8 * count + 16;
            assert!(listed == 0 && head <= 72, "{count}: {listed} {head}");
            assert!(held <= most, "{count}: {held} of {most}");
        }
    }

    #[test]
    fn rules_stay_small() {
        assert!(size_of::<Rule>() <= 72, "{}", size_of::<Rule>());
        assert!(size_of::<RuleList>() <= 80, "{}", size_of::<RuleList>());
    }
}
