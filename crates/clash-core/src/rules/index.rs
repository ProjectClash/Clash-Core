//! A list of rules that finds the first match without trying each of them.
//!
//! Rules that compare a whole domain, the end of one or a network are found through a table. All others are tried one
//! by one, but only those that stand before the best match the table gave. What comes out, and what is asked for on
//! the way, is what trying every rule in order gives.

use std::collections::HashSet;
use std::net::IpAddr;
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
    /// The rules in the table that ask for the address of the host.
    asking: Box<[u32]>,
    /// The rules that are not in the table.
    others: Box<[u32]>,
}

impl RuleList {
    /// Prepares the rules for being searched.
    #[must_use]
    pub fn new(rules: Vec<Rule>) -> Self {
        let mut rules = rules.into_boxed_slice();
        let mut targets: HashSet<Arc<str>> = HashSet::new();
        let (mut asking, mut others) = (Vec::new(), Vec::new());
        let mut networks = HashSet::new();
        for (at, rule) in rules.iter_mut().enumerate() {
            match targets.get(&rule.target) {
                Some(target) => rule.target = Arc::clone(target),
                None => drop(targets.insert(Arc::clone(&rule.target))),
            }
            if let Some((side, network, bits)) = rule.matcher.prefix() {
                if side == (Side::Destination { resolve: true }) {
                    asking.push(at as u32);
                }
                networks.insert((side, network.is_ipv4(), bits));
            } else if !matches!(rule.matcher, Matcher::Domain | Matcher::DomainSuffix) {
                others.push(at as u32);
            }
        }
        let count = rules.len() - others.len();
        let mut table = Table::with_room_for(count);
        for (at, rule) in rules.iter().enumerate() {
            if let Some((side, network, bits)) = rule.matcher.prefix() {
                table.insert(network_hash(side, network, bits), at);
            } else if matches!(rule.matcher, Matcher::Domain | Matcher::DomainSuffix) {
                table.insert(domain_hash(&rule.payload), at);
            }
        }
        Self {
            rules,
            table,
            networks: networks.into_iter().collect(),
            asking: asking.into(),
            others: others.into(),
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
        let mut ask = self.rules.len();
        if !query.looked.address {
            let next = self.asking.partition_point(|&at| (at as usize) < from);
            ask = self.asking.get(next).map_or(ask, |&at| at as usize);
        }
        self.search_networks(from, query, &mut best);

        let end = best.min(ask);
        let next = self.others.partition_point(|&at| (at as usize) < from);
        for &at in &self.others[next..] {
            let at = at as usize;
            if at >= end {
                break;
            }
            if let Some(target) = self.rules[at].target_of(query)? {
                return Ok(Some((at, target)));
            }
        }
        if ask < best {
            return Err(Need::Address);
        }
        Ok(self.rules.get(best).map(|rule| (best, rule.target())))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geo::Geo;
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

    #[test]
    fn rules_stay_small() {
        assert!(size_of::<Rule>() <= 72, "{}", size_of::<Rule>());
    }
}
