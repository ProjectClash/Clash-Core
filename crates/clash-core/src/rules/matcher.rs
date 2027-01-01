use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::sync::Arc;

use fancy_regex::Regex;

use super::{Connection, Found, Inbound, Lists, Looked, Need, Network, Rule, text};
use crate::addresses::AddressSet;
use crate::geo::{Database, SiteMatcher};

/// How deep a rule set may ask for another, or for itself, through a logic rule. mihomo has no limit, and dies of it.
const MAX_DEPTH: usize = 16;

/// A connection as a rule looks at it. The lists have a life of their own: what is found may stand in them.
#[derive(Clone, Copy)]
pub struct Query<'a, 'l> {
    pub connection: &'a Connection,
    /// The name rules on domains look at, in lower case.
    pub host: &'a str,
    pub looked: Looked,
    pub lists: &'l Lists,
    /// Whether the source is taken for the destination and the other way round.
    pub swapped: bool,
    pub depth: usize,
}

impl<'a, 'l> Query<'a, 'l> {
    pub fn new(
        connection: &'a Connection,
        host: &'a str,
        looked: Looked,
        lists: &'l Lists,
    ) -> Self {
        Self {
            connection,
            host,
            looked,
            lists,
            swapped: false,
            depth: 0,
        }
    }

    pub fn address(&self, side: Side) -> Result<Option<IpAddr>, Need> {
        let source = match side {
            Side::Source => true,
            Side::Destination { resolve: true } if !self.looked.address => {
                return Err(Need::Address);
            }
            Side::Destination { .. } => false,
        };
        Ok(if source == self.swapped {
            self.connection.dst_ip
        } else {
            self.connection.src_ip
        })
    }

    /// Where to note what is found out about the address of a side.
    fn found(&self, side: Side) -> &Found {
        let is_source = matches!(side, Side::Source) != self.swapped;
        &self.connection.found[usize::from(!is_source)]
    }

    fn port(&self, port: Port) -> &u16 {
        match (port, self.swapped) {
            (Port::Inbound, _) => &self.connection.in_port,
            (Port::Source, false) | (Port::Destination, true) => &self.connection.src_port,
            (Port::Source, true) | (Port::Destination, false) => &self.connection.dst_port,
        }
    }

    fn process(&self, field: Process) -> Result<&str, Need> {
        match field {
            _ if !self.looked.process => Err(Need::Process),
            Process::Name => Ok(&self.connection.process),
            Process::Path => Ok(&self.connection.process_path),
        }
    }
}

/// Which end of a connection a rule on addresses looks at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Side {
    Source,
    /// Without `resolve`, a destination known only by name does not match.
    Destination {
        resolve: bool,
    },
}

#[derive(Clone, Copy, Debug)]
pub enum Port {
    Source,
    Destination,
    Inbound,
}

#[derive(Clone, Copy, Debug)]
pub enum Process {
    Name,
    Path,
}

/// Ranges of numbers, such as ports. An empty list holds everything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ranges<T>(pub Box<[RangeInclusive<T>]>);

impl<T> Default for Ranges<T> {
    fn default() -> Self {
        Self(Box::default())
    }
}

impl<T: PartialOrd> Ranges<T> {
    /// Whether one of them has the number.
    pub fn holds(&self, value: &T) -> bool {
        self.0.is_empty() || self.0.iter().any(|range| range.contains(value))
    }
}

/// How a rule compares. What it compares with is the payload, unless it is kept here in another form: a profile may
/// have a hundred thousand rules, and a phone gives a network extension little memory.
#[derive(Debug)]
pub enum Matcher {
    Everything,
    Domain,
    DomainSuffix,
    DomainKeyword,
    DomainRegex(Box<Regex>),
    DomainWildcard,
    /// The second part turns the answer round.
    Site(Arc<SiteMatcher>, bool),
    Lan(Side),
    /// The last part turns the answer round.
    CountryList(Side, Arc<AddressSet>, bool),
    Country(Side, Arc<Database>),
    Asn(Side, Arc<Database>),
    Prefix(Side, IpAddr, u8),
    Suffix(Side, IpAddr, u8),
    RuleSet(Side),
    Port(Port, Ranges<u16>),
    Dscp(Ranges<u8>),
    Uid(Ranges<u32>),
    Network(Network),
    InType(Box<[Inbound]>),
    InName(Box<[String]>),
    InUser(Box<[String]>),
    RematchName(Box<[String]>),
    ProcessIs(Process),
    ProcessRegex(Process, Box<Regex>),
    ProcessWildcard(Process, Box<str>),
    And(Box<[Rule]>),
    Or(Box<[Rule]>),
    Not(Box<Rule>),
    /// The condition of a `SUB-RULE`.
    When(Box<Rule>),
}

impl Matcher {
    /// The rules a logic rule is made of.
    pub fn parts(&self) -> &[Rule] {
        match self {
            Self::And(rules) | Self::Or(rules) => rules,
            Self::Not(rule) | Self::When(rule) => std::slice::from_ref(rule),
            _ => &[],
        }
    }

    pub fn matches(&self, payload: &str, query: Query<'_, '_>) -> Result<bool, Need> {
        #[cfg(test)]
        tests::TRIED.with(|tried| tried.set(tried.get() + 1));
        let connection = query.connection;
        let host = query.host;
        Ok(match self {
            Self::Everything => true,
            Self::Domain => host == payload,
            Self::DomainSuffix => host
                .strip_suffix(payload)
                .is_some_and(|rest| rest.is_empty() || rest.ends_with('.')),
            Self::DomainKeyword => host.contains(payload),
            Self::DomainRegex(regex) => finds(regex, host),
            Self::DomainWildcard => text::wildcard(payload, host),
            Self::Site(list, not) => !host.is_empty() && list.contains(host) != *not,
            Self::CountryList(side, list, not) => {
                (query.address(*side)?).is_some_and(|ip| list.contains(ip) != *not)
            }
            Self::Country(side, database) => {
                let Some(ip) = query.address(*side)? else {
                    return Ok(false);
                };
                let known = query
                    .found(*side)
                    .countries
                    .get_or_init(|| database.countries(ip));
                known.iter().any(|country| country == payload)
            }
            Self::Asn(side, database) => {
                let Some(ip) = query.address(*side)? else {
                    return Ok(false);
                };
                let known = query.found(*side).asn.get_or_init(|| database.network(ip));
                known.split(' ').next() == Some(payload)
            }
            Self::RuleSet(side) => {
                let Some(set) = query.lists.rule_sets.get(payload) else {
                    return Ok(false);
                };
                if query.depth == MAX_DEPTH {
                    return Ok(false);
                }
                let mut query = query;
                query.depth += 1;
                // Nothing in the set may ask for an address where the rule may not.
                query.looked.address |= *side != Side::Destination { resolve: true };
                query.swapped ^= *side == Side::Source;
                set.get().matches(query)?
            }
            Self::Lan(side) => query.address(*side)?.is_some_and(is_lan),
            Self::Prefix(side, network, bits) => query
                .address(*side)?
                .is_some_and(|ip| same_bits(ip, *network, |v| first_bits(v, *bits))),
            Self::Suffix(side, suffix, bits) => query
                .address(*side)?
                .is_some_and(|ip| same_bits(ip, *suffix, |v| last_bits(v, *bits))),
            Self::Port(port, ranges) => ranges.holds(query.port(*port)),
            Self::Dscp(ranges) => ranges.holds(&connection.dscp),
            Self::Uid(ranges) => {
                if !query.looked.process {
                    return Err(Need::Process);
                }
                connection.uid != 0 && ranges.holds(&connection.uid)
            }
            Self::Network(network) => connection.network == *network,
            Self::InType(types) => types.contains(&connection.inbound),
            Self::InName(names) => names.contains(&connection.in_name),
            Self::InUser(users) => users.contains(&connection.in_user),
            Self::RematchName(names) => names.contains(&connection.rematch_name),
            Self::ProcessIs(field) => text::equal_fold(query.process(*field)?, payload),
            Self::ProcessRegex(field, regex) => finds(regex, query.process(*field)?),
            Self::ProcessWildcard(field, pattern) => {
                text::wildcard(pattern, &text::lower(query.process(*field)?))
            }
            Self::And(rules) => {
                for rule in rules {
                    if !rule.holds(query)? {
                        return Ok(false);
                    }
                }
                true
            }
            Self::Or(rules) => {
                for rule in rules {
                    if rule.holds(query)? {
                        return Ok(true);
                    }
                }
                false
            }
            Self::Not(rule) => !rule.holds(query)?,
            Self::When(rule) => rule.holds(query)?,
        })
    }
}

/// A pattern that gives up on a text, having tried too long, does not match it.
fn finds(regex: &Regex, text: &str) -> bool {
    regex.is_match(text).unwrap_or(false)
}

/// Whether an address belongs to a home network, or to none.
pub fn is_lan(ip: IpAddr) -> bool {
    // An IPv4 address written as an IPv6 one counts as what it is, except that `::ffff:0.0.0.0` is not unspecified.
    if ip.is_unspecified() {
        return true;
    }
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            v4.is_private() || v4.is_loopback() || v4.is_multicast() || v4.is_link_local()
        }
        IpAddr::V6(v6) => {
            v6.is_unique_local()
                || v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
        }
    }
}

/// Compares the part `keep` leaves of two addresses of one family, both moved to the top of 128 bits.
fn same_bits(a: IpAddr, b: IpAddr, keep: impl Fn(Bits) -> u128) -> bool {
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let bits = |v: u32| Bits {
                value: u128::from(v),
                width: 32,
            };
            keep(bits(a.to_bits())) == keep(bits(b.to_bits()))
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let bits = |value| Bits { value, width: 128 };
            keep(bits(a.to_bits())) == keep(bits(b.to_bits()))
        }
        _ => false,
    }
}

struct Bits {
    value: u128,
    width: u8,
}

fn first_bits(bits: Bits, count: u8) -> u128 {
    bits.value
        .checked_shr(u32::from(bits.width - count))
        .unwrap_or(0)
}

fn last_bits(bits: Bits, count: u8) -> u128 {
    match count {
        0 => 0,
        _ => bits.value & (u128::MAX >> (128 - u32::from(count))),
    }
}

#[cfg(test)]
pub mod tests {
    use std::cell::Cell;

    thread_local! {
        /// How many rules this thread has compared, and how many places of a table it has looked at.
        pub static TRIED: Cell<usize> = const { Cell::new(0) };
    }

    pub fn tried() -> usize {
        TRIED.with(Cell::get)
    }
}
