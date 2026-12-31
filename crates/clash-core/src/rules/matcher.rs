use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::sync::Arc;

use fancy_regex::Regex;

use super::{Connection, Inbound, Lists, Looked, Need, Network, Rule, text};
use crate::addresses::AddressSet;
use crate::geo::{Database, SiteMatcher};

/// How deep a rule set may ask for another, or for itself, through a logic rule. mihomo has no limit, and dies of it.
const MAX_DEPTH: usize = 16;

/// A connection as a rule looks at it.
#[derive(Clone, Copy)]
pub struct Query<'a> {
    pub connection: &'a Connection,
    pub looked: Looked,
    pub lists: &'a Lists,
    /// Whether the source is taken for the destination and the other way round.
    pub swapped: bool,
    pub depth: usize,
}

impl Query<'_> {
    fn address(&self, side: Side) -> Result<Option<IpAddr>, Need> {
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

    /// The destination, asked for by a whole rule set of addresses.
    pub fn destination(&self) -> Result<Option<IpAddr>, Need> {
        self.address(Side::Destination { resolve: true })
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

/// An empty list holds everything.
#[derive(Debug)]
pub struct Ranges<T>(pub Vec<RangeInclusive<T>>);

impl<T: PartialOrd> Ranges<T> {
    fn holds(&self, value: &T) -> bool {
        self.0.is_empty() || self.0.iter().any(|range| range.contains(value))
    }
}

#[derive(Debug)]
pub enum Matcher {
    Everything,
    Domain(String),
    /// With its leading dot.
    DomainSuffix(String),
    DomainKeyword(String),
    DomainRegex(Regex),
    DomainWildcard(String),
    /// The second part turns the answer round.
    Site(Arc<SiteMatcher>, bool),
    Lan(Side),
    /// The last part turns the answer round.
    CountryList(Side, Arc<AddressSet>, bool),
    Country(Side, Arc<Database>, String),
    Asn(Side, Arc<Database>, String),
    Prefix(Side, IpAddr, u8),
    Suffix(Side, IpAddr, u8),
    RuleSet(Side, String),
    Port(Port, Ranges<u16>),
    Dscp(Ranges<u8>),
    Uid(Ranges<u32>),
    Network(Network),
    InType(Vec<Inbound>),
    InName(Vec<String>),
    InUser(Vec<String>),
    RematchName(Vec<String>),
    ProcessIs(Process, String),
    ProcessRegex(Process, Regex),
    ProcessWildcard(Process, String),
    And(Vec<Rule>),
    Or(Vec<Rule>),
    Not(Box<Rule>),
    /// The condition of a `SUB-RULE`.
    When(Box<Rule>),
}

impl Matcher {
    pub fn matches(&self, query: Query<'_>) -> Result<bool, Need> {
        let connection = query.connection;
        let host = || text::lower(connection.rule_host());
        Ok(match self {
            Self::Everything => true,
            Self::Domain(domain) => host() == *domain,
            Self::DomainSuffix(suffix) => {
                let host = host();
                host.ends_with(suffix) || host == suffix[1..]
            }
            Self::DomainKeyword(keyword) => host().contains(keyword),
            Self::DomainRegex(regex) => finds(regex, &host()),
            Self::DomainWildcard(pattern) => text::wildcard(pattern, &host()),
            Self::Site(list, not) => {
                let host = host();
                !host.is_empty() && list.contains(&host) != *not
            }
            Self::CountryList(side, list, not) => {
                (query.address(*side)?).is_some_and(|ip| list.contains(ip) != *not)
            }
            Self::Country(side, database, country) => {
                (query.address(*side)?).is_some_and(|ip| database.is_in(ip, country))
            }
            Self::Asn(side, database, asn) => {
                (query.address(*side)?).is_some_and(|ip| database.is_from(ip, asn))
            }
            Self::RuleSet(side, name) => {
                let Some(set) = query.lists.rule_sets.get(name) else {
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
                set.matches(query)?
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
            Self::ProcessIs(field, name) => text::equal_fold(query.process(*field)?, name),
            Self::ProcessRegex(field, regex) => finds(regex, query.process(*field)?),
            Self::ProcessWildcard(field, pattern) => {
                text::wildcard(pattern, &text::lower(query.process(*field)?))
            }
            Self::And(rules) => {
                for rule in rules {
                    if !rule.matcher.matches(query)? {
                        return Ok(false);
                    }
                }
                true
            }
            Self::Or(rules) => {
                for rule in rules {
                    if rule.matcher.matches(query)? {
                        return Ok(true);
                    }
                }
                false
            }
            Self::Not(rule) => !rule.matcher.matches(query)?,
            Self::When(rule) => rule.matcher.matches(query)?,
        })
    }
}

/// A pattern that gives up on a text, having tried too long, does not match it.
fn finds(regex: &Regex, text: &str) -> bool {
    regex.is_match(text).unwrap_or(false)
}

fn is_lan(ip: IpAddr) -> bool {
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
