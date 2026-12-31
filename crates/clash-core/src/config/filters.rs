//! Lists of names and addresses in a profile, which may take in geodata and rule sets.

use std::collections::BTreeMap;
use std::net::IpAddr;

use super::{Prepared, RuleProvider};
use crate::Error;
use crate::addresses::AddressSet;
use crate::domains::{Builder, DomainSet};
use crate::error::error;
use crate::geo::Geo;
use crate::net;
use crate::rules::{Behavior, Connection, Fields, Lists, Looked, Rule, text};

/// Nothing is looked up for a filter: it answers with what there is.
const ALL_KNOWN: Looked = Looked {
    address: true,
    process: true,
};

/// Some names.
#[derive(Debug)]
pub struct NameFilter(Names);

#[derive(Debug)]
enum Names {
    Patterns(DomainSet),
    /// A `GEOSITE` or a `RULE-SET`.
    Rule(Rule),
}

impl NameFilter {
    /// Whether a name is one of them.
    #[must_use]
    pub fn has(&self, name: &str, lists: &Lists) -> bool {
        match &self.0 {
            Names::Patterns(set) => set.contains(&text::lower(name)),
            Names::Rule(rule) => holds(
                rule,
                &Connection {
                    host: name.to_owned(),
                    ..Connection::default()
                },
                lists,
            ),
        }
    }
}

/// Some addresses.
#[derive(Debug)]
pub struct AddressFilter(Addresses);

#[derive(Debug)]
enum Addresses {
    Networks(AddressSet),
    /// A `GEOIP` or a `RULE-SET`.
    Rule(Rule),
    /// Those that no home network and no network of the `GEOIP` has.
    Abroad(Rule),
}

impl AddressFilter {
    /// Whether an address is one of them.
    #[must_use]
    pub fn has(&self, ip: IpAddr, lists: &Lists) -> bool {
        let connection = Connection {
            dst_ip: Some(ip),
            ..Connection::default()
        };
        match &self.0 {
            Addresses::Networks(set) => set.contains(ip),
            Addresses::Rule(rule) => holds(rule, &connection, lists),
            Addresses::Abroad(rule) => {
                !crate::rules::is_lan(ip) && !holds(rule, &connection, lists)
            }
        }
    }
}

fn holds(rule: &Rule, connection: &Connection, lists: &Lists) -> bool {
    matches!(rule.apply(connection, ALL_KNOWN, lists), Ok(Some(_)))
}

/// The names of a list of `GeoSite.dat`.
pub fn site(name: &str, geo: &Geo) -> Result<NameFilter, Error> {
    Fields::condition("GEOSITE", name, geo).map(|rule| NameFilter(Names::Rule(rule)))
}

/// The addresses that a DNS answer from abroad has.
pub fn abroad(name: &str, geo: &Geo) -> Result<AddressFilter, Error> {
    Fields::condition("GEOIP", name, geo).map(|rule| AddressFilter(Addresses::Abroad(rule)))
}

/// Finds a rule set that has to have names, or addresses.
fn rule_set(name: &str, sets: &BTreeMap<String, RuleProvider>, names: bool) -> Result<Rule, Error> {
    let Some(set) = sets.get(name) else {
        return error(format!("not found rule-set: {name}"));
    };
    let wrong = if names {
        Behavior::IpCidr
    } else {
        Behavior::Domain
    };
    if set.behavior == wrong {
        let expected = if names { "domain" } else { "ipcidr" };
        return error(format!(
            "rule provider type error, expect {expected},actual {}",
            wrong.name()
        ));
    }
    Fields::condition("RULE-SET", name, &Geo::default())
}

/// `rule-set:` with one name.
pub fn names_of_rule_set(
    name: &str,
    sets: &BTreeMap<String, RuleProvider>,
) -> Result<NameFilter, Error> {
    rule_set(name, sets, true).map(|rule| NameFilter(Names::Rule(rule)))
}

/// A set of patterns alone.
pub fn patterns(set: Builder) -> NameFilter {
    NameFilter(Names::Patterns(set.build()))
}

/// A set of networks alone.
pub fn networks(set: AddressSet) -> AddressFilter {
    AddressFilter(Addresses::Networks(set.finish()))
}

/// The names behind `geosite:` or `rule-set:`. A second colon ends them.
pub fn listed<'a>(entry: &'a str, prefix: &str) -> Option<impl Iterator<Item = &'a str>> {
    text::lower(entry)
        .starts_with(prefix)
        .then(|| entry.split(':').nth(1).unwrap_or_default().split(','))
}

/// Reads a list of names. `set` may hold some already.
pub fn names(
    entries: &[String],
    mut set: Builder,
    place: &str,
    prepared: &Prepared<'_>,
) -> Result<Vec<NameFilter>, Error> {
    let mut filters = Vec::new();
    for (at, entry) in entries.iter().enumerate() {
        let told = |why: Error| Error(format!("{place}[{at}] {}: {}", text::quote(entry), why.0));
        if let Some(lists) = listed(entry, "geosite:") {
            for name in lists {
                filters.push(site(name, prepared.geo).map_err(told)?);
            }
        } else if let Some(lists) = listed(entry, "rule-set:") {
            for name in lists {
                filters.push(names_of_rule_set(name, prepared.rule_providers).map_err(told)?);
            }
        } else {
            set.insert(entry)
                .map_err(|why| Error(format!("{place}[{at}]: {why}")))?;
        }
    }
    if !set.is_empty() {
        filters.push(patterns(set));
    }
    Ok(filters)
}

/// Reads a list of addresses.
pub fn addresses(entries: &[String], prepared: &Prepared<'_>) -> Result<Vec<AddressFilter>, Error> {
    let (mut filters, mut set) = (Vec::new(), None);
    for entry in entries {
        if let Some(lists) = listed(entry, "geoip:") {
            for name in lists {
                let rule = Fields::condition("GEOIP", name, prepared.geo)?;
                filters.push(AddressFilter(Addresses::Rule(rule)));
            }
        } else if let Some(lists) = listed(entry, "rule-set:") {
            for name in lists {
                let rule = rule_set(name, prepared.rule_providers, false)?;
                filters.push(AddressFilter(Addresses::Rule(rule)));
            }
        } else {
            let (ip, bits) = net::prefix(entry).map_err(Error)?;
            set.get_or_insert_with(AddressSet::default).insert(ip, bits);
        }
    }
    filters.extend(set.map(networks));
    Ok(filters)
}
