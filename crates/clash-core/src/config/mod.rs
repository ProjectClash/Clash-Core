//! Profiles: the YAML file that says what the core does.
//!
//! It is read in two steps. [`raw::Profile::read`] gives the fields as they are written; [`Config::new`] makes of them
//! what the core works with, and refuses what fits no field or names something that is not there.

#[macro_use]
pub(crate) mod decode;
#[macro_use]
mod fields;
mod dns;
pub mod expression;
mod filters;
mod groups;
mod hosts;
pub mod listeners;
mod outbounds;
pub mod overrides;
pub mod proxy_options;
mod proxy_providers;
pub mod raw;
mod share_links;
mod sniffer;
mod sources;
#[cfg(test)]
pub(crate) mod tests;
mod value;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::mem::take;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

pub use dns::{Dns, FakeIpRange, NameServer, Policy, PolicyNames, RealIp, Transport};
pub use fields::{Bytes, IpVersion};
pub use filters::{AddressFilter, NameFilter};
pub(crate) use groups::Member;
pub use groups::{Group, GroupKind, Strategy};
pub use hosts::{HostValue, Hosts};
pub use listeners::Listener;
pub use outbounds::{Outbound, Outbounds, Proxy, ProxyKind};
pub use proxy_options::ProxyOptions;
pub use proxy_providers::{HealthCheck, Page, ProxyProvider};
pub use sniffer::{Protocol, Sniff, Sniffer};
pub use sources::{RuleProvider, Source, Surroundings};
pub use value::{Map, Value};

use crate::Error;
use crate::error::error;
use crate::geo::{self, Geo};
use crate::rules::{Fields, Lists, Rule, RuleList, RuleType};

/// What the core works with.
#[derive(Debug)]
pub struct Config {
    /// The fields as they are written, for whatever has no form of its own below. What has one is empty here: each field goes
    /// once its own form is made.
    pub profile: raw::Profile,
    /// What a connection can go out through.
    pub outbounds: Outbounds,
    /// The rules, in order.
    pub rules: RuleList,
    /// The ways in, beside those of the general ports.
    pub listeners: Vec<Listener>,
    /// What the rules and filters know by name.
    pub lists: Lists,
    /// The geodata, used as the profile says.
    pub geo: Geo,
    /// Where the rule sets come from.
    pub rule_providers: BTreeMap<String, RuleProvider>,
    /// The names with a fixed answer.
    pub hosts: Hosts,
    /// How names are looked up.
    pub dns: Dns,
    /// How names are found in connections.
    pub sniffer: Sniffer,
    /// The users that may log in, with their passwords.
    pub users: Vec<(String, String)>,
    /// The IPv4 network of the tunnel. It is the start of the made-up addresses.
    pub tun_address: (IpAddr, u8),
    /// What is odd, but no reason to refuse the profile.
    pub warnings: Vec<String>,
}

/// What is there already when a part of a profile is read.
struct Prepared<'a> {
    geo: &'a Geo,
    rule_providers: &'a BTreeMap<String, RuleProvider>,
}

impl Config {
    /// Makes of a profile what the core works with.
    ///
    /// # Errors
    /// Returns the first thing that is wrong. The parts are looked at in the order of mihomo, so that it is the same.
    pub fn new(mut profile: raw::Profile, surroundings: &Surroundings) -> Result<Self, Error> {
        let mut warnings = Vec::new();
        let mut warn = |why| warnings.push(why);
        surroundings.check_ui(&profile.external_ui, &profile.external_ui_name)?;
        let outbounds = Outbounds::read(&profile, surroundings)?;
        drop((
            take(&mut profile.proxies),
            take(&mut profile.proxy_groups),
            take(&mut profile.proxy_providers),
        ));

        let listeners = listeners(&take(&mut profile.listeners))?;

        let geo = surroundings.geo.with_settings(geo::Settings {
            uses_lists: profile.geodata_mode,
            sites_url: take(&mut profile.geox_url.geosite),
            addresses_url: take(&mut profile.geox_url.geoip),
            countries_url: take(&mut profile.geox_url.mmdb),
            asn_url: take(&mut profile.geox_url.asn),
            user_agent: take(&mut profile.global_ua),
        });
        let mut rule_providers = BTreeMap::new();
        one_by_one(take(&mut profile.rule_providers), |name, map, _| {
            let provider = RuleProvider::read(name, map, (surroundings, &geo), &mut warn)?;
            rule_providers.insert(name.to_owned(), provider);
            Ok(())
        })?;
        let prepared = Prepared {
            geo: &geo,
            rule_providers: &rule_providers,
        };
        let sub_rules = sub_rules(take(&mut profile.sub_rules), &outbounds, &prepared)?;
        let is_list = |name: &str| sub_rules.contains_key(name);
        let lines = take(&mut profile.rules);
        let rules = rules(&lines, "rules", is_list, &outbounds, &prepared)?;
        drop(lines);
        let rules = RuleList::new(rules);
        let hosts = Hosts::read(&take(&mut profile.hosts), surroundings, &mut warn)?;

        let ipv6 = profile.ipv6 && surroundings.has_ipv6();
        if !ipv6 {
            profile.tun.inet6_address.clear();
        }
        let dns = Dns::read(&profile.dns, ipv6, &prepared)?;
        empty_dns(&mut profile.dns);
        let tun_address = dns
            .fake_ip_range
            .map_or(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)), |range| {
                range.address
            });
        for tunnel in &profile.tunnels {
            let proxy = &tunnel.0.proxy;
            if !proxy.is_empty() && !outbounds.by_name.contains_key(proxy) {
                return error(format!("tunnel proxy {proxy} not found"));
            }
        }
        let sniffer = Sniffer::read(&profile.sniffer, &prepared)?;
        empty_sniffer(&mut profile.sniffer);

        let rule_sets = (rule_providers.iter())
            .map(|(name, set)| (name.clone(), Arc::clone(&set.rules)))
            .collect();
        let users = (take(&mut profile.authentication).iter())
            .filter_map(|user| user.split_once(':'))
            .map(|(name, password)| (name.to_owned(), password.to_owned()))
            .collect();
        Ok(Self {
            profile,
            outbounds,
            rules,
            listeners,
            lists: Lists {
                sub_rules,
                rule_sets,
            },
            geo,
            rule_providers,
            hosts,
            dns,
            sniffer,
            users,
            tun_address: (tun_address, 30),
            warnings,
        })
    }
}

/// Makes something of each value of a map, and lets go of the value before the next one. Meanwhile all names stay.
fn one_by_one<T: Default>(
    mut all: Map<T>,
    mut make: impl FnMut(&str, &T, &Map<T>) -> Result<(), Error>,
) -> Result<Map<T>, Error> {
    let names: Vec<_> = all.iter().map(|(name, _)| name.to_owned()).collect();
    for name in names {
        if let Some(value) = all.get(&name) {
            make(&name, value, &all)?;
            all.insert(&name, T::default());
        }
    }
    Ok(all)
}

/// Empties the fields of `dns` that [`Dns`] has a form of.
fn empty_dns(dns: &mut raw::Dns) {
    let filter = &mut dns.fallback_filter;
    for list in [
        &mut dns.nameserver,
        &mut dns.fallback,
        &mut filter.ipcidr,
        &mut filter.domain,
        &mut filter.geosite,
        &mut dns.fake_ip_filter,
        &mut dns.default_nameserver,
        &mut dns.proxy_server_nameserver,
        &mut dns.direct_nameserver,
    ] {
        *list = Vec::new();
    }
    for text in [
        &mut filter.geoip_code,
        &mut dns.fake_ip_range,
        &mut dns.fake_ip_range6,
    ] {
        *text = String::new();
    }
    dns.nameserver_policy = raw::Ordered::default();
    dns.proxy_server_nameserver_policy = raw::Ordered::default();
}

/// Empties the fields of `sniffer` that [`Sniffer`] has a form of.
fn empty_sniffer(sniffer: &mut raw::Sniffer) {
    for list in [
        &mut sniffer.sniffing,
        &mut sniffer.force_domain,
        &mut sniffer.skip_src_address,
        &mut sniffer.skip_dst_address,
        &mut sniffer.skip_domain,
        &mut sniffer.port_whitelist,
    ] {
        *list = Vec::new();
    }
    sniffer.sniff = Map::default();
}

fn listeners(all: &[Map<Value>]) -> Result<Vec<Listener>, Error> {
    let mut names = HashSet::new();
    let mut read = Vec::with_capacity(all.len());
    for (at, fields) in all.iter().enumerate() {
        let listener =
            Listener::read(fields).map_err(|why| Error(format!("listener {at}: {}", why.0)))?;
        let name = listener.name();
        if !names.insert(name.to_owned()) {
            return error(format!("listener {name} is the duplicate name"));
        }
        read.push(listener);
    }
    Ok(read)
}

fn rules(
    lines: &[String],
    place: &str,
    is_list: impl Fn(&str) -> bool,
    outbounds: &Outbounds,
    prepared: &Prepared<'_>,
) -> Result<Vec<Rule>, Error> {
    let read = |(at, line): (usize, &String)| {
        let wrong = |why: &str| Error(format!("{place}[{at}] [{line}] error: {why}"));
        let fields = Fields::split(line, true);
        let target = fields.target;
        if target.is_empty() {
            return Err(wrong("format invalid"));
        }
        if !outbounds.by_name.contains_key(target) {
            if fields.kind != "SUB-RULE" {
                return Err(wrong(&format!("proxy [{target}] not found")));
            }
            if !is_list(target) {
                return Err(wrong(&format!("sub-rule [{target}] not found")));
            }
        }
        let rule = fields.rule(prepared.geo).map_err(|why| wrong(&why.0))?;
        let is_known = |name: &str| prepared.rule_providers.contains_key(name);
        match rule.unknown_rule_set(is_known) {
            Some(name) => Err(wrong(&format!("rule set [{name}] not found"))),
            None => Ok(rule),
        }
    };
    lines.iter().enumerate().map(read).collect()
}

fn sub_rules(
    all: Map<Vec<String>>,
    outbounds: &Outbounds,
    prepared: &Prepared<'_>,
) -> Result<HashMap<String, RuleList>, Error> {
    let mut lists = HashMap::with_capacity(all.len());
    let names = one_by_one(all, |name, lines, all| {
        if name.is_empty() {
            return error("sub-rule name is empty");
        }
        let place = format!("sub-rules[{name}]");
        let is_list = |name: &str| all.get(name).is_some();
        let rules = rules(lines, &place, is_list, outbounds, prepared)?;
        lists.insert(name.to_owned(), RuleList::new(rules));
        Ok(())
    })?;
    refuse_circles(&names, &lists)?;
    Ok(lists)
}

/// Follows every `SUB-RULE` from each list on, and refuses one that leads back to where it came from.
fn refuse_circles(all: &Map<Vec<String>>, lists: &HashMap<String, RuleList>) -> Result<(), Error> {
    // The lists that were looked at, and whether they are on the way right now.
    let mut seen: HashMap<&str, bool> = HashMap::with_capacity(lists.len());
    for (start, _) in all.iter() {
        if seen.contains_key(start) {
            continue;
        }
        seen.insert(start, true);
        let mut way = vec![(start, 0)];
        while let Some((name, from)) = way.last_mut() {
            let rules = lists.get(*name).map_or(&[][..], RuleList::rules);
            let is_next = |rule: &Rule| rule.kind() == RuleType::SubRules;
            let Some(at) = rules[*from..].iter().position(is_next) else {
                seen.insert(name, false);
                way.pop();
                continue;
            };
            let at = *from + at;
            let next = rules[at].target();
            if !lists.contains_key(next) {
                return error(format!("sub-rule[{at}:{name}] error: [{next}] not found"));
            }
            *from = at + 1;
            match seen.get(next) {
                None => {
                    seen.insert(next, true);
                    way.push((next, 0));
                }
                Some(false) => {}
                Some(true) => {
                    let way: Vec<_> = way.iter().map(|(name, _)| *name).chain([next]).collect();
                    let way = way.join("->");
                    return error(format!("sub-rule error: circular references [{way}]"));
                }
            }
        }
    }
    Ok(())
}
