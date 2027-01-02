//! Holds what is made of a profile to the answers of the reference core in `parity/configs`.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::Path;

use clash_core::config::raw::Profile;
use clash_core::config::{
    AddressFilter, Config, Group, GroupKind, HostValue, Listener, NameFilter, NameServer, Outbound,
    Outbounds, Policy, PolicyNames, Surroundings,
};
use clash_core::rules::{Lists, RuleList};
use common::{geo, read, said};
use serde::Deserialize;
use serde_json::{Map, Value, json};

const HOME: &str = "/tmp/core";

/// Profiles this core is known to read differently, and why that is accepted.
const DIFFERENT: &[(&str, &str)] = &[
    (
        "proxies/global",
        "a proxy of that name gives way to the group of all proxies",
    ),
    (
        "hosts/zone",
        "a DNS answer has no room for the zone of an address",
    ),
    (
        "providers/payload-bool-key",
        "the reference garbles its own message",
    ),
];

#[derive(Deserialize)]
struct Cases {
    names: Vec<String>,
    addresses: Vec<IpAddr>,
    profiles: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct Answers {
    #[serde(default)]
    files: BTreeMap<String, String>,
    usual: Map<String, Value>,
    profiles: BTreeMap<String, Answer>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields, default)]
struct Answer {
    error: String,
    one_of_errors: Vec<String>,
    parts: Map<String, Value>,
}

/// Leaves out what is empty, as the reference does.
fn clean(value: Value) -> Value {
    let is_empty = |value: &Value| match value {
        Value::Null => true,
        Value::Array(items) => items.is_empty(),
        Value::Object(fields) => fields.is_empty(),
        _ => false,
    };
    match value {
        Value::Object(fields) => (fields.into_iter())
            .map(|(name, value)| (name, clean(value)))
            .filter(|(_, value)| !is_empty(value))
            .collect(),
        other => other,
    }
}

fn group(group: &Group, outbounds: &Outbounds) -> Value {
    let members = outbounds.members(group);
    let all: Vec<_> = members.iter().map(|one| one.name()).collect();
    let mut fields = json!({
        "type": group.kind.name(),
        "all": all,
        "testUrl": group.url,
        "hidden": group.hidden,
        "icon": group.icon,
        "emptyFallback": group.empty_fallback,
    });
    if group.kind == GroupKind::Select {
        // Apps test with a page of their own if the profile names none.
        if group.url == "https://www.gstatic.com/generate_204" {
            fields["testUrl"] = "".into();
        }
    } else {
        fields["expectedStatus"] = group.expected_status_text.as_str().into();
    }
    if matches!(group.kind, GroupKind::UrlTest | GroupKind::Fallback) {
        fields["fixed"] = "".into();
    }
    fields
}

/// The name, and every address the listener will take.
fn listener(listener: &Listener) -> (&str, String) {
    let mut host = listener.address.ip.to_string();
    if let Some(zone) = &listener.address.zone {
        host = format!("{host}%{zone}");
    }
    if listener.address.ip.is_ipv6() {
        host = format!("[{host}]");
    }
    let ports = listener.ports.0.iter().cloned().flatten();
    let mut all: Vec<_> = ports.map(|port| format!("{host}:{port}")).collect();
    if all.is_empty() {
        all.push(format!("{host}:0"));
    }
    (listener.name(), all.join(","))
}

fn rules(list: &RuleList) -> Vec<String> {
    let line = |rule: &clash_core::rules::Rule| {
        format!("{},{},{}", rule.kind(), rule.payload(), rule.target())
    };
    list.rules().iter().map(line).collect()
}

fn servers(servers: &[NameServer]) -> Vec<String> {
    let line = |server: &NameServer| {
        let transport = server.transport.name();
        let mut line = format!("{transport} {} via {}", server.address, server.proxy);
        for (key, value) in &server.params {
            line += &format!(" {key}={value}");
        }
        if server.prefer_h3 {
            line += " h3";
        }
        line
    };
    servers.iter().map(line).collect()
}

struct Tried<'a> {
    cases: &'a Cases,
    lists: &'a Lists,
}

impl Tried<'_> {
    fn names(&self, filter: &NameFilter) -> Vec<&str> {
        let names = self.cases.names.iter().map(String::as_str);
        names.filter(|name| filter.has(name, self.lists)).collect()
    }

    fn all_names(&self, filters: &[NameFilter]) -> Vec<Vec<&str>> {
        filters.iter().map(|filter| self.names(filter)).collect()
    }

    fn all_addresses(&self, filters: &[AddressFilter]) -> Vec<Vec<IpAddr>> {
        let matched = |filter: &AddressFilter| {
            let all = self.cases.addresses.iter().copied();
            all.filter(|ip| filter.has(*ip, self.lists)).collect()
        };
        filters.iter().map(matched).collect()
    }

    fn policy(&self, policy: &[Policy]) -> Vec<Value> {
        let line = |line: &Policy| {
            let servers = servers(&line.servers);
            let mut fields = json!({ "servers": servers });
            if servers.is_empty() {
                fields["servers"] = Value::Null;
            }
            match &line.names {
                PolicyNames::Pattern(pattern) if pattern.is_empty() => {}
                PolicyNames::Pattern(pattern) => fields["pattern"] = pattern.as_str().into(),
                PolicyNames::List(filter) => {
                    let names = self.names(filter);
                    if !names.is_empty() {
                        fields["names"] = names.into();
                    }
                }
            }
            fields
        };
        policy.iter().map(line).collect()
    }
}

/// Tells what was made of a profile in the way the oracle does.
fn parts(config: &Config, cases: &Cases) -> Value {
    let tried = Tried {
        cases,
        lists: &config.lists,
    };
    let (mut proxies, mut groups) = (Map::new(), Map::new());
    for (name, outbound) in &config.outbounds.by_name {
        match &**outbound {
            Outbound::Proxy(_) => {
                proxies.insert(name.clone(), outbound.type_name().into());
            }
            Outbound::Group(one) => {
                groups.insert(name.clone(), group(one, &config.outbounds));
            }
        }
    }
    let providers: Map<_, _> = (config.outbounds.providers.iter())
        .map(|(name, provider)| {
            let fields = json!({
                "from": provider.source.name(),
                "test-url": provider.health_check.url,
                "proxies": provider.proxies.len(),
            });
            (name.clone(), fields)
        })
        .collect();
    let rule_providers: BTreeMap<_, _> = (config.rule_providers.iter())
        .map(|(name, set)| {
            let text = format!("{},{}", set.source.name(), set.behavior.name());
            (name, text)
        })
        .collect();
    let listeners: BTreeMap<_, _> = config.listeners.iter().map(listener).collect();
    let sub_rules: BTreeMap<_, _> = (config.lists.sub_rules.iter())
        .map(|(name, list)| (name, rules(list)))
        .collect();
    let host = |name: &String| {
        let value = match config.hosts.find(name)? {
            HostValue::Addresses(all) => json!(all),
            HostValue::Name(name) => json!(name),
        };
        Some((name.clone(), value))
    };
    let hosts: Map<_, _> = cases.names.iter().filter_map(host).collect();
    let (ip, bits) = config.tun_address;
    let mut tun = vec![format!("{ip}/{bits}")];
    let inet6 = config.profile.tun.inet6_address.iter();
    tun.extend(inet6.map(|prefix| {
        prefix
            .0
            .map_or(String::new(), |(ip, bits)| format!("{ip}/{bits}"))
    }));
    let users: Vec<_> = (config.users.iter())
        .map(|(name, password)| format!("{name} {password}"))
        .collect();

    let dns = &config.dns;
    let ranges: Vec<_> = [dns.fake_ip_range, dns.fake_ip_range6]
        .iter()
        .flatten()
        .map(|range| format!("{}/{}", range.address, range.bits))
        .collect();
    let real_ip: Vec<_> = (cases.names.iter())
        .filter(|name| dns.real_ip.has(name, &config.lists))
        .collect();
    let sniffer = &config.sniffer;
    let sniffers: Map<_, _> = (sniffer.protocols.iter())
        .map(|sniff| {
            let range = |range: &std::ops::RangeInclusive<u16>| match (range.start(), range.end()) {
                (first, last) if first == last => first.to_string(),
                (first, last) => format!("{first}-{last}"),
            };
            let ports: Vec<_> = sniff.ports.0.iter().map(range).collect();
            let ports = match ports.join("/") {
                all if all.is_empty() => "*".to_owned(),
                ports => ports,
            };
            let text = format!("{ports} override {}", sniff.override_destination);
            (sniff.protocol.name().to_owned(), text.into())
        })
        .collect();
    clean(json!({
        "proxies": proxies,
        "groups": groups,
        "providers": providers,
        "listeners": listeners,
        "rule-providers": rule_providers,
        "rules": rules(&config.rules),
        "sub-rules": sub_rules,
        "hosts": hosts,
        "users": users,
        "tun-addresses": tun,
        "dns": {
            "nameserver": servers(&dns.nameservers),
            "fallback": servers(&dns.fallback),
            "default-nameserver": servers(&dns.default_nameservers),
            "proxy-server-nameserver": servers(&dns.proxy_nameservers),
            "direct-nameserver": servers(&dns.direct_nameservers),
            "nameserver-policy": tried.policy(&dns.policy),
            "proxy-server-nameserver-policy": tried.policy(&dns.proxy_policy),
            "fake-ip-ranges": ranges,
            "real-ip": real_ip,
            "fallback-names": tried.all_names(&dns.fallback_names),
            "fallback-addresses": tried.all_addresses(&dns.fallback_addresses),
        },
        "sniffer": {
            "sniffers": sniffers,
            "force-domain": tried.all_names(&sniffer.force_names),
            "skip-domain": tried.all_names(&sniffer.skip_names),
            "skip-src-address": tried.all_addresses(&sniffer.skip_sources),
            "skip-dst-address": tried.all_addresses(&sniffer.skip_destinations),
        },
    }))
}

/// Reads a profile. Gives what came out, or the error, in which the home folder is `$HOME`.
fn answer(text: &str, cases: &Cases, surroundings: &Surroundings) -> Result<Value, String> {
    let config = Profile::read(text.as_bytes())
        .and_then(|profile| Config::new(profile, surroundings))
        .map_err(|why| said(&why).replace(HOME, "$HOME"))?;
    Ok(parts(&config, cases))
}

#[test]
fn profiles_become_what_the_reference_makes_of_them() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../parity/configs");
    let (mut count, mut wrong, mut different) = (0, Vec::new(), Vec::new());
    for entry in fs::read_dir(root.join("cases")).expect("cases") {
        let file = entry.expect("an entry").file_name();
        let cases: Cases = read(&root.join("cases").join(&file));
        let answers: Answers = read(&root.join("answers").join(&file));
        let surroundings = Surroundings {
            home: HOME.into(),
            geo: geo(&answers.files),
            ..Surroundings::default()
        };
        assert!(cases.profiles.keys().eq(answers.profiles.keys()));
        for ((name, text), want) in cases.profiles.iter().zip(answers.profiles.values()) {
            count += 1;
            let got = answer(text, &cases, &surroundings);
            let mut all = answers.usual.clone();
            for (part, value) in &want.parts {
                all.insert(part.clone(), value.clone());
            }
            let right = match &got {
                Ok(got) => {
                    want.error.is_empty()
                        && want.one_of_errors.is_empty()
                        && *got == clean(all.clone().into())
                }
                // Where the reference crashes, this core has to refuse the profile, in words of its own.
                Err(why) => {
                    *why == want.error
                        || want.one_of_errors.contains(why)
                        || want.error.starts_with("the reference crashes: ")
                }
            };
            if DIFFERENT.iter().any(|(known, _)| known == name) {
                different.push(name.clone());
                assert!(!right, "{name} does not differ any more");
            } else if !right {
                let want = match (want.error.as_str(), &want.one_of_errors[..]) {
                    ("", []) => clean(all.into()).to_string(),
                    (why, all) => format!("{why}{}", all.join(" or ")),
                };
                let got = got.map_or_else(|why| why, |parts| parts.to_string());
                wrong.push(format!("{name}\n  got  {got}\n  want {want}"));
            }
        }
    }
    assert!(count > 900, "only {count} profiles");
    assert_eq!(different.len(), DIFFERENT.len());
    let limit = std::env::var("SHOW").map_or(20, |n| n.parse().unwrap());
    let shown = wrong.iter().take(limit).cloned().collect::<Vec<_>>();
    assert!(
        wrong.is_empty(),
        "{} of {count}:\n{}",
        wrong.len(),
        shown.join("\n")
    );
}
