//! `dns`: which servers are asked for which names.

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use super::filters::{self, AddressFilter, NameFilter};
use super::raw::{self, DnsMode, FilterMode};
use super::{Map, Prepared, Value};
use crate::Error;
use crate::addresses::AddressSet;
use crate::domains::{self, Builder};
use crate::error::error;
use crate::net;
use crate::rules::{Behavior, Connection, Fields, Lists, Looked, RuleList, RuleType, text};
use crate::url::Url;

names! {
    /// How a server is asked.
    #[allow(missing_docs, reason = "the names say it")]
    Transport {
        Udp = "",
        Tcp = "tcp",
        Tls = "tls",
        Https = "https",
        Quic = "quic",
        /// By the servers of the system.
        System = "system",
        /// By those that a network hands out.
        Dhcp = "dhcp",
        /// By no server: every name gets the same error.
        Rcode = "rcode",
        Tailscale = "tailscale",
        EasyTier = "easytier",
    }
}

/// One DNS server.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NameServer {
    /// How it is asked.
    pub transport: Transport,
    /// Its address with the port, its URL, or the name that the transport goes by.
    pub address: String,
    /// The proxy or group it is asked through. `RULES` if the rules decide, and empty for none.
    pub proxy: String,
    /// What is written behind `#`.
    pub params: BTreeMap<String, String>,
    /// Whether HTTP/3 is tried first.
    pub prefer_h3: bool,
}

impl NameServer {
    /// Those of the system.
    pub(crate) fn system() -> Self {
        Self {
            transport: Transport::System,
            address: String::new(),
            proxy: String::new(),
            params: BTreeMap::new(),
            prefer_h3: false,
        }
    }
}

/// Stands for the way that the rules give.
const BY_RULES: &str = "RULES";

/// Reads a list of servers. One that is there already is left out.
fn servers(
    list: &[String],
    respect_rules: bool,
    prefer_h3: bool,
) -> Result<Vec<NameServer>, Error> {
    let (mut all, mut seen) = (Vec::new(), HashSet::new());
    for (at, server) in list.iter().enumerate() {
        let mut server = name_server(server, prefer_h3).map_err(|why| match why {
            Wrong::Scheme(scheme) => {
                Error(format!("DNS NameServer[{at}] unsupport scheme: {scheme}"))
            }
            Wrong::Format(why) => Error(format!("DNS NameServer[{at}] format error: {why}")),
        })?;
        if respect_rules && server.proxy.is_empty() {
            BY_RULES.clone_into(&mut server.proxy);
        }
        if seen.insert(server.clone()) {
            all.push(server);
        }
    }
    Ok(all)
}

enum Wrong {
    Scheme(String),
    Format(String),
}

fn name_server(server: &str, prefer_h3: bool) -> Result<NameServer, Wrong> {
    let server = match net::address(server) {
        _ if server == "system" => "system://".to_owned(),
        Ok(address) if address.ip.is_ipv4() => format!("udp://{server}"),
        Ok(_) => format!("udp://[{server}]"),
        Err(_) if server.contains("://") => server.to_owned(),
        Err(_) => format!("udp://{server}"),
    };
    let url = Url::parse(&server).map_err(Wrong::Format)?;
    let (mut proxy, mut params) = (String::new(), BTreeMap::new());
    for item in url.fragment.split('&') {
        match item.split_once('=') {
            Some((key, value)) => drop(params.insert(key.to_owned(), value.to_owned())),
            None => item.clone_into(&mut proxy),
        }
    }
    let with_port = |port| with_port(&url.host, port).map_err(Wrong::Format);
    let or_missing = |what: &str| match url.host.as_str() {
        "" => Err(Wrong::Format(format!("missing {what} proxy name"))),
        host => Ok(host.to_owned()),
    };
    let (transport, address) = match url.scheme.as_str() {
        "udp" => (Transport::Udp, with_port("53")?),
        "tcp" => (Transport::Tcp, with_port("53")?),
        "tls" => (Transport::Tls, with_port("853")?),
        "http" | "https" => {
            let host = with_port(if url.scheme == "http" { "80" } else { "443" })?;
            let url = url.with_host_alone(host);
            (Transport::Https, url.to_string())
        }
        "quic" => (Transport::Quic, with_port("853")?),
        "system" => (Transport::System, String::new()),
        "ts" | "tailscale" => (Transport::Tailscale, or_missing("Tailscale")?),
        "et" | "easytier" => (Transport::EasyTier, or_missing("EasyTier")?),
        // Not every name of a network can stand in a URL.
        "dhcp" => match &String::from_utf8_lossy(&server.as_bytes()["dhcp://".len()..]) {
            name if name == "system" => (Transport::System, String::new()),
            name => (Transport::Dhcp, name.to_string()),
        },
        "rcode" => match url.host.as_str() {
            "success" | "format_error" | "server_failure" | "name_error" | "not_implemented"
            | "refused" => (Transport::Rcode, url.host.clone()),
            other => return Err(Wrong::Format(format!("unsupported RCode type: {other}"))),
        },
        other => return Err(Wrong::Scheme(other.to_owned())),
    };
    Ok(NameServer {
        transport,
        address,
        proxy,
        params,
        prefer_h3,
    })
}

fn with_port(host: &str, port: &str) -> Result<String, String> {
    let with_port;
    let (host, port) = match net::split_host_port(host) {
        Err(why) if why.contains("missing port in address") => {
            with_port = format!("{host}:{port}");
            net::split_host_port(&with_port)?
        }
        read => read?,
    };
    Ok(if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    })
}

/// The names that a line of a policy is about.
#[derive(Debug)]
pub enum PolicyNames {
    /// A pattern. Of all that match a name, the one that says the most of it counts.
    Pattern(String),
    /// A list. The first that has a name counts.
    List(Arc<NameFilter>),
}

/// One line of `nameserver-policy`: the servers for some names.
#[derive(Debug)]
pub struct Policy {
    /// The names.
    pub names: PolicyNames,
    /// The servers.
    pub servers: Arc<[NameServer]>,
}

fn policy(
    lines: &Map<Value>,
    place: &str,
    respect_rules: bool,
    prefer_h3: bool,
    prepared: &Prepared<'_>,
) -> Result<Vec<Policy>, Error> {
    let mut all: Vec<(String, Arc<[NameServer]>)> = Vec::new();
    for (key, value) in lines.iter() {
        let texts = value.texts().map_err(Error)?;
        let servers: Arc<[_]> = servers(&texts, respect_rules, prefer_h3)?.into();
        let mut add = |names| all.push((names, Arc::clone(&servers)));
        let mut is_list = false;
        for prefix in ["geosite:", "rule-set:"] {
            if !key.contains(',') {
                if text::lower(key).starts_with(prefix) {
                    is_list = true;
                    let list = key.get(prefix.len()..).unwrap_or_default();
                    add(format!("{prefix}{list}"));
                }
            } else if let Some(lists) = filters::listed(key, prefix) {
                is_list = true;
                lists.for_each(|list| add(format!("{prefix}{list}")));
            }
        }
        if !is_list {
            key.split(',').for_each(|pattern| add(pattern.to_owned()));
        }
    }
    let read = |(at, (names, servers)): (usize, (String, _))| {
        let names = if let Some(name) = names.strip_prefix("rule-set:") {
            PolicyNames::List(filters::names_of_rule_set(name, prepared.rule_providers)?.into())
        } else if let Some(name) = names.strip_prefix("geosite:") {
            PolicyNames::List(filters::site(name, prepared.geo)?.into())
        } else {
            domains::split(&names).map_err(|why| Error(format!("{place}[{at}]: {why}")))?;
            PolicyNames::Pattern(names)
        };
        Ok(Policy { names, servers })
    };
    all.into_iter().enumerate().map(read).collect()
}

/// The made-up addresses of `fake-ip` mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FakeIpRange {
    /// Any address of the network, which the tunnel gets.
    pub address: IpAddr,
    /// How many bits the network has.
    pub bits: u8,
}

/// Reads a network of made-up addresses.
fn fake_ip_range(text: &str, v4: bool) -> Result<Option<FakeIpRange>, Error> {
    if text.is_empty() {
        return Ok(None);
    }
    let (address, bits) = net::prefix(text).map_err(Error)?;
    if address.is_ipv4() != v4 {
        return error(if v4 {
            "dns.fake-ip-range must be a IPv4 prefix"
        } else {
            "dns.fake-ip-range6 must be a IPv6 prefix"
        });
    }
    Ok(Some(FakeIpRange { address, bits }))
}

impl FakeIpRange {
    /// Checks that something is left behind the first three addresses, which are not handed out.
    fn check(self) -> Result<(), Error> {
        let width = if self.address.is_ipv4() { 32 } else { 128 };
        // The fifth address has to be there.
        if width - self.bits < 3 {
            return error("ipnet don't have valid ip");
        }
        Ok(())
    }
}

/// Which names get their real address in `fake-ip` mode.
#[derive(Debug)]
pub enum RealIp {
    /// These.
    For(Vec<NameFilter>),
    /// All but these.
    ForAllBut(Vec<NameFilter>),
    /// Those that a rule sends to `real-ip`.
    ByRules(RuleList),
}

impl Default for RealIp {
    fn default() -> Self {
        Self::For(Vec::new())
    }
}

impl RealIp {
    /// Whether a name gets its real address.
    #[must_use]
    pub fn has(&self, name: &str, lists: &Lists) -> bool {
        let any = |all: &[NameFilter]| all.iter().any(|names| names.has(name, lists));
        match self {
            Self::For(names) => any(names),
            Self::ForAllBut(names) => !any(names),
            Self::ByRules(rules) => {
                let connection = Connection {
                    host: name.to_owned(),
                    ..Connection::default()
                };
                let looked = Looked {
                    address: true,
                    process: true,
                };
                matches!(
                    rules.find(0, &connection, looked, lists),
                    Ok(Some((_, REAL_IP)))
                )
            }
        }
    }
}

const REAL_IP: &str = "real-ip";

fn real_ip_rules(lines: &[String], prepared: &Prepared<'_>) -> Result<RealIp, Error> {
    let read = |(at, line): (usize, &String)| {
        let wrong = |why: &str| Error(format!("dns.fake-ip-filter[{at}] [{line}] error: {why}"));
        let mut fields = Fields::split(line, true);
        let action = text::lower(fields.target);
        if action != "fake-ip" && action != REAL_IP {
            return Err(wrong(&format!(
                "invalid action '{action}', must be 'fake-ip' or 'real-ip'"
            )));
        }
        fields.target = &action;
        let (kind, payload) = (fields.kind.clone(), fields.payload.clone());
        if kind == "RULE-SET" {
            match prepared.rule_providers.get(&payload) {
                None => return Err(wrong(&format!("rule-set '{payload}' not found"))),
                Some(set) if set.behavior == Behavior::IpCidr => {
                    let why = "rule-set behavior is IPCIDR, must be domain or classical";
                    return Err(wrong(why));
                }
                Some(_) => {}
            }
        }
        let rule = fields.rule(prepared.geo).map_err(|why| wrong(&why.0))?;
        use RuleType as T;
        match rule.kind() {
            T::Domain | T::DomainSuffix | T::DomainKeyword | T::DomainRegex => Ok(rule),
            T::DomainWildcard | T::GeoSite | T::RuleSet | T::Match => Ok(rule),
            _ => Err(wrong(&format!(
                "rule type '{kind}' not supported, only domain-based rules allowed"
            ))),
        }
    };
    let rules: Result<_, _> = lines.iter().enumerate().map(read).collect();
    Ok(RealIp::ByRules(RuleList::new(rules?)))
}

/// What the core answers DNS queries with.
#[derive(Debug, Default)]
pub struct Dns {
    /// The servers for names that nothing else is said of.
    pub nameservers: Vec<NameServer>,
    /// Those that are asked too, and whose answers count where the filters below say so.
    pub fallback: Vec<NameServer>,
    /// The names whose answers come from `fallback`.
    pub fallback_names: Vec<NameFilter>,
    /// The addresses that make an answer count for nothing.
    pub fallback_addresses: Vec<AddressFilter>,
    /// The servers that find the addresses of the others.
    pub default_nameservers: Vec<NameServer>,
    /// The servers for some names.
    pub policy: Vec<Policy>,
    /// The servers for the names of proxies.
    pub proxy_nameservers: Vec<NameServer>,
    /// Those for some of them.
    pub proxy_policy: Vec<Policy>,
    /// The servers for what goes out directly.
    pub direct_nameservers: Vec<NameServer>,
    /// The made-up addresses. In another mode than `fake-ip` only the tunnel uses the network.
    pub fake_ip_range: Option<FakeIpRange>,
    /// The same for IPv6.
    pub fake_ip_range6: Option<FakeIpRange>,
    /// Which names get none of them.
    pub real_ip: RealIp,
}

impl Dns {
    pub(super) fn read(dns: &raw::Dns, ipv6: bool, prepared: &Prepared<'_>) -> Result<Self, Error> {
        if dns.enable && dns.nameserver.is_empty() {
            return error("if DNS configuration is turned on, NameServer cannot be empty");
        }
        if dns.respect_rules && dns.proxy_server_nameserver.is_empty() {
            return error(
                "if “respect-rules” is turned on, “proxy-server-nameserver” cannot be empty",
            );
        }
        let (by_rules, h3) = (dns.respect_rules, dns.prefer_h3);
        let mut read = Self {
            nameservers: servers(&dns.nameserver, by_rules, h3)?,
            fallback: servers(&dns.fallback, by_rules, h3)?,
            policy: policy(
                &dns.nameserver_policy.0,
                "dns.nameserver-policy",
                by_rules,
                h3,
                prepared,
            )?,
            proxy_nameservers: servers(&dns.proxy_server_nameserver, false, h3)?,
            proxy_policy: policy(
                &dns.proxy_server_nameserver_policy.0,
                "dns.proxy-server-nameserver-policy",
                false,
                h3,
                prepared,
            )?,
            ..Self::default()
        };
        if !read.proxy_policy.is_empty() && read.proxy_nameservers.is_empty() {
            return error(
                "disallow empty `proxy-server-nameserver` when `proxy-server-nameserver-policy` is set",
            );
        }
        read.direct_nameservers = servers(&dns.direct_nameserver, false, h3)?;
        if dns.default_nameserver.is_empty() {
            return error("default nameserver should have at least one nameserver");
        }
        read.default_nameservers = servers(&dns.default_nameserver, false, h3)?;
        if !read.default_nameservers.iter().all(needs_no_dns) {
            return error("default nameserver should be pure IP");
        }

        read.fake_ip_range = fake_ip_range(&dns.fake_ip_range, true)?;
        let range6 = if ipv6 { &dns.fake_ip_range6 } else { "" };
        read.fake_ip_range6 = fake_ip_range(range6, false)?;
        if dns.enhanced_mode == DnsMode::FakeIp {
            read.real_ip = read.real_ip(dns, prepared)?;
            let ranges = [read.fake_ip_range, read.fake_ip_range6];
            ranges
                .iter()
                .flatten()
                .try_for_each(|range| range.check())?;
            if ranges == [None, None] {
                return error(
                    "disallow `fake-ip-range` and `fake-ip-range6` both empty with fake-ip mode",
                );
            }
        }
        if !dns.fallback.is_empty() {
            read.read_fallback_filter(&dns.fallback_filter, prepared)?;
        }
        Ok(read)
    }

    fn real_ip(&self, dns: &raw::Dns, prepared: &Prepared<'_>) -> Result<RealIp, Error> {
        if dns.fake_ip_filter_mode == FilterMode::Rule {
            return real_ip_rules(&dns.fake_ip_filter, prepared);
        }
        let mut set = Builder::default();
        for server in &self.fallback {
            // One that is no name has none to look up either.
            let _ = set.insert(&server.address);
        }
        let place = "dns.fake-ip-filter";
        let names = filters::names(&dns.fake_ip_filter, set, place, prepared)?;
        Ok(if dns.fake_ip_filter_mode == FilterMode::WhiteList {
            RealIp::ForAllBut(names)
        } else {
            RealIp::For(names)
        })
    }

    fn read_fallback_filter(
        &mut self,
        filter: &raw::FallbackFilter,
        prepared: &Prepared<'_>,
    ) -> Result<(), Error> {
        if filter.geoip {
            let abroad = filters::abroad(&filter.geoip_code, prepared.geo)
                .map_err(|why| Error(format!("load GeoIP dns fallback filter error, {}", why.0)))?;
            self.fallback_addresses.push(abroad);
        }
        if !filter.ipcidr.is_empty() {
            let mut set = AddressSet::default();
            for (at, network) in filter.ipcidr.iter().enumerate() {
                let (ip, bits) = net::prefix(network)
                    .map_err(|why| Error(format!("DNS FallbackIP[{at}] format error: {why}")))?;
                set.insert(ip, bits);
            }
            self.fallback_addresses.push(filters::networks(set));
        }
        if !filter.domain.is_empty() {
            let mut set = Builder::default();
            for (at, domain) in filter.domain.iter().enumerate() {
                set.insert(domain).map_err(|why| {
                    Error(format!("DNS FallbackDomain[{at}] format error: {why}"))
                })?;
            }
            self.fallback_names.push(filters::patterns(set));
        }
        for (at, name) in filter.geosite.iter().enumerate() {
            let names = filters::site(name, prepared.geo).map_err(|why| {
                Error(format!("DNS FallbackGeosite[{at}] format error: {}", why.0))
            })?;
            self.fallback_names.push(names);
        }
        Ok(())
    }
}

/// Whether a server can be asked before any name is known. Some that cannot are let through, as in the reference.
fn needs_no_dns(server: &NameServer) -> bool {
    let is_address = |text: &str| {
        let is_plain = |address: net::Address| address.zone.is_none();
        net::address(text).is_ok_and(is_plain)
    };
    let has_address =
        |text: &str| net::split_host_port(text).is_ok_and(|(host, _)| is_address(host));
    server.transport == Transport::System
        || has_address(&server.address)
        || match Url::parse(&server.address) {
            Ok(url) => is_address(&url.host) || has_address(&url.host),
            Err(_) => true,
        }
}
