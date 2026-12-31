use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;

use fancy_regex::Regex;

use super::matcher::{Matcher, Port, Process, Ranges, Side};
use super::{Inbound, Network, Rule, RuleType, pattern, text};
use crate::geo::{Countries, Geo, GeoError};

/// Why a rule was refused, in mihomo's words, since apps show them as they are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleError(pub(super) String);

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RuleError {}

impl From<GeoError> for RuleError {
    fn from(why: GeoError) -> Self {
        Self(why.0)
    }
}

fn error<T>(message: impl Into<String>) -> Result<T, RuleError> {
    Err(RuleError(message.into()))
}

const PAYLOAD: &str = "payloadRule error";
const MAX_RANGES: usize = 28;

/// How deep `AND`, `OR` and `NOT` may nest. mihomo has no limit, and a stack that grows on demand.
const MAX_DEPTH: usize = 64;

impl Rule {
    /// Reads one line of `rules` or `sub-rules`. Whether the target exists is for the caller to check.
    ///
    /// # Errors
    /// Returns why mihomo refuses the line too, or that `geo` lacks the file it needs.
    pub fn parse(line: &str, geo: &Geo) -> Result<Self, RuleError> {
        let fields = Fields::split(line, true);
        if fields.target.is_empty() {
            return error("format invalid");
        }
        parse(fields, geo, 0)
    }
}

pub(super) struct Fields<'a> {
    pub(super) kind: String,
    payload: String,
    target: &'a str,
    params: Vec<&'a str>,
}

impl<'a> Fields<'a> {
    pub(super) fn split(line: &'a str, with_target: bool) -> Self {
        let mut items: Vec<_> = line.split(',').map(|item| item.trim_matches(' ')).collect();
        let kind = text::upper(items[0]);
        let (mut payload, mut target, mut params) = (String::new(), "", Vec::new());
        match (kind.as_str(), items.len()) {
            (_, 1) => {}
            ("MATCH", _) => target = items[1],
            // Their payload may hold commas, so the target is the last item and there are no parameters.
            (
                "NOT" | "OR" | "AND" | "SUB-RULE" | "DOMAIN-REGEX" | "PROCESS-NAME-REGEX"
                | "PROCESS-PATH-REGEX",
                _,
            ) => {
                if with_target {
                    target = items.pop().unwrap_or_default();
                }
                payload = items[1..].join(",");
            }
            _ => {
                payload = items[1].to_owned();
                let mut rest = items.into_iter().skip(2);
                if with_target {
                    target = rest.next().unwrap_or_default();
                }
                params = rest.collect();
            }
        }
        Self {
            kind,
            payload,
            target,
            params,
        }
    }
}

pub(super) fn parse(fields: Fields<'_>, geo: &Geo, depth: usize) -> Result<Rule, RuleError> {
    let Fields {
        kind,
        payload,
        target,
        params,
    } = fields;
    if kind != "MATCH" && payload.is_empty() {
        return error(format!("missing subsequent parameters: {kind}"));
    }
    let side = if params.contains(&"src") {
        Side::Source
    } else {
        Side::Destination {
            resolve: !params.contains(&"no-resolve"),
        }
    };
    let by_side = |side, destination, source| {
        if side == Side::Source {
            source
        } else {
            destination
        }
    };

    use {Matcher as M, RuleType as T};
    let mut shown = None;
    let (kind, matcher) = match kind.as_str() {
        "MATCH" => (T::Match, M::Everything),
        "DOMAIN" => {
            let domain = shown.insert(text::lower(&payload));
            (T::Domain, M::Domain(domain.clone()))
        }
        "DOMAIN-SUFFIX" => {
            let suffix = shown.insert(text::lower(&payload));
            (T::DomainSuffix, M::DomainSuffix(format!(".{suffix}")))
        }
        "DOMAIN-KEYWORD" => {
            let keyword = shown.insert(text::lower(&payload));
            (T::DomainKeyword, M::DomainKeyword(keyword.clone()))
        }
        "DOMAIN-WILDCARD" => {
            let pattern = shown.insert(text::lower(&payload));
            (T::DomainWildcard, M::DomainWildcard(pattern.clone()))
        }
        "DOMAIN-REGEX" => (T::DomainRegex, M::DomainRegex(regex(&payload)?)),
        "GEOIP" | "SRC-GEOIP" => {
            let side = if kind == "GEOIP" { side } else { Side::Source };
            let country = shown.insert(text::lower(&payload));
            let matcher = if country == "lan" {
                M::Lan(side)
            } else {
                match geo.countries(country)? {
                    (Countries::List(list), not) => M::CountryList(side, list, not),
                    (Countries::Database(all), _) => M::Country(side, all, country.clone()),
                }
            };
            (by_side(side, T::GeoIp, T::SrcGeoIp), matcher)
        }
        "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" => {
            let side = if kind == "SRC-IP-CIDR" {
                Side::Source
            } else {
                side
            };
            let (ip, bits) = prefix(&payload)?;
            shown = Some(format!("{ip}/{bits}"));
            (
                by_side(side, T::IpCidr, T::SrcIpCidr),
                M::Prefix(side, ip, bits),
            )
        }
        "IP-SUFFIX" | "SRC-IP-SUFFIX" => {
            let side = if kind == "SRC-IP-SUFFIX" {
                Side::Source
            } else {
                side
            };
            let (ip, bits) = prefix(&payload)?;
            (
                by_side(side, T::IpSuffix, T::SrcIpSuffix),
                M::Suffix(side, ip, bits),
            )
        }
        "SRC-PORT" => (T::SrcPort, M::Port(Port::Source, some_ranges(&payload)?)),
        "DST-PORT" => (
            T::DstPort,
            M::Port(Port::Destination, some_ranges(&payload)?),
        ),
        "IN-PORT" => (T::InPort, M::Port(Port::Inbound, some_ranges(&payload)?)),
        "DSCP" => {
            let ranges = ranges::<u8>(&payload)
                .map_err(|why| RuleError(format!("parse DSCP rule fail: {why}")))?;
            if ranges.0.iter().any(|range| *range.end() > 63) {
                return error("DSCP couldn't be negative or exceed 63");
            }
            (T::Dscp, M::Dscp(ranges))
        }
        "UID" if cfg!(any(target_os = "linux", target_os = "android")) => {
            (T::Uid, M::Uid(some_ranges(&payload)?))
        }
        "UID" => return error("uid rule not support this platform"),
        "NETWORK" => {
            let network = match text::upper(&payload).as_str() {
                "TCP" => Network::Tcp,
                "UDP" => Network::Udp,
                _ => return error("unsupported network type, only TCP/UDP"),
            };
            shown = Some(
                if network == Network::Tcp {
                    "tcp"
                } else {
                    "udp"
                }
                .to_owned(),
            );
            (T::Network, M::Network(network))
        }
        "IN-TYPE" => {
            let mut types = Vec::new();
            for name in list(&payload, "in type")? {
                match text::upper(&name).as_str() {
                    "SOCKS" => types.extend([Inbound::Socks4, Inbound::Socks5]),
                    name => match Inbound::from_name(name) {
                        Some(inbound) => types.push(inbound),
                        None => return error(format!("unknown type: {name}")),
                    },
                }
            }
            shown = Some(text::upper(&payload));
            (T::InType, M::InType(types))
        }
        "IN-NAME" => (T::InName, M::InName(list(&payload, "in name")?)),
        "IN-USER" => (T::InUser, M::InUser(list(&payload, "in user")?)),
        "REMATCH-NAME" => (
            T::RematchName,
            M::RematchName(list(&payload, "rematch name")?),
        ),
        "PROCESS-NAME" => (T::ProcessName, M::ProcessIs(Process::Name, payload.clone())),
        "PROCESS-PATH" => (T::ProcessPath, M::ProcessIs(Process::Path, payload.clone())),
        "PROCESS-NAME-REGEX" => (
            T::ProcessNameRegex,
            M::ProcessRegex(Process::Name, regex(&payload)?),
        ),
        "PROCESS-PATH-REGEX" => (
            T::ProcessPathRegex,
            M::ProcessRegex(Process::Path, regex(&payload)?),
        ),
        "PROCESS-NAME-WILDCARD" => (
            T::ProcessNameWildcard,
            M::ProcessWildcard(Process::Name, text::lower(&payload)),
        ),
        "PROCESS-PATH-WILDCARD" => (
            T::ProcessPathWildcard,
            M::ProcessWildcard(Process::Path, text::lower(&payload)),
        ),
        "AND" => {
            let rules = logic(&payload, geo, depth)?;
            shown = Some(format!("({})", joined(&rules, " && ")));
            (T::And, M::And(rules))
        }
        "OR" => {
            let rules = logic(&payload, geo, depth)?;
            shown = Some(format!("({})", joined(&rules, " || ")));
            (T::Or, M::Or(rules))
        }
        "NOT" => {
            let Some(rule) = only(logic(&payload, geo, depth)?) else {
                return error("not rule must contain one rule");
            };
            shown = Some(format!("(!({},{}))", rule.kind, rule.payload));
            (T::Not, M::Not(rule))
        }
        "SUB-RULE" => {
            let Some(rule) = only(logic(&format!("({payload})"), geo, depth)?) else {
                return error("Sub-Rule rule must contain one rule");
            };
            (T::SubRules, M::When(rule))
        }
        "GEOSITE" => {
            let (list, not) = geo.sites(&payload)?;
            (T::GeoSite, M::Site(list, not))
        }
        "IP-ASN" | "SRC-IP-ASN" => {
            let side = if kind == "IP-ASN" { side } else { Side::Source };
            (
                by_side(side, T::IpAsn, T::SrcIpAsn),
                M::Asn(side, geo.asn()?, payload.clone()),
            )
        }
        "RULE-SET" => (T::RuleSet, M::RuleSet(side, payload.clone())),
        _ => return error(format!("unsupported rule type: {kind}")),
    };
    Ok(Rule {
        kind,
        payload: shown.unwrap_or(payload),
        target: target.to_owned(),
        matcher,
    })
}

fn only(rules: Vec<Rule>) -> Option<Box<Rule>> {
    let [rule] = <[Rule; 1]>::try_from(rules).ok()?;
    Some(Box::new(rule))
}

fn joined(rules: &[Rule], by: &str) -> String {
    let rules: Vec<_> = rules
        .iter()
        .map(|rule| format!("({},{})", rule.kind, rule.payload))
        .collect();
    rules.join(by)
}

/// Reads the conditions of a logic rule: `((A),(B))`.
///
/// What stands outside the inner parentheses is not looked at, as in mihomo. So `(DOMAIN,example.com)`, one pair short,
/// is no condition at all, and an `AND` of it matches everything.
fn logic(payload: &str, geo: &Geo, depth: usize) -> Result<Vec<Rule>, RuleError> {
    if depth == MAX_DEPTH {
        return error("logic rules are nested too deep");
    }
    if !payload.starts_with('(') || !payload.ends_with(')') {
        return error("payload format error");
    }
    let mut open = Vec::new();
    let mut pairs = Vec::new();
    for (at, c) in payload.char_indices() {
        if c == '(' {
            open.push(at);
        } else if c == ')' {
            let Some(start) = open.pop() else {
                return error("missing '('");
            };
            pairs.push((start, at, open.len()));
        }
    }
    if !open.is_empty() {
        return error("format error is missing )");
    }
    let wrapped = pairs
        .last()
        .is_some_and(|&(start, end, _)| start == 0 && end == payload.len() - 1);
    pairs
        .into_iter()
        .filter(|&(_, _, level)| level == usize::from(wrapped))
        .map(|(start, end, _)| {
            let condition = &payload[start + 1..end];
            let fields = Fields::split(condition, false);
            match fields.kind.as_str() {
                "MATCH" | "SUB-RULE" => error(format!(
                    "unsupported rule type [{}] on logic rule",
                    fields.kind
                )),
                "" => error(format!("[{condition}] format is error")),
                _ => parse(fields, geo, depth + 1),
            }
        })
        .collect()
}

fn list(payload: &str, what: &str) -> Result<Vec<String>, RuleError> {
    payload
        .split('/')
        .map(|name| match name.trim() {
            "" => error(format!("{what} couldn't be empty")),
            name => Ok(name.to_owned()),
        })
        .collect()
}

pub(super) fn prefix(payload: &str) -> Result<(IpAddr, u8), RuleError> {
    let parse = || {
        let (ip, bits) = payload.rsplit_once('/')?;
        let (ip, width) = if ip.contains(':') {
            (IpAddr::V6(ip.parse::<Ipv6Addr>().ok()?), 128)
        } else {
            (IpAddr::V4(ip.parse::<Ipv4Addr>().ok()?), 32)
        };
        let plain =
            bits.bytes().all(|b| b.is_ascii_digit()) && (bits.len() == 1 || !bits.starts_with('0'));
        let bits = bits
            .parse::<u8>()
            .ok()
            .filter(|bits| plain && *bits <= width)?;
        Some((ip, bits))
    };
    parse().ok_or_else(|| RuleError(PAYLOAD.to_owned()))
}

fn some_ranges<T: TryFrom<u64> + PartialOrd + Copy + Default>(
    payload: &str,
) -> Result<Ranges<T>, RuleError> {
    match ranges(payload) {
        Ok(ranges) if ranges.0.is_empty() => error(PAYLOAD),
        Ok(ranges) => Ok(ranges),
        Err(why) => error(format!("{PAYLOAD}, {why}")),
    }
}

/// Reads `80/443/8000-9000`. Nothing and `*` give no ranges.
fn ranges<T: TryFrom<u64> + PartialOrd + Copy + Default>(
    payload: &str,
) -> Result<Ranges<T>, RuleError> {
    let payload = payload.trim();
    if payload.is_empty() || payload == "*" {
        return Ok(Ranges(Vec::new()));
    }
    if payload.split(['/', ',']).count() > MAX_RANGES {
        return error(format!(
            "intRanges error, too many ranges to use, maximum support {MAX_RANGES} ranges"
        ));
    }
    payload
        .split(['/', ','])
        .filter(|item| !item.is_empty())
        .map(range)
        .collect::<Result<_, _>>()
        .map(Ranges)
}

fn range<T: TryFrom<u64> + PartialOrd + Copy + Default>(
    item: &str,
) -> Result<RangeInclusive<T>, RuleError> {
    let item = item.trim();
    if item.is_empty() {
        return Ok(T::default()..=T::default());
    }
    let number = |text: &str| {
        let text = text.trim_matches(['[', ' ', ']']);
        let plain = text.bytes().all(|b| b.is_ascii_digit());
        text.parse::<u64>()
            .ok()
            .filter(|_| plain)
            .and_then(|number| T::try_from(number).ok())
    };
    let ends: Option<Vec<T>> = item.split('-').map(number).collect();
    match ends.as_deref() {
        Some(&[one]) => Ok(one..=one),
        Some(&[a, b]) if a <= b => Ok(a..=b),
        Some(&[a, b]) => Ok(b..=a),
        _ => error(format!("invalid range: {item}")),
    }
}

fn regex(pattern: &str) -> Result<Regex, RuleError> {
    pattern::compile(pattern).map_err(RuleError)
}
