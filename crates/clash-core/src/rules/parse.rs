use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;
use std::sync::Arc;

use fancy_regex::Regex;

use super::matcher::{Matcher, Port, Process, Side};
use super::{Inbound, Network, Ranges, Rule, pattern, text};
use crate::Error;
use crate::error::error;
use crate::geo::{Countries, Geo};

const PAYLOAD: &str = "payloadRule error";
const MAX_RANGES: usize = 28;

/// How deep `AND`, `OR` and `NOT` may nest. mihomo has no limit, and a stack that grows on demand.
const MAX_DEPTH: usize = 64;

impl Rule {
    /// Reads one line of `rules` or `sub-rules`. Whether the target exists is for the caller to check.
    ///
    /// # Errors
    /// Returns why mihomo refuses the line too, or that `geo` lacks the file it needs.
    pub fn parse(line: &str, geo: &Geo) -> Result<Self, Error> {
        let fields = Fields::split(line, true);
        if fields.target.is_empty() {
            return error("format invalid");
        }
        fields.rule(geo)
    }
}

/// The parts of a line, before a rule is made of them.
pub(crate) struct Fields<'a> {
    pub(crate) kind: Cow<'a, str>,
    pub(crate) payload: String,
    pub(crate) target: &'a str,
    pub(crate) params: Vec<&'a str>,
}

impl<'a> Fields<'a> {
    /// Makes the rule that stands behind an entry like `geosite:name`. It looks up nothing.
    pub(crate) fn condition(kind: &str, payload: &str, geo: &Geo) -> Result<Rule, Error> {
        let fields = Fields {
            kind: kind.into(),
            payload: payload.to_owned(),
            target: "",
            params: vec!["no-resolve"],
        };
        make(fields, geo, 0)
    }

    pub(crate) fn rule(self, geo: &Geo) -> Result<Rule, Error> {
        parse(self, geo, 0)
    }

    pub(crate) fn split(line: &'a str, with_target: bool) -> Self {
        let mut items = line.split(',').map(|item| item.trim_matches(' '));
        let kind = items.next().unwrap_or_default();
        let is_upper = |b: u8| b.is_ascii() && !b.is_ascii_lowercase();
        let kind = if kind.bytes().all(is_upper) {
            Cow::Borrowed(kind)
        } else {
            Cow::Owned(text::upper(kind))
        };
        let (mut payload, mut target, mut params) = (String::new(), "", Vec::new());
        match &*kind {
            "MATCH" => target = items.next().unwrap_or_default(),
            // Their payload may hold commas, so the target is the last item and there are no parameters.
            "NOT" | "OR" | "AND" | "SUB-RULE" | "DOMAIN-REGEX" | "PROCESS-NAME-REGEX"
            | "PROCESS-PATH-REGEX" => {
                if with_target {
                    target = items.next_back().unwrap_or_default();
                }
                payload = items.collect::<Vec<_>>().join(",");
            }
            _ => {
                payload = items.next().unwrap_or_default().to_owned();
                if with_target {
                    target = items.next().unwrap_or_default();
                }
                params = items.collect();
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

pub(super) fn parse(fields: Fields<'_>, geo: &Geo, depth: usize) -> Result<Rule, Error> {
    let kind = &fields.kind;
    if kind != "MATCH" && fields.payload.is_empty() {
        return error(format!("missing subsequent parameters: {kind}"));
    }
    make(fields, geo, depth)
}

fn make(fields: Fields<'_>, geo: &Geo, depth: usize) -> Result<Rule, Error> {
    let Fields {
        kind,
        mut payload,
        target,
        params,
    } = fields;
    let side = if params.contains(&"src") {
        Side::Source
    } else {
        Side::Destination {
            resolve: !params.contains(&"no-resolve"),
        }
    };
    use Matcher as M;
    let mut shown = None;
    let matcher = match &*kind {
        "MATCH" => M::Everything,
        "DOMAIN" => {
            payload = lower(payload);
            M::Domain
        }
        "DOMAIN-SUFFIX" => {
            payload = lower(payload);
            M::DomainSuffix
        }
        "DOMAIN-KEYWORD" => {
            payload = lower(payload);
            M::DomainKeyword
        }
        "DOMAIN-WILDCARD" => {
            payload = lower(payload);
            M::DomainWildcard
        }
        "DOMAIN-REGEX" => M::DomainRegex(regex(&payload)?),
        "GEOIP" | "SRC-GEOIP" => {
            let side = if kind == "GEOIP" { side } else { Side::Source };
            let country = shown.insert(text::lower(&payload));
            if country == "lan" {
                M::Lan(side)
            } else {
                match geo.countries(country)? {
                    (Countries::List(list), not) => M::CountryList(side, list, not),
                    (Countries::Database(all), _) => M::Country(side, all),
                }
            }
        }
        "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" => {
            let side = if kind == "SRC-IP-CIDR" {
                Side::Source
            } else {
                side
            };
            let (ip, bits) = prefix(&payload)?;
            shown = Some(format!("{ip}/{bits}"));
            M::of_prefix(side, ip, bits)
        }
        "IP-SUFFIX" | "SRC-IP-SUFFIX" => {
            let side = if kind == "SRC-IP-SUFFIX" {
                Side::Source
            } else {
                side
            };
            let (ip, bits) = prefix(&payload)?;
            M::Suffix(side, Box::new(ip), bits)
        }
        "SRC-PORT" => M::Port(Port::Source, some_ranges(&payload)?.into()),
        "DST-PORT" => M::Port(Port::Destination, some_ranges(&payload)?.into()),
        "IN-PORT" => M::Port(Port::Inbound, some_ranges(&payload)?.into()),
        "DSCP" => {
            let ranges = ranges::<u8>(&payload)
                .map_err(|why| Error(format!("parse DSCP rule fail: {}", why.0)))?;
            if ranges.0.iter().any(|range| *range.end() > 63) {
                return error("DSCP couldn't be negative or exceed 63");
            }
            M::Dscp(ranges.into())
        }
        "UID" if cfg!(any(target_os = "linux", target_os = "android")) => {
            M::Uid(some_ranges(&payload)?.into())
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
            M::Network(network)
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
            M::InType(Box::new(types.into()))
        }
        "IN-NAME" => M::InName(list(&payload, "in name")?.into()),
        "IN-USER" => M::InUser(list(&payload, "in user")?.into()),
        "REMATCH-NAME" => M::RematchName(list(&payload, "rematch name")?.into()),
        "PROCESS-NAME" => M::ProcessIs(Process::Name),
        "PROCESS-PATH" => M::ProcessIs(Process::Path),
        "PROCESS-NAME-REGEX" => M::ProcessRegex(Process::Name, regex(&payload)?),
        "PROCESS-PATH-REGEX" => M::ProcessRegex(Process::Path, regex(&payload)?),
        "PROCESS-NAME-WILDCARD" => {
            M::ProcessWildcard(Process::Name, Box::new(text::lower(&payload).into()))
        }
        "PROCESS-PATH-WILDCARD" => {
            M::ProcessWildcard(Process::Path, Box::new(text::lower(&payload).into()))
        }
        "AND" => {
            let rules = logic(&payload, geo, depth)?;
            shown = Some(format!("({})", joined(&rules, " && ")));
            M::And(Box::new(rules.into()))
        }
        "OR" => {
            let rules = logic(&payload, geo, depth)?;
            shown = Some(format!("({})", joined(&rules, " || ")));
            M::Or(Box::new(rules.into()))
        }
        "NOT" => {
            let Some(rule) = only(logic(&payload, geo, depth)?) else {
                return error("not rule must contain one rule");
            };
            shown = Some(format!("(!({},{}))", rule.kind(), rule.payload));
            M::Not(rule)
        }
        "SUB-RULE" => {
            let Some(rule) = only(logic(&format!("({payload})"), geo, depth)?) else {
                return error("Sub-Rule rule must contain one rule");
            };
            M::When(rule)
        }
        "GEOSITE" => {
            let (list, not) = geo.sites(&payload)?;
            M::Site(list, not)
        }
        "IP-ASN" | "SRC-IP-ASN" => {
            let side = if kind == "IP-ASN" { side } else { Side::Source };
            M::Asn(side, geo.asn()?)
        }
        "RULE-SET" => M::RuleSet(side),
        _ => return error(format!("unsupported rule type: {kind}")),
    };
    Ok(Rule {
        payload: shown.unwrap_or(payload).into(),
        target: Arc::new(target.into()),
        matcher,
    })
}

/// Lower-cases a text where it stands, if each letter of it takes one byte.
fn lower(mut text: String) -> String {
    if !text.is_ascii() {
        return text::lower(&text);
    }
    text.make_ascii_lowercase();
    text
}

fn only(rules: Vec<Rule>) -> Option<Box<Rule>> {
    let [rule] = <[Rule; 1]>::try_from(rules).ok()?;
    Some(Box::new(rule))
}

fn joined(rules: &[Rule], by: &str) -> String {
    let rules: Vec<_> = rules
        .iter()
        .map(|rule| format!("({},{})", rule.kind(), rule.payload))
        .collect();
    rules.join(by)
}

/// Reads the conditions of a logic rule: `((A),(B))`.
///
/// What stands outside the inner parentheses is not looked at, as in mihomo. So `(DOMAIN,example.com)`, one pair short,
/// is no condition at all, and an `AND` of it matches everything.
fn logic(payload: &str, geo: &Geo, depth: usize) -> Result<Vec<Rule>, Error> {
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
            match &*fields.kind {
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

fn list(payload: &str, what: &str) -> Result<Box<[String]>, Error> {
    payload
        .split('/')
        .map(|name| match name.trim() {
            "" => error(format!("{what} couldn't be empty")),
            name => Ok(name.to_owned()),
        })
        .collect()
}

pub(super) fn prefix(payload: &str) -> Result<(IpAddr, u8), Error> {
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
    parse().ok_or_else(|| Error(PAYLOAD.to_owned()))
}

fn some_ranges<T: TryFrom<u64> + PartialOrd + Copy + Default>(
    payload: &str,
) -> Result<Ranges<T>, Error> {
    match ranges(payload) {
        Ok(ranges) if ranges.0.is_empty() => error(PAYLOAD),
        Ok(ranges) => Ok(ranges),
        Err(why) => error(format!("{PAYLOAD}, {}", why.0)),
    }
}

/// Reads `80/443/8000-9000`. Nothing and `*` give no ranges.
pub(crate) fn ranges<T: TryFrom<u64> + PartialOrd + Copy + Default>(
    payload: &str,
) -> Result<Ranges<T>, Error> {
    let payload = payload.trim();
    if payload.is_empty() || payload == "*" {
        return Ok(Ranges(Box::default()));
    }
    if payload.split(['/', ',']).count() > MAX_RANGES {
        return error(format!(
            "intRanges error, too many ranges to use, maximum support {MAX_RANGES} ranges"
        ));
    }
    ranges_of(payload.split(['/', ',']))
}

/// Reads ranges that are parted already.
pub(crate) fn ranges_of<'a, T: TryFrom<u64> + PartialOrd + Copy + Default>(
    items: impl Iterator<Item = &'a str>,
) -> Result<Ranges<T>, Error> {
    (items.filter(|item| !item.is_empty()).map(range))
        .collect::<Result<_, _>>()
        .map(Ranges)
}

fn range<T: TryFrom<u64> + PartialOrd + Copy + Default>(
    item: &str,
) -> Result<RangeInclusive<T>, Error> {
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

fn regex(pattern: &str) -> Result<Box<Regex>, Error> {
    pattern::compile(pattern, true).map(Box::new).map_err(Error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::RuleType;

    /// A type may be written in any case, and a letter outside ASCII has one, too.
    #[test]
    fn the_type_is_read_in_upper_case() {
        let read = |line: &str| Rule::parse(line, &Geo::default());
        for kind in ["DST-PORT", "Dst-Port", "dſt-port"] {
            let rule = read(&format!("{kind},443,A")).expect(kind);
            assert_eq!(rule.kind(), RuleType::DstPort, "{kind}");
        }
        let why = read("DöMAIN,a.example,A").expect_err("no type");
        assert_eq!(why.0, "unsupported rule type: DÖMAIN");
    }
}
