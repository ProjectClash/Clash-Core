//! Rules: which outbound a connection goes to.
//!
//! What a rule means, what it is refused with and what it asks for follow mihomo; `parity/` holds the proof.

mod index;
mod matcher;
mod parse;
pub(crate) mod pattern;
mod rule_set;
pub(crate) mod text;

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, PoisonError, RwLock};

pub use index::{Count, RuleList};
pub use matcher::Ranges;
pub(crate) use matcher::is_lan;
use matcher::{Matcher, Query};
pub(crate) use parse::{Fields, ranges, ranges_of};
pub use rule_set::{Behavior, Format, RuleSet};

/// The transport of a connection.
#[allow(missing_docs, reason = "the names say it")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Network {
    #[default]
    Tcp,
    Udp,
}

names! {
    /// How a connection came in.
    #[allow(missing_docs, reason = "the names say it")]
    Inbound {
        Http = "HTTP",
        Https = "HTTPS",
        Socks4 = "SOCKS4",
        Socks5 = "SOCKS5",
        Shadowsocks = "SHADOWSOCKS",
        Snell = "SNELL",
        Vmess = "VMESS",
        Vless = "VLESS",
        Redir = "REDIR",
        Tproxy = "TPROXY",
        Trojan = "TROJAN",
        Tunnel = "TUNNEL",
        Tun = "TUN",
        Tuic = "TUIC",
        Hysteria2 = "HYSTERIA2",
        AnyTls = "ANYTLS",
        Mieru = "MIERU",
        Sudoku = "SUDOKU",
        TrustTunnel = "TRUSTTUNNEL",
        Naive = "NAIVE",
        ShadowQuic = "SHADOWQUIC",
        Inner = "INNER",
    }
}

names! {
    /// The type of a rule, as the API shows it.
    #[allow(missing_docs, reason = "the names say it")]
    RuleType {
        Domain = "Domain",
        DomainSuffix = "DomainSuffix",
        DomainKeyword = "DomainKeyword",
        DomainRegex = "DomainRegex",
        DomainWildcard = "DomainWildcard",
        GeoSite = "GeoSite",
        GeoIp = "GeoIP",
        SrcGeoIp = "SrcGeoIP",
        IpAsn = "IPASN",
        SrcIpAsn = "SrcIPASN",
        IpCidr = "IPCIDR",
        SrcIpCidr = "SrcIPCIDR",
        IpSuffix = "IPSuffix",
        SrcIpSuffix = "SrcIPSuffix",
        SrcPort = "SrcPort",
        DstPort = "DstPort",
        InPort = "InPort",
        Dscp = "DSCP",
        InUser = "InUser",
        InName = "InName",
        InType = "InType",
        RematchName = "RematchName",
        ProcessName = "ProcessName",
        ProcessPath = "ProcessPath",
        ProcessNameRegex = "ProcessNameRegex",
        ProcessPathRegex = "ProcessPathRegex",
        ProcessNameWildcard = "ProcessNameWildcard",
        ProcessPathWildcard = "ProcessPathWildcard",
        RuleSet = "RuleSet",
        Network = "Network",
        Uid = "Uid",
        SubRules = "SubRules",
        And = "AND",
        Or = "OR",
        Not = "NOT",
        Match = "Match",
    }
}

/// What the rules may look at. A field that is empty, zero or `None` is not known.
#[derive(Clone, Debug)]
pub struct Connection {
    /// TCP or UDP.
    pub network: Network,
    /// How it came in.
    pub inbound: Inbound,
    /// The name it was opened to.
    pub host: String,
    /// The name read from its first bytes, which goes before `host`.
    pub sniffed_host: String,
    /// The address it came from.
    pub src_ip: Option<IpAddr>,
    /// The address it goes to: given, or looked up from `host`.
    pub dst_ip: Option<IpAddr>,
    /// The port it came from.
    pub src_port: u16,
    /// The port it goes to.
    pub dst_port: u16,
    /// The port it came in on.
    pub in_port: u16,
    /// The name of the listener it came in on.
    pub in_name: String,
    /// The user it logged in as.
    pub in_user: String,
    /// The name an outbound sent it back to the rules under.
    pub rematch_name: String,
    /// The user that owns the process, where the system tells.
    pub uid: u32,
    /// The name of the process.
    pub process: String,
    /// The path of the process.
    pub process_path: String,
    /// The DSCP mark of its packets.
    pub dscp: u8,
    /// What rules found out about the address it comes from, and the one it goes to.
    pub found: [Found; 2],
}

/// What rules found out about an address on their way.
#[derive(Clone, Debug, Default)]
pub struct Found {
    /// The countries it is in, if a rule looked for them.
    pub countries: OnceLock<Vec<String>>,
    /// The network it belongs to, if a rule looked for it.
    pub asn: OnceLock<String>,
}

impl Default for Connection {
    fn default() -> Self {
        Self {
            network: Network::Tcp,
            inbound: Inbound::Http,
            host: String::new(),
            sniffed_host: String::new(),
            src_ip: None,
            dst_ip: None,
            src_port: 0,
            dst_port: 0,
            in_port: 0,
            in_name: String::new(),
            in_user: String::new(),
            rematch_name: String::new(),
            uid: 0,
            process: String::new(),
            process_path: String::new(),
            dscp: 0,
            found: Default::default(),
        }
    }
}

impl Connection {
    /// The name rules on domains look at, in lower case.
    fn rule_host(&self) -> Cow<'_, str> {
        let host = if self.sniffed_host.is_empty() {
            &self.host
        } else {
            &self.sniffed_host
        };
        let is_lower = |b: u8| b.is_ascii() && !b.is_ascii_uppercase();
        if host.bytes().all(is_lower) {
            Cow::Borrowed(host)
        } else {
            Cow::Owned(text::lower(host))
        }
    }
}

/// Something a rule has to know before it can answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need {
    /// The address of the host. Finding it may send a DNS query.
    Address,
    /// The process that owns the connection.
    Process,
}

/// Which lookups are over, whether they found anything or not.
///
/// Matching never waits. A rule that needs a lookup returns the [`Need`]; the caller does the lookup without holding
/// up a thread, notes it here and asks the same rule again.
#[derive(Clone, Copy, Debug, Default)]
pub struct Looked {
    /// The address was looked up, or is not to be.
    pub address: bool,
    /// The process was looked up, or is not to be.
    pub process: bool,
}

/// The lists that rules know by name.
#[derive(Debug, Default)]
pub struct Lists {
    /// The rules `SUB-RULE` can send a connection through.
    ///
    /// They may name each other. Whoever builds them makes sure that they form no circle.
    pub sub_rules: HashMap<String, RuleList>,
    /// The rule sets of `RULE-SET`. One that is not there matches nothing.
    pub rule_sets: HashMap<String, Arc<Shelf>>,
}

/// The place of a rule set. What is in it may change while others look for it.
#[derive(Debug)]
pub struct Shelf(RwLock<Arc<RuleSet>>);

impl Shelf {
    /// Puts the first one there.
    #[must_use]
    pub fn new(set: RuleSet) -> Self {
        Self(RwLock::new(Arc::new(set)))
    }

    /// The one that is there now.
    #[must_use]
    pub fn get(&self) -> Arc<RuleSet> {
        Arc::clone(&self.0.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Puts another one in its place.
    pub fn put(&self, set: RuleSet) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(set);
    }
}

/// One line of `rules`.
#[derive(Debug)]
pub struct Rule {
    kind: RuleType,
    payload: Box<str>,
    /// Most rules share it with others.
    target: Arc<str>,
    matcher: Matcher,
    /// Whether the user turned it off.
    off: AtomicBool,
}

impl Rule {
    fn is_off(&self) -> bool {
        self.off.load(Ordering::Relaxed)
    }

    /// The type of the rule.
    #[must_use]
    pub fn kind(&self) -> RuleType {
        self.kind
    }

    /// How many entries its list of geodata has. `None` for a rule that has none.
    #[must_use]
    pub fn size(&self) -> Option<usize> {
        match &self.matcher {
            Matcher::Site(list, _) => Some(list.count),
            Matcher::CountryList(_, list, _) => Some(list.count),
            Matcher::Country(..) | Matcher::Lan(_) => Some(0),
            _ => None,
        }
        .filter(|_| matches!(self.kind, RuleType::GeoIp | RuleType::GeoSite))
    }

    /// What the rule compares with, as the API shows it.
    #[must_use]
    pub fn payload(&self) -> &str {
        &self.payload
    }

    /// Where the rule sends what it matches: an outbound, or for `SUB-RULE` a list of rules.
    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Returns where the rule sends `connection`, or `None` when it does not match.
    ///
    /// # Errors
    /// Returns what the rule has to know first and `looked` does not say was looked up.
    pub fn apply<'a>(
        &'a self,
        connection: &Connection,
        looked: Looked,
        lists: &'a Lists,
    ) -> Result<Option<&'a str>, Need> {
        let host = connection.rule_host();
        self.target_of(Query::new(connection, &host, looked, lists))
    }

    /// Finds a rule set that it asks, or a part of it, and that is not known.
    pub(crate) fn unknown_rule_set(&self, known: impl Fn(&str) -> bool + Copy) -> Option<&str> {
        if self.kind == RuleType::RuleSet {
            return Some(&*self.payload).filter(|name| !known(name));
        }
        (self.matcher.parts().iter()).find_map(|rule| rule.unknown_rule_set(known))
    }

    /// Whether it, or a part of it, asks which program a connection comes from.
    pub(crate) fn asks_for_process(&self) -> bool {
        use Matcher as M;
        matches!(
            self.matcher,
            M::Uid(_) | M::ProcessIs(_) | M::ProcessRegex(..) | M::ProcessWildcard(..)
        ) || self.matcher.parts().iter().any(Self::asks_for_process)
    }

    /// Tells whether what the rule compares is the same. For `SUB-RULE` that is its condition alone.
    fn holds(&self, query: Query<'_, '_>) -> Result<bool, Need> {
        self.matcher.matches(&self.payload, query)
    }

    fn target_of<'a>(&'a self, query: Query<'_, 'a>) -> Result<Option<&'a str>, Need> {
        if !self.holds(query)? {
            return Ok(None);
        }
        if self.kind != RuleType::SubRules {
            return Ok(Some(&self.target));
        }
        let Some(rules) = query.lists.sub_rules.get(&*self.target) else {
            return Ok(None);
        };
        let mut from = 0;
        while let Some((at, target)) = rules.search(from, query)? {
            if target != "PASS-RULE" {
                return Ok(Some(target));
            }
            // It goes on with the next rule of the list.
            from = at + 1;
        }
        Ok(None)
    }
}

impl fmt::Display for RuleType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}
