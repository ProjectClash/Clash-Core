//! Rules: which outbound a connection goes to.
//!
//! What a rule means, what it is refused with and what it asks for follow mihomo; `parity/` holds the proof.

mod matcher;
mod parse;
mod pattern;
mod rule_set;
pub(crate) mod text;

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use matcher::{Matcher, Query};
pub use parse::RuleError;
pub use rule_set::{Behavior, Format, RuleSet, RuleSetError};

/// The transport of a connection.
#[allow(missing_docs, reason = "the names say it")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Network {
    #[default]
    Tcp,
    Udp,
}

macro_rules! names {
    ($(#[$meta:meta])* $name:ident { $($(#[$variant_meta:meta])* $variant:ident = $text:literal,)+ }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum $name { $($(#[$variant_meta])* $variant,)+ }

        impl $name {
            /// Finds one by the name mihomo gives it.
            #[must_use]
            pub fn from_name(name: &str) -> Option<Self> {
                match name { $($text => Some(Self::$variant),)+ _ => None }
            }

            /// The name mihomo gives it.
            #[must_use]
            pub fn name(self) -> &'static str {
                match self { $(Self::$variant => $text,)+ }
            }
        }
    };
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
        }
    }
}

impl Connection {
    fn rule_host(&self) -> &str {
        if self.sniffed_host.is_empty() {
            &self.host
        } else {
            &self.sniffed_host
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
    pub sub_rules: HashMap<String, Vec<Rule>>,
    /// The rule sets of `RULE-SET`. One that is not there matches nothing.
    pub rule_sets: HashMap<String, Arc<RuleSet>>,
}

/// One line of `rules`.
#[derive(Debug)]
pub struct Rule {
    kind: RuleType,
    payload: String,
    target: String,
    matcher: Matcher,
}

impl Rule {
    /// The type of the rule.
    #[must_use]
    pub fn kind(&self) -> RuleType {
        self.kind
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
        let query = Query {
            connection,
            looked,
            lists,
            swapped: false,
            depth: 0,
        };
        if !self.matcher.matches(query)? {
            return Ok(None);
        }
        if self.kind != RuleType::SubRules {
            return Ok(Some(&self.target));
        }
        for rule in lists.sub_rules.get(&self.target).into_iter().flatten() {
            match rule.apply(connection, looked, lists)? {
                // It goes on with the next rule of the list.
                None | Some("PASS-RULE") => {}
                target => return Ok(target),
            }
        }
        Ok(None)
    }
}

impl fmt::Display for RuleType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}
