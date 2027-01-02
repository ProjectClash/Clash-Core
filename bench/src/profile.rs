//! The profiles that both cores read.

use std::fmt::Write;
use std::net::Ipv4Addr;

use crate::core::PORT;

/// How many rules the large profile has, and how many entries its two sets of rules.
const RULES: usize = 20_000;
const NAMES: usize = 100_000;
const NETS: usize = 20_000;

/// Clients come to more than one address, but only from here: mihomo does not ask `lan-allowed-ips` about packets, so that there
/// is a rule as well. The names of the targets are this machine, so that no server for names is asked. Lines of the log for
/// each connection would measure the log.
fn head(targets: Ipv4Addr) -> String {
    format!(
        "mixed-port: {PORT}\nallow-lan: true\nlan-allowed-ips: [127.0.0.0/8]\nlog-level: silent\nhosts: {{'+.example.com': {targets}}}\n"
    )
}

/// What comes from elsewhere is for nobody.
const NEAR: &str = "NOT,((SRC-IP-CIDR,127.0.0.0/8)),REJECT";

/// Everything goes out directly.
pub fn small(targets: Ipv4Addr) -> String {
    head(targets) + &format!("rules:\n- {NEAR}\n- MATCH,DIRECT\n")
}

/// None of the rules before the last one fits, and each of them would refuse.
pub fn large(targets: Ipv4Addr) -> String {
    let mut text = head(targets);
    // Writing to a string cannot fail.
    let mut line = |line: std::fmt::Arguments| writeln!(text, "{line}").unwrap_or_default();
    line(format_args!("rule-providers:"));
    line(format_args!(
        "  names:\n    type: inline\n    behavior: domain\n    payload:"
    ));
    for number in 0..NAMES {
        let dots = ["+.", "", "*."][number % 3];
        line(format_args!("    - '{dots}n{number}.example.net'"));
    }
    line(format_args!(
        "  nets:\n    type: inline\n    behavior: ipcidr\n    payload:"
    ));
    for number in 0..NETS {
        line(format_args!("    - '2001:db8:{number:x}::/48'"));
    }
    line(format_args!(
        "rules:\n- {NEAR}\n- RULE-SET,names,REJECT\n- RULE-SET,nets,REJECT"
    ));
    for number in 0..RULES {
        let [high, low] = [number / 256, number % 256];
        match number % 20 {
            0 => line(format_args!("- DOMAIN-KEYWORD,keyword{number},REJECT")),
            1..=5 => line(format_args!("- DOMAIN,d{number}.example.org,REJECT")),
            6..=14 => line(format_args!("- DOMAIN-SUFFIX,s{number}.example.org,REJECT")),
            _ => line(format_args!("- IP-CIDR,198.18.{high}.{low}/32,REJECT")),
        }
    }
    line(format_args!("- MATCH,DIRECT"));
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_large_profile_is_as_large_as_it_says() {
        let text = large(Ipv4Addr::LOCALHOST);
        assert_eq!(text.matches(",REJECT").count(), RULES + 3);
        assert_eq!(text.matches(".example.net'").count(), NAMES);
        assert_eq!(text.matches("/48'").count(), NETS);
        assert!(text.ends_with("- MATCH,DIRECT\n"));
    }
}
