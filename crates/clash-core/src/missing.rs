//! What a profile asks for and this core cannot do yet. It is told of, as nobody would find out otherwise.

use std::collections::BTreeSet;
use std::sync::Arc;

use crate::config::{Config, NameServer, Outbound, Transport};
use crate::outbound;
use crate::process;
use crate::rules::{Rule, RuleList};
use crate::tunnel::Hub;

/// The parts of a profile that have no effect yet.
fn parts(config: &Config) -> Vec<String> {
    parts_on(config, process::IS_KNOWN)
}

/// The same for a system that tells which program a connection comes from, or for one that does not.
fn parts_on(config: &Config, knows_process: bool) -> Vec<String> {
    let profile = &config.profile;
    let lists = std::iter::once(&config.rules).chain(config.lists.sub_rules.values());
    let has_process_rules = lists.flat_map(RuleList::rules).any(Rule::asks_for_process)
        || (config.lists.rule_sets.values())
            .any(|set| set.get().rules().iter().any(Rule::asks_for_process));
    let dns = &config.dns;
    let policies = dns.policy.iter().chain(&dns.proxy_policy);
    let mut servers = [
        &dns.nameservers,
        &dns.fallback,
        &dns.default_nameservers,
        &dns.proxy_nameservers,
        &dns.direct_nameservers,
    ]
    .into_iter()
    .flatten()
    .chain(policies.flat_map(|policy| policy.servers.iter()));
    let is_unknown = |server: &NameServer| {
        use Transport as T;
        let is_h3 = server.prefer_h3 || server.params.get("h3").is_some_and(|is| is == "true");
        matches!(
            server.transport,
            T::Quic | T::Dhcp | T::Tailscale | T::EasyTier
        ) || server.transport == T::Https && is_h3
    };
    let proxies: BTreeSet<_> = (config.outbounds.by_name.values())
        .filter_map(|outbound| match &**outbound {
            Outbound::Proxy(proxy)
                if outbound::is_way(proxy.kind) && !outbound::is_direct(proxy.kind) =>
            {
                Some(format!("proxies of type {}", proxy.kind.name()))
            }
            _ => None,
        })
        .collect();
    let is_hasty = |outbound: &Arc<Outbound>| match &**outbound {
        Outbound::Proxy(proxy) => {
            (proxy.options.common()).is_some_and(|(_, common)| common.tfo || common.mptcp)
        }
        Outbound::Group(_) => false,
    };
    let parts = [
        (
            "name servers over HTTP/3, QUIC, DHCP, Tailscale or EasyTier",
            profile.dns.enable && servers.any(is_unknown),
        ),
        (
            "external-controller-pipe",
            !profile.external_controller_pipe.is_empty(),
        ),
        (
            "tls: custom-certifactes",
            !profile.tls.custom_certifactes.is_empty(),
        ),
        ("listeners", !config.listeners.is_empty()),
        ("tunnels", !profile.tunnels.is_empty()),
        ("tun", profile.tun.enable),
        ("redir-port", profile.redir_port != 0),
        ("tproxy-port", profile.tproxy_port != 0),
        ("ss-config", !profile.ss_config.is_empty()),
        ("vmess-config", !profile.vmess_config.is_empty()),
        ("tuic-server", profile.tuic_server.enable),
        ("sniffer", profile.sniffer.enable),
        ("ntp", profile.ntp.enable),
        ("iptables", profile.iptables.enable),
        (
            "tfo and mptcp",
            profile.inbound_tfo
                || profile.inbound_mptcp
                || config.outbounds.by_name.values().any(is_hasty),
        ),
        (
            "dialer-ip4p-convert",
            profile.experimental.dialer_ip4p_convert,
        ),
        ("listen-routing-mark", profile.dns.listen_routing_mark != 0),
        (
            "rules by process, on this system",
            has_process_rules && !knows_process,
        ),
    ];
    let mut parts: Vec<_> = (parts.into_iter())
        .filter(|(_, is_asked_for)| *is_asked_for)
        .map(|(what, _)| what.to_owned())
        .collect();
    parts.extend(proxies);
    parts
}

impl Hub {
    /// Says what has no effect yet, but for what was `told` already. Files that are read later may hold more of it. Gives
    /// all that is told by now.
    pub(crate) fn tell_missing(&self, told: Vec<String>) -> Vec<String> {
        let tunnel = self.now();
        let mut all = told;
        for what in parts(tunnel.config()) {
            if !all.contains(&what) {
                tunnel
                    .log
                    .warn(|| format!("{what}: not supported yet, and has no effect"));
                all.push(what);
            }
        }
        all
    }
}

#[cfg(test)]
mod tests {
    use super::{parts, parts_on};
    use crate::config::raw::Profile;
    use crate::config::{Config, Surroundings};
    use crate::process;
    use crate::rules::{Behavior, Format, RuleSet};
    use crate::tunnel::Hub;

    fn config(text: &str) -> Config {
        let profile = Profile::read(text.as_bytes()).unwrap();
        Config::new(profile, &Surroundings::default()).unwrap()
    }

    #[test]
    fn what_has_no_effect_is_known() {
        let parts = |text: &str| {
            let profile = Profile::read(text.as_bytes()).unwrap();
            parts(&Config::new(profile, &Surroundings::default()).unwrap())
        };
        assert!(parts("mixed-port: 1").is_empty());
        let text =
            "tun: {enable: true}\nredir-port: 1\nlisteners: [{name: a, type: mixed, port: 1}]";
        assert_eq!(parts(text), ["listeners", "tun", "redir-port"]);
        let text = "dns: {enable: true, nameserver: [192.0.2.1], nameserver-policy: {a.example: 'quic://192.0.2.1'}}";
        let wanted = ["name servers over HTTP/3, QUIC, DHCP, Tailscale or EasyTier"];
        assert_eq!(parts(text), wanted);
        let text =
            "tls: {custom-certifactes: [x]}\nproxies: [{name: a, type: http, server: a, port: 1}]";
        let wanted = ["tls: custom-certifactes", "proxies of type Http"];
        assert_eq!(parts(text), wanted);
        let text = "iptables: {enable: true}
inbound-tfo: true
inbound-mptcp: true
experimental: {dialer-ip4p-convert: true}
proxies: [{name: a, type: direct, tfo: true}]";
        let wanted = ["iptables", "tfo and mptcp", "dialer-ip4p-convert"];
        assert_eq!(parts(text), wanted);
        let text = "proxies: [{name: a, type: direct, mptcp: true}]";
        assert_eq!(parts(text), ["tfo and mptcp"]);
        let text = "external-controller: 127.0.0.1:1
external-controller-pipe: a
dns: {enable: true, nameserver: [192.0.2.1, 'quic://192.0.2.1']}
proxies: [{name: a, type: http, server: a, port: 1}, {name: b, type: http, server: a, port: 1}, {name: c, type: direct}]";
        let wanted = [
            "name servers over HTTP/3, QUIC, DHCP, Tailscale or EasyTier",
            "external-controller-pipe",
            "proxies of type Http",
        ];
        assert_eq!(parts(text), wanted);
    }

    #[test]
    fn each_part_is_told_of() {
        let servers = "name servers over HTTP/3, QUIC, DHCP, Tailscale or EasyTier";
        let options = "tfo and mptcp";
        for (text, wanted) in [
            ("external-controller-pipe: a", "external-controller-pipe"),
            (
                "dns: {enable: true, nameserver: ['quic://192.0.2.1']}",
                servers,
            ),
            ("dns: {enable: true, nameserver: ['dhcp://en0']}", servers),
            (
                "dns: {enable: true, nameserver: ['https://192.0.2.1/dns-query#h3=true']}",
                servers,
            ),
            (
                "dns: {enable: true, prefer-h3: true, nameserver: ['https://192.0.2.1/dns-query']}",
                servers,
            ),
            (
                "dns: {enable: true, nameserver: [192.0.2.1], fallback: ['quic://192.0.2.1'], fallback-filter: {geoip: false}}",
                servers,
            ),
            (
                "dns: {enable: true, nameserver: [192.0.2.1], default-nameserver: ['quic://192.0.2.1']}",
                servers,
            ),
            (
                "dns: {enable: true, nameserver: [192.0.2.1], direct-nameserver: ['quic://192.0.2.1']}",
                servers,
            ),
            (
                "dns: {enable: true, nameserver: [192.0.2.1], proxy-server-nameserver: ['quic://192.0.2.1']}",
                servers,
            ),
            ("tls: {custom-certifactes: [a]}", "tls: custom-certifactes"),
            ("listeners: [{name: a, type: mixed, port: 1}]", "listeners"),
            ("tunnels: ['tcp,127.0.0.1:1,192.0.2.1:2']", "tunnels"),
            ("tun: {enable: true}", "tun"),
            ("redir-port: 1", "redir-port"),
            ("tproxy-port: 1", "tproxy-port"),
            ("ss-config: a", "ss-config"),
            ("vmess-config: a", "vmess-config"),
            ("tuic-server: {enable: true}", "tuic-server"),
            ("sniffer: {enable: true}", "sniffer"),
            ("ntp: {enable: true}", "ntp"),
            ("iptables: {enable: true}", "iptables"),
            ("inbound-tfo: true", options),
            ("inbound-mptcp: true", options),
            ("proxies: [{name: a, type: direct, tfo: true}]", options),
            ("proxies: [{name: a, type: direct, mptcp: true}]", options),
            (
                "experimental: {dialer-ip4p-convert: true}",
                "dialer-ip4p-convert",
            ),
            ("dns: {listen-routing-mark: 1}", "listen-routing-mark"),
            (
                "proxies: [{name: a, type: http, server: a, port: 1}]",
                "proxies of type Http",
            ),
        ] {
            assert_eq!(parts(&config(text)), [wanted], "{text}");
        }
        // These had none once.
        for text in [
            "external-controller: a",
            "external-controller-tls: a",
            "external-controller-unix: a",
            "proxy-groups: [{name: g, type: select, proxies: [DIRECT, REJECT]}]",
            "proxy-providers: {a: {type: inline, payload: [{name: a, type: direct}]}}",
            "rule-providers: {a: {type: http, behavior: domain, url: 'https://example.com/a'}}",
            "rule-providers: {a: {type: file, behavior: domain, path: a}}",
            "rule-providers: {a: {type: inline, behavior: domain, payload: [a.example]}}",
            "profile: {store-fake-ip: true}",
            "geo-auto-update: true",
            "proxies: [{name: a, type: rematch}]",
        ] {
            assert!(parts(&config(text)).is_empty(), "{text}");
        }
    }

    #[test]
    fn rules_by_process_are_told_of_where_it_is_not_known() {
        let wanted = ["rules by process, on this system"];
        let mut by_process = vec![
            "PROCESS-NAME,a",
            "PROCESS-PATH,a",
            "PROCESS-NAME-REGEX,a",
            "PROCESS-PATH-REGEX,a",
            "PROCESS-NAME-WILDCARD,a*",
            "PROCESS-PATH-WILDCARD,a*",
            "AND,((NETWORK,tcp),(PROCESS-NAME,a))",
            "OR,((NETWORK,tcp),(PROCESS-PATH-REGEX,a))",
            "AND,((NETWORK,tcp),(NOT,((PROCESS-NAME-WILDCARD,a*))))",
        ];
        // Elsewhere a profile with such a rule is refused.
        if cfg!(any(target_os = "linux", target_os = "android")) {
            by_process.extend(["UID,1", "NOT,((UID,1))"]);
        }
        for rule in by_process {
            let rules = format!("rules: ['{rule},REJECT']");
            let sub_rules = format!("sub-rules: {{a: ['{rule},REJECT']}}");
            let condition =
                format!("sub-rules: {{a: ['MATCH,REJECT']}}\nrules: ['SUB-RULE,({rule}),a']");
            let rule_set = format!(
                "rule-providers: {{a: {{type: inline, behavior: classical, payload: ['{rule}']}}}}"
            );
            for text in [rules, sub_rules, condition, rule_set] {
                let config = config(&text);
                assert_eq!(parts_on(&config, false), wanted, "{text}");
                assert!(parts_on(&config, true).is_empty(), "{text}");
                assert_eq!(parts(&config).is_empty(), process::IS_KNOWN, "{text}");
            }
        }
        let other =
            "rules: ['AND,((NETWORK,tcp),(NOT,((DOMAIN,a.example)))),REJECT', 'MATCH,DIRECT']";
        assert!(parts_on(&config(other), false).is_empty());
    }

    #[test]
    fn rules_by_process_in_a_file_are_told_of_once_it_is_read() {
        // A file is read only once the core is open.
        let config = config("rule-providers: {a: {type: file, behavior: classical, path: a}}");
        assert!(parts_on(&config, false).is_empty());
        let (behavior, format) = (Behavior::Classical, Format::Text);
        let set = RuleSet::read(
            b"PROCESS-NAME,a",
            behavior,
            format,
            &config.geo,
            &mut |_| {},
        );
        config.lists.rule_sets["a"].put(set.unwrap());
        assert_eq!(
            parts_on(&config, false),
            ["rules by process, on this system"]
        );
    }

    #[test]
    fn nothing_is_told_twice() {
        let hub = Hub::new(
            config("ntp: {enable: true}\niptables: {enable: true}"),
            None,
        )
        .unwrap();
        let mut lines = hub.now().log.listen();
        let told = hub.tell_missing(vec!["ntp".to_owned()]);
        assert_eq!(told, ["ntp", "iptables"]);
        assert!(lines.try_recv().unwrap().text.starts_with("iptables: "));
        assert!(lines.try_recv().is_err());
        assert_eq!(hub.tell_missing(told).len(), 2);
        assert!(lines.try_recv().is_err());
    }
}
