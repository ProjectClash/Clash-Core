//! What a profile asks for and this core cannot do yet. It is told of, as nobody would find out otherwise.

use std::collections::BTreeSet;
use std::sync::Arc;

use crate::config::{Config, GroupKind, NameServer, Outbound, Proxy, Source, Transport};
use crate::outbound;
use crate::process;
use crate::rules::{Rule, RuleList};
use crate::tunnel::Hub;

/// The parts of a profile that have no effect yet. `knows_process` says whether this system tells which program a connection
/// comes from, and `unspoken` why a proxy cannot be spoken to.
fn parts_on(
    config: &Config,
    knows_process: bool,
    unspoken: impl Fn(&Proxy) -> Option<String>,
) -> Vec<String> {
    let profile = &config.profile;
    let lists = std::iter::once(&config.rules).chain(config.lists.sub_rules.values());
    let has_process_rules = (lists.map(RuleList::rules))
        .chain(config.lists.rule_sets.values().map(|set| set.rules()))
        .flatten()
        .any(Rule::asks_for_process);
    let has_rule_sets = |is_from: fn(&Source) -> bool| {
        let mut providers = config.rule_providers.values();
        providers.any(|one| is_from(&one.source))
    };
    let has_api = [
        &profile.external_controller,
        &profile.external_controller_tls,
        &profile.external_controller_unix,
        &profile.external_controller_pipe,
    ]
    .iter()
    .any(|address| !address.is_empty());
    let has_choice = |outbound: &Arc<Outbound>| match &**outbound {
        // That one is there without being asked for.
        Outbound::Group(group) if group.name == "GLOBAL" => false,
        Outbound::Group(group) => {
            group.kind == GroupKind::Select && config.outbounds.members(group).len() > 1
        }
        Outbound::Proxy(_) => false,
    };
    let has_proxies = |is_from: fn(&Source) -> bool| {
        let mut providers = config.outbounds.providers.values();
        providers.any(|one| is_from(&one.source))
    };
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
            Outbound::Proxy(proxy) => unspoken(proxy).map(|why| outbound::lacked(proxy, &why)),
            Outbound::Group(_) => None,
        })
        .collect();
    let is_hasty = |outbound: &Arc<Outbound>| match &**outbound {
        Outbound::Proxy(proxy) => {
            (proxy.options.common()).is_some_and(|(_, common)| common.tfo || common.mptcp)
        }
        Outbound::Group(_) => false,
    };
    let parts = [
        ("external-controller", has_api),
        (
            "switching the members of select groups",
            config.outbounds.by_name.values().any(has_choice),
        ),
        (
            "name servers over HTTP/3, QUIC, DHCP, Tailscale or EasyTier",
            profile.dns.enable && servers.any(is_unknown),
        ),
        (
            "proxy-providers of type http",
            has_proxies(|source| matches!(source, Source::Http { .. })),
        ),
        (
            "proxy-providers of type file",
            has_proxies(|source| matches!(source, Source::File(_))),
        ),
        (
            "rule-providers of type http",
            has_rule_sets(|source| matches!(source, Source::Http { .. })),
        ),
        (
            "rule-providers of type file",
            has_rule_sets(|source| matches!(source, Source::File(_))),
        ),
        (
            "tls: custom-certifactes",
            !profile.tls.custom_certifactes.is_empty(),
        ),
        ("store-fake-ip", profile.profile.store_fake_ip),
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
        ("geo-auto-update", profile.geo_auto_update),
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
    /// Says what has no effect yet.
    pub(crate) fn tell_missing(&self) {
        let tunnel = self.now();
        // That was found out already, and takes a while.
        let unspoken = |proxy: &Proxy| {
            let station = tunnel.stations.get(&proxy.name)?;
            station.unspoken().map(str::to_owned)
        };
        for what in parts_on(tunnel.config(), process::IS_KNOWN, unspoken) {
            tunnel
                .log
                .warn(|| format!("{what}: not supported yet, and has no effect"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parts_on;
    use crate::config::raw::Profile;
    use crate::config::{Config, Surroundings};
    use crate::tunnel::Hub;
    use crate::{outbound, process};

    fn parts_if(config: &Config, knows_process: bool) -> Vec<String> {
        let unspoken = |proxy: &_| outbound::unspoken(proxy, &config.outbounds);
        parts_on(config, knows_process, unspoken)
    }

    fn parts(config: &Config) -> Vec<String> {
        parts_if(config, process::IS_KNOWN)
    }

    fn config(text: &str) -> Config {
        let profile = Profile::read(text.as_bytes()).unwrap();
        Config::new(profile, &Surroundings::default()).unwrap()
    }

    /// The core finds out in another way what it cannot speak to, as it did that already.
    #[test]
    fn the_log_names_what_has_no_effect() {
        let config = config(
            "tun: {enable: true}
proxies:
- {name: a, type: ssh, server: a, port: 1, username: a}
- {name: b, type: vless, server: a, port: 1, uuid: a, flow: xtls-rprx-vision}
- {name: c, type: trojan, server: a, port: 1, password: a, smux: {enabled: true}}
- {name: d, type: trojan, server: a, port: 1, password: a, network: grpc, grpc-opts: {max-streams: 4}}
- {name: e, type: trojan, server: a, port: 1, password: a}",
        );
        let expected = parts(&config);
        let wanted = [
            "tun",
            "flow of proxies of type Vless",
            "gRPC: max-streams of proxies of type Trojan",
            "proxies of type Ssh",
            "smux of proxies of type Trojan",
        ];
        assert_eq!(expected, wanted);
        let hub = Hub::new(config).unwrap();
        let mut lines = hub.now().log.listen();
        hub.tell_missing();
        let told = std::iter::from_fn(|| lines.try_recv().ok());
        let told: Vec<_> = told.map(|line| line.text).collect();
        let wanted = wanted.map(|what| format!("{what}: not supported yet, and has no effect"));
        assert_eq!(told, wanted);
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
        let text = "tls: {custom-certifactes: [x]}\nproxies: [{name: a, type: rematch}]";
        let wanted = ["tls: custom-certifactes", "proxies of type Rematch"];
        assert_eq!(parts(text), wanted);
        let text = "iptables: {enable: true}
geo-auto-update: true
inbound-tfo: true
inbound-mptcp: true
experimental: {dialer-ip4p-convert: true}
proxies: [{name: a, type: direct, tfo: true}]";
        let wanted = [
            "iptables",
            "geo-auto-update",
            "tfo and mptcp",
            "dialer-ip4p-convert",
        ];
        assert_eq!(parts(text), wanted);
        let text = "proxies: [{name: a, type: direct, mptcp: true}]";
        assert_eq!(parts(text), ["tfo and mptcp"]);
        let text = "external-controller: 127.0.0.1:1
dns: {enable: true, nameserver: [192.0.2.1, 'quic://192.0.2.1']}
proxy-groups: [{name: g, type: select, proxies: [a, c]}]
profile: {store-fake-ip: true}
proxies: [{name: a, type: http, server: a, port: 1}, {name: b, type: http, server: a, port: 1}, {name: c, type: direct}]
proxy-providers: {d: {type: inline, payload: [{name: d, type: direct}]}}";
        let wanted = [
            "external-controller",
            "switching the members of select groups",
            "name servers over HTTP/3, QUIC, DHCP, Tailscale or EasyTier",
            "store-fake-ip",
            "proxies of type Http",
        ];
        assert_eq!(parts(text), wanted);
    }

    #[test]
    fn each_part_is_told_of() {
        let servers = "name servers over HTTP/3, QUIC, DHCP, Tailscale or EasyTier";
        let options = "tfo and mptcp";
        for (text, wanted) in [
            ("external-controller: a", "external-controller"),
            ("external-controller-tls: a", "external-controller"),
            ("external-controller-unix: a", "external-controller"),
            ("external-controller-pipe: a", "external-controller"),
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
            (
                "proxy-providers: {a: {type: http, url: 'https://example.com/a', path: a}}",
                "proxy-providers of type http",
            ),
            (
                "proxy-providers: {a: {type: file, path: a}}",
                "proxy-providers of type file",
            ),
            (
                "proxy-groups: [{name: g, type: select, proxies: [DIRECT, REJECT]}]",
                "switching the members of select groups",
            ),
            (
                "rule-providers: {a: {type: http, behavior: domain, url: 'https://example.com/a'}}",
                "rule-providers of type http",
            ),
            (
                "rule-providers: {a: {type: file, behavior: domain, path: a}}",
                "rule-providers of type file",
            ),
            ("tls: {custom-certifactes: [a]}", "tls: custom-certifactes"),
            ("profile: {store-fake-ip: true}", "store-fake-ip"),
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
            ("geo-auto-update: true", "geo-auto-update"),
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
            (
                "proxies: [{name: a, type: rematch}]",
                "proxies of type Rematch",
            ),
            (
                "proxies: [{name: a, type: vless, server: a, port: 1, uuid: a, flow: xtls-rprx-vision}]",
                "flow of proxies of type Vless",
            ),
        ] {
            assert_eq!(parts(&config(text)), [wanted], "{text}");
        }
        let spoken = "proxies: [{name: a, type: vless, server: a, port: 1, uuid: a}]";
        assert!(parts(&config(spoken)).is_empty());
        let groups = "proxy-groups: [{name: g, type: url-test, proxies: [DIRECT, REJECT]}]";
        assert!(parts(&config(groups)).is_empty());
        // There is nothing to switch.
        let one = "proxy-groups: [{name: g, type: select, proxies: [DIRECT]}]";
        assert!(parts(&config(one)).is_empty());
        let inline = "proxy-providers: {a: {type: inline, payload: [{name: a, type: direct}]}}";
        assert!(parts(&config(inline)).is_empty());
        let inline = "rule-providers: {a: {type: inline, behavior: domain, payload: [a.example]}}";
        assert!(parts(&config(inline)).is_empty());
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
                assert_eq!(parts_if(&config, false), wanted, "{text}");
                assert!(parts_if(&config, true).is_empty(), "{text}");
                assert_eq!(parts(&config).is_empty(), process::IS_KNOWN, "{text}");
            }
        }
        let other =
            "rules: ['AND,((NETWORK,tcp),(NOT,((DOMAIN,a.example)))),REJECT', 'MATCH,DIRECT']";
        assert!(parts_if(&config(other), false).is_empty());
    }
}
