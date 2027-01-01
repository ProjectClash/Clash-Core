//! What a profile asks for and this core cannot do yet. It is told of, as nobody would find out otherwise.

use std::collections::BTreeSet;

use crate::config::{Config, NameServer, Outbound, ProxyKind, Source, Transport};
use crate::outbound;
use crate::process;
use crate::rules::{RuleList, RuleType};
use crate::tunnel::Hub;

/// The parts of a profile that have no effect yet.
fn parts(config: &Config) -> Vec<String> {
    let profile = &config.profile;
    let asks_for_process = |rules: &RuleList| {
        rules.rules().iter().any(|rule| {
            matches!(
                rule.kind(),
                RuleType::ProcessName | RuleType::ProcessPath | RuleType::Uid
            )
        })
    };
    let has_process_rules =
        asks_for_process(&config.rules) || config.lists.sub_rules.values().any(asks_for_process);
    let is_fetched = |source: &Source| matches!(source, Source::Http { .. });
    let has_api = [
        &profile.external_controller,
        &profile.external_controller_tls,
        &profile.external_controller_unix,
        &profile.external_controller_pipe,
    ]
    .iter()
    .any(|address| !address.is_empty());
    let has_choice = |outbound: &Outbound| match outbound {
        // That one is there without being asked for.
        Outbound::Group(group) if group.name == "GLOBAL" => false,
        Outbound::Group(group) => config.outbounds.members(group).len() > 1,
        Outbound::Proxy(_) => false,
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
        .filter_map(|outbound| match outbound {
            Outbound::Proxy(proxy)
                if outbound::is_way(proxy.kind) && !outbound::is_direct(proxy.kind)
                    || proxy.kind == ProxyKind::Rematch =>
            {
                Some(format!("proxies of type {}", proxy.kind.name()))
            }
            _ => None,
        })
        .collect();
    let is_hasty = |outbound: &Outbound| match outbound {
        Outbound::Proxy(proxy) => {
            (proxy.options.common()).is_some_and(|(_, common)| common.tfo || common.mptcp)
        }
        Outbound::Group(_) => false,
    };
    let parts = [
        ("external-controller", has_api),
        (
            "proxy-groups, but for the first member of each",
            config.outbounds.by_name.values().any(has_choice),
        ),
        (
            "name servers over HTTP/3, QUIC, DHCP, Tailscale or EasyTier",
            profile.dns.enable && servers.any(is_unknown),
        ),
        ("proxy-providers", !config.outbounds.providers.is_empty()),
        (
            "rule-providers of type http",
            config
                .rule_providers
                .values()
                .any(|one| is_fetched(&one.source)),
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
            has_process_rules && !process::IS_KNOWN,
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
        for what in parts(tunnel.config()) {
            tunnel
                .log
                .warn(|| format!("{what}: not supported yet, and has no effect"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parts;
    use crate::config::raw::Profile;
    use crate::config::{Config, Surroundings};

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
            "proxy-groups, but for the first member of each",
            "name servers over HTTP/3, QUIC, DHCP, Tailscale or EasyTier",
            "proxy-providers",
            "store-fake-ip",
            "proxies of type Http",
        ];
        assert_eq!(parts(text), wanted);
    }
}
