//! What a profile asks for and this core cannot do yet. It is told of, as nobody would find out otherwise.

use std::collections::BTreeSet;

use crate::config::{Config, NameServer, Outbound, Transport};
use crate::process;
use crate::rules::{RuleList, RuleType};
use crate::tunnel::Hub;
use crate::{outbound, proxies};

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
    let dns = &config.dns;
    let mut servers = [
        &dns.nameservers,
        &dns.fallback,
        &dns.default_nameservers,
        &dns.proxy_nameservers,
        &dns.direct_nameservers,
    ]
    .into_iter()
    .flatten();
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
                if outbound::is_way(proxy.kind)
                    && !outbound::is_direct(proxy.kind)
                    && !proxies::is_spoken(&proxy.options) =>
            {
                Some(format!("proxies of type {}", proxy.kind.name()))
            }
            _ => None,
        })
        .collect();
    let parts = [
        (
            "name servers over HTTP/3, QUIC, DHCP, Tailscale or EasyTier",
            profile.dns.enable && servers.any(is_unknown),
        ),
        (
            "external-controller-pipe",
            !profile.external_controller_pipe.is_empty(),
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
}
