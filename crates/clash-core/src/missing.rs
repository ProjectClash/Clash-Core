//! What a profile asks for and this core cannot do yet. It is told of, as nobody would find out otherwise.

use crate::config::Config;
use crate::process;
use crate::rules::{RuleList, RuleType};
use crate::tunnel::Hub;

/// The parts of a profile that have no effect yet.
fn parts(config: &Config) -> Vec<&'static str> {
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
    [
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
    ]
    .into_iter()
    .filter_map(|(what, is_asked_for)| is_asked_for.then_some(what))
    .collect()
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
    }
}
