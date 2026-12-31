//! How the API shows what is in the core.

use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::time::SystemTime;

use serde_json::{Map, Value, json};

use crate::config::json::Json as _;
use crate::config::raw::Profile;
use crate::config::{Config, GroupKind, Outbound, Proxy, ProxyOptions, Source};
use crate::providers::{FromFile as _, Provider, ProxySource, RuleSource};
use crate::rules::{Connection, Count, Format, Inbound, Network, Ranges, Rule};
use crate::stations::{Delay, State, Station};
use crate::time::written;
use crate::tunnel::{Connections, NamesBy, Open, Tunnel};

/// The moment that stands for none.
const NEVER: &str = "0001-01-01T00:00:00Z";
/// The page that proxies are tested with if nobody names one.
const DEFAULT_PAGE: &str = "https://www.gstatic.com/generate_204";

/// How much memory the core takes, in bytes. 0 if the system does not tell.
pub fn memory() -> usize {
    memory_stats::memory_stats().map_or(0, |stats| stats.physical_mem)
}

fn moment(time: Option<SystemTime>) -> Value {
    time.map_or_else(|| NEVER.into(), |time| written(time).into())
}

/// Some moments of the reference count from 1970, so that this is their first.
fn moment_since_1970(time: Option<SystemTime>) -> Value {
    written(time.unwrap_or(SystemTime::UNIX_EPOCH)).into()
}

fn history(state: &State) -> Value {
    let shown = |one: &Delay| json!({"time": written(one.time), "delay": one.delay});
    state.history.iter().map(shown).collect()
}

/// What a kind of proxy says of itself.
#[derive(Default)]
struct Traits {
    udp: bool,
    /// Whether packets can go over a connection.
    uot: bool,
    xudp: bool,
    smux: bool,
    tfo: bool,
    mptcp: bool,
    interface: String,
    mark: isize,
    dialer: String,
}

impl Traits {
    fn of(proxy: &Proxy) -> Self {
        use ProxyOptions as O;
        let mut own = Self::default();
        if let Some((_, common)) = proxy.options.common() {
            own.tfo = common.tfo;
            own.mptcp = common.mptcp;
            own.interface.clone_from(&common.interface_name);
            own.mark = common.routing_mark;
            own.dialer.clone_from(&common.dialer_proxy);
        }
        let mut has = |udp, uot| (own.udp, own.uot) = (udp, uot);
        match &proxy.options {
            O::None | O::Direct(_) | O::Dns(_) | O::Reject(_) | O::Rematch(_) => has(true, false),
            O::Http(_) | O::Ssh(_) => has(false, false),
            O::Socks5(one) => has(one.udp, false),
            O::Shadowsocks(one) => has(one.udp, one.udp_over_tcp),
            O::ShadowsocksR(one) => has(one.udp, false),
            O::Snell(one) => has(one.udp, true),
            O::Trojan(one) => has(one.udp, true),
            O::Mieru(one) => has(one.udp, true),
            O::AnyTls(one) => has(one.udp, true),
            O::TrustTunnel(one) => has(one.udp, true),
            O::Naive(one) => has(one.udp && one.udp_over_tcp, one.udp_over_tcp),
            O::Sudoku(_) => has(true, true),
            O::GostRelay(one) => {
                has(one.udp, false);
                own.smux = one.mux;
            }
            O::Vmess(one) => {
                has(one.udp, true);
                own.xudp = one.xudp || one.packet_encoding == "xudp";
            }
            O::Vless(one) => {
                has(one.udp, true);
                own.xudp = match &*one.packet_encoding {
                    "packetaddr" | "packet" => false,
                    _ => one.xudp || !one.packet_addr,
                };
            }
            O::Hysteria(one) => {
                has(true, false);
                own.tfo = one.fast_open;
                own.mptcp = false;
            }
            O::Tuic(one) => {
                has(true, false);
                own.tfo = one.fast_open;
                own.mptcp = false;
            }
            O::Hysteria2(_) | O::ShadowQuic(_) => {
                has(true, false);
                (own.tfo, own.mptcp) = (false, false);
            }
            O::OpenVpn(_) => has(true, false),
            O::WireGuard(one) => {
                has(one.udp, false);
                (own.tfo, own.mptcp) = (false, false);
            }
            O::Masque(one) => {
                has(one.udp, false);
                (own.tfo, own.mptcp) = (false, false);
            }
            O::Tailscale(one) => {
                has(one.udp, false);
                (own.tfo, own.mptcp) = (false, false);
            }
            O::ZeroTier(one) => {
                has(one.udp, false);
                (own.tfo, own.mptcp) = (false, false);
            }
            O::EasyTier(one) => {
                has(one.udp, false);
                (own.tfo, own.mptcp) = (false, false);
            }
        }
        if let Some(mux) = &proxy.smux {
            own.smux = true;
            if !mux.only_tcp {
                (own.udp, own.uot) = (true, true);
            }
        }
        own
    }
}

/// Whether packets are said to go through a station. Whether this core can do it is another question.
fn says_udp(tunnel: &Tunnel, station: &std::sync::Arc<Station>) -> bool {
    match &*station.outbound {
        Outbound::Proxy(proxy) => Traits::of(proxy).udp,
        Outbound::Group(group) if group.disable_udp => false,
        Outbound::Group(group) if group.kind == GroupKind::LoadBalance => true,
        Outbound::Group(_) => {
            let now = tunnel.stations.now(station, None, false);
            now.is_some_and(|member| says_udp(tunnel, &member))
        }
    }
}

/// Shows a proxy or a group.
pub fn station(tunnel: &Tunnel, station: &std::sync::Arc<Station>) -> Value {
    let health = station.health();
    let pages = (health.pages.iter())
        .map(|(url, state)| {
            let shown = json!({"alive": state.is_alive, "history": history(state)});
            (url.clone(), shown)
        })
        .collect::<Map<_, _>>();
    let (mut shown, own) = match &*station.outbound {
        Outbound::Proxy(proxy) => {
            let shown = json!({"type": proxy.kind.name(), "id": station.id.to_string()});
            (shown, Traits::of(proxy))
        }
        Outbound::Group(group) => {
            let members = tunnel.stations.members(station);
            let all: Vec<_> = members.iter().map(|one| one.name()).collect();
            let mut shown = json!({
                "type": group.kind.name(),
                "all": all,
                "testUrl": group.url,
                "hidden": group.hidden,
                "icon": group.icon,
                "emptyFallback": group.empty_fallback,
            });
            if group.kind != GroupKind::LoadBalance {
                let now = tunnel.stations.now(station, None, false);
                shown["now"] = now
                    .map_or_else(String::new, |now| now.name().to_owned())
                    .into();
            }
            if group.kind == GroupKind::Select {
                if group.url == DEFAULT_PAGE {
                    // Then a page that shows it takes the one that it is told itself.
                    shown["testUrl"] = "".into();
                }
            } else {
                shown["expectedStatus"] = (&*group.expected_status_text).into();
            }
            if matches!(group.kind, GroupKind::UrlTest | GroupKind::Fallback) {
                shown["fixed"] = station.selected().into();
            }
            let own = Traits {
                udp: says_udp(tunnel, station),
                ..Traits::default()
            };
            (shown, own)
        }
    };
    let common = json!({
        "name": station.name(),
        "alive": health.all.is_alive,
        "history": history(&health.all),
        "extra": pages,
        "udp": own.udp,
        "uot": own.uot,
        "xudp": own.xudp,
        "tfo": own.tfo,
        "mptcp": own.mptcp,
        "smux": own.smux,
        "interface": own.interface,
        "routing-mark": own.mark,
        "provider-name": station.provider,
        "dialer-proxy": own.dialer,
    });
    if let (Value::Object(shown), Value::Object(common)) = (&mut shown, common) {
        shown.extend(common);
    }
    shown
}

fn status(ranges: &Ranges<u16>) -> String {
    let shown: Vec<_> = (ranges.0.iter())
        .map(|range| match (range.start(), range.end()) {
            (start, end) if start == end => start.to_string(),
            (start, end) => format!("{start}-{end}"),
        })
        .collect();
    if shown.is_empty() {
        "*".to_owned()
    } else {
        shown.join("/")
    }
}

fn kind_of(source: &Source) -> &'static str {
    match source {
        Source::Http { .. } => "HTTP",
        Source::File(_) => "File",
        Source::Inline => "Inline",
    }
}

/// How much of a subscription was used, as its server says: `upload=1; download=2; total=3; expire=4`.
fn usage(text: &str) -> Value {
    let mut shown = json!({"Upload": 0, "Download": 0, "Total": 0, "Expire": 0});
    let text = text.to_lowercase().replace(' ', "");
    for (name, value) in text.split(';').filter_map(|part| part.split_once('=')) {
        let whole = value.parse::<i64>().ok();
        let Some(value) = whole.or_else(|| value.parse::<f64>().ok().map(|value| value as i64))
        else {
            continue;
        };
        let name = match name {
            "upload" => "Upload",
            "download" => "Download",
            "total" => "Total",
            "expire" => "Expire",
            _ => continue,
        };
        shown[name] = value.into();
    }
    shown
}

/// Shows proxies that are tested together.
pub fn provider(tunnel: &Tunnel, provider: &Provider) -> Value {
    let proxies: Vec<_> = (provider.stations().iter())
        .map(|one| station(tunnel, one))
        .collect();
    let mut shown = json!({
        "name": provider.name,
        "type": "Proxy",
        "vehicleType": "Compatible",
        "proxies": proxies,
        "testUrl": provider.url(),
        "expectedStatus": status(provider.expected()),
        "updatedAt": NEVER,
    });
    if let ProxySource::Profile(_) = provider.source {
        let file = provider.file();
        shown["vehicleType"] = kind_of(file.source()).into();
        shown["updatedAt"] = moment(file.updated());
        if let Some(text) = tunnel.store.get().usage.get(&provider.name)
            && matches!(file.source(), Source::Http { .. })
        {
            shown["subscriptionInfo"] = usage(text);
        }
    }
    shown
}

/// Shows a rule set.
pub fn rule_provider(tunnel: &Tunnel, source: &RuleSource) -> Value {
    let Some(provider) = tunnel.config().rule_providers.get(&source.name) else {
        return Value::Null;
    };
    let file = source.file();
    let format = match provider.format {
        _ if *file.source() == Source::Inline => "",
        Format::Yaml => "YamlRule",
        Format::Text => "TextRule",
        Format::Mrs => "MrsRule",
    };
    let mut shown = json!({
        "name": source.name,
        "type": "Rule",
        "vehicleType": kind_of(file.source()),
        "behavior": provider.behavior.shown(),
        "format": format,
        "ruleCount": provider.rules.get().count(),
        "updatedAt": moment(file.updated()),
    });
    if !provider.payload.is_empty() {
        shown["payload"] = json!(provider.payload);
    }
    shown
}

/// Shows a rule of the profile, with how often it was looked at.
pub fn rule((at, rule): (usize, &Rule), count: &Count) -> Value {
    json!({
        "index": at,
        "type": rule.kind().name(),
        "payload": rule.payload(),
        "proxy": rule.target(),
        "size": rule.size().map_or(-1, |size| size as i64),
        "extra": {
            "disabled": count.is_off,
            "hitCount": count.hits.0,
            "hitAt": moment_since_1970(count.hits.1),
            "missCount": count.misses.0,
            "missAt": moment_since_1970(count.misses.1),
        },
    })
}

fn inbound(inbound: Inbound) -> &'static str {
    use Inbound as I;
    match inbound {
        I::Http => "HTTP",
        I::Https => "HTTPS",
        I::Socks4 => "Socks4",
        I::Socks5 => "Socks5",
        I::Shadowsocks => "ShadowSocks",
        I::Snell => "Snell",
        I::Vmess => "Vmess",
        I::Vless => "Vless",
        I::Redir => "Redir",
        I::Tproxy => "TProxy",
        I::Trojan => "Trojan",
        I::Tunnel => "Tunnel",
        I::Tun => "Tun",
        I::Tuic => "Tuic",
        I::Hysteria2 => "Hysteria2",
        I::AnyTls => "AnyTLS",
        I::Mieru => "Mieru",
        I::Sudoku => "Sudoku",
        I::TrustTunnel => "TrustTunnel",
        I::Naive => "Naive",
        I::ShadowQuic => "ShadowQuic",
        I::Inner => "Inner",
    }
}

/// Shows a connection that is open.
fn connection(open: &Open) -> Value {
    let session = &open.session;
    let connection: &Connection = &session.connection;
    let ip = |ip: Option<IpAddr>| ip.map_or_else(String::new, |ip| ip.to_string());
    let [from, to] = &connection.found;
    let metadata = json!({
        "network": match connection.network {
            Network::Tcp => "tcp",
            Network::Udp => "udp",
        },
        "type": inbound(connection.inbound),
        "sourceIP": ip(connection.src_ip),
        "destinationIP": ip(connection.dst_ip),
        "sourceGeoIP": from.countries.get(),
        "destinationGeoIP": to.countries.get(),
        "sourceIPASN": from.asn.get().map_or("", String::as_str),
        "destinationIPASN": to.asn.get().map_or("", String::as_str),
        "sourcePort": connection.src_port.to_string(),
        "destinationPort": connection.dst_port.to_string(),
        "inboundIP": ip(session.in_ip),
        "inboundPort": connection.in_port.to_string(),
        "inboundName": connection.in_name,
        "inboundUser": connection.in_user,
        "rematchName": connection.rematch_name,
        "host": connection.host,
        "dnsMode": match session.names_by {
            NamesBy::Client => "normal",
            NamesBy::FakeIp => "fake-ip",
            NamesBy::Mapping => "redir-host",
            NamesBy::Hosts => "hosts",
        },
        "uid": connection.uid,
        "process": connection.process,
        "processPath": connection.process_path,
        "specialProxy": session.special_proxy,
        "specialRules": session.special_rules,
        "remoteDestination": ip(open.remote),
        "dscp": connection.dscp,
        "sniffHost": connection.sniffed_host,
    });
    let (rule, payload) = match &open.rule {
        Some((kind, payload)) => (kind.name(), &**payload),
        None => ("", ""),
    };
    json!({
        "id": open.id.to_string(),
        "metadata": metadata,
        "upload": open.traffic.up.load(Ordering::Relaxed),
        "download": open.traffic.down.load(Ordering::Relaxed),
        "start": written(open.start),
        "chains": open.chain,
        "providerChains": open.providers,
        "rule": rule,
        "rulePayload": payload,
    })
}

/// Shows all connections that are open.
pub fn connections(connections: &Connections) -> Value {
    let all: Vec<_> = connections
        .all()
        .iter()
        .map(|one| connection(one))
        .collect();
    json!({
        "downloadTotal": connections.total.down.load(Ordering::Relaxed),
        "uploadTotal": connections.total.up.load(Ordering::Relaxed),
        "connections": Some(all).filter(|all| !all.is_empty()),
        "memory": memory(),
    })
}

/// Leaves out what is nothing, but for some fields.
fn without_nothing(shown: Value, stay: &[&str]) -> Value {
    let Value::Object(fields) = shown else {
        return shown;
    };
    let is_nothing = |value: &Value| match value {
        Value::Null => true,
        Value::Bool(value) => !value,
        Value::Number(value) => value.as_f64() == Some(0.0),
        Value::String(text) => text.is_empty(),
        Value::Array(all) => all.is_empty(),
        Value::Object(fields) => fields.is_empty(),
    };
    let fields = fields.into_iter();
    fields
        .filter(|(name, value)| stay.contains(&&**name) || !is_nothing(value))
        .collect()
}

/// Shows the general settings, as they are now.
pub fn settings(tunnel: &Tunnel, open_ports: &[(&'static str, u16)]) -> Value {
    let (config, now): (&Config, &Profile) = (tunnel.config(), &tunnel.settings());
    let mut tun = now.tun.json();
    let (address, bits) = config.tun_address;
    tun["inet4-address"] = json!([format!("{address}/{bits}")]);
    let stay = [
        "enable",
        "device",
        "stack",
        "dns-mode",
        "dns-hijack",
        "auto-route",
        "auto-detect-interface",
        "file-descriptor",
    ];
    let port = |name: &str| {
        let open = open_ports.iter().find(|(known, _)| *known == name);
        open.map_or(0, |(_, port)| *port)
    };
    let users: Vec<_> = config.users.iter().map(|(name, _)| name).collect();
    // Nobody set these two if there is nothing in them, and then the reference has no list at all.
    let some = |all: Value| {
        if all.as_array().is_some_and(Vec::is_empty) {
            Value::Null
        } else {
            all
        }
    };
    json!({
        "port": port("port"),
        "socks-port": port("socks-port"),
        "redir-port": 0,
        "tproxy-port": 0,
        "mixed-port": port("mixed-port"),
        "tun": without_nothing(tun, &stay),
        "tuic-server": {
            "enable": false,
            "listen": "",
            "certificate": "",
            "private-key": "",
            "ech-key": "",
            "mux-option": {"brutal": {"enabled": false}},
        },
        "ss-config": "",
        "vmess-config": "",
        "authentication": Some(users).filter(|users| !users.is_empty()),
        "skip-auth-prefixes": some(now.skip_auth_prefixes.json()),
        "lan-allowed-ips": some(now.lan_allowed_ips.json()),
        "lan-disallowed-ips": some(now.lan_disallowed_ips.json()),
        "allow-lan": now.allow_lan,
        "bind-address": now.bind_address,
        "inbound-tfo": now.inbound_tfo,
        "inbound-mptcp": now.inbound_mptcp,
        "mode": tunnel.mode().name(),
        "unified-delay": now.unified_delay,
        "log-level": tunnel.log.level().name(),
        "ipv6": now.ipv6,
        "interface-name": now.interface_name,
        "routing-mark": now.routing_mark,
        "geox-url": {
            "geo-ip": now.geox_url.geoip,
            "mmdb": now.geox_url.mmdb,
            "asn": now.geox_url.asn,
            "geo-site": now.geox_url.geosite,
        },
        "geo-auto-update": now.geo_auto_update,
        "geo-update-interval": now.geo_update_interval,
        "geodata-mode": now.geodata_mode,
        "geodata-loader": now.geodata_loader,
        "geosite-matcher": match &*now.geosite_matcher {
            "mph" | "hybrid" => "mph",
            _ => "succinct",
        },
        "tcp-concurrent": now.tcp_concurrent,
        "find-process-mode": now.find_process_mode.name(),
        "sniffing": now.sniffer.enable,
        "global-ua": now.global_ua,
        "etag-support": now.etag_support,
        "keep-alive-idle": now.keep_alive_idle,
        "keep-alive-interval": now.keep_alive_interval,
        "disable-keep-alive": now.disable_keep_alive,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{status, usage, without_nothing};

    #[test]
    fn what_a_server_says_of_use_is_read() {
        let text = "Upload=1; download=2.5e3;total=x; expire=; other=9;broken";
        let wanted = json!({"Upload": 1, "Download": 2500, "Total": 0, "Expire": 0});
        assert_eq!(usage(text), wanted);
    }

    #[test]
    fn ranges_and_fields_are_shown() {
        assert_eq!(
            status(&crate::rules::ranges("200/300-302").unwrap()),
            "200/300-302"
        );
        assert_eq!(status(&crate::rules::ranges("").unwrap()), "*");
        let shown = without_nothing(
            json!({"a": 0, "b": "", "c": [], "d": false, "e": 1}),
            &["d"],
        );
        assert_eq!(shown, json!({"d": false, "e": 1}));
    }
}
