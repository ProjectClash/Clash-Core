//! The fields of a profile as they are written, before anything is made of them.

use std::net::{IpAddr, Ipv6Addr};

use super::decode::{Decode, Decoder, Fatal, read_into};
pub use super::decode::{MaybeAddress, Ordered, Prefix};
use super::value::{Map, Value};
use crate::Error;
use crate::age::{self, Keys};
use crate::net::{self, ANY_V4, ANY_V6};
use crate::yaml::Node;

/// The release of mihomo that profiles are read like.
pub const COMPATIBLE_WITH: &str = "v1.19.36";

const GEODATA: &str = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/";
/// The address of the tunnel, which no network uses.
const TUN_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1));

impl Profile {
    /// Reads a profile. What it does not name keeps its usual value.
    ///
    /// # Errors
    /// Returns everything that does not fit its field, or where the text is no YAML.
    pub fn read(text: &[u8]) -> Result<Self, Error> {
        Self::read_encrypted(text, &Keys::default())
    }

    /// Reads a profile that may be encrypted with age.
    ///
    /// # Errors
    /// Returns why no key opens it, or the same as for one that is not encrypted.
    pub fn read_encrypted(text: &[u8], keys: &Keys) -> Result<Self, Error> {
        let mut profile = Self::default();
        read_into(&age::decrypt(text, keys)?, &mut profile)?;
        Ok(profile)
    }
}

fn strings(all: &[&str]) -> Vec<String> {
    all.iter().map(|&text| text.to_owned()).collect()
}

words! {
    /// Which connections the rules decide on.
    Mode as "tunnel.TunnelMode", or "invalid mode" {
        /// None: all go to the group `GLOBAL`.
        Global = "global",
        /// All.
        #[default]
        Rule = "rule",
        /// None: all go out directly.
        Direct = "direct",
    }

    /// How much is logged.
    #[allow(missing_docs, reason = "the names say it")]
    LogLevel as "log.LogLevel", or "invalid log-level" {
        Debug = "debug",
        #[default]
        Info = "info",
        Warning = "warning",
        Error = "error",
        Silent = "silent",
    }

    /// When the process that owns a connection is looked up.
    FindProcessMode as "process.FindProcessMode", or "invalid find process mode" {
        /// When a rule asks for it.
        #[default]
        Strict = "strict",
        /// For every connection.
        Always = "always",
        /// Never.
        Off = "off",
    }

    /// How the core answers DNS queries itself.
    DnsMode as "constant.DNSMode", or "invalid mode" {
        /// With what the servers answer.
        Normal = "normal",
        /// With made-up addresses that stand for names.
        FakeIp = "fake-ip",
        /// As `Normal`, noting which name an address was given for.
        #[default]
        RedirHost = "redir-host",
    }

    /// What `fake-ip-filter` lists.
    FilterMode as "constant.FilterMode", or "invalid mode" {
        /// The names that get no made-up address.
        #[default]
        BlackList = "blacklist",
        /// The only names that get one.
        WhiteList = "whitelist",
        /// Rules that say which get one.
        Rule = "rule",
    }

    /// What turns the packets of the tunnel into connections.
    #[allow(missing_docs, reason = "the names are those of the profile")]
    TunStack as "constant.TUNStack", or "invalid tun stack" {
        Gvisor = "gVisor",
        System = "System",
        Mixed = "Mixed",
        #[default]
        Mips = "Mips",
    }
}

settings! {
    /// Which web pages may use the API.
    Cors as "config.RawCors" {
        allow_origins: Vec<String> = "allow-origins" or strings(&["*"]),
        allow_private_network: bool = "allow-private-network" or true,
    }

    /// `dns`
    Dns as "config.RawDNS" {
        enable: bool = "enable",
        prefer_h3: bool = "prefer-h3",
        ipv6: bool = "ipv6",
        ipv6_timeout: usize = "ipv6-timeout" or 100,
        use_hosts: bool = "use-hosts" or true,
        use_system_hosts: bool = "use-system-hosts" or true,
        respect_rules: bool = "respect-rules",
        nameserver: Vec<String> = "nameserver" or strings(&["https://doh.pub/dns-query", "tls://223.5.5.5:853"]),
        fallback: Vec<String> = "fallback",
        fallback_filter: FallbackFilter = "fallback-filter",
        fallback_lazy_query: bool = "fallback-lazy-query",
        listen: String = "listen",
        listen_routing_mark: isize = "listen-routing-mark",
        enhanced_mode: DnsMode = "enhanced-mode",
        fake_ip_range: String = "fake-ip-range" or "198.18.0.1/16".to_owned(),
        fake_ip_range6: String = "fake-ip-range6",
        fake_ip_filter: Vec<String> = "fake-ip-filter" or strings(&["dns.msftncsi.com", "www.msftncsi.com", "www.msftconnecttest.com"]),
        fake_ip_filter_mode: FilterMode = "fake-ip-filter-mode",
        fake_ip_disable_mapping: bool = "fake-ip-disable-mapping",
        fake_ip_ttl: isize = "fake-ip-ttl" or 1,
        default_nameserver: Vec<String> = "default-nameserver" or strings(&["114.114.114.114", "223.5.5.5", "8.8.8.8", "1.0.0.1"]),
        cache_algorithm: String = "cache-algorithm",
        cache_max_size: isize = "cache-max-size",
        nameserver_policy: Ordered = "nameserver-policy",
        proxy_server_nameserver: Vec<String> = "proxy-server-nameserver",
        proxy_server_nameserver_policy: Ordered = "proxy-server-nameserver-policy",
        direct_nameserver: Vec<String> = "direct-nameserver",
        direct_nameserver_follow_policy: bool = "direct-nameserver-follow-policy",
    }

    /// Which answers are taken from `fallback`.
    FallbackFilter as "config.RawFallbackFilter" {
        geoip: bool = "geoip" or true,
        geoip_code: String = "geoip-code" or "CN".to_owned(),
        ipcidr: Vec<String> = "ipcidr",
        domain: Vec<String> = "domain",
        geosite: Vec<String> = "geosite",
    }

    /// What only Clash for Android reads.
    ClashForAndroid as "config.RawClashForAndroid" {
        append_system_dns: bool = "append-system-dns",
        ui_subtitle_pattern: String = "ui-subtitle-pattern",
    }

    /// `ntp`
    Ntp as "config.RawNTP" {
        enable: bool = "enable",
        server: String = "server" or "time.apple.com".to_owned(),
        port: isize = "port" or 123,
        interval: isize = "interval" or 30,
        dialer_proxy: String = "dialer-proxy",
        write_to_system: bool = "write-to-system",
    }

    /// `tun`
    Tun as "config.RawTun" {
        enable: bool = "enable",
        device: String = "device",
        stack: TunStack = "stack",
        dns_mode: String = "dns-mode",
        dns_hijack: Vec<String> = "dns-hijack" or strings(&["0.0.0.0:53"]),
        auto_route: bool = "auto-route" or true,
        auto_detect_interface: bool = "auto-detect-interface" or true,
        mtu: u32 = "mtu",
        gso: bool = "gso",
        gso_max_size: u32 = "gso-max-size",
        inet6_address: Vec<Prefix> = "inet6-address" or vec![Prefix(Some((TUN_V6, 126)))],
        iproute2_table_index: isize = "iproute2-table-index",
        iproute2_rule_index: isize = "iproute2-rule-index",
        auto_redirect: bool = "auto-redirect",
        auto_redirect_input_mark: u32 = "auto-redirect-input-mark",
        auto_redirect_output_mark: u32 = "auto-redirect-output-mark",
        auto_redirect_iproute2_fallback_rule_index: isize = "auto-redirect-iproute2-fallback-rule-index",
        loopback_address: Vec<MaybeAddress> = "loopback-address",
        strict_route: bool = "strict-route",
        route_address: Vec<Prefix> = "route-address",
        route_address_set: Vec<String> = "route-address-set",
        route_exclude_address: Vec<Prefix> = "route-exclude-address",
        route_exclude_address_set: Vec<String> = "route-exclude-address-set",
        include_interface: Vec<String> = "include-interface",
        exclude_interface: Vec<String> = "exclude-interface",
        include_uid: Vec<u32> = "include-uid",
        include_uid_range: Vec<String> = "include-uid-range",
        exclude_uid: Vec<u32> = "exclude-uid",
        exclude_uid_range: Vec<String> = "exclude-uid-range",
        exclude_src_port: Vec<u16> = "exclude-src-port",
        exclude_src_port_range: Vec<String> = "exclude-src-port-range",
        exclude_dst_port: Vec<u16> = "exclude-dst-port",
        exclude_dst_port_range: Vec<String> = "exclude-dst-port-range",
        include_android_user: Vec<isize> = "include-android-user",
        include_package: Vec<String> = "include-package",
        exclude_package: Vec<String> = "exclude-package",
        include_mac_address: Vec<String> = "include-mac-address",
        exclude_mac_address: Vec<String> = "exclude-mac-address",
        endpoint_independent_nat: bool = "endpoint-independent-nat",
        udp_timeout: i64 = "udp-timeout",
        icmp_timeout: i64 = "icmp-timeout",
        disable_icmp_forwarding: bool = "disable-icmp-forwarding",
        congestion_controller: String = "congestion-controller",
        file_descriptor: isize = "file-descriptor",
        inet4_route_address: Vec<Prefix> = "inet4-route-address",
        inet6_route_address: Vec<Prefix> = "inet6-route-address",
        inet4_route_exclude_address: Vec<Prefix> = "inet4-route-exclude-address",
        inet6_route_exclude_address: Vec<Prefix> = "inet6-route-exclude-address",
        recvmsgx: bool = "recvmsgx" or true,
        sendmsgx: bool = "sendmsgx",
        processors_per_channel: isize = "processors-per-channel" or 1,
    }

    /// `tuic-server`
    TuicServer as "config.RawTuicServer" {
        enable: bool = "enable",
        listen: String = "listen",
        token: Vec<String> = "token",
        users: Map<String> = "users",
        certificate: String = "certificate",
        private_key: String = "private-key",
        congestion_controller: String = "congestion-controller",
        max_idle_time: isize = "max-idle-time" or 15000,
        authentication_timeout: isize = "authentication-timeout" or 1000,
        alpn: Vec<String> = "alpn" or strings(&["h3"]),
        max_udp_relay_packet_size: isize = "max-udp-relay-packet-size" or 1500,
        cwnd: isize = "cwnd",
    }

    /// `iptables`
    IpTables as "config.RawIPTables" {
        enable: bool = "enable",
        inbound_interface: String = "inbound-interface" or "lo".to_owned(),
        bypass: Vec<String> = "bypass",
        dns_redirect: bool = "dns-redirect" or true,
    }

    /// `experimental`
    Experimental as "config.RawExperimental" {
        fingerprints: Vec<String> = "fingerprints",
        quic_go_disable_gso: bool = "quic-go-disable-gso",
        quic_go_disable_ecn: bool = "quic-go-disable-ecn" or true,
        dialer_ip4p_convert: bool = "dialer-ip4p-convert",
    }

    /// What is kept from one run to the next.
    Stored as "config.RawProfile" {
        store_selected: bool = "store-selected" or true,
        store_fake_ip: bool = "store-fake-ip",
    }

    /// Where the geodata files come from.
    GeoUrls as "config.RawGeoXUrl" {
        geoip: String = "geoip" or format!("{GEODATA}geoip.dat"),
        mmdb: String = "mmdb" or format!("{GEODATA}geoip.metadb"),
        asn: String = "asn" or format!("{GEODATA}GeoLite2-ASN.mmdb"),
        geosite: String = "geosite" or format!("{GEODATA}geosite.dat"),
    }

    /// `sniffer`
    Sniffer as "config.RawSniffer" {
        enable: bool = "enable",
        override_destination: bool = "override-destination" or true,
        sniffing: Vec<String> = "sniffing",
        force_domain: Vec<String> = "force-domain",
        skip_src_address: Vec<String> = "skip-src-address",
        skip_dst_address: Vec<String> = "skip-dst-address",
        skip_domain: Vec<String> = "skip-domain",
        port_whitelist: Vec<String> = "port-whitelist",
        force_dns_mapping: bool = "force-dns-mapping" or true,
        parse_pure_ip: bool = "parse-pure-ip" or true,
        sniff: Map<Sniffing> = "sniff",
    }

    /// How one protocol is sniffed.
    Sniffing as "config.RawSniffingConfig" {
        ports: Vec<String> = "ports",
        override_destination: Option<bool> = "override-destination",
    }

    /// `tls`
    Tls as "config.RawTLS" {
        certificate: String = "certificate",
        private_key: String = "private-key",
        client_auth_type: String = "client-auth-type",
        client_auth_cert: String = "client-auth-cert",
        ech_key: String = "ech-key",
        custom_certifactes: Vec<String> = "custom-certifactes",
    }

    /// A whole profile, as it is written.
    Profile as "config.RawConfig" {
        port: isize = "port",
        socks_port: isize = "socks-port",
        redir_port: isize = "redir-port",
        tproxy_port: isize = "tproxy-port",
        mixed_port: isize = "mixed-port",
        ss_config: String = "ss-config",
        vmess_config: String = "vmess-config",
        inbound_tfo: bool = "inbound-tfo",
        inbound_mptcp: bool = "inbound-mptcp",
        authentication: Vec<String> = "authentication",
        skip_auth_prefixes: Vec<Prefix> = "skip-auth-prefixes",
        lan_allowed_ips: Vec<Prefix> = "lan-allowed-ips" or vec![Prefix(Some((ANY_V4, 0))), Prefix(Some((ANY_V6, 0)))],
        lan_disallowed_ips: Vec<Prefix> = "lan-disallowed-ips",
        allow_lan: bool = "allow-lan",
        bind_address: String = "bind-address" or "*".to_owned(),
        mode: Mode = "mode",
        unified_delay: bool = "unified-delay",
        log_level: LogLevel = "log-level",
        ipv6: bool = "ipv6" or true,
        external_controller: String = "external-controller",
        external_controller_routing_mark: isize = "external-controller-routing-mark",
        external_controller_pipe: String = "external-controller-pipe",
        external_controller_unix: String = "external-controller-unix",
        external_controller_tls: String = "external-controller-tls",
        external_controller_cors: Cors = "external-controller-cors",
        external_ui: String = "external-ui",
        external_ui_url: String = "external-ui-url" or "https://github.com/MetaCubeX/metacubexd/archive/refs/heads/gh-pages.zip".to_owned(),
        external_ui_name: String = "external-ui-name",
        external_doh_server: String = "external-doh-server",
        secret: String = "secret",
        interface_name: String = "interface-name",
        routing_mark: isize = "routing-mark",
        tunnels: Vec<Tunnel> = "tunnels",
        geo_auto_update: bool = "geo-auto-update",
        geo_update_interval: isize = "geo-update-interval" or 24,
        geodata_mode: bool = "geodata-mode",
        geodata_loader: String = "geodata-loader" or "memconservative".to_owned(),
        geosite_matcher: String = "geosite-matcher",
        tcp_concurrent: bool = "tcp-concurrent",
        find_process_mode: FindProcessMode = "find-process-mode",
        global_client_fingerprint: String = "global-client-fingerprint",
        global_ua: String = "global-ua" or format!("clash.meta/{COMPATIBLE_WITH}"),
        etag_support: bool = "etag-support" or true,
        keep_alive_idle: isize = "keep-alive-idle",
        keep_alive_interval: isize = "keep-alive-interval",
        disable_keep_alive: bool = "disable-keep-alive",
        proxy_providers: Map<Map<Value>> = "proxy-providers",
        rule_providers: Map<Map<Value>> = "rule-providers",
        proxies: Vec<Map<Value>> = "proxies",
        proxy_groups: Vec<Map<Value>> = "proxy-groups",
        rules: Vec<String> = "rules",
        sub_rules: Map<Vec<String>> = "sub-rules",
        listeners: Vec<Map<Value>> = "listeners",
        hosts: Map<Value> = "hosts",
        dns: Dns = "dns",
        ntp: Ntp = "ntp",
        tun: Tun = "tun",
        tuic_server: TuicServer = "tuic-server",
        iptables: IpTables = "iptables",
        experimental: Experimental = "experimental",
        profile: Stored = "profile",
        geox_url: GeoUrls = "geox-url",
        sniffer: Sniffer = "sniffer",
        tls: Tls = "tls",
        clash_for_android: ClashForAndroid = "clash-for-android",
    }

    /// A port that leads to one address, written as a map.
    TunnelFields as "config.tunnel" {
        network: Vec<String> = "network",
        address: String = "address",
        target: String = "target",
        proxy: String = "proxy",
    }
}

/// A port that leads to one address: a map, or `tcp/udp,127.0.0.1:53,192.0.2.1:53,proxy`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Tunnel(pub TunnelFields);

impl Decode for Tunnel {
    fn name() -> String {
        "config.Tunnel".to_owned()
    }

    fn decode(&mut self, node: &Node, decoder: &mut Decoder) -> Result<bool, Fatal> {
        let Some((value, _)) = node.scalar()? else {
            *self = Self::default();
            let errors = decoder.errors();
            let read = self.0.decode(node, decoder)?;
            return Ok(read && decoder.errors() == errors);
        };
        let mut line = String::new();
        if value == crate::yaml::Value::Null || !line.decode(node, decoder)? {
            return Ok(false);
        }
        let parts: Vec<_> = line.split(',').map(str::trim).collect();
        let (network, address, target, proxy) = match parts[..] {
            [network, address, target] => (network, address, target, ""),
            [network, address, target, proxy] => (network, address, target, proxy),
            _ => return Err(format!("invalid tunnel config {line}")),
        };
        let network = strings(&network.split('/').collect::<Vec<_>>());
        for name in &network {
            if name != "tcp" && name != "udp" {
                return Err(format!("invalid tunnel network {name}"));
            }
        }
        for address in [address, target] {
            if net::split_host_port(address).is_err() {
                return Err(format!("invalid tunnel target or address {address}"));
            }
        }
        self.0 = TunnelFields {
            network,
            address: address.to_owned(),
            target: target.to_owned(),
            proxy: proxy.to_owned(),
        };
        Ok(true)
    }
}
