//! `listeners`: the ways into the core beside those of the general ports.
#![allow(missing_docs, reason = "named as in the profile")]

use super::decode::{MaybeAddress, Prefix};
use super::fields::{self, Names};
use super::raw::TunStack;
use super::{Map, Value};
use crate::Error;
use crate::error::error;
use crate::net::{self, Address};
use crate::rules::{Ranges, ranges};

/// One of `listeners`.
#[derive(Clone, Debug, PartialEq)]
pub struct Listener {
    /// Where it listens.
    pub address: Address,
    /// The ports it listens on. None for any that is free.
    pub ports: Ranges<u16>,
    /// What it is told, by its type.
    pub options: ListenerOptions,
}

impl Listener {
    /// Its name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.options.common().name
    }

    pub(super) fn read(map: &Map<Value>) -> Result<Self, Error> {
        let Some(Value::Text(kind)) = map.get("type") else {
            return error("missing type");
        };
        let Some(options) = ListenerOptions::read(kind, map).map_err(Error)? else {
            return error(format!("unsupport proxy type: {kind}"));
        };
        let common = options.common();
        let listen = match common.listen.as_str() {
            "" => "0.0.0.0",
            listen => listen,
        };
        Ok(Self {
            address: net::address(listen).map_err(Error)?,
            ports: ranges(&common.port)?,
            options,
        })
    }
}

macro_rules! listener_options {
    ($($kind:ident = $name:literal,)+) => {
        /// What a listener is told, by its type.
        #[derive(Clone, Debug, PartialEq)]
        pub enum ListenerOptions { $($kind(Box<$kind>),)+ }

        impl ListenerOptions {
            /// Reads the fields of a listener. Gives nothing for a type that is none.
            pub(crate) fn read(kind: &str, map: &Map<Value>) -> Result<Option<Self>, String> {
                Ok(Some(match kind {
                    $($name => {
                        let mut options = Box::<$kind>::default();
                        fields::read(map, Names::AnyDash, &mut *options)?;
                        Self::$kind(options)
                    })+
                    _ => return Ok(None),
                }))
            }

            /// What listeners of all types have.
            #[must_use]
            pub fn common(&self) -> &Common {
                match self { $(Self::$kind(options) => &options.common,)+ }
            }

            /// The name of the type in a profile.
            #[must_use]
            pub fn kind(&self) -> &'static str {
                match self { $(Self::$kind(_) => $name,)+ }
            }

            #[cfg(test)]
            pub(crate) fn json(&self) -> serde_json::Value {
                use super::tests::Json as _;
                match self { $(Self::$kind(options) => options.json(),)+ }
            }
        }
    };
}

listener_options! {
    Socks = "socks",
    Http = "http",
    Tproxy = "tproxy",
    Redir = "redir",
    Mixed = "mixed",
    Tunnel = "tunnel",
    Tun = "tun",
    Shadowsocks = "shadowsocks",
    Snell = "snell",
    Vmess = "vmess",
    Vless = "vless",
    Trojan = "trojan",
    Hysteria2 = "hysteria2",
    Hysteria2RealmServer = "hysteria2-realm",
    Tuic = "tuic",
    ShadowQuic = "shadowquic",
    AnyTls = "anytls",
    Mieru = "mieru",
    Sudoku = "sudoku",
    TrustTunnel = "trusttunnel",
    Naive = "naive",
}

fields! {
    AnyTls as "inbound.AnyTLSOption" {
        ..common: Common,
        users: Map<String> = "users",
        certificate: String = "certificate",
        private_key: String = "private-key",
        client_auth_type: String = "client-auth-type",
        client_auth_cert: String = "client-auth-cert",
        ech_key: String = "ech-key",
        shadow_tls: Option<Box<ShadowTls>> = "shadow-tls",
        res_tls: Option<Box<Restls>> = "res-tls",
        jls_config: Option<Box<Jls>> = "jls-config",
        allow_insecure: bool = "allow-insecure",
        padding_scheme: String = "padding-scheme",
    }

    /// Who may log in.
    User as "inbound.AuthUser" {
        username: String = must "username",
        password: String = must "password",
    }

    /// What every listener has.
    Common as "inbound.BaseOption" {
        name: String = must "name",
        listen: String = "listen",
        port: String = "port",
        rule: String = "rule",
        proxy: String = "proxy",
        routing_mark: isize = "routing-mark",
    }

    Http as "inbound.HTTPOption" {
        ..common: Common,
        users: Option<Vec<User>> = "users",
        certificate: String = "certificate",
        private_key: String = "private-key",
        client_auth_type: String = "client-auth-type",
        client_auth_cert: String = "client-auth-cert",
        ech_key: String = "ech-key",
        reality_config: Option<Box<Reality>> = "reality-config",
    }

    Hysteria2 as "inbound.Hysteria2Option" {
        ..common: Common,
        users: Map<String> = "users",
        obfs: String = "obfs",
        obfs_password: String = "obfs-password",
        obfs_min_packet_size: isize = "obfs-min-packet-size",
        obfs_max_packet_size: isize = "obfs-max-packet-size",
        certificate: String = must "certificate",
        private_key: String = must "private-key",
        client_auth_type: String = "client-auth-type",
        client_auth_cert: String = "client-auth-cert",
        ech_key: String = "ech-key",
        max_idle_time: isize = "max-idle-time",
        alpn: Vec<String> = "alpn",
        up: String = "up",
        down: String = "down",
        ignore_client_bandwidth: bool = "ignore-client-bandwidth",
        masquerade: String = "masquerade",
        cwnd: isize = "cwnd",
        bbr_profile: String = "bbr-profile",
        udp_mtu: isize = "udp-mtu",
        mux_option: Option<Box<Mux>> = "mux-option",
        realm_opts: Option<Box<Hysteria2Realm>> = "realm-opts",
        initial_stream_receive_window: u64 = "initial-stream-receive-window",
        max_stream_receive_window: u64 = "max-stream-receive-window",
        initial_connection_receive_window: u64 = "initial-connection-receive-window",
        max_connection_receive_window: u64 = "max-connection-receive-window",
    }

    Hysteria2Realm as "inbound.Hysteria2RealmOption" {
        enable: bool = "enable",
        server_url: String = "server-url",
        token: String = "token",
        realm_id: String = "realm-id",
        stun_servers: Vec<String> = "stun-servers",
        sni: String = "sni",
        skip_cert_verify: bool = "skip-cert-verify",
        name_cert_verify: String = "name-cert-verify",
        fingerprint: String = "fingerprint",
        certificate: String = "certificate",
        private_key: String = "private-key",
        alpn: Vec<String> = "alpn",
        proxy: String = "proxy",
    }

    Hysteria2RealmServer as "inbound.Hysteria2RealmServerOption" {
        ..common: Common,
        token: String = must "token",
        max_realms: isize = "max-realms" or 65536,
        max_realms_per_ip: isize = "max-realms-per-ip" or 4,
        trusted_proxy_header: String = "trusted-proxy-header",
        realm_name_pattern: String = "realm-name-pattern" or "^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$".to_owned(),
        certificate: String = "certificate",
        private_key: String = "private-key",
        client_auth_type: String = "client-auth-type",
        client_auth_cert: String = "client-auth-cert",
        ech_key: String = "ech-key",
        alpn: Vec<String> = "alpn" or vec!["h2".to_owned(), "http/1.1".to_owned()],
    }

    Jls as "inbound.JLSConfig" {
        enable: bool = must "enable",
        users: Vec<JlsUser> = must "users",
        sni: String = "sni",
        dest: String = must "dest",
        alpn: Vec<String> = "alpn",
        proxy: String = "proxy",
        rate_limit: u64 = "rate-limit",
    }

    JlsUser as "inbound.JLSUser" {
        username: String = must "username",
        password: String = must "password",
    }

    KcpTun as "inbound.KcpTun" {
        enable: bool = must "enable",
        key: String = "key",
        crypt: String = "crypt",
        mode: String = "mode",
        conn: isize = "conn",
        autoexpire: isize = "autoexpire",
        scavengettl: isize = "scavengettl",
        mtu: isize = "mtu",
        ratelimit: isize = "ratelimit",
        sndwnd: isize = "sndwnd",
        rcvwnd: isize = "rcvwnd",
        datashard: isize = "datashard",
        parityshard: isize = "parityshard",
        dscp: isize = "dscp",
        nocomp: bool = "nocomp",
        acknodelay: bool = "acknodelay",
        nodelay: isize = "nodelay",
        interval: isize = "interval",
        resend: isize = "resend",
        nc: isize = "nc",
        sockbuf: isize = "sockbuf",
        smuxver: isize = "smuxver",
        smuxbuf: isize = "smuxbuf",
        framesize: isize = "framesize",
        streambuf: isize = "streambuf",
        keepalive: isize = "keepalive",
    }

    Mekya as "inbound.MekyaConfig" {
        enable: bool = "enable",
        url: String = "url",
        h2_pool_size: isize = "h2-pool-size",
        max_write_delay: isize = "max-write-delay",
        max_request_size: isize = "max-request-size",
        polling_interval_initial: isize = "polling-interval-initial",
        max_write_size: isize = "max-write-size",
        max_write_duration_ms: isize = "max-write-duration-ms",
        max_simultaneous_write_connection: isize = "max-simultaneous-write-connection",
        packet_writing_buffer: isize = "packet-writing-buffer",
        kcp: Option<Box<Mkcp>> = "kcp",
    }

    Mieru as "inbound.MieruOption" {
        ..common: Common,
        transport: String = must "transport",
        users: Map<String> = must "users",
        traffic_pattern: String = "traffic-pattern",
        user_hint_is_mandatory: bool = "user-hint-is-mandatory",
        tcp_idle_timeout: isize = "tcp-idle-timeout",
    }

    Mixed as "inbound.MixedOption" {
        ..common: Common,
        users: Option<Vec<User>> = "users",
        udp: bool = "udp" or true,
        certificate: String = "certificate",
        private_key: String = "private-key",
        client_auth_type: String = "client-auth-type",
        client_auth_cert: String = "client-auth-cert",
        ech_key: String = "ech-key",
        reality_config: Option<Box<Reality>> = "reality-config",
    }

    Mkcp as "inbound.MKCPConfig" {
        enable: bool = "enable",
        mtu: u32 = "mtu",
        tti: u32 = "tti",
        uplink_capacity: u32 = "uplink-capacity",
        downlink_capacity: u32 = "downlink-capacity",
        congestion: bool = "congestion",
        write_buffer: u32 = "write-buffer",
        read_buffer: u32 = "read-buffer",
        seed: String = "seed",
        header: String = "header",
    }

    Mux as "inbound.MuxOption" {
        padding: bool = "padding",
        brutal: Option<Box<Brutal>> = "brutal",
    }

    Brutal as "inbound.BrutalOptions" {
        enabled: bool = "enabled",
        up: String = "up",
        down: String = "down",
    }

    Naive as "inbound.NaiveOption" {
        ..common: Common,
        users: Option<Vec<User>> = must "users",
        certificate: String = "certificate",
        private_key: String = "private-key",
        client_auth_type: String = "client-auth-type",
        client_auth_cert: String = "client-auth-cert",
        ech_key: String = "ech-key",
        network: Vec<String> = "network",
        congestion_controller: String = "congestion-controller",
        cwnd: isize = "cwnd",
        bbr_profile: String = "bbr-profile",
    }

    Reality as "inbound.RealityConfig" {
        dest: String = must "dest",
        private_key: String = must "private-key",
        short_id: Vec<String> = must "short-id",
        server_names: Vec<String> = must "server-names",
        max_time_difference: isize = "max-time-difference",
        proxy: String = "proxy",
        limit_fallback_upload: Option<Box<RealityLimit>> = "limit-fallback-upload",
        limit_fallback_download: Option<Box<RealityLimit>> = "limit-fallback-download",
    }

    RealityLimit as "inbound.RealityLimitFallback" {
        after_bytes: u64 = "after-bytes",
        bytes_per_sec: u64 = "bytes-per-sec",
        burst_bytes_per_sec: u64 = "burst-bytes-per-sec",
    }

    Restls as "inbound.ResTLS" {
        enable: bool = must "enable",
        dest: String = must "dest",
        password: String = must "password",
        restls_script: String = "restls-script",
        min_record_len: isize = "min-record-len",
        rate_limit: u64 = "rate-limit",
        proxy: String = "proxy",
    }

    ShadowQuic as "inbound.ShadowQuicOption" {
        ..common: Common,
        users: Vec<ShadowQuicUser> = "users",
        jls_upstream: Option<Box<ShadowQuicUpstream>> = must "jls-upstream",
        alpn: Vec<String> = "alpn" or vec!["h3".to_owned()],
        quic_versions: Vec<String> = "quic-versions",
        zero_rtt: bool = "zero-rtt" or true,
        congestion_controller: String = "congestion-controller" or "bbr".to_owned(),
        up: String = "up",
        down: String = "down",
        ignore_client_bandwidth: bool = "ignore-client-bandwidth",
        max_idle_time: isize = "max-idle-time" or 30000,
        max_datagram_frame_size: isize = "max-datagram-frame-size" or 1400,
        recv_window_conn: isize = "recv-window-conn",
        recv_window: isize = "recv-window",
        disable_mtu_discovery: bool = "disable-mtu-discovery",
        cwnd: isize = "cwnd",
        bbr_profile: String = "bbr-profile",
        mux_option: Option<Box<Mux>> = "mux-option",
    }

    ShadowQuicUser as "inbound.ShadowQuicUser" {
        username: String = must "username",
        password: String = must "password",
    }

    ShadowQuicUpstream as "inbound.ShadowQuicJLSUpstream" {
        addr: String = must "addr",
        sni: String = "sni",
        proxy: String = "proxy",
        rate_limit: u64 = "rate-limit",
    }

    Shadowsocks as "inbound.ShadowSocksOption" {
        ..common: Common,
        password: String = "password",
        users: Map<String> = "users",
        cipher: String = must "cipher",
        udp: bool = "udp" or true,
        mux_option: Option<Box<Mux>> = "mux-option",
        shadow_tls: Option<Box<ShadowTls>> = "shadow-tls",
        res_tls: Option<Box<Restls>> = "res-tls",
        jls_config: Option<Box<Jls>> = "jls-config",
        kcp_tun: Option<Box<KcpTun>> = "kcp-tun",
        simple_obfs: Option<Box<SimpleObfs>> = "simple-obfs",
    }

    SimpleObfs as "inbound.SimpleObfs" {
        enable: bool = "enable",
        mode: String = "mode",
    }

    ShadowTls as "inbound.ShadowTLS" {
        enable: bool = must "enable",
        version: isize = "version",
        password: String = "password",
        users: Vec<ShadowTlsUser> = "users",
        handshake: Option<Box<ShadowTlsHandshake>> = "handshake",
        handshake_for_server_name: Map<ShadowTlsHandshake> = "handshake-for-server-name",
        strict_mode: bool = "strict-mode",
        wildcard_sni: String = "wildcard-sni",
    }

    ShadowTlsUser as "inbound.ShadowTLSUser" {
        name: String = "name",
        password: String = "password",
    }

    ShadowTlsHandshake as "inbound.ShadowTLSHandshakeOptions" {
        dest: String = must "dest",
        proxy: String = "proxy",
    }

    Snell as "inbound.SnellOption" {
        ..common: Common,
        psk: String = must "psk",
        version: isize = "version",
        mode: String = "mode",
        udp: bool = "udp" or true,
        obfs_opts: Option<Box<SnellObfs>> = "obfs-opts",
        shadow_tls: Option<Box<ShadowTls>> = "shadow-tls",
        res_tls: Option<Box<Restls>> = "res-tls",
        jls_config: Option<Box<Jls>> = "jls-config",
    }

    Socks as "inbound.SocksOption" {
        ..common: Common,
        users: Option<Vec<User>> = "users",
        udp: bool = "udp" or true,
        certificate: String = "certificate",
        private_key: String = "private-key",
        client_auth_type: String = "client-auth-type",
        client_auth_cert: String = "client-auth-cert",
        ech_key: String = "ech-key",
        reality_config: Option<Box<Reality>> = "reality-config",
    }

    Sudoku as "inbound.SudokuOption" {
        ..common: Common,
        key: String = must "key",
        aead_method: String = "aead-method",
        table_type: String = "table-type",
        handshake_timeout: Option<isize> = "handshake-timeout",
        enable_pure_downlink: Option<bool> = "enable-pure-downlink",
        custom_table: String = "custom-table",
        custom_tables: Vec<String> = "custom-tables",
        disable_http_mask: bool = "disable-http-mask",
        http_mask_mode: String = "http-mask-mode",
        path_root: String = "path-root",
        fallback: String = "fallback",
        httpmask: Option<Box<SudokuHttpMask>> = "httpmask",
        users: Vec<SudokuUser> = "users",
        padding_rate: f64 = "padding-rate",
        udp_mode: String = "udp-mode",
        mux_option: Option<Box<Mux>> = "mux-option",
    }

    SudokuUser as "inbound.SudokuUser" {
        key: String = must "key",
        alias: String = "alias",
    }

    SudokuHttpMask as "inbound.SudokuHTTPMaskOptions" {
        disable: bool = "disable",
        mode: String = "mode",
        path_root: String = "path-root",
    }

    TlsMirror as "inbound.TLSMirrorConfig" {
        primary_key: String = "primary-key",
        dest: String = "dest",
        proxy: String = "proxy",
        explicit_nonce_ciphersuites: Vec<u16> = "explicit-nonce-ciphersuites",
        defer_instance_derived_write_time: Option<Box<TlsMirrorTime>> = "defer-instance-derived-write-time",
        transport_layer_padding: Option<Box<TlsMirrorPadding>> = "transport-layer-padding",
        connection_enrolment: Option<Box<TlsMirrorEnrolment>> = "connection-enrolment",
        sequence_watermarking_enabled: bool = "sequence-watermarking-enabled",
    }

    TlsMirrorEnrolment as "inbound.TLSMirrorConnectionEnrolment" {
        primary_ingress_outbound: String = "primary-ingress-outbound",
        primary_egress_outbound: String = "primary-egress-outbound",
    }

    TlsMirrorTime as "inbound.TLSMirrorTimeSpec" {
        base_nanoseconds: u64 = "base-nanoseconds",
        uniform_random_multiplier_nanoseconds: u64 = "uniform-random-multiplier-nanoseconds",
    }

    TlsMirrorPadding as "inbound.TLSMirrorTransportLayerPadding" {
        enabled: bool = "enabled",
    }

    Tproxy as "inbound.TProxyOption" {
        ..common: Common,
        udp: bool = "udp" or true,
    }

    Trojan as "inbound.TrojanOption" {
        ..common: Common,
        users: Vec<TrojanUser> = must "users",
        ws_path: String = "ws-path",
        grpc_service_name: String = "grpc-service-name",
        certificate: String = "certificate",
        private_key: String = "private-key",
        client_auth_type: String = "client-auth-type",
        client_auth_cert: String = "client-auth-cert",
        ech_key: String = "ech-key",
        allow_insecure: bool = "allow-insecure",
        shadow_tls: Option<Box<ShadowTls>> = "shadow-tls",
        res_tls: Option<Box<Restls>> = "res-tls",
        jls_config: Option<Box<Jls>> = "jls-config",
        reality_config: Option<Box<Reality>> = "reality-config",
        mux_option: Option<Box<Mux>> = "mux-option",
        ss_option: Option<Box<TrojanSs>> = "ss-option",
    }

    TrojanUser as "inbound.TrojanUser" {
        username: String = "username",
        password: String = must "password",
    }

    TrojanSs as "inbound.TrojanSSOption" {
        enabled: bool = "enabled",
        method: String = "method",
        password: String = "password",
    }

    TrustTunnel as "inbound.TrustTunnelOption" {
        ..common: Common,
        users: Option<Vec<User>> = "users",
        certificate: String = must "certificate",
        private_key: String = must "private-key",
        client_auth_type: String = "client-auth-type",
        client_auth_cert: String = "client-auth-cert",
        ech_key: String = "ech-key",
        network: Vec<String> = "network",
        congestion_controller: String = "congestion-controller",
        cwnd: isize = "cwnd",
        bbr_profile: String = "bbr-profile",
    }

    Tuic as "inbound.TuicOption" {
        ..common: Common,
        token: Vec<String> = "token",
        users: Map<String> = "users",
        certificate: String = must "certificate",
        private_key: String = must "private-key",
        client_auth_type: String = "client-auth-type",
        client_auth_cert: String = "client-auth-cert",
        ech_key: String = "ech-key",
        congestion_controller: String = "congestion-controller" or "bbr".to_owned(),
        max_idle_time: isize = "max-idle-time" or 15000,
        authentication_timeout: isize = "authentication-timeout" or 1000,
        alpn: Vec<String> = "alpn" or vec!["h3".to_owned()],
        max_udp_relay_packet_size: isize = "max-udp-relay-packet-size" or 1500,
        cwnd: isize = "cwnd",
        bbr_profile: String = "bbr-profile",
        mux_option: Option<Box<Mux>> = "mux-option",
    }

    Tun as "inbound.TunOption" {
        ..common: Common,
        device: String = "device",
        stack: TunStack = "stack" or TunStack::Mips,
        dns_mode: String = "dns-mode",
        dns_hijack: Vec<String> = "dns-hijack" or vec!["0.0.0.0:53".to_owned()],
        auto_route: bool = "auto-route",
        auto_detect_interface: bool = "auto-detect-interface",
        mtu: u32 = "mtu",
        gso: bool = "gso",
        gso_max_size: u32 = "gso-max-size",
        inet4_address: Vec<Prefix> = "inet4-address",
        inet6_address: Vec<Prefix> = "inet6-address",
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
        recvmsgx: bool = "recvmsgx",
        sendmsgx: bool = "sendmsgx",
        processors_per_channel: isize = "processors-per-channel",
    }

    Tunnel as "inbound.TunnelOption" {
        ..common: Common,
        network: Vec<String> = must "network",
        target: String = must "target",
    }

    Vless as "inbound.VlessOption" {
        ..common: Common,
        users: Vec<VlessUser> = must "users",
        decryption: String = "decryption",
        ws_path: String = "ws-path",
        xhttp_config: Option<Box<Xhttp>> = "xhttp-config",
        grpc_service_name: String = "grpc-service-name",
        certificate: String = "certificate",
        private_key: String = "private-key",
        client_auth_type: String = "client-auth-type",
        client_auth_cert: String = "client-auth-cert",
        ech_key: String = "ech-key",
        allow_insecure: bool = "allow-insecure",
        shadow_tls: Option<Box<ShadowTls>> = "shadow-tls",
        res_tls: Option<Box<Restls>> = "res-tls",
        jls_config: Option<Box<Jls>> = "jls-config",
        reality_config: Option<Box<Reality>> = "reality-config",
        mux_option: Option<Box<Mux>> = "mux-option",
    }

    VlessUser as "inbound.VlessUser" {
        username: String = "username",
        uuid: String = must "uuid",
        flow: String = "flow",
    }

    Xhttp as "inbound.XHTTPConfig" {
        path: String = "path",
        host: String = "host",
        mode: String = "mode",
        x_padding_bytes: String = "x-padding-bytes",
        x_padding_obfs_mode: bool = "x-padding-obfs-mode",
        x_padding_key: String = "x-padding-key",
        x_padding_header: String = "x-padding-header",
        x_padding_placement: String = "x-padding-placement",
        x_padding_method: String = "x-padding-method",
        uplink_http_method: String = "uplink-http-method",
        session_placement: String = "session-placement",
        session_key: String = "session-key",
        seq_placement: String = "seq-placement",
        seq_key: String = "seq-key",
        uplink_data_placement: String = "uplink-data-placement",
        uplink_data_key: String = "uplink-data-key",
        uplink_chunk_size: String = "uplink-chunk-size",
        no_sse_header: bool = "no-sse-header",
        sc_stream_up_server_secs: String = "sc-stream-up-server-secs",
        sc_max_buffered_posts: String = "sc-max-buffered-posts",
        sc_max_each_post_bytes: String = "sc-max-each-post-bytes",
    }

    Vmess as "inbound.VmessOption" {
        ..common: Common,
        users: Vec<VmessUser> = must "users",
        ws_path: String = "ws-path",
        grpc_service_name: String = "grpc-service-name",
        certificate: String = "certificate",
        private_key: String = "private-key",
        client_auth_type: String = "client-auth-type",
        client_auth_cert: String = "client-auth-cert",
        ech_key: String = "ech-key",
        shadow_tls: Option<Box<ShadowTls>> = "shadow-tls",
        res_tls: Option<Box<Restls>> = "res-tls",
        jls_config: Option<Box<Jls>> = "jls-config",
        reality_config: Option<Box<Reality>> = "reality-config",
        tlsmirror_config: Option<Box<TlsMirror>> = "tlsmirror-config",
        mekya_config: Option<Box<Mekya>> = "mekya-config",
        mkcp_config: Option<Box<Mkcp>> = "mkcp-config",
        mux_option: Option<Box<Mux>> = "mux-option",
    }

    VmessUser as "inbound.VmessUser" {
        username: String = "username",
        uuid: String = must "uuid",
        alterid: isize = "alterId",
    }

    SnellObfs as "inbound.SnellObfsOption" {
        mode: String = must "Mode",
        host: String = must "Host",
    }

    Redir as "inbound.RedirOption" {
        ..common: Common,
    }
}
