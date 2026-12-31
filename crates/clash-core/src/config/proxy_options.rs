//! What each type of proxy can be told.

use super::fields::{self, Bytes, IpVersion, Names};
use super::outbounds::ProxyKind;
use super::{Map, Value};

macro_rules! proxy_options {
    ($($kind:ident($options:ident),)+) => {
        /// What a proxy is told, by its type.
        #[derive(Clone, Debug, PartialEq)]
        #[allow(missing_docs, reason = "the names say it")]
        pub enum ProxyOptions {
            /// Nothing: it is always there.
            None,
            $($kind(Box<$options>),)+
        }

        impl ProxyOptions {
            /// Reads the fields of a proxy of this type. Whether what they say makes sense is for the protocol to tell.
            pub(crate) fn read(kind: ProxyKind, map: &Map<Value>) -> Result<Self, String> {
                Ok(match kind {
                    $(ProxyKind::$kind => {
                        let mut options = Box::<$options>::default();
                        fields::read(map, Names::AnyDash, &mut *options)?;
                        Self::$kind(options)
                    })+
                    _ => Self::None,
                })
            }

            /// The name, and what proxies of all types have.
            #[must_use]
            pub fn common(&self) -> Option<(&str, &Common)> {
                match self {
                    Self::None => None,
                    $(Self::$kind(options) => Some((&options.name, &options.common)),)+
                }
            }

            #[cfg(test)]
            pub(crate) fn json(&self) -> serde_json::Value {
                use super::tests::Json as _;
                match self {
                    Self::None => serde_json::Value::Null,
                    $(Self::$kind(options) => options.json(),)+
                }
            }
        }
    };
}

proxy_options! {
    Shadowsocks(Shadowsocks),
    ShadowsocksR(ShadowsocksR),
    Socks5(Socks5),
    Http(Http),
    Vmess(Vmess),
    Vless(Vless),
    Snell(Snell),
    Trojan(Trojan),
    Hysteria(Hysteria),
    Hysteria2(Hysteria2),
    WireGuard(WireGuard),
    Tuic(Tuic),
    ShadowQuic(ShadowQuic),
    GostRelay(GostRelay),
    Direct(Direct),
    Dns(DnsOut),
    Reject(Reject),
    Rematch(Rematch),
    Ssh(Ssh),
    Mieru(Mieru),
    AnyTls(AnyTls),
    Sudoku(Sudoku),
    Masque(Masque),
    TrustTunnel(TrustTunnel),
    Naive(Naive),
    OpenVpn(OpenVpn),
    Tailscale(Tailscale),
    ZeroTier(ZeroTier),
    EasyTier(EasyTier),
}

fields! {
    /// `anytls`
    AnyTls as "outbound.AnyTLSOption" {
        ..common: Common,
        name: String = must "name",
        server: String = must "server",
        port: isize = must "port",
        password: String = must "password",
        alpn: Vec<String> = "alpn",
        sni: String = "sni",
        ech_opts: Option<Box<Ech>> = "ech-opts",
        shadow_tls_opts: Option<Box<ShadowTls>> = "shadow-tls-opts",
        restls_opts: Option<Box<Restls>> = "restls-opts",
        jls_opts: Option<Box<Jls>> = "jls-opts",
        client_fingerprint: String = "client-fingerprint",
        skip_cert_verify: bool = "skip-cert-verify",
        name_cert_verify: String = "name-cert-verify",
        fingerprint: String = "fingerprint",
        certificate: String = "certificate",
        private_key: String = "private-key",
        udp: bool = "udp",
        client_metadata: String = "client-metadata",
        idle_session_check_interval: isize = "idle-session-check-interval",
        idle_session_timeout: isize = "idle-session-timeout",
        min_idle_session: isize = "min-idle-session",
        disable_reuse: bool = "disable-reuse",
    }

    /// What nearly every proxy has: how its own connections go out.
    Common as "outbound.BasicOption" {
        tfo: bool = "tfo",
        mptcp: bool = "mptcp",
        interface_name: String = "interface-name",
        routing_mark: isize = "routing-mark",
        ip_version: IpVersion = "ip-version",
        dialer_proxy: String = "dialer-proxy",
    }

    /// `direct`
    Direct as "outbound.DirectOption" {
        ..common: Common,
        name: String = must "name",
    }

    /// `dns`
    DnsOut as "outbound.DnsOption" {
        ..common: Common,
        name: String = must "name",
    }

    /// `easytier`
    EasyTier as "outbound.EasyTierOption" {
        ..common: Common,
        name: String = must "name",
        network_name: String = "network-name",
        network_secret: String = "network-secret",
        hostname: String = "hostname",
        ipv4: String = "ipv4",
        dhcp: bool = "dhcp",
        peers: Vec<String> = "peers",
        listeners: Vec<String> = "listeners",
        no_listener: Option<bool> = "no-listener",
        mapped_listeners: Vec<String> = "mapped-listeners",
        exit_nodes: Vec<String> = "exit-nodes",
        proxy_networks: Vec<String> = "proxy-networks",
        instance_name: String = "instance-name",
        state_dir: String = "state-dir",
        udp: bool = "udp",
        accept_dns: Option<bool> = "accept-dns",
        enable_exit_node: Option<bool> = "enable-exit-node",
        enable_encryption: Option<bool> = "enable-encryption",
        encryption_algorithm: String = "encryption-algorithm",
        private_mode: Option<bool> = "private-mode",
        latency_first: Option<bool> = "latency-first",
        disable_p2p: Option<bool> = "disable-p2p",
        enable_kcp_proxy: Option<bool> = "enable-kcp-proxy",
        disable_kcp_input: Option<bool> = "disable-kcp-input",
        enable_quic_proxy: Option<bool> = "enable-quic-proxy",
        disable_quic_input: Option<bool> = "disable-quic-input",
        mtu: isize = "mtu",
        tld_dns_zone: String = "tld-dns-zone",
        secure_mode: Option<bool> = "secure-mode",
        local_private_key: String = "local-private-key",
        local_public_key: String = "local-public-key",
    }

    /// `ech-opts`
    Ech as "outbound.ECHOptions" {
        enable: bool = "enable",
        config: String = "config",
        query_server_name: String = "query-server-name",
    }

    /// `gost-relay`
    GostRelay as "outbound.GostRelayOption" {
        ..common: Common,
        name: String = must "name",
        server: String = must "server",
        port: isize = must "port",
        forward: bool = "forward",
        udp: bool = "udp",
        ws: bool = "ws",
        ws_opts: Option<Box<GostRelayWs>> = "ws-opts",
        tls: bool = "tls",
        mux: bool = "mux",
        sni: String = "sni",
        username: String = "username",
        password: String = "password",
        skip_cert_verify: bool = "skip-cert-verify",
        name_cert_verify: String = "name-cert-verify",
        fingerprint: String = "fingerprint",
        certificate: String = "certificate",
        private_key: String = "private-key",
        client_fingerprint: String = "client-fingerprint",
    }

    /// `ws-opts` of `gost-relay`
    GostRelayWs as "outbound.GostRelayWSOptions" {
        path: String = "path",
        headers: Map<String> = "headers",
    }

    /// `http`
    Http as "outbound.HttpOption" {
        ..common: Common,
        name: String = must "name",
        server: String = must "server",
        port: isize = must "port",
        username: String = "username",
        password: String = "password",
        tls: bool = "tls",
        sni: String = "sni",
        skip_cert_verify: bool = "skip-cert-verify",
        name_cert_verify: String = "name-cert-verify",
        fingerprint: String = "fingerprint",
        certificate: String = "certificate",
        private_key: String = "private-key",
        headers: Map<String> = "headers",
    }

    /// `hysteria`
    Hysteria as "outbound.HysteriaOption" {
        ..common: Common,
        name: String = must "name",
        server: String = must "server",
        port: isize = "port",
        ports: String = "ports",
        protocol: String = "protocol",
        obfs_protocol: String = "obfs-protocol",
        up: String = must "up",
        up_speed: isize = "up-speed",
        down: String = must "down",
        down_speed: isize = "down-speed",
        auth: String = "auth",
        auth_str: String = "auth-str",
        obfs: String = "obfs",
        sni: String = "sni",
        ech_opts: Option<Box<Ech>> = "ech-opts",
        skip_cert_verify: bool = "skip-cert-verify",
        name_cert_verify: String = "name-cert-verify",
        fingerprint: String = "fingerprint",
        certificate: String = "certificate",
        private_key: String = "private-key",
        alpn: Vec<String> = "alpn",
        recv_window_conn: isize = "recv-window-conn",
        recv_window: isize = "recv-window",
        disable_mtu_discovery: bool = "disable-mtu-discovery",
        fast_open: bool = "fast-open",
        hop_interval: isize = "hop-interval",
    }

    /// `hysteria2`
    Hysteria2 as "outbound.Hysteria2Option" {
        ..common: Common,
        name: String = must "name",
        server: String = must "server",
        port: isize = "port",
        ports: String = "ports",
        hop_interval: String = "hop-interval",
        up: String = "up",
        down: String = "down",
        password: String = "password",
        obfs: String = "obfs",
        obfs_password: String = "obfs-password",
        obfs_min_packet_size: isize = "obfs-min-packet-size",
        obfs_max_packet_size: isize = "obfs-max-packet-size",
        sni: String = "sni",
        ech_opts: Option<Box<Ech>> = "ech-opts",
        skip_cert_verify: bool = "skip-cert-verify",
        name_cert_verify: String = "name-cert-verify",
        fingerprint: String = "fingerprint",
        certificate: String = "certificate",
        private_key: String = "private-key",
        alpn: Vec<String> = "alpn",
        cwnd: isize = "cwnd",
        bbr_profile: String = "bbr-profile",
        udp_mtu: isize = "udp-mtu",
        handshake_timeout: isize = "handshake-timeout",
        realm_opts: Option<Box<Hysteria2Realm>> = "realm-opts",
        initial_stream_receive_window: u64 = "initial-stream-receive-window",
        max_stream_receive_window: u64 = "max-stream-receive-window",
        initial_connection_receive_window: u64 = "initial-connection-receive-window",
        max_connection_receive_window: u64 = "max-connection-receive-window",
    }

    /// `realm-opts` of `hysteria2`
    Hysteria2Realm as "outbound.Hysteria2RealmOption" {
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
    }

    /// `jls-opts`
    Jls as "outbound.JLSOptions" {
        username: String = must "username",
        password: String = must "password",
    }

    /// `masque`
    Masque as "outbound.MasqueOption" {
        ..common: Common,
        name: String = must "name",
        server: String = must "server",
        port: isize = must "port",
        private_key: String = must "private-key",
        public_key: String = must "public-key",
        ip: String = "ip",
        ipv6: String = "ipv6",
        uri: String = "uri",
        sni: String = "sni",
        mtu: isize = "mtu",
        udp: bool = "udp",
        handshake_timeout: isize = "handshake-timeout",
        skip_cert_verify: bool = "skip-cert-verify",
        name_cert_verify: String = "name-cert-verify",
        network: String = "network",
        congestion_controller: String = "congestion-controller",
        cwnd: isize = "cwnd",
        bbr_profile: String = "bbr-profile",
        ip_stack: Option<Box<IpStack>> = "ip-stack",
        remote_dns_resolve: bool = "remote-dns-resolve",
        dns: Vec<String> = "dns",
    }

    /// `mieru`
    Mieru as "outbound.MieruOption" {
        ..common: Common,
        name: String = must "name",
        server: String = must "server",
        port: isize = "port",
        port_range: String = "port-range",
        transport: String = must "transport",
        udp: bool = "udp",
        username: String = must "username",
        password: String = must "password",
        multiplexing: String = "multiplexing",
        handshake_mode: String = "handshake-mode",
        traffic_pattern: String = "traffic-pattern",
    }

    /// `naive`
    Naive as "outbound.NaiveOption" {
        ..common: Common,
        name: String = must "name",
        server: String = must "server",
        port: isize = must "port",
        username: String = "username",
        password: String = "password",
        protocol: String = "protocol",
        sni: String = "sni",
        ech_opts: Option<Box<Ech>> = "ech-opts",
        insecure_concurrency: isize = "insecure-concurrency",
        extra_headers: String = "extra-headers",
        idle_timeout: isize = "idle-timeout",
        tunnel_timeout: isize = "tunnel-timeout",
        ca: String = "ca",
        udp: bool = "udp",
        udp_over_tcp: bool = "udp-over-tcp",
        udp_over_tcp_version: isize = "udp-over-tcp-version",
    }

    /// `openvpn`
    OpenVpn as "outbound.OpenVPNOption" {
        ..common: Common,
        name: String = must "name",
        server: String = must "server",
        port: isize = must "port",
        proto: String = "proto",
        dev: String = "dev",
        cipher: String = "cipher",
        data_ciphers: Vec<String> = "data-ciphers",
        data_ciphers_fallback: String = "data-ciphers-fallback",
        auth: String = "auth",
        comp_lzo: String = "comp-lzo",
        ca: String = must "ca",
        cert: String = "cert",
        key: String = "key",
        tls_auth: String = "tls-auth",
        key_direction: String = "key-direction",
        tls_crypt: String = "tls-crypt",
        tls_crypt_v2: String = "tls-crypt-v2",
        username: String = "username",
        password: String = "password",
        peer_info: Map<String> = "peer-info",
        ping: isize = "ping",
        ping_restart: isize = "ping-restart",
        tran_window: Option<isize> = "tran-window",
        handshake_timeout: isize = "handshake-timeout",
        mtu: isize = "mtu",
        udp: bool = "udp",
        ip_stack: Option<Box<IpStack>> = "ip-stack",
        remote_dns_resolve: bool = "remote-dns-resolve",
        dns: Vec<String> = "dns",
    }

    /// `reality-opts`
    Reality as "outbound.RealityOptions" {
        public_key: String = must "public-key",
        short_id: String = "short-id",
        support_x25519mlkem768: bool = "support-x25519mlkem768",
    }

    /// `reject`
    Reject as "outbound.RejectOption" {
        ..common: Common,
        name: String = must "name",
    }

    /// `rematch`
    Rematch as "outbound.RematchOption" {
        ..common: Common,
        name: String = must "name",
        target_rematch_name: Option<String> = "target-rematch-name",
        target_sub_rule: Option<String> = "target-sub-rule",
    }

    /// `restls-opts`
    Restls as "outbound.RestlsOptions" {
        password: String = "password",
        version_hint: String = "version-hint",
        restls_script: String = "restls-script",
    }

    /// `shadowquic`
    ShadowQuic as "outbound.ShadowQuicOption" {
        ..common: Common,
        name: String = must "name",
        server: String = must "server",
        port: isize = must "port",
        username: String = "username",
        password: String = "password",
        sni: String = "sni",
        alpn: Vec<String> = "alpn",
        quic_versions: Vec<String> = "quic-versions",
        udp_over_stream: bool = "udp-over-stream",
        zero_rtt: bool = "zero-rtt",
        keep_alive_interval: isize = "keep-alive-interval",
        congestion_controller: String = "congestion-controller",
        up: String = "up",
        down: String = "down",
        cwnd: isize = "cwnd",
        bbr_profile: String = "bbr-profile",
        recv_window_conn: isize = "recv-window-conn",
        recv_window: isize = "recv-window",
        disable_mtu_discovery: bool = "disable-mtu-discovery",
        max_datagram_frame_size: isize = "max-datagram-frame-size",
        max_open_streams: isize = "max-open-streams",
    }

    /// `ss`
    Shadowsocks as "outbound.ShadowSocksOption" {
        ..common: Common,
        name: String = must "name",
        server: String = must "server",
        port: isize = must "port",
        password: String = must "password",
        cipher: String = must "cipher",
        udp: bool = "udp",
        plugin: String = "plugin",
        plugin_opts: Map<Value> = "plugin-opts",
        udp_over_tcp: bool = "udp-over-tcp",
        udp_over_tcp_version: isize = "udp-over-tcp-version",
        client_fingerprint: String = "client-fingerprint",
    }

    /// `ssr`
    ShadowsocksR as "outbound.ShadowSocksROption" {
        ..common: Common,
        name: String = must "name",
        server: String = must "server",
        port: isize = must "port",
        password: String = must "password",
        cipher: String = must "cipher",
        obfs: String = must "obfs",
        obfs_param: String = "obfs-param",
        protocol: String = must "protocol",
        protocol_param: String = "protocol-param",
        udp: bool = "udp",
    }

    /// `shadow-tls-opts`
    ShadowTls as "outbound.ShadowTLSOptions" {
        password: String = "password",
        version: isize = "version",
    }

    /// `smux`
    SingMux as "outbound.SingMuxOption" {
        enabled: bool = "enabled",
        protocol: String = "protocol",
        max_connections: isize = "max-connections",
        min_streams: isize = "min-streams",
        max_streams: isize = "max-streams",
        padding: bool = "padding",
        statistic: bool = "statistic",
        only_tcp: bool = "only-tcp",
        brutal_opts: Option<Box<Brutal>> = "brutal-opts",
    }

    /// `brutal-opts` of `smux`
    Brutal as "outbound.BrutalOption" {
        enabled: bool = "enabled",
        up: String = "up",
        down: String = "down",
    }

    /// `snell`
    Snell as "outbound.SnellOption" {
        ..common: Common,
        name: String = must "name",
        server: String = must "server",
        port: isize = must "port",
        psk: String = must "psk",
        userkey: String = "userkey",
        udp: bool = "udp",
        version: isize = "version",
        reuse: bool = "reuse",
        mode: String = "mode",
        obfs_opts: Map<Value> = "obfs-opts",
        client_fingerprint: String = "client-fingerprint",
    }

    /// `socks5`
    Socks5 as "outbound.Socks5Option" {
        ..common: Common,
        name: String = must "name",
        server: String = must "server",
        port: isize = must "port",
        username: String = "username",
        password: String = "password",
        tls: bool = "tls",
        udp: bool = "udp",
        skip_cert_verify: bool = "skip-cert-verify",
        name_cert_verify: String = "name-cert-verify",
        fingerprint: String = "fingerprint",
        certificate: String = "certificate",
        private_key: String = "private-key",
    }

    /// `ssh`
    Ssh as "outbound.SshOption" {
        ..common: Common,
        name: String = must "name",
        server: String = must "server",
        port: isize = must "port",
        username: String = must "username",
        password: String = "password",
        private_key: String = "private-key",
        private_key_passphrase: String = "private-key-passphrase",
        host_key: Vec<String> = "host-key",
        host_key_algorithms: Vec<String> = "host-key-algorithms",
    }

    /// `sudoku`
    Sudoku as "outbound.SudokuOption" {
        ..common: Common,
        name: String = must "name",
        server: String = must "server",
        port: isize = must "port",
        key: String = must "key",
        aead_method: String = "aead-method",
        padding_rate: f64 = "padding-rate",
        table_type: String = "table-type",
        enable_pure_downlink: Option<bool> = "enable-pure-downlink",
        http_mask: Option<bool> = "http-mask",
        http_mask_mode: String = "http-mask-mode",
        http_mask_tls: bool = "http-mask-tls",
        http_mask_host: String = "http-mask-host",
        path_root: String = "path-root",
        multiplex: String = "multiplex",
        http_mask_multiplex: String = "http-mask-multiplex",
        httpmask: Option<Box<SudokuHttpMask>> = "httpmask",
        custom_table: String = "custom-table",
        custom_tables: Vec<String> = "custom-tables",
        server_key: String = "server-key",
        udp_mode: String = "udp-mode",
        conns: isize = "conns",
    }

    /// `httpmask` of `sudoku`
    SudokuHttpMask as "outbound.SudokuHTTPMaskOptions" {
        disable: bool = "disable",
        mode: String = "mode",
        tls: bool = "tls",
        host: String = "host",
        path_root: String = "path-root",
        multiplex: String = "multiplex",
    }

    /// `tailscale`
    Tailscale as "outbound.TailscaleOption" {
        ..common: Common,
        name: String = must "name",
        hostname: String = "hostname",
        auth_key: String = "auth-key",
        control_url: String = "control-url",
        state_dir: String = "state-dir",
        ephemeral: bool = "ephemeral",
        udp: bool = "udp",
        advertise_tags: Vec<String> = "advertise-tags",
        accept_routes: Option<bool> = "accept-routes",
        exit_node: String = "exit-node",
        exit_node_allow_lan_access: Option<bool> = "exit-node-allow-lan-access",
    }

    /// `tlsmirror-opts`
    TlsMirror as "outbound.TLSMirrorOptions" {
        primary_key: String = "primary-key",
        explicit_nonce_ciphersuites: Vec<u16> = "explicit-nonce-ciphersuites",
        defer_instance_derived_write_time: Option<Box<TlsMirrorTime>> = "defer-instance-derived-write-time",
        transport_layer_padding: Option<Box<TlsMirrorPadding>> = "transport-layer-padding",
        connection_enrolment: Option<Box<TlsMirrorEnrolment>> = "connection-enrolment",
        embedded_traffic_generator: Option<Box<TlsMirrorTraffic>> = "embedded-traffic-generator",
        sequence_watermarking_enabled: bool = "sequence-watermarking-enabled",
    }

    /// How `tlsmirror` makes a server known.
    TlsMirrorEnrolment as "outbound.TLSMirrorConnectionEnrolment" {
        primary_ingress_outbound: String = "primary-ingress-outbound",
        primary_egress_outbound: String = "primary-egress-outbound",
    }

    /// A time that `tlsmirror` waits, and how much longer at most.
    TlsMirrorTime as "outbound.TLSMirrorTimeSpec" {
        base_nanoseconds: u64 = "base-nanoseconds",
        uniform_random_multiplier_nanoseconds: u64 = "uniform-random-multiplier-nanoseconds",
    }

    /// Whether `tlsmirror` fills up its packets.
    TlsMirrorPadding as "outbound.TLSMirrorTransportLayerPadding" {
        enabled: bool = "enabled",
    }

    /// The visits that `tlsmirror` makes to a page.
    TlsMirrorTraffic as "outbound.TLSMirrorTrafficGenerator" {
        steps: Vec<TlsMirrorStep> = "steps",
    }

    /// One step of such a visit.
    TlsMirrorStep as "outbound.TLSMirrorTrafficStep" {
        name: String = "name",
        host: String = "host",
        path: String = "path",
        method: String = "method",
        headers: Vec<TlsMirrorHeader> = "headers",
        next_step: Vec<TlsMirrorNext> = "next-step",
        connection_ready: bool = "connection-ready",
        connection_recall_exit: bool = "connection-recall-exit",
        wait_time: Option<Box<TlsMirrorTime>> = "wait-time",
        h2_do_not_wait_for_download_finish: bool = "h2-do-not-wait-for-download-finish",
    }

    /// A header of such a step.
    TlsMirrorHeader as "outbound.TLSMirrorTrafficHeader" {
        name: String = "name",
        value: String = "value",
        values: Vec<String> = "values",
    }

    /// A step that may follow.
    TlsMirrorNext as "outbound.TLSMirrorTrafficTransferCandidate" {
        weight: i32 = "weight",
        goto_location: isize = "goto-location",
    }

    /// `trojan`
    Trojan as "outbound.TrojanOption" {
        ..common: Common,
        name: String = must "name",
        server: String = must "server",
        port: isize = must "port",
        password: String = must "password",
        alpn: Vec<String> = "alpn",
        sni: String = "sni",
        skip_cert_verify: bool = "skip-cert-verify",
        name_cert_verify: String = "name-cert-verify",
        fingerprint: String = "fingerprint",
        certificate: String = "certificate",
        private_key: String = "private-key",
        udp: bool = "udp",
        network: String = "network",
        ech_opts: Option<Box<Ech>> = "ech-opts",
        shadow_tls_opts: Option<Box<ShadowTls>> = "shadow-tls-opts",
        restls_opts: Option<Box<Restls>> = "restls-opts",
        jls_opts: Option<Box<Jls>> = "jls-opts",
        reality_opts: Option<Box<Reality>> = "reality-opts",
        grpc_opts: Option<Box<Grpc>> = "grpc-opts",
        ws_opts: Option<Box<Ws>> = "ws-opts",
        ss_opts: Option<Box<TrojanSs>> = "ss-opts",
        client_fingerprint: String = "client-fingerprint",
    }

    /// `ss-opts` of `trojan`
    TrojanSs as "outbound.TrojanSSOption" {
        enabled: bool = "enabled",
        method: String = "method",
        password: String = "password",
    }

    /// `trusttunnel`
    TrustTunnel as "outbound.TrustTunnelOption" {
        ..common: Common,
        name: String = must "name",
        server: String = must "server",
        port: isize = must "port",
        username: String = "username",
        password: String = "password",
        alpn: Vec<String> = "alpn",
        sni: String = "sni",
        ech_opts: Option<Box<Ech>> = "ech-opts",
        client_fingerprint: String = "client-fingerprint",
        skip_cert_verify: bool = "skip-cert-verify",
        name_cert_verify: String = "name-cert-verify",
        fingerprint: String = "fingerprint",
        certificate: String = "certificate",
        private_key: String = "private-key",
        udp: bool = "udp",
        health_check: bool = "health-check",
        quic: bool = "quic",
        congestion_controller: String = "congestion-controller",
        cwnd: isize = "cwnd",
        bbr_profile: String = "bbr-profile",
        max_connections: isize = "max-connections",
        min_streams: isize = "min-streams",
        max_streams: isize = "max-streams",
    }

    /// `tuic`
    Tuic as "outbound.TuicOption" {
        ..common: Common,
        name: String = must "name",
        server: String = must "server",
        port: isize = must "port",
        token: String = "token",
        uuid: String = "uuid",
        password: String = "password",
        ip: String = "ip",
        heartbeat_interval: isize = "heartbeat-interval",
        alpn: Vec<String> = "alpn",
        reduce_rtt: bool = "reduce-rtt",
        request_timeout: isize = "request-timeout",
        udp_relay_mode: String = "udp-relay-mode",
        congestion_controller: String = "congestion-controller",
        disable_sni: bool = "disable-sni",
        max_udp_relay_packet_size: isize = "max-udp-relay-packet-size",
        fast_open: bool = "fast-open",
        max_open_streams: isize = "max-open-streams",
        cwnd: isize = "cwnd",
        bbr_profile: String = "bbr-profile",
        skip_cert_verify: bool = "skip-cert-verify",
        name_cert_verify: String = "name-cert-verify",
        fingerprint: String = "fingerprint",
        certificate: String = "certificate",
        private_key: String = "private-key",
        recv_window_conn: isize = "recv-window-conn",
        recv_window: isize = "recv-window",
        disable_mtu_discovery: bool = "disable-mtu-discovery",
        max_datagram_frame_size: isize = "max-datagram-frame-size",
        sni: String = "sni",
        ech_opts: Option<Box<Ech>> = "ech-opts",
        udp_over_stream: bool = "udp-over-stream",
        udp_over_stream_version: isize = "udp-over-stream-version",
    }

    /// `vless`
    Vless as "outbound.VlessOption" {
        ..common: Common,
        name: String = must "name",
        server: String = must "server",
        port: isize = must "port",
        uuid: String = must "uuid",
        flow: String = "flow",
        tls: bool = "tls",
        alpn: Vec<String> = "alpn",
        udp: bool = "udp",
        packet_addr: bool = "packet-addr",
        xudp: bool = "xudp",
        packet_encoding: String = "packet-encoding",
        encryption: String = "encryption",
        network: String = "network",
        ech_opts: Option<Box<Ech>> = "ech-opts",
        shadow_tls_opts: Option<Box<ShadowTls>> = "shadow-tls-opts",
        restls_opts: Option<Box<Restls>> = "restls-opts",
        jls_opts: Option<Box<Jls>> = "jls-opts",
        reality_opts: Option<Box<Reality>> = "reality-opts",
        http_opts: Option<Box<HttpTransport>> = "http-opts",
        h2_opts: Option<Box<H2>> = "h2-opts",
        grpc_opts: Option<Box<Grpc>> = "grpc-opts",
        ws_opts: Option<Box<Ws>> = "ws-opts",
        xhttp_opts: Option<Box<Xhttp>> = "xhttp-opts",
        ws_headers: Map<String> = "ws-headers",
        skip_cert_verify: bool = "skip-cert-verify",
        name_cert_verify: String = "name-cert-verify",
        fingerprint: String = "fingerprint",
        certificate: String = "certificate",
        private_key: String = "private-key",
        servername: String = "servername",
        client_fingerprint: String = "client-fingerprint",
    }

    /// `xhttp-opts`
    Xhttp as "outbound.XHTTPOptions" {
        path: String = "path",
        host: String = "host",
        mode: String = "mode",
        headers: Map<String> = "headers",
        no_grpc_header: bool = "no-grpc-header",
        x_padding_bytes: String = "x-padding-bytes",
        x_padding_obfs_mode: bool = "x-padding-obfs-mode",
        x_padding_key: String = "x-padding-key",
        x_padding_header: String = "x-padding-header",
        x_padding_placement: String = "x-padding-placement",
        x_padding_method: String = "x-padding-method",
        uplink_http_method: String = "uplink-http-method",
        session_placement: String = "session-placement",
        session_key: String = "session-key",
        session_table: String = "session-table",
        session_length: String = "session-length",
        seq_placement: String = "seq-placement",
        seq_key: String = "seq-key",
        uplink_data_placement: String = "uplink-data-placement",
        uplink_data_key: String = "uplink-data-key",
        uplink_chunk_size: String = "uplink-chunk-size",
        sc_max_each_post_bytes: String = "sc-max-each-post-bytes",
        sc_min_posts_interval_ms: String = "sc-min-posts-interval-ms",
        max_receive_buffer_per_stream: isize = "max-receive-buffer-per-stream",
        reuse_settings: Option<Box<XhttpReuse>> = "reuse-settings",
        download_settings: Option<Box<XhttpDownload>> = "download-settings",
    }

    /// `reuse-settings` of `xhttp-opts`
    XhttpReuse as "outbound.XHTTPReuseSettings" {
        max_concurrency: String = "max-concurrency",
        max_connections: String = "max-connections",
        c_max_reuse_times: String = "c-max-reuse-times",
        h_max_request_times: String = "h-max-request-times",
        h_max_reusable_secs: String = "h-max-reusable-secs",
        h_keep_alive_period: isize = "h-keep-alive-period",
    }

    /// `download-settings` of `xhttp-opts`
    XhttpDownload as "outbound.XHTTPDownloadSettings" {
        path: Option<String> = "path",
        host: Option<String> = "host",
        headers: Option<Map<String>> = "headers",
        reuse_settings: Option<Box<XhttpReuse>> = "reuse-settings",
        max_receive_buffer_per_stream: Option<isize> = "max-receive-buffer-per-stream",
        server: Option<String> = "server",
        port: Option<isize> = "port",
        tls: Option<bool> = "tls",
        alpn: Option<Vec<String>> = "alpn",
        ech_opts: Option<Box<Ech>> = "ech-opts",
        shadow_tls_opts: Option<Box<ShadowTls>> = "shadow-tls-opts",
        restls_opts: Option<Box<Restls>> = "restls-opts",
        jls_opts: Option<Box<Jls>> = "jls-opts",
        reality_opts: Option<Box<Reality>> = "reality-opts",
        skip_cert_verify: Option<bool> = "skip-cert-verify",
        name_cert_verify: Option<String> = "name-cert-verify",
        fingerprint: Option<String> = "fingerprint",
        certificate: Option<String> = "certificate",
        private_key: Option<String> = "private-key",
        servername: Option<String> = "servername",
        client_fingerprint: Option<String> = "client-fingerprint",
    }

    /// `vmess`
    Vmess as "outbound.VmessOption" {
        ..common: Common,
        name: String = must "name",
        server: String = must "server",
        port: isize = must "port",
        uuid: String = must "uuid",
        alterid: isize = must "alterId",
        cipher: String = must "cipher",
        udp: bool = "udp",
        network: String = "network",
        tls: bool = "tls",
        alpn: Vec<String> = "alpn",
        skip_cert_verify: bool = "skip-cert-verify",
        name_cert_verify: String = "name-cert-verify",
        fingerprint: String = "fingerprint",
        certificate: String = "certificate",
        private_key: String = "private-key",
        servername: String = "servername",
        ech_opts: Option<Box<Ech>> = "ech-opts",
        shadow_tls_opts: Option<Box<ShadowTls>> = "shadow-tls-opts",
        restls_opts: Option<Box<Restls>> = "restls-opts",
        jls_opts: Option<Box<Jls>> = "jls-opts",
        reality_opts: Option<Box<Reality>> = "reality-opts",
        tlsmirror_opts: Option<Box<TlsMirror>> = "tlsmirror-opts",
        mekya_opts: Option<Box<Mekya>> = "mekya-opts",
        mkcp_opts: Option<Box<Mkcp>> = "mkcp-opts",
        http_opts: Option<Box<HttpTransport>> = "http-opts",
        h2_opts: Option<Box<H2>> = "h2-opts",
        grpc_opts: Option<Box<Grpc>> = "grpc-opts",
        ws_opts: Option<Box<Ws>> = "ws-opts",
        packet_addr: bool = "packet-addr",
        xudp: bool = "xudp",
        packet_encoding: String = "packet-encoding",
        global_padding: bool = "global-padding",
        authenticated_length: bool = "authenticated-length",
        client_fingerprint: String = "client-fingerprint",
    }

    /// `mkcp-opts`
    Mkcp as "outbound.MKCPOptions" {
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

    /// `mekya-opts`
    Mekya as "outbound.MekyaOptions" {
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

    /// `http-opts`
    HttpTransport as "outbound.HTTPOptions" {
        method: String = "method",
        path: Vec<String> = "path",
        headers: Map<Vec<String>> = "headers",
    }

    /// `h2-opts`
    H2 as "outbound.HTTP2Options" {
        host: Vec<String> = "host",
        path: String = "path",
    }

    /// `grpc-opts`
    Grpc as "outbound.GrpcOptions" {
        grpc_service_name: String = "grpc-service-name",
        grpc_user_agent: String = "grpc-user-agent",
        ping_interval: isize = "ping-interval",
        max_connections: isize = "max-connections",
        min_streams: isize = "min-streams",
        max_streams: isize = "max-streams",
    }

    /// `ws-opts`
    Ws as "outbound.WSOptions" {
        path: String = "path",
        headers: Map<String> = "headers",
        max_early_data: isize = "max-early-data",
        early_data_header_name: String = "early-data-header-name",
        v2ray_http_upgrade: bool = "v2ray-http-upgrade",
        v2ray_http_upgrade_fast_open: bool = "v2ray-http-upgrade-fast-open",
    }

    /// `wireguard`
    WireGuard as "outbound.WireGuardOption" {
        ..common: Common,
        ..peer: WireGuardPeer,
        name: String = must "name",
        ip: String = "ip",
        ipv6: String = "ipv6",
        private_key: String = must "private-key",
        workers: isize = "workers",
        mtu: isize = "mtu",
        udp: bool = "udp",
        persistent_keepalive: isize = "persistent-keepalive",
        ip_stack: Option<Box<IpStack>> = "ip-stack",
        amnezia_wg_option: Option<Box<AmneziaWg>> = "amnezia-wg-option",
        peers: Vec<WireGuardPeer> = "peers",
        remote_dns_resolve: bool = "remote-dns-resolve",
        dns: Vec<String> = "dns",
        refresh_server_ip_interval: isize = "refresh-server-ip-interval",
    }

    /// A peer of `wireguard`.
    WireGuardPeer as "outbound.WireGuardPeerOption" {
        server: String = "server",
        port: isize = "port",
        public_key: String = "public-key",
        pre_shared_key: String = "pre-shared-key",
        reserved: Bytes = "reserved",
        allowed_ips: Vec<String> = "allowed-ips",
    }

    /// `amnezia-wg-option`
    AmneziaWg as "outbound.AmneziaWGOption" {
        version: isize = "version",
        jc: isize = "jc",
        jmin: isize = "jmin",
        jmax: isize = "jmax",
        s1: isize = "s1",
        s2: isize = "s2",
        s3: isize = "s3",
        s4: isize = "s4",
        h1: String = "h1",
        h2: String = "h2",
        h3: String = "h3",
        h4: String = "h4",
        i1: String = "i1",
        i2: String = "i2",
        i3: String = "i3",
        i4: String = "i4",
        i5: String = "i5",
        j1: String = "j1",
        j2: String = "j2",
        j3: String = "j3",
        itime: i64 = "itime",
        header_protection_key: String = "header-protection-key",
        content_padding_addition: String = "content-padding-addition",
        rekey_after_time: String = "rekey-after-time",
        rekey_timeout: String = "rekey-timeout",
        reject_after_time: String = "reject-after-time",
        keepalive_timeout: String = "keepalive-timeout",
        max_handshake_attempts: String = "max-handshake-attempts",
        random_trailers: bool = "random-trailers",
        disable_cookies: bool = "disable-cookies",
    }

    /// `ip-stack`
    IpStack as "outbound.IPStackOption" {
        mode: String = "mode",
        congestion_controller: String = "congestion-controller",
    }

    /// `zerotier`
    ZeroTier as "outbound.ZeroTierOption" {
        ..common: Common,
        name: String = must "name",
        network: String = must "network",
        state_dir: String = "state-dir",
        identity_secret: String = "identity-secret",
        planet: String = "planet",
        mtu: isize = "mtu",
        ip_stack: Option<Box<IpStack>> = "ip-stack",
        physical_mtu: isize = "physical-mtu",
        udp: bool = "udp",
        remote_dns_resolve: bool = "remote-dns-resolve",
        dns: Vec<String> = "dns",
        low_bandwidth: bool = "low-bandwidth",
        encrypted_hello: bool = "encrypted-hello",
        primary_port: isize = "primary-port",
        secondary_port: isize = "secondary-port",
        tcp_fallback_mode: String = "tcp-fallback-mode",
        tcp_fallback_relay: String = "tcp-fallback-relay",
        orbit: Vec<ZeroTierOrbit> = "orbit",
        remote_trace_target: String = "remote-trace-target",
        remote_trace_level: u64 = "remote-trace-level",
    }

    /// A moon that `zerotier` follows.
    ZeroTierOrbit as "outbound.ZeroTierOrbitOption" {
        world: String = must "world",
        seed: String = must "seed",
    }
}
