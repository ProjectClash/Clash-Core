//! What a connection can go out through.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use super::fields::{self, Names};
use super::groups::{Group, members_first};
use super::proxy_options::{ProxyOptions, SingMux};
use super::proxy_providers::ProxyProvider;
use super::raw::Profile;
use super::sources::Web;
use super::{Map, Source, Surroundings, Value};
use crate::Error;
use crate::error::error;
use crate::proxies::{self, Protocol};

macro_rules! proxy_kinds {
    ($($(#[$meta:meta])* $kind:ident = $shown:literal $(, $name:literal)?;)+) => {
        /// What a proxy speaks.
        #[allow(missing_docs, reason = "the names say it")]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum ProxyKind { $($(#[$meta])* $kind,)+ }

        impl ProxyKind {
            /// Finds one by its name in a profile.
            #[must_use]
            pub fn from_name(name: &str) -> Option<Self> {
                match name {
                    $($($name => Some(Self::$kind),)?)+
                    _ => None,
                }
            }

            /// Its name, as the API shows it.
            #[must_use]
            pub fn name(self) -> &'static str {
                match self { $(Self::$kind => $shown,)+ }
            }
        }
    };
}

proxy_kinds! {
    Direct = "Direct", "direct";
    Dns = "Dns", "dns";
    Reject = "Reject", "reject";
    /// It leaves the connection without an answer.
    RejectDrop = "RejectDrop";
    /// It stands where a group has no member.
    Compatible = "Compatible";
    /// It goes on with the next rule.
    Pass = "Pass";
    /// It leaves the list of a `SUB-RULE`.
    PassRule = "PassRule";
    /// It sends the connection through the rules again.
    Rematch = "Rematch", "rematch";
    Shadowsocks = "Shadowsocks", "ss";
    ShadowsocksR = "ShadowsocksR", "ssr";
    Snell = "Snell", "snell";
    Socks5 = "Socks5", "socks5";
    Http = "Http", "http";
    Vmess = "Vmess", "vmess";
    Vless = "Vless", "vless";
    Trojan = "Trojan", "trojan";
    Hysteria = "Hysteria", "hysteria";
    Hysteria2 = "Hysteria2", "hysteria2";
    WireGuard = "WireGuard", "wireguard";
    Tuic = "Tuic", "tuic";
    ShadowQuic = "ShadowQuic", "shadowquic";
    GostRelay = "GostRelay", "gost-relay";
    Ssh = "Ssh", "ssh";
    Mieru = "Mieru", "mieru";
    AnyTls = "AnyTLS", "anytls";
    Sudoku = "Sudoku", "sudoku";
    Masque = "Masque", "masque";
    TrustTunnel = "TrustTunnel", "trusttunnel";
    Naive = "Naive", "naive";
    OpenVpn = "OpenVPN", "openvpn";
    Tailscale = "Tailscale", "tailscale";
    ZeroTier = "ZeroTier", "zerotier";
    EasyTier = "EasyTier", "easytier";
}

/// One of `proxies`, or one that is always there.
#[derive(Clone, Debug, PartialEq)]
pub struct Proxy {
    /// Its name.
    pub name: String,
    /// What it speaks.
    pub kind: ProxyKind,
    /// What it is told.
    pub options: ProxyOptions,
    /// How several connections share one to its server.
    pub smux: Option<Box<SingMux>>,
}

impl Proxy {
    fn built_in(name: &str, kind: ProxyKind) -> Self {
        Self {
            name: name.to_owned(),
            kind,
            options: ProxyOptions::None,
            smux: None,
        }
    }

    /// Reads a proxy of a provider.
    ///
    /// # Errors
    /// Returns what does not fit, or what mihomo refuses.
    pub fn read(fields: &Map<Value>) -> Result<Self, Error> {
        Self::read_with(fields, check_without_files)
    }

    /// Reads one entry of `proxies`. `check` refuses options that mihomo refuses when it reads a profile.
    fn read_with(
        fields: &Map<Value>,
        check: impl FnOnce(&dyn Protocol) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        let Some(Value::Text(kind)) = fields.get("type") else {
            return error("missing type");
        };
        let Some(kind) = ProxyKind::from_name(kind) else {
            return error(format!("unsupport proxy type: {kind}"));
        };
        let options = ProxyOptions::read(kind, fields).map_err(Error)?;
        proxies::of(&options).map_or(Ok(()), check)?;
        let name = options.common().map(|(name, _)| name.to_owned());
        let mut smux = None;
        if let Some(Value::Map(fields)) = fields.get("smux") {
            fields::read(
                fields,
                Names::AnyDash,
                &mut **smux.insert(Box::<SingMux>::default()),
            )
            .map_err(Error)?;
        }
        Ok(Self {
            name: name.unwrap_or_default(),
            kind,
            options,
            smux,
        })
    }

    /// The server it speaks to and its port, which may be any number. Those that have none there have no name for it.
    pub(crate) fn server(&self) -> (&str, isize) {
        macro_rules! of {
            ($($kind:ident)+) => {
                match &self.options {
                    $(ProxyOptions::$kind(options) => (&options.server, options.port),)+
                    _ => ("", 0),
                }
            };
        }
        of! {
            AnyTls GostRelay Http Hysteria Hysteria2 Masque Mieru Naive OpenVpn ShadowQuic Shadowsocks ShadowsocksR
            Snell Socks5 Ssh Sudoku Trojan TrustTunnel Tuic Vless Vmess
        }
    }

    /// The proxy or group its own connections go through, if the profile names one.
    #[must_use]
    pub fn dialer(&self) -> Option<&str> {
        use ProxyKind as K;
        // These open no connection to a server, or leave the way to it to the system.
        if matches!(self.kind, K::Direct | K::Dns | K::Reject | K::Rematch) {
            return None;
        }
        let (_, common) = self.options.common()?;
        Some(common.dialer_proxy.as_str()).filter(|name| !name.is_empty())
    }
}

/// Lets a protocol refuse options where nobody says where files may be. What is in one is looked at once a connection wants it.
fn check_without_files(protocol: &dyn Protocol) -> Result<(), Error> {
    let needs_file = AtomicBool::new(false);
    let checked = protocol.check(&|_| {
        needs_file.store(true, Ordering::Relaxed);
        error("a file of a provider")
    });
    match checked {
        Err(why) if !needs_file.into_inner() => Err(why),
        _ => Ok(()),
    }
}

/// Where a profile may name files. That is known for as long as it is at work.
#[derive(Debug, Default)]
pub(crate) struct Files(Surroundings);

impl Files {
    fn of(surroundings: &Surroundings) -> Self {
        Self(Surroundings {
            home: surroundings.home.clone(),
            safe_paths: surroundings.safe_paths.clone(),
            ..Surroundings::default()
        })
    }

    /// The path of a file that the profile names.
    pub(crate) fn find(&self, path: &str) -> Result<PathBuf, Error> {
        let web = Web {
            url: String::new(),
            proxy: String::new(),
            header: Map::default(),
            size_limit: 0,
        };
        match Source::read("file", path, web, &self.0)? {
            Some(Source::File(path)) => Ok(path),
            _ => error("no file"),
        }
    }
}

/// What a rule can send a connection to.
#[derive(Debug)]
#[allow(missing_docs, reason = "the names say it")]
pub enum Outbound {
    Proxy(Proxy),
    Group(Box<Group>),
}

impl Outbound {
    /// Its name.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Proxy(proxy) => &proxy.name,
            Self::Group(group) => &group.name,
        }
    }

    /// The name of its type, as the API shows it.
    #[must_use]
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Proxy(proxy) => proxy.kind.name(),
            Self::Group(group) => group.kind.name(),
        }
    }
}

/// Everything that rules can name as a target.
#[derive(Debug, Default)]
pub struct Outbounds {
    /// Proxies and groups by their names, with those that are always there.
    pub by_name: HashMap<String, Arc<Outbound>>,
    /// The providers of `proxy-providers`.
    pub providers: BTreeMap<String, ProxyProvider>,
    /// The files that proxies name.
    pub(crate) files: Files,
}

/// The name that is kept for the provider of all proxies.
const RESERVED: &str = "default";

impl Outbounds {
    pub(super) fn read(profile: &Profile, surroundings: &Surroundings) -> Result<Self, Error> {
        let mut all = Self {
            files: Files::of(surroundings),
            ..Self::default()
        };
        for (name, kind) in [
            ("DIRECT", ProxyKind::Direct),
            ("REJECT", ProxyKind::Reject),
            ("REJECT-DROP", ProxyKind::RejectDrop),
            ("COMPATIBLE", ProxyKind::Compatible),
            ("PASS", ProxyKind::Pass),
            ("PASS-RULE", ProxyKind::PassRule),
        ] {
            let proxy = Outbound::Proxy(Proxy::built_in(name, kind));
            all.by_name.insert(name.to_owned(), Arc::new(proxy));
        }
        let mut names = Vec::new();
        for (at, fields) in profile.proxies.iter().enumerate() {
            let files = &all.files;
            let proxy =
                Proxy::read_with(fields, |protocol| protocol.check(&|path| files.find(path)));
            let proxy = proxy.map_err(|why| Error(format!("proxy {at}: {}", why.0)))?;
            let name = proxy.name.clone();
            if all.by_name.contains_key(&name) {
                return error(format!("proxy {name} is the duplicate name"));
            }
            names.push(name.clone());
            all.by_name.insert(name, Arc::new(Outbound::Proxy(proxy)));
        }

        let mut order = vec!["DIRECT".to_owned(), "REJECT".to_owned()];
        order.extend(names.iter().cloned());
        for (at, fields) in profile.proxy_groups.iter().enumerate() {
            let Some(Value::Text(name)) = fields.get("name") else {
                return error(format!("proxy group {at}: missing name"));
            };
            order.push(name.to_string());
        }
        let groups = members_first(&profile.proxy_groups)?;

        for (name, map) in profile.proxy_providers.iter() {
            if name == RESERVED {
                return error(format!("can not defined a provider called `{RESERVED}`"));
            }
            let provider = ProxyProvider::read(name, map, surroundings)
                .map_err(|why| Error(format!("parse proxy provider {name} error: {}", why.0)))?;
            all.providers.insert(name.to_owned(), provider);
        }

        names.sort_unstable();
        for (at, fields) in groups.into_iter().enumerate() {
            let group = (all.read_group(fields, &names))
                .map_err(|why| Error(format!("proxy group[{at}]: {}", why.0)))?;
            let name = group.name.clone();
            if all.by_name.contains_key(&name) {
                return error(format!("proxy group {name}: the duplicate name"));
            }
            all.by_name
                .insert(name, Arc::new(Outbound::Group(group.into())));
        }

        // One group holds everything, unless the profile has its own of that name.
        if !order[names.len() + 2..].iter().any(|name| name == "GLOBAL") {
            let is_target = |name: &&String| {
                let passes = |one: &Outbound| {
                    matches!(one, Outbound::Proxy(proxy)
                        if matches!(proxy.kind, ProxyKind::Pass | ProxyKind::PassRule))
                };
                // A proxy of this name gives way to the group.
                *name != "GLOBAL" && !all.by_name.get(*name).is_some_and(|one| passes(one))
            };
            let global = Group::of_all(order.iter().filter(is_target).cloned().collect());
            all.by_name.insert(
                global.name.clone(),
                Arc::new(Outbound::Group(global.into())),
            );
        }
        all.check_dialers(&order)?;
        Ok(all)
    }

    /// Checks that `dialer-proxy` names something, and that no proxy gets to itself that way.
    fn check_dialers(&self, order: &[String]) -> Result<(), Error> {
        let next = |name: &str| match &**self.by_name.get(name)? {
            Outbound::Proxy(proxy) => proxy.dialer(),
            Outbound::Group(_) => None,
        };
        for name in order {
            if let Some(dialer) = next(name)
                && !self.by_name.contains_key(dialer)
            {
                return error(format!("proxy [{name}] dialer-proxy [{dialer}] not found"));
            }
        }
        // The last start of a walk that came by. A walk that meets one of an earlier walk ends well, as that one did.
        let mut met: HashMap<&str, usize> = HashMap::new();
        for (start, name) in order.iter().enumerate() {
            let mut at = Some(name.as_str());
            while let Some(current) = at {
                match met.insert(current, start) {
                    Some(earlier) if earlier == start => {
                        return error(format!(
                            "proxy [{name}] has circular dialer-proxy dependency"
                        ));
                    }
                    Some(_) => break,
                    None => at = next(current),
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Protocol, check_without_files};
    use crate::Error;
    use crate::error::error;
    use crate::proxies::tls::Find;

    /// Refuses what the file says, or the options themselves if there is none.
    struct Certified(&'static str);

    impl Protocol for Certified {
        fn check(&self, find: Find<'_>) -> Result<(), Error> {
            match self.0 {
                "" => error("no password"),
                file => find(file).map(|_| ()),
            }
        }
    }

    #[test]
    fn a_proxy_of_a_provider_is_not_refused_for_its_file() {
        assert!(check_without_files(&Certified("own.pem")).is_ok());
        let refused = check_without_files(&Certified(""));
        assert_eq!(refused, error("no password"));
    }
}
