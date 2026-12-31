//! Share links, such as `trojan://…`: what many subscriptions hold in place of a list of proxies.
//!
//! No standard says what they mean, so each is read as mihomo reads it. One that makes no sense is left out.

use std::borrow::Cow;
use std::collections::HashMap;

use serde_json::Value as Json;

use super::{Map, Value};
use crate::base64::{Letters, decode, to_text};
use crate::rules::text::lower;
use crate::url::{Query, Url};

type Fields = Map<Value>;

/// Reads a subscription: one link a line, and the whole of it in base64 or not.
pub fn read(text: &[u8]) -> Result<Vec<Fields>, String> {
    let text = from_base64(text).map_or(Cow::Borrowed(text), Cow::Owned);
    let mut all = Links::default();
    for line in text.split(|&byte| byte == b'\n') {
        let line = to_text(line.to_vec());
        let line = line.trim_end_matches([' ', '\r']);
        if let Some((scheme, body)) = line.split_once("://") {
            // Nothing tells of a link that is left out.
            let _ = all.read(&lower(scheme), body, line);
        }
    }
    if all.proxies.is_empty() {
        return Err("convert v2ray subscribe error: format invalid".to_owned());
    }
    Ok(all.proxies)
}

/// Reads base64 with or without its padding.
fn from_base64(text: &[u8]) -> Option<Vec<u8>> {
    let read = |padded| decode(text, Letters::Standard, padded).ok();
    read(false).or_else(|| read(true))
}

/// The same with the letters of URLs too. Here the length tells whether there has to be padding.
fn from_any_base64(text: &str) -> Option<String> {
    let padded = text.len().is_multiple_of(4);
    let read = |letters| decode(text.as_bytes(), letters, padded).ok();
    read(Letters::Standard)
        .or_else(|| read(Letters::Url))
        .map(to_text)
}

/// Writes base64 with the letters of URLs.
fn for_url(text: &str) -> String {
    text.replace('+', "-").replace('/', "_")
}

/// The parts of an `ssr` link. One that is broken counts as empty.
fn from_url_base64(text: &str) -> String {
    decode(text.as_bytes(), Letters::Url, false).map_or_else(|_| String::new(), to_text)
}

/// The words that Go's `ParseBool` takes for true.
fn is_true(text: &str) -> bool {
    matches!(text, "1" | "t" | "T" | "TRUE" | "true" | "True")
}

/// Sets a field if there is something to set.
fn set_some(fields: &mut Fields, name: &str, value: &str) {
    if !value.is_empty() {
        fields.set(name, value);
    }
}

fn set_list(fields: &mut Fields, name: &str, value: &str) {
    if !value.is_empty() {
        fields.set(name, value.split(',').collect::<Vec<_>>());
    }
}

fn or<'a>(value: &'a str, usual: &'a str) -> &'a str {
    if value.is_empty() { usual } else { value }
}

/// What a link begins with: the proxy with its name, type and server.
fn proxy(name: &str, kind: &str, server: &str, port: impl Into<Value>) -> Fields {
    let mut fields = Fields::default();
    fields.set("name", name);
    fields.set("type", kind);
    fields.set("server", server);
    fields.insert("port", port.into());
    fields
}

#[derive(Default)]
struct Links {
    proxies: Vec<Fields>,
    /// How often each name was given again.
    names: HashMap<String, usize>,
}

impl Links {
    /// Gives a name that no other proxy has, at least of those that are not named like `name-01` themselves.
    fn name(&mut self, name: &str) -> String {
        match self.names.get_mut(name) {
            Some(count) => {
                *count += 1;
                format!("{name}-{count:02}")
            }
            None => {
                self.names.insert(name.to_owned(), 0);
                name.to_owned()
            }
        }
    }

    /// Reads one link, or gives nothing.
    fn read(&mut self, scheme: &str, body: &str, line: &str) -> Option<()> {
        let url = || Url::parse(line).ok();
        let fields = match scheme {
            "hysteria" => self.hysteria(&url()?),
            "hysteria2" | "hy2" => self.hysteria2(line, false)?,
            "hysteria2+realm" | "hy2+realm" => self.hysteria2(line, true)?,
            "tuic" => self.tuic(&url()?),
            "trojan" => self.trojan(&url()?),
            "vless" => self.vless(url()?)?,
            "vmess" => match from_base64(body.as_bytes()) {
                Some(json) => self.vmess_json(&json)?,
                None => self.vmess(&url()?)?,
            },
            "ss" => self.shadowsocks(url()?)?,
            "ssr" => self.shadowsocks_r(body)?,
            "socks" | "socks5" | "socks5h" | "http" | "https" => self.plain(scheme, &url()?)?,
            "anytls" => self.any_tls(&url()?)?,
            "mierus" => return self.mieru(&url()?),
            _ => return None,
        };
        self.proxies.push(fields);
        Some(())
    }

    fn hysteria(&mut self, url: &Url) -> Fields {
        let query = Query::parse(&url.query).0;
        let mut fields = proxy(
            &self.name(&url.fragment),
            "hysteria",
            url.name(),
            url.port(),
        );
        fields.set("sni", query.get("peer"));
        fields.set("obfs", query.get("obfs"));
        set_list(&mut fields, "alpn", query.get("alpn"));
        fields.set("auth_str", query.get("auth"));
        fields.set("protocol", query.get("protocol"));
        fields.set("down", or(query.get("down"), query.get("downmbps")));
        fields.set("up", or(query.get("up"), query.get("upmbps")));
        fields.set("skip-cert-verify", is_true(query.get("insecure")));
        fields
    }

    fn hysteria2(&mut self, line: &str, realm: bool) -> Option<Fields> {
        let (line, ports) = without_port_ranges(line);
        let url = Url::parse(&line).ok()?;
        let query = Query::parse(&url.query).0;
        let mut fields = proxy(
            &self.name(&url.fragment),
            "hysteria2",
            url.name(),
            or(url.port(), "443"),
        );
        set_some(&mut fields, "ports", ports);
        for name in ["obfs", "obfs-password", "sni", "down", "up"] {
            fields.set(name, query.get(name));
        }
        fields.set("skip-cert-verify", is_true(query.get("insecure")));
        set_list(&mut fields, "alpn", query.get("alpn"));
        fields.set("fingerprint", query.get("pinSHA256"));
        let mut login = url.user_name().to_owned();
        if let Some(password) = url.password() {
            login = format!("{login}:{password}");
        }
        if realm {
            let mut options = Fields::default();
            options.set("enable", true);
            options.set("server-url", &*format!("https://{}", url.host));
            set_some(&mut options, "token", &login);
            let id = url.path.strip_prefix('/').unwrap_or(&url.path);
            set_some(&mut options, "realm-id", id);
            let stun: Vec<_> = query.all("stun").collect();
            if !stun.is_empty() {
                options.set("stun-servers", stun);
            }
            fields.set("realm-opts", options);
            set_some(&mut fields, "password", query.get("auth"));
        } else {
            set_some(&mut fields, "password", &login);
        }
        Some(fields)
    }

    fn tuic(&mut self, url: &Url) -> Fields {
        let query = Query::parse(&url.query).0;
        let mut fields = proxy(&self.name(&url.fragment), "tuic", url.name(), url.port());
        fields.set("udp", true);
        match url.password() {
            Some(password) => {
                fields.set("uuid", url.user_name());
                fields.set("password", password);
            }
            // Version 4 has a token alone.
            None => fields.set("token", url.user_name()),
        }
        set_some(
            &mut fields,
            "congestion-controller",
            query.get("congestion_control"),
        );
        set_list(&mut fields, "alpn", query.get("alpn"));
        set_some(&mut fields, "sni", query.get("sni"));
        if query.get("disable_sni") == "1" {
            fields.set("disable-sni", true);
        }
        set_some(&mut fields, "udp-relay-mode", query.get("udp_relay_mode"));
        fields
    }

    fn trojan(&mut self, url: &Url) -> Fields {
        let query = Query::parse(&url.query).0;
        let mut fields = proxy(&self.name(&url.fragment), "trojan", url.name(), url.port());
        fields.set("password", url.user_name());
        fields.set("udp", true);
        fields.set("skip-cert-verify", is_true(query.get("allowInsecure")));
        set_some(&mut fields, "sni", query.get("sni"));
        set_list(&mut fields, "alpn", query.get("alpn"));
        let network = lower(query.get("type"));
        set_some(&mut fields, "network", &network);
        match network.as_str() {
            "ws" | "httpupgrade" => {
                let mut options = Fields::default();
                options.set("path", query.get("path"));
                let mut headers = browser();
                set_some(&mut headers, "Host", query.get("host"));
                options.set("headers", headers);
                if network == "httpupgrade" {
                    fields.set("network", "ws");
                    options.set("v2ray-http-upgrade", true);
                }
                fields.set("ws-opts", options);
            }
            "grpc" => fields.set("grpc-opts", grpc(query.get("serviceName"))),
            _ => {}
        }
        fields.set("client-fingerprint", or(query.get("fp"), "chrome"));
        set_some(&mut fields, "fingerprint", query.get("pcs"));
        fields
    }

    fn vless(&mut self, mut url: Url) -> Option<Fields> {
        if let Some(host) = from_base64(url.host.as_bytes()) {
            url.host = to_text(host);
        }
        let query = Query::parse(&url.query).0;
        let mut fields = self.v_link(&url, "vless", &query)?;
        set_some(&mut fields, "flow", &lower(query.get("flow")));
        set_some(&mut fields, "encryption", query.get("encryption"));
        Some(fields)
    }

    fn vmess(&mut self, url: &Url) -> Option<Fields> {
        let query = Query::parse(&url.query).0;
        let mut fields = self.v_link(url, "vmess", &query)?;
        fields.set("alterId", 0);
        fields.set("cipher", or(query.get("encryption"), "auto"));
        Some(fields)
    }

    /// What links of `vless` and the newer ones of `vmess` share.
    fn v_link(&mut self, url: &Url, kind: &str, query: &Query) -> Option<Fields> {
        // The name is taken even if the link is left out.
        let name = self.name(&url.fragment);
        if url.name().is_empty() || url.port().is_empty() {
            return None;
        }
        let mut fields = proxy(&name, kind, url.name(), url.port());
        fields.set("uuid", url.user_name());
        fields.set("udp", true);
        let security = lower(query.get("security"));
        if security.ends_with("tls") || security == "reality" {
            fields.set("tls", true);
            fields.set("client-fingerprint", or(query.get("fp"), "chrome"));
            set_list(&mut fields, "alpn", query.get("alpn"));
            set_some(&mut fields, "fingerprint", query.get("pcs"));
        }
        set_some(&mut fields, "servername", query.get("sni"));
        let key = query.get("pbk");
        if !key.is_empty() {
            let mut options = Fields::default();
            options.set("public-key", key);
            options.set("short-id", query.get("sid"));
            const HYBRID: &str = "support-x25519mlkem768";
            match query.get(HYBRID) {
                "0" | "f" | "F" | "FALSE" | "false" | "False" => options.set(HYBRID, false),
                text if is_true(text) => options.set(HYBRID, true),
                _ => {}
            }
            fields.set("reality-opts", options);
        }
        match query.get("packetEncoding") {
            "none" => {}
            "packet" => fields.set("packet-addr", true),
            _ => fields.set("xudp", true),
        }

        let mut network = lower(query.get("type"));
        if network.is_empty() {
            "tcp".clone_into(&mut network);
        }
        if network == "tcp" && lower(query.get("headerType")) == "http" {
            "http".clone_into(&mut network);
        } else if network == "http" {
            "h2".clone_into(&mut network);
        }
        fields.set("network", &*network);
        match network.as_str() {
            "http" => {
                let mut options = http(query.get("path"), query.get("host"));
                set_some(&mut options, "method", query.get("method"));
                fields.set("http-opts", options);
            }
            "h2" => fields.set("h2-opts", h2(query.get("path"), query.get("host"))),
            "ws" | "httpupgrade" => {
                let mut options = Fields::default();
                options.set("path", query.get("path"));
                let mut headers = browser();
                headers.set("Host", query.get("host"));
                options.set("headers", headers);
                let upgrade = network == "httpupgrade";
                if upgrade {
                    fields.set("network", "ws");
                    options.set("v2ray-http-upgrade", true);
                }
                let early_data = query.get("ed");
                if !early_data.is_empty() {
                    set_early_data(&mut options, number(early_data)?, upgrade);
                }
                set_some(&mut options, "early-data-header-name", query.get("eh"));
                fields.set("ws-opts", options);
            }
            "grpc" => fields.set("grpc-opts", grpc(query.get("serviceName"))),
            "xhttp" => {
                let mut options = Fields::default();
                for name in ["path", "host", "mode"] {
                    set_some(&mut options, name, query.get(name));
                }
                if let Ok(Json::Object(extra)) = serde_json::from_str(query.get("extra")) {
                    read_xhttp_extra(&extra, &mut options);
                }
                fields.set("xhttp-opts", options);
            }
            _ => {}
        }
        Some(fields)
    }

    /// The older links of `vmess`: JSON in base64.
    fn vmess_json(&mut self, json: &[u8]) -> Option<Fields> {
        let json = without_half_pairs(&to_text(json.to_vec()));
        let mut values = serde_json::Deserializer::from_str(&json).into_iter::<Json>();
        let values = values.next()?.ok()?;
        let text = |name: &str| values.get(name).and_then(Json::as_str);
        let some = |name: &str| text(name).filter(|text| !text.is_empty());
        let any = |name: &str| values.get(name).map_or(Value::Null, from_json);

        let mut fields = proxy(&self.name(text("ps")?), "vmess", "", any("port"));
        fields.insert("server", any("add"));
        fields.insert("uuid", any("id"));
        let alter_id = values.get("aid").map_or(Value::Int(0), from_json);
        fields.insert("alterId", alter_id);
        fields.set("udp", true);
        fields.set("xudp", true);
        fields.set("tls", false);
        fields.set("skip-cert-verify", false);
        fields.set("cipher", some("scy").unwrap_or("auto"));
        if let Some(name) = some("sni") {
            fields.set("servername", name);
        }
        let mut network = String::new();
        if let Some(own) = text("net") {
            network = match lower(own).as_str() {
                _ if text("type") == Some("http") => "http",
                "http" => "h2",
                other => other,
            }
            .to_owned();
            fields.set("network", &*network);
        }
        if let Some(tls) = text("tls") {
            if lower(tls).ends_with("tls") {
                fields.set("tls", true);
            }
            if let Some(names) = text("alpn") {
                fields.set("alpn", names.split(',').collect::<Vec<_>>());
            }
        }
        let (path, host) = (
            some("path").unwrap_or_default(),
            some("host").unwrap_or_default(),
        );
        match network.as_str() {
            "http" => fields.set("http-opts", http(path, host)),
            "h2" => fields.set("h2-opts", h2(path, host)),
            "ws" | "httpupgrade" => {
                let mut options = Fields::default();
                let upgrade = network == "httpupgrade";
                if upgrade {
                    fields.set("network", "ws");
                    options.set("v2ray-http-upgrade", true);
                }
                let path = take_early_data(or(path, "/"), &mut options, upgrade);
                options.set("path", &*path);
                let mut headers = Fields::default();
                set_some(&mut headers, "Host", host);
                options.set("headers", headers);
                fields.set("ws-opts", options);
            }
            "grpc" => {
                let mut options = Fields::default();
                options.insert("grpc-service-name", any("path"));
                fields.set("grpc-opts", options);
            }
            _ => {}
        }
        Some(fields)
    }

    fn shadowsocks(&mut self, mut url: Url) -> Option<Fields> {
        let name = self.name(&url.fragment);
        if url.port().is_empty() {
            // All of it may be in base64, and then the query is in there too.
            url = Url::parse(&format!("ss://{}", from_any_base64(&url.host)?)).ok()?;
        }
        let (mut cipher, mut password) = (url.user_name().to_owned(), String::new());
        if let Some(own) = url.password() {
            own.clone_into(&mut password);
        } else {
            // mihomo decodes once more, in another way, when it does not know the cipher. No such proxy could work.
            let text = decode(cipher.as_bytes(), Letters::Url, false)
                .or_else(|_| decode(cipher.as_bytes(), Letters::Standard, true))
                .unwrap_or_else(|why| why.before);
            let text = to_text(text);
            let (own, rest) = text.split_once(':')?;
            rest.clone_into(&mut password);
            own.clone_into(&mut cipher);
        }
        let mut fields = proxy(&name, "ss", url.name(), url.port());
        fields.set("cipher", &*cipher);
        fields.set("password", &*password);
        fields.set("udp", true);
        let query = Query::parse(&url.query).0;
        if query.get("udp-over-tcp") == "true" || query.get("uot") == "1" {
            fields.set("udp-over-tcp", true);
        }
        let plugin = query.get("plugin");
        if plugin.contains(';') {
            let info = Query::parse(&format!("pluginName={}", plugin.replace(';', "&"))).0;
            let mut options = Fields::default();
            if info.get("pluginName").contains("obfs") {
                options.set("mode", info.get("obfs"));
                options.set("host", info.get("obfs-host"));
                fields.set("plugin", "obfs");
                fields.set("plugin-opts", options);
            } else if info.get("pluginName").contains("v2ray-plugin") {
                options.set("mode", or(info.get("mode"), info.get("obfs")));
                options.set("host", or(info.get("host"), info.get("obfs-host")));
                options.set("path", info.get("path"));
                options.set("tls", plugin.contains("tls"));
                fields.set("plugin", "v2ray-plugin");
                fields.set("plugin-opts", options);
            }
        }
        Some(fields)
    }

    /// `server:port:protocol:method:obfs:password/?parameters`, in base64.
    fn shadowsocks_r(&mut self, body: &str) -> Option<Fields> {
        let text = from_any_base64(body)?;
        let (first, parameters) = text.split_once("/?")?;
        let parts: Vec<_> = first.split(':').collect();
        let [server, port, protocol, cipher, obfs, password] = parts[..] else {
            return None;
        };
        let (query, true) = Query::parse(&for_url(parameters)) else {
            return None;
        };
        let name = self.name(&from_url_base64(query.get("remarks")));
        let mut fields = proxy(&name, "ssr", server, port);
        fields.set("cipher", cipher);
        fields.set("password", &*from_url_base64(&for_url(password)));
        fields.set("obfs", obfs);
        fields.set("protocol", protocol);
        fields.set("udp", true);
        let read = |name| from_url_base64(query.get(name));
        set_some(&mut fields, "obfs-param", &read("obfsparam"));
        set_some(&mut fields, "protocol-param", &read("protoparam"));
        Some(fields)
    }

    /// `socks` and `http`, whose user may be in base64.
    fn plain(&mut self, scheme: &str, url: &Url) -> Option<Fields> {
        let (server, port, name) = self.with_port(url)?;
        let login = url.login();
        let login = from_base64(login.as_bytes()).map_or(login, to_text);
        let parts: Vec<_> = login.split(':').collect();
        let kind = if scheme.starts_with("http") {
            "http"
        } else {
            "socks5"
        };
        let mut fields = proxy(&name, kind, server, port);
        fields.set("username", parts[0]);
        fields.set("password", if parts.len() == 2 { parts[1] } else { "" });
        fields.set("skip-cert-verify", true);
        if scheme == "https" {
            fields.set("tls", true);
        }
        Some(fields)
    }

    fn any_tls(&mut self, url: &Url) -> Option<Fields> {
        let (server, port, name) = self.with_port(url)?;
        let query = Query::parse(&url.query).0;
        let mut fields = proxy(&name, "anytls", server, port);
        fields.set("username", url.user_name());
        fields.set("password", url.password().unwrap_or(url.user_name()));
        fields.set("sni", query.get("sni"));
        fields.set("fingerprint", query.get("hpkp"));
        fields.set("skip-cert-verify", query.get("insecure") == "1");
        fields.set("udp", true);
        Some(fields)
    }

    /// Server and port, which have to be there, and a name, which may be made of them.
    fn with_port<'a>(&mut self, url: &'a Url) -> Option<(&'a str, &'a str, String)> {
        let (server, port) = (url.name(), url.port());
        if server.is_empty() || port.is_empty() {
            return None;
        }
        let name = self.name(or(&url.fragment, &format!("{server}:{port}")));
        Some((server, port, name))
    }

    /// One link gives a proxy for each of its ports.
    fn mieru(&mut self, url: &Url) -> Option<()> {
        let query = Query::parse(&url.query).0;
        let ports: Vec<_> = query.all("port").collect();
        let protocols: Vec<_> = query.all("protocol").collect();
        if url.name().is_empty() || ports.len() != protocols.len() {
            return None;
        }
        let name = or(or(&url.fragment, query.get("profile")), url.name());
        for (port, protocol) in ports.into_iter().zip(protocols) {
            let name = self.name(&format!("{name}:{port}/{protocol}"));
            let mut fields = Fields::default();
            fields.set("name", &*name);
            fields.set("type", "mieru");
            fields.set("server", url.name());
            fields.set("transport", protocol);
            fields.set("udp", true);
            fields.set("username", url.user_name());
            fields.set("password", url.password().unwrap_or_default());
            if port.contains('-') {
                fields.set("port-range", port);
            } else if let Some(port) = number(port) {
                fields.set("port", port);
            } else {
                continue;
            }
            for name in ["multiplexing", "handshake-mode", "traffic-pattern"] {
                set_some(&mut fields, name, query.get(name));
            }
            self.proxies.push(fields);
        }
        Some(())
    }
}

/// Puts `\ufffd` in the place of each half of a surrogate pair whose other half is not there. Some panels cut names
/// apart in the middle of a flag.
fn without_half_pairs(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    let mut rest = json;
    while let Some(at) = rest.find('\\') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let code = |text: &str| u16::from_str_radix(text.strip_prefix("\\u")?.get(..4)?, 16).ok();
        let length = match (code(rest), rest.get(6..).and_then(code)) {
            (Some(0xd800..=0xdbff), Some(0xdc00..=0xdfff)) => 12,
            (Some(0xd800..=0xdfff), _) => {
                out.push_str("\\ufffd");
                rest = &rest[6..];
                continue;
            }
            (Some(_), _) => 6,
            // An escape of one letter, which may be a second backslash.
            (None, _) => 1 + rest[1..].chars().next().map_or(0, char::len_utf8),
        };
        out.push_str(&rest[..length]);
        rest = &rest[length..];
    }
    out + rest
}

/// A whole number, as Go's `Atoi` reads it.
fn number(text: &str) -> Option<i64> {
    text.parse().ok()
}

/// Headers that look like those of a browser. mihomo picks one of many by chance, which tells no more than this.
fn browser() -> Fields {
    let mut headers = Fields::default();
    headers.set("User-Agent", BROWSER);
    headers
}

const BROWSER: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) \
                       Version/18.5 Safari/605.1.15";

fn grpc(service: &str) -> Fields {
    let mut options = Fields::default();
    options.set("grpc-service-name", service);
    options
}

fn http(path: &str, host: &str) -> Fields {
    let (mut options, mut headers) = (Fields::default(), Fields::default());
    options.set("path", vec![or(path, "/")]);
    if !host.is_empty() {
        headers.set("Host", vec![host]);
    }
    options.set("headers", headers);
    options
}

fn h2(path: &str, host: &str) -> Fields {
    let mut options = Fields::default();
    options.set("path", or(path, "/"));
    if !host.is_empty() {
        options.set("host", vec![host]);
    }
    options
}

/// Says that the first bytes go along with the request.
fn set_early_data(options: &mut Fields, most: i64, upgrade: bool) {
    if upgrade {
        options.set("v2ray-http-upgrade-fast-open", true);
    } else {
        options.set("max-early-data", most);
        options.set("early-data-header-name", "Sec-WebSocket-Protocol");
    }
}

/// Takes `ed`, which speaks to the client and not to the server, out of a path.
fn take_early_data(path: &str, options: &mut Fields, upgrade: bool) -> String {
    let Ok(mut url) = Url::parse(path) else {
        return path.to_owned();
    };
    let mut query = Query::parse(&url.query).0;
    let mut path = path.to_owned();
    if let Some(most) = number(query.get("ed")) {
        set_early_data(options, most, upgrade);
        query.remove("ed");
        url.query = query.to_string();
        path = url.to_string();
    }
    set_some(options, "early-data-header-name", query.get("eh"));
    path
}

/// Takes ranges such as `443,8000-9000` out of the place of the port, and leaves the first number.
fn without_port_ranges(line: &str) -> (Cow<'_, str>, &str) {
    let whole = (Cow::Borrowed(line), "");
    let Some(start) = line.find("://").map(|at| at + 3) else {
        return whole;
    };
    let end = line[start..].find(['/', '?', '#']);
    let end = end.map_or(line.len(), |at| start + at);
    let host = line[start..end]
        .rfind('@')
        .map_or(start, |at| start + at + 1);
    let server = &line[host..end];
    let Some(colon) = server.rfind(':') else {
        return whole;
    };
    if server.rfind(']').is_some_and(|bracket| colon < bracket) {
        return whole;
    }
    let ports = &server[colon + 1..];
    match ports.find([',', '-']) {
        None | Some(0) => whole,
        Some(first) => {
            let head = &line[..host + colon + 1 + first];
            (Cow::Owned(format!("{head}{}", &line[end..])), ports)
        }
    }
}

fn from_json(value: &Json) -> Value {
    match value {
        Json::Null => Value::Null,
        Json::Bool(value) => Value::Bool(*value),
        // Go has no other numbers in JSON.
        Json::Number(number) => Value::Float(number.as_f64().unwrap_or_default()),
        Json::String(text) => Value::Text(text.as_str().into()),
        Json::Array(items) => Value::List(items.iter().map(from_json).collect()),
        Json::Object(fields) => Value::Map(from_object(fields)),
    }
}

fn from_object(fields: &serde_json::Map<String, Json>) -> Fields {
    let mut map = Fields::default();
    for (name, value) in fields {
        map.insert(name, from_json(value));
    }
    map
}

/// A map of JSON, from which only what has the right type is taken.
struct Extra<'a>(&'a serde_json::Map<String, Json>);

impl<'a> Extra<'a> {
    fn text(&self, name: &str) -> &'a str {
        self.0.get(name).and_then(Json::as_str).unwrap_or_default()
    }

    /// Whole numbers alone: what stands behind the point is dropped.
    fn number(&self, name: &str) -> Option<i64> {
        Some(self.0.get(name)?.as_f64()? as i64)
    }

    fn bool(&self, name: &str) -> Option<bool> {
        self.0.get(name)?.as_bool()
    }

    fn map(&self, name: &str) -> Option<Self> {
        self.0.get(name)?.as_object().map(Self)
    }

    /// A text, or a number written as one.
    fn text_or_number(&self, name: &str) -> String {
        match self.number(name) {
            Some(number) => number.to_string(),
            None => self.text(name).to_owned(),
        }
    }

    fn headers(&self) -> Option<Fields> {
        let headers = self.map("headers")?;
        (!headers.0.is_empty()).then(|| from_object(headers.0))
    }

    /// `xmux`: how connections are used again.
    fn reuse(&self) -> Option<Fields> {
        let xmux = self.map("xmux")?;
        let mut reuse = Fields::default();
        for (name, own) in [
            ("maxConnections", "max-connections"),
            ("maxConcurrency", "max-concurrency"),
            ("cMaxReuseTimes", "c-max-reuse-times"),
            ("hMaxRequestTimes", "h-max-request-times"),
            ("hMaxReusableSecs", "h-max-reusable-secs"),
        ] {
            set_some(&mut reuse, own, &xmux.text_or_number(name));
        }
        if let Some(period) = xmux.number("hKeepAlivePeriod") {
            reuse.set("h-keep-alive-period", period);
        }
        (!reuse.is_empty()).then_some(reuse)
    }
}

/// Reads the `extra` of an `xhttp` link, which is written in JSON with names of its own.
fn read_xhttp_extra(extra: &serde_json::Map<String, Json>, options: &mut Fields) {
    let extra = Extra(extra);
    if let Some(headers) = extra.headers() {
        options.set("headers", headers);
    }
    if extra.bool("noGRPCHeader") == Some(true) {
        options.set("no-grpc-header", true);
    }
    if let Some(value) = extra.bool("xPaddingObfsMode") {
        options.set("x-padding-obfs-mode", value);
    }
    for (name, own) in [
        ("xPaddingBytes", "x-padding-bytes"),
        ("xPaddingKey", "x-padding-key"),
        ("xPaddingHeader", "x-padding-header"),
        ("xPaddingPlacement", "x-padding-placement"),
        ("xPaddingMethod", "x-padding-method"),
        ("uplinkHTTPMethod", "uplink-http-method"),
        ("sessionPlacement", "session-placement"),
        ("sessionIDPlacement", "session-placement"),
        ("sessionKey", "session-key"),
        ("sessionIDKey", "session-key"),
        ("sessionIDTable", "session-table"),
        ("seqPlacement", "seq-placement"),
        ("seqKey", "seq-key"),
        ("uplinkDataPlacement", "uplink-data-placement"),
        ("uplinkDataKey", "uplink-data-key"),
    ] {
        set_some(options, own, extra.text(name));
    }
    set_some(
        options,
        "session-length",
        &extra.text_or_number("sessionIDLength"),
    );
    for (name, own) in [
        ("uplinkChunkSize", "uplink-chunk-size"),
        ("scMaxEachPostBytes", "sc-max-each-post-bytes"),
        ("scMinPostsIntervalMs", "sc-min-posts-interval-ms"),
    ] {
        if let Some(number) = extra.number(name) {
            options.set(own, number);
        }
    }
    if let Some(reuse) = extra.reuse() {
        options.set("reuse-settings", reuse);
    }
    if let Some(settings) = extra.map("downloadSettings") {
        let download = download_settings(&settings);
        if !download.is_empty() {
            options.set("download-settings", download);
        }
    }
}

/// Reads where answers come from, if that is another server.
fn download_settings(settings: &Extra<'_>) -> Fields {
    let mut fields = Fields::default();
    set_some(&mut fields, "server", settings.text("address"));
    if let Some(port) = settings.number("port") {
        fields.set("port", port);
    }
    let security = lower(settings.text("security"));
    if security == "tls" || security == "reality" {
        fields.set("tls", true);
        if let Some(tls) = settings.map("tlsSettings") {
            set_some(&mut fields, "servername", tls.text("serverName"));
            set_some(&mut fields, "client-fingerprint", tls.text("fingerprint"));
            let names = tls.0.get("alpn").and_then(Json::as_array);
            let names = names.into_iter().flatten().filter_map(Json::as_str);
            let names: Vec<_> = names.collect();
            if !names.is_empty() {
                fields.set("alpn", names);
            }
            if tls.bool("allowInsecure") == Some(true) {
                fields.set("skip-cert-verify", true);
            }
        }
    }
    if security == "reality"
        && let Some(reality) = settings.map("realitySettings")
    {
        let mut options = Fields::default();
        set_some(&mut options, "public-key", reality.text("publicKey"));
        set_some(&mut options, "short-id", reality.text("shortId"));
        if !options.is_empty() {
            fields.set("reality-opts", options);
        }
    }
    if let Some(xhttp) = settings.map("xhttpSettings") {
        set_some(&mut fields, "path", xhttp.text("path"));
        set_some(&mut fields, "host", xhttp.text("host"));
        if let Some(headers) = xhttp.headers() {
            fields.set("headers", headers);
        }
        if let Some(reuse) = xhttp.map("extra").and_then(|extra| extra.reuse()) {
            fields.set("reuse-settings", reuse);
        }
    }
    fields
}
