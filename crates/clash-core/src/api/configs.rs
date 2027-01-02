//! The settings, and how they change while the core runs.

use std::path::Path;
use std::sync::Arc;

use serde_json::{Map, Value};

use super::http::{Asked, Whole};
use super::routes::{invalid, sent, text};
use super::show;
use crate::config::decode::read_into;
use crate::config::raw::{LogLevel, Mode, Profile};
use crate::ports::Speaks;
use crate::tunnel::{Hub, Keeps};

/// Shows the settings as they are now.
pub fn shown(hub: &Hub) -> Value {
    let ports = hub.ports();
    let ports: Vec<_> = (ports.iter())
        .filter_map(|(speaks, local)| {
            let name = match speaks {
                Speaks::Http => "port",
                Speaks::Socks => "socks-port",
                Speaks::Mixed => "mixed-port",
                Speaks::Dns => return None,
            };
            Some((name, local.port()))
        })
        .collect();
    show::settings(&hub.now(), &ports)
}

/// The fields that can change by themselves.
const FIELDS: [&str; 13] = [
    "port",
    "socks-port",
    "mixed-port",
    "allow-lan",
    "skip-auth-prefixes",
    "lan-allowed-ips",
    "lan-disallowed-ips",
    "bind-address",
    "ipv6",
    "tcp-concurrent",
    "find-process-mode",
    "interface-name",
    "tun",
];

/// Leaves out what a client says nothing about.
fn named(fields: &Map<String, Value>) -> Map<String, Value> {
    let named = fields.iter().filter(|(_, value)| !value.is_null());
    named
        .map(|(name, value)| {
            let value = match value {
                Value::Object(inner) => Value::Object(self::named(inner)),
                value => value.clone(),
            };
            (name.clone(), value)
        })
        .collect()
}

/// Changes some settings.
pub async fn patch(hub: &Arc<Hub>, asked: &Asked) -> Whole {
    let mut fields = match sent(asked) {
        Some(Value::Null) => Map::new(),
        Some(Value::Object(fields)) => named(&fields),
        _ => return invalid(),
    };
    // What can be read is tried on a copy first, so that a request does all that it says or nothing.
    let mode = match fields
        .get("mode")
        .map(|mode| mode.as_str().and_then(Mode::from_name))
    {
        Some(None) => return invalid(),
        mode => mode.flatten(),
    };
    let level = fields.get("log-level");
    let level = match level.map(|level| level.as_str().and_then(LogLevel::from_name)) {
        Some(None) => return invalid(),
        level => level.flatten(),
    };
    let sniffs = match fields.get("sniffing").map(Value::as_bool) {
        Some(None) => return invalid(),
        sniffs => sniffs.flatten(),
    };
    if let Some(Value::Object(tun)) = fields.get_mut("tun") {
        // Whoever says something of it says whether it is on.
        tun.entry("enable").or_insert(false.into());
    }
    fields.retain(|name, _| FIELDS.contains(&&**name));
    let text = Value::Object(fields).to_string();
    let _changing = hub.changing.lock().await;
    let tunnel = hub.now();
    let mut now = Profile::clone(&tunnel.settings());
    // A list is another one, not a longer one.
    if read_into(text.as_bytes(), &mut now).is_err() {
        return invalid();
    }
    if let Some(sniffs) = sniffs {
        now.sniffer.enable = sniffs;
    }
    tunnel.set(|held| *held = now);
    if let Some(mode) = mode {
        tunnel.set_mode(mode);
    }
    if let Some(level) = level {
        tunnel.log.set_level(level);
    }
    hub.open_ports().await;
    Whole::empty(204)
}

/// Goes on with another profile: that in a file, or one that comes with the request.
pub async fn put(hub: &Arc<Hub>, asked: &Asked) -> Whole {
    let (Some(sent), Some(profiles)) = (sent(asked), hub.profiles.clone()) else {
        return invalid();
    };
    let (Ok(path), Ok(payload)) = (text(&sent, "path"), text(&sent, "payload")) else {
        return invalid();
    };
    if payload.is_empty() && !path.is_empty() && !Path::new(path).is_absolute() {
        return Whole::error(400, "path is not a absolute path");
    }
    let (path, payload) = (path.to_owned(), payload.to_owned());
    // It may have to fetch a file, for which this thread cannot wait.
    let read = tokio::task::spawn_blocking(move || match (&*payload, &*path) {
        ("", "") => profiles.in_file(None),
        ("", path) => profiles.in_file(Some(Path::new(path))),
        (payload, _) => profiles.in_text(payload.as_bytes()),
    });
    let config = match read.await {
        Ok(Ok(config)) => config,
        Ok(Err(why)) => return Whole::error(400, &why.to_string()),
        Err(why) => return Whole::error(500, &why.to_string()),
    };
    for why in &config.warnings {
        hub.now().log.warn(|| why.clone());
    }
    let keeps = if asked.query.get("force") == "true" {
        Keeps::Nothing
    } else {
        Keeps::Doors
    };
    match hub.change(config, keeps).await {
        Ok(()) => Whole::empty(204),
        Err(why) => Whole::error(400, &crate::Error(why).to_string()),
    }
}
