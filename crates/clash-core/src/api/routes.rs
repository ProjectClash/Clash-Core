//! Which path asks for what.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};

use super::feed::Feed;
use super::http::{Asked, Reply, Whole};
use super::{Door, configs, files, show};
use crate::config::raw::{COMPATIBLE_WITH, LogLevel};
use crate::config::{GroupKind, Outbound};
use crate::dns;
use crate::providers::{self, ProxySource};
use crate::rules::{Ranges, ranges};
use crate::stations::Station;
use crate::tunnel::Tunnel;
use crate::uuid::Uuid;

/// What a client may keep under one name, and how long the name may be.
const LARGEST: usize = 1024 * 1024;

fn not_found() -> Whole {
    Whole::error(404, "Resource not found")
}

pub fn invalid() -> Whole {
    Whole::error(400, "Body invalid")
}

/// Says that a path is not there for a method, and for which it is.
fn refuse(methods: &[&str]) -> Whole {
    let mut refused = Whole::empty(405);
    let methods = methods.iter().map(|method| ("Allow", (*method).to_owned()));
    refused.fields.extend(methods);
    refused
}

fn done() -> Whole {
    Whole::empty(204)
}

/// Whether a path is there for everyone, or is none at all.
pub fn is_open(door: &Door, asked: &Asked) -> bool {
    const GUARDED: [&str; 16] = [
        "",
        "cache",
        "configs",
        "connections",
        "dns",
        "group",
        "logs",
        "memory",
        "providers",
        "proxies",
        "restart",
        "rules",
        "storage",
        "traffic",
        "upgrade",
        "version",
    ];
    !GUARDED.contains(&&*asked.path[0]) || is_for_names(door, asked)
}

/// Whether a path is the one that answers questions of DNS.
fn is_for_names(door: &Door, asked: &Asked) -> bool {
    let Some(place) = door.wanted.names.strip_prefix('/') else {
        return false;
    };
    let parts = place.split('/').collect::<Vec<_>>();
    asked.path.len() >= parts.len()
        && asked
            .path
            .iter()
            .zip(&parts)
            .all(|(one, other)| one == other)
}

/// Answers a request.
pub async fn answer(door: &Arc<Door>, asked: &Asked) -> Reply {
    if is_for_names(door, asked) {
        return names(&door.hub.now(), asked).await.into();
    }
    let mut path: Vec<&str> = asked.path.iter().map(String::as_str).collect();
    if let (["ui", rest @ ..], Some(folder)) = (&*path, &door.wanted.pages) {
        return match asked.method() {
            "GET" => files::page(folder, rest, &asked.head).await,
            _ => refuse(&["GET"]).into(),
        };
    }
    if path.len() == 1 && matches!(path[0], "logs" | "traffic" | "memory" | "version") {
        return match (path[0], asked.method()) {
            ("version", "GET") => {
                Whole::json(200, &json!({"meta": true, "version": COMPATIBLE_WITH})).into()
            }
            ("traffic", "GET") => Reply::Feed(Feed::traffic(&door.hub.now().connections)),
            ("memory", "GET") => Reply::Feed(Feed::memory()),
            ("logs", "GET") => logs(&door.hub.now(), asked),
            _ => refuse(&["GET"]).into(),
        };
    }
    // A slash at the end changes nothing from here on.
    if path.len() > 1 && !path[0].is_empty() && path.last() == Some(&"") {
        path.pop();
    }
    inner(door, asked, &path).await
}

async fn inner(door: &Arc<Door>, asked: &Asked, path: &[&str]) -> Reply {
    let hub = &door.hub;
    let tunnel = &hub.now();
    let changes = hub.profiles.is_some();
    let method = asked.method();
    let whole = match path {
        [""] => match method {
            "GET" => Whole::json(200, &json!({"hello": "mihomo"})),
            _ => refuse(&["GET"]),
        },
        ["configs"] => match method {
            "GET" => Whole::json(200, &configs::shown(hub)),
            "PUT" if changes => configs::put(hub, asked).await,
            "PATCH" if changes => configs::patch(hub, asked).await,
            _ => refuse(&["GET", "PUT", "PATCH"]),
        },
        ["configs" | "upgrade", "geo"] if changes => match method {
            "POST" => match hub.update_geo().await {
                Ok(()) => done(),
                Err(why) => Whole::error(500, &why),
            },
            _ => refuse(&["POST"]),
        },
        ["upgrade"] if changes => match method {
            "POST" => Whole::error(500, "this core does not replace itself"),
            _ => refuse(&["POST"]),
        },
        ["upgrade", "ui"] => match method {
            "POST" => match super::archive::fetch(tunnel).await {
                Ok(()) => Whole::json(200, &json!({"status": "ok"})),
                Err(why) => {
                    tunnel.log.warn(|| why.clone());
                    Whole::error(500, &why)
                }
            },
            _ => refuse(&["POST"]),
        },
        ["restart"] if changes => match method {
            "POST" => {
                hub.restart.notify_one();
                Whole::json(200, &json!({"status": "ok"}))
            }
            _ => refuse(&["POST"]),
        },
        ["proxies"] => match method {
            "GET" => {
                let all = tunnel.stations.all();
                let shown = all.map(|(name, one)| (name.to_owned(), show::station(tunnel, one)));
                Whole::json(
                    200,
                    &json!({"proxies": shown.collect::<serde_json::Map<_, _>>()}),
                )
            }
            _ => refuse(&["GET"]),
        },
        ["proxies", name] => match tunnel.stations.get(name) {
            None => not_found(),
            Some(station) => match method {
                "GET" => Whole::json(200, &show::station(tunnel, station)),
                "PUT" => select(tunnel, station, asked).await,
                "DELETE" => match forget(tunnel, station) {
                    true => done(),
                    false => invalid(),
                },
                _ => refuse(&["GET", "PUT", "DELETE"]),
            },
        },
        ["proxies" | "group", name, _, ..] if tunnel.stations.get(name).is_none() => not_found(),
        ["proxies", name, "delay"] => match (tunnel.stations.get(name), method) {
            (None, _) => not_found(),
            (Some(station), "GET") => delay(tunnel, station, asked).await,
            _ => refuse(&["GET"]),
        },
        ["group"] => match method {
            "GET" => {
                let all = tunnel.stations.all().filter(|(_, one)| is_group(one));
                let shown: Vec<_> = all.map(|(_, one)| show::station(tunnel, one)).collect();
                Whole::json(200, &json!({"proxies": shown}))
            }
            _ => refuse(&["GET"]),
        },
        ["group", name] => match (tunnel.stations.get(name), method) {
            (Some(station), "GET") if is_group(station) => {
                Whole::json(200, &show::station(tunnel, station))
            }
            (None, _) | (_, "GET") => not_found(),
            _ => refuse(&["GET"]),
        },
        ["group", name, "delay"] => match (tunnel.stations.get(name), method) {
            (Some(station), "GET") if is_group(station) => delays(tunnel, station, asked).await,
            (None, _) | (_, "GET") => not_found(),
            _ => refuse(&["GET"]),
        },
        ["providers", kind @ ("proxies" | "rules"), rest @ ..] => {
            of_provider(tunnel, asked, kind, rest).await
        }
        ["rules"] => match method {
            "GET" => {
                let rules = &tunnel.config().rules;
                let counts = rules.counts();
                let all = rules.rules().iter().enumerate().zip(&counts);
                let shown: Vec<_> = all.map(|(rule, count)| show::rule(rule, count)).collect();
                Whole::json(200, &json!({"rules": shown}))
            }
            _ => refuse(&["GET"]),
        },
        ["rules", "disable"] if changes => match method {
            "PATCH" => turn_rules(tunnel, asked),
            _ => refuse(&["PATCH"]),
        },
        ["connections"] => match method {
            "GET" if asked.is_socket() => {
                let every = match asked.query.get("interval") {
                    "" => 1000,
                    text => match text.parse::<u64>() {
                        Ok(every @ 1..) => every,
                        _ => return invalid().into(),
                    },
                };
                let every = Duration::from_millis(every);
                return Reply::Feed(Feed::connections(&tunnel.connections, every));
            }
            "GET" => Whole::json(200, &show::connections(&tunnel.connections)),
            "DELETE" => {
                tunnel.connections.all().iter().for_each(|one| one.close());
                done()
            }
            _ => refuse(&["GET", "DELETE"]),
        },
        ["connections", id] => match method {
            "DELETE" => {
                let found = Uuid::read(id).and_then(|id| tunnel.connections.get(id));
                if let Some(open) = found {
                    open.close();
                }
                done()
            }
            _ => refuse(&["DELETE"]),
        },
        ["cache", what @ ("fakeip" | "dns"), "flush"] => match (*what, method) {
            ("fakeip", "POST") => {
                hub.forget_made_up();
                done()
            }
            (_, "POST") => {
                hub.forget_names();
                done()
            }
            _ => refuse(&["POST"]),
        },
        ["dns", "query"] => match method {
            "GET" => look_up(tunnel, asked).await,
            _ => refuse(&["GET"]),
        },
        ["storage", key] => keep(tunnel, asked, key),
        _ => {
            let mut nothing = Whole::text(404, "404 page not found\n");
            nothing
                .fields
                .push(("X-Content-Type-Options", "nosniff".to_owned()));
            nothing
        }
    };
    whole.into()
}

fn logs(tunnel: &Tunnel, asked: &Asked) -> Reply {
    let level = match asked.query.get("level") {
        "" => "info",
        level => level,
    };
    match LogLevel::from_name(level).filter(|known| known.name() == level) {
        Some(level) => {
            let has_parts = asked.query.get("format") == "structured";
            Reply::Feed(Feed::Log(tunnel.log.listen(), level, has_parts))
        }
        None => invalid().into(),
    }
}

fn is_group(station: &Station) -> bool {
    matches!(*station.outbound, Outbound::Group(_))
}

/// What a client sent, as JSON.
pub fn sent(asked: &Asked) -> Option<Value> {
    // More than one value may stand there. Only the first counts.
    let mut values = serde_json::Deserializer::from_slice(&asked.body).into_iter();
    values.next()?.ok()
}

/// A text that a client sent under a name. An empty one if there is none.
///
/// # Errors
/// Returns nothing if something else stands there.
pub fn text<'v>(sent: &'v Value, name: &str) -> Result<&'v str, ()> {
    match sent {
        Value::Null => Ok(""),
        Value::Object(fields) => match fields.get(name) {
            None | Some(Value::Null) => Ok(""),
            Some(Value::String(text)) => Ok(text),
            Some(_) => Err(()),
        },
        _ => Err(()),
    }
}

async fn select(tunnel: &Arc<Tunnel>, station: &Arc<Station>, asked: &Asked) -> Whole {
    let Some(sent) = sent(asked) else {
        return invalid();
    };
    let Ok(name) = text(&sent, "name") else {
        return invalid();
    };
    match tunnel.stations.select(tunnel, station, name).await {
        Ok(()) => {
            remember(tunnel, station, name);
            done()
        }
        Err(why) => Whole::error(400, &why),
    }
}

/// Keeps the pick of a group for the next start, if the profile wants that.
fn remember(tunnel: &Tunnel, station: &Station, name: &str) {
    if tunnel.config().profile.profile.store_selected {
        let (group, name) = (station.name().to_owned(), name.to_owned());
        tunnel
            .store
            .change(|kept| drop(kept.selected.insert(group, name)));
    }
}

/// Lets a group choose by itself again. Gives whether it is one that can.
fn forget(tunnel: &Tunnel, station: &Station) -> bool {
    let chooses = match &*station.outbound {
        Outbound::Group(group) => matches!(group.kind, GroupKind::UrlTest | GroupKind::Fallback),
        Outbound::Proxy(_) => false,
    };
    if chooses {
        station.set_selected("");
        remember(tunnel, station, "");
    }
    chooses
}

/// How a client wants proxies to be tested: the page, how long to wait, and which answers count.
fn test(asked: &Asked, longest: i64) -> Option<(&str, Duration, Ranges<u16>)> {
    let query = &asked.query;
    let text = query.get("timeout");
    let wait = text
        .parse::<i64>()
        .ok()
        .filter(|wait| (-longest - 1..=longest).contains(wait))?;
    let wait = Duration::from_millis(u64::try_from(wait).unwrap_or(0));
    Some((query.get("url"), wait, ranges(query.get("expected")).ok()?))
}

async fn delay(tunnel: &Arc<Tunnel>, station: &Arc<Station>, asked: &Asked) -> Whole {
    let Some((url, wait, expected)) = test(asked, i16::MAX.into()) else {
        return invalid();
    };
    let start = std::time::Instant::now();
    match station.test(tunnel, url, &expected, wait).await {
        _ if start.elapsed() >= wait => Whole::error(504, "Timeout"),
        Ok(delay) => Whole::json(200, &json!({"delay": delay})),
        Err(_) => Whole::error(503, "An error occurred in the delay test"),
    }
}

async fn delays(tunnel: &Arc<Tunnel>, station: &Arc<Station>, asked: &Asked) -> Whole {
    let Some((url, wait, expected)) = test(asked, i32::MAX.into()) else {
        return invalid();
    };
    let url = match &*station.outbound {
        // It goes by its own page, and would not notice another one.
        Outbound::Group(group) if group.kind == GroupKind::UrlTest => &group.url,
        _ => url,
    };
    if asked.query.get("keep-fixed") != "true" {
        forget(tunnel, station);
    }
    let delays = tunnel
        .stations
        .delays(tunnel, station, url, &expected, wait)
        .await;
    if delays.is_empty() {
        return Whole::error(504, "get delay: all proxies timeout");
    }
    Whole::json(200, &json!(delays))
}

async fn of_provider(tunnel: &Arc<Tunnel>, asked: &Asked, kind: &str, rest: &[&str]) -> Whole {
    let updated = |result: Result<_, String>| match result {
        Ok(_) => done(),
        Err(why) => Whole::error(503, &why),
    };
    let method = asked.method();
    let (name, rest) = match rest {
        [] if method != "GET" => return refuse(&["GET"]),
        [] if kind == "rules" => {
            let all = tunnel.rule_sources.iter();
            let shown = all.map(|(name, one)| (name.clone(), show::rule_provider(tunnel, one)));
            let shown: serde_json::Map<_, _> = shown.collect();
            return Whole::json(200, &json!({"providers": shown}));
        }
        [] => {
            let all = tunnel.stations.providers.iter();
            let shown = all.map(|(name, one)| (name.clone(), show::provider(tunnel, one)));
            let shown: serde_json::Map<_, _> = shown.collect();
            return Whole::json(200, &json!({"providers": shown}));
        }
        [name, rest @ ..] => (*name, rest),
    };
    if kind == "rules" {
        return match (tunnel.rule_sources.get(name), rest, method) {
            (None, [], _) => not_found(),
            (Some(source), [], "PUT") => updated(providers::update(source, tunnel).await),
            (_, [], _) => refuse(&["PUT"]),
            _ => Whole::text(404, "404 page not found\n"),
        };
    }
    let Some(provider) = tunnel.stations.providers.get(name) else {
        return not_found();
    };
    match (rest, method) {
        ([], "GET") => Whole::json(200, &show::provider(tunnel, provider)),
        ([], "PUT") => match provider.source {
            ProxySource::Profile(_) => updated(providers::update(provider, tunnel).await),
            ProxySource::Group => done(),
        },
        (["healthcheck"], "GET") => {
            provider.check(tunnel).await;
            done()
        }
        ([proxy, rest @ ..], _) => {
            let stations = provider.stations();
            let Some(station) = stations.iter().find(|one| one.name() == *proxy) else {
                return not_found();
            };
            match (rest, method) {
                ([], "GET") => Whole::json(200, &show::station(tunnel, station)),
                (["healthcheck"], "GET") => delay(tunnel, station, asked).await,
                _ => refuse(&["GET"]),
            }
        }
        _ => refuse(&["GET"]),
    }
}

/// Turns rules off or on: `{"0": true}` turns the first one off.
fn turn_rules(tunnel: &Tunnel, asked: &Asked) -> Whole {
    let turned = match sent(asked) {
        Some(Value::Null) => return done(),
        Some(Value::Object(fields)) => {
            let read = |(at, off): (String, Value)| {
                let off = if off.is_null() {
                    Some(false)
                } else {
                    off.as_bool()
                };
                Some((at.parse::<i64>().ok()?, off?))
            };
            fields.into_iter().map(read).collect::<Option<Vec<_>>>()
        }
        _ => None,
    };
    let Some(turned) = turned else {
        return invalid();
    };
    for (at, is_off) in turned {
        if let Ok(at) = usize::try_from(at) {
            tunnel.config().rules.turn(at, is_off);
        }
    }
    done()
}

/// Keeps something for a client under a name.
fn keep(tunnel: &Tunnel, asked: &Asked, key: &str) -> Whole {
    match asked.method() {
        "GET" => {
            let kept = tunnel
                .store
                .get()
                .storage
                .get(key)
                .map(|(text, _)| text.clone());
            let text = kept.unwrap_or_else(|| "null".to_owned());
            Whole::bytes(200, "application/json", text.into_bytes())
        }
        "PUT" => {
            let text = std::str::from_utf8(&asked.body).ok();
            let text = text.filter(|text| serde_json::from_str::<Value>(text).is_ok());
            let Some(text) = text else {
                return invalid();
            };
            if text.len() > LARGEST {
                return Whole::error(413, "payload exceeds 1MB limit");
            }
            tunnel.store.change(|kept| kept.keep(key, text));
            done()
        }
        "DELETE" => {
            tunnel.store.change(|kept| drop(kept.storage.remove(key)));
            done()
        }
        _ => refuse(&["GET", "PUT", "DELETE"]),
    }
}

/// Answers a question of DNS in JSON.
async fn look_up(tunnel: &Arc<Tunnel>, asked: &Asked) -> Whole {
    if !tunnel.config().profile.dns.enable {
        return Whole::error(500, "DNS section is disabled");
    }
    let kind = match asked.query.get("type") {
        "" => "A",
        kind => kind,
    };
    let Some(kind) = dns::shown::kind_of(kind) else {
        return Whole::error(400, "invalid query type");
    };
    match dns::look_up(tunnel, asked.query.get("name"), kind).await {
        Ok(shown) => Whole::json(200, &shown),
        Err(why) => Whole::error(500, &why),
    }
}

/// Answers a question of DNS as servers do that are asked over HTTPS.
async fn names(tunnel: &Arc<Tunnel>, asked: &Asked) -> Whole {
    use crate::base64::{self, Letters};
    let refuse = |why: &str| Whole::text(500, why);
    if !tunnel.config().profile.dns.enable {
        return refuse("DNS section is disabled");
    }
    let question = match asked.method() {
        "GET" => {
            let read = base64::decode(asked.query.get("dns").as_bytes(), Letters::Url, false);
            match read {
                Ok(question) => question,
                Err(why) => {
                    return refuse(&format!("illegal base64 data at input byte {}", why.at));
                }
            }
        }
        "POST" if asked.head.get("Content-Type") != "application/dns-message" => {
            return refuse("invalid content-type");
        }
        "POST" => asked.body.clone(),
        _ => return Whole::text(405, "method not allowed"),
    };
    match dns::relay(tunnel, &question).await {
        Ok(answer) => Whole::bytes(200, "application/dns-message", answer),
        Err(why) => refuse(&why),
    }
}
