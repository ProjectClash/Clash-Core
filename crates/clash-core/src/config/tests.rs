//! Holds what is read from a profile to the answers of the reference in `parity/profiles`.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value as JsonValue;

use super::fields::{self, Names};
use super::listeners::ListenerOptions;
use super::proxy_options::SingMux;
use super::raw::{MaybeAddress, Ordered, Prefix, Profile, Tunnel};
use super::{Bytes, IpVersion, Map, ProxyKind, ProxyOptions, Value};

/// What an error says behind the name of this core.
fn said(why: &crate::Error) -> String {
    let text = why.to_string();
    text.strip_prefix("Clash Core: ")
        .expect("our name")
        .to_owned()
}

/// How the reference writes a field as JSON.
pub trait Json {
    fn json(&self) -> JsonValue;

    /// The same, but nothing for a value that is zero, as one is that the profile does not name.
    fn shown(&self) -> JsonValue {
        match self.json() {
            JsonValue::Bool(false) => JsonValue::Null,
            JsonValue::String(text) if text.is_empty() => JsonValue::Null,
            JsonValue::Number(number) if number.as_f64() == Some(0.0) => JsonValue::Null,
            json => json,
        }
    }
}

macro_rules! plain {
    ($($type:ty)+) => {$(
        impl Json for $type {
            fn json(&self) -> JsonValue {
                self.clone().into()
            }
        }
    )+};
}

plain!(String bool isize i32 i64 usize u8 u16 u32 u64);

impl Json for f64 {
    fn json(&self) -> JsonValue {
        Value::Float(*self).json()
    }
}

impl<T: Json> Json for Vec<T> {
    fn json(&self) -> JsonValue {
        self.iter().map(Json::json).collect()
    }
}

impl<T: Json> Json for Map<T> {
    fn json(&self) -> JsonValue {
        let fields = self
            .iter()
            .map(|(key, value)| (key.to_owned(), value.json()));
        JsonValue::Object(fields.collect())
    }
}

impl Json for Ordered {
    fn json(&self) -> JsonValue {
        self.0.json()
    }
}

impl<T: Json> Json for Option<T> {
    fn json(&self) -> JsonValue {
        self.as_ref().map_or(JsonValue::Null, Json::json)
    }

    // One that is set is no zero, whatever it is set to.
    fn shown(&self) -> JsonValue {
        self.json()
    }
}

impl<T: Json> Json for Box<T> {
    fn json(&self) -> JsonValue {
        (**self).json()
    }
}

impl Json for Bytes {
    fn json(&self) -> JsonValue {
        self.0.json()
    }
}

impl Json for IpVersion {
    fn json(&self) -> JsonValue {
        match self {
            Self::Dual => "dual",
            Self::V4Only => "ipv4",
            Self::V6Only => "ipv6",
            Self::V4First => "ipv4-prefer",
            Self::V6First => "ipv6-prefer",
        }
        .into()
    }
}

impl Json for MaybeAddress {
    fn json(&self) -> JsonValue {
        let text = self.0.as_ref().map(|address| match &address.zone {
            Some(zone) => format!("{}%{zone}", address.ip),
            None => address.ip.to_string(),
        });
        text.unwrap_or_default().into()
    }
}

impl Json for Prefix {
    fn json(&self) -> JsonValue {
        (self.0.map(|(ip, bits)| format!("{ip}/{bits}")))
            .unwrap_or_default()
            .into()
    }
}

impl Json for Tunnel {
    fn json(&self) -> JsonValue {
        self.0.json()
    }
}

impl Json for Value {
    fn json(&self) -> JsonValue {
        match self {
            Self::Null => JsonValue::Null,
            Self::Bool(value) => (*value).into(),
            Self::Int(value) => (*value).into(),
            Self::Uint(value) => (*value).into(),
            Self::Float(value) if value.fract() == 0.0 && value.abs() < 1e15 => {
                (*value as i64).into()
            }
            Self::Float(value) => (*value).into(),
            Self::Time(text) | Self::Text(text) => (**text).into(),
            Self::List(list) => list.json(),
            Self::Map(map) => map.json(),
            Self::Mixed(pairs) => {
                let text = |key: &Value| match key.json() {
                    JsonValue::String(text) => text,
                    other => other.to_string(),
                };
                let fields = pairs.iter().map(|(key, value)| (text(key), value.json()));
                JsonValue::Object(fields.collect())
            }
        }
    }
}

/// Where the reference names a field in JSON otherwise than in YAML.
fn renamed(mut fields: JsonValue) -> JsonValue {
    if let Some(fields) = fields.as_object_mut()
        && let Some(rules) = fields.remove("rules")
    {
        fields.insert("rule".to_owned(), rules);
    }
    fields
}

/// As in the oracle: leaves out of every map what is nothing or holds nothing.
fn clean(value: JsonValue) -> JsonValue {
    match value {
        JsonValue::Array(items) if items.is_empty() => JsonValue::Null,
        JsonValue::Array(items) => items.into_iter().map(clean).collect(),
        JsonValue::Object(fields) => {
            let fields = fields.into_iter().map(|(key, value)| (key, clean(value)));
            let fields: serde_json::Map<_, _> =
                fields.filter(|(_, value)| !value.is_null()).collect();
            if fields.is_empty() {
                JsonValue::Null
            } else {
                fields.into()
            }
        }
        other => other,
    }
}

/// As in the oracle: nothing and zero are the same.
fn is_empty(value: &JsonValue) -> bool {
    match value {
        JsonValue::Null => true,
        JsonValue::Bool(value) => !value,
        JsonValue::Number(number) => number.as_f64() == Some(0.0),
        JsonValue::String(text) => text.is_empty(),
        JsonValue::Array(items) => items.is_empty(),
        JsonValue::Object(fields) => fields.values().all(is_empty),
    }
}

/// As in the oracle: what of `now` was not there before, and null for what was and is empty now.
fn difference(before: &JsonValue, now: &JsonValue) -> JsonValue {
    if is_empty(before) && is_empty(now) || before == now {
        return JsonValue::Null;
    }
    let (JsonValue::Object(before), JsonValue::Object(fields)) = (before, now) else {
        return if is_empty(now) {
            JsonValue::Null
        } else {
            now.clone()
        };
    };
    let mut result = serde_json::Map::new();
    for (key, value) in fields {
        let old = before.get(key).unwrap_or(&JsonValue::Null);
        if !(is_empty(old) && is_empty(value) || old == value) {
            result.insert(key.clone(), difference(old, value));
        }
    }
    for (key, value) in before {
        if !fields.contains_key(key) && !is_empty(value) {
            result.insert(key.clone(), JsonValue::Null);
        }
    }
    result.into()
}

/// As in the oracle: leaves out every field that is empty.
fn solid(value: JsonValue) -> JsonValue {
    let JsonValue::Object(fields) = value else {
        return value;
    };
    let fields = fields.into_iter().filter(|(_, value)| !is_empty(value));
    JsonValue::Object(fields.map(|(key, value)| (key, solid(value))).collect())
}

#[derive(Deserialize)]
struct Cases {
    profiles: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct Answers {
    profiles: BTreeMap<String, Answer>,
}

#[derive(Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
struct Answer {
    error: String,
    fields: JsonValue,
}

fn read<T: DeserializeOwned>(path: &Path) -> T {
    let text = std::fs::read_to_string(path).expect("a file");
    serde_json::from_str(&text).unwrap_or_else(|why| panic!("{}: {why}", path.display()))
}

#[test]
fn profiles_are_read_as_the_reference_reads_them() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../parity/profiles");
    let empty = clean(renamed(Profile::default().json()));
    let (mut count, mut wrong) = (0, Vec::new());
    for entry in std::fs::read_dir(root.join("cases")).expect("cases") {
        let name = entry.expect("an entry").file_name();
        let cases: Cases = read(&root.join("cases").join(&name));
        let mut answers: Answers = read(&root.join("answers").join(&name));
        assert!(cases.profiles.keys().eq(answers.profiles.keys()));
        for (name, text) in &cases.profiles {
            count += 1;
            let want = answers.profiles.remove(name).expect("an answer");
            let got = match Profile::read(text.as_bytes()) {
                Ok(profile) => {
                    let mut fields = clean(renamed(profile.json()));
                    if text.is_empty() {
                        // The oracle is not a release, which would name its own version here.
                        fields["global-ua"] = "clash.meta/1.10.0".into();
                        fields = solid(fields);
                    } else {
                        fields = difference(&empty, &fields);
                    }
                    let error = String::new();
                    Answer { error, fields }
                }
                Err(why) => Answer {
                    error: said(&why),
                    ..Answer::default()
                },
            };
            if got != want {
                wrong.push(format!("{name}: {text:?}\nwant {want:?}\ngot  {got:?}"));
            }
        }
    }
    assert!(count > 600, "only {count} profiles were compared");
    assert!(
        wrong.is_empty(),
        "{} of {count} profiles differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[derive(Deserialize)]
struct OptionCases {
    options: BTreeMap<String, OptionCase>,
}

#[derive(Deserialize)]
struct OptionCase {
    r#type: String,
    fields: JsonValue,
}

#[derive(Deserialize)]
struct OptionAnswers {
    options: BTreeMap<String, OptionAnswer>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OptionAnswer {
    #[serde(default)]
    error: String,
    #[serde(default)]
    fields: JsonValue,
}

fn options(file: &str, kind: &str, fields: &JsonValue) -> Result<JsonValue, String> {
    // JSON is YAML too, and the fields of a profile are read from that.
    let text = format!("proxies: [{fields}]");
    let profile = Profile::read(text.as_bytes()).map_err(|why| said(&why))?;
    let map = &profile.proxies[0];
    if file.contains("listeners") {
        let options = ListenerOptions::read(kind, map)?.ok_or("no type")?;
        return Ok(options.json());
    }
    if kind == "smux" {
        let mut options = SingMux::default();
        fields::read(map, Names::AnyDash, &mut options)?;
        return Ok(options.json());
    }
    let kind = ProxyKind::from_name(kind).ok_or("no type")?;
    ProxyOptions::read(kind, map).map(|options| options.json())
}

#[test]
fn options_are_read_as_the_reference_does() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../parity/options");
    let (mut count, mut wrong) = (0, Vec::new());
    for entry in std::fs::read_dir(root.join("cases")).expect("cases") {
        let file = entry.expect("an entry").file_name();
        let cases: OptionCases = read(&root.join("cases").join(&file));
        let answers: OptionAnswers = read(&root.join("answers").join(&file));
        assert!(cases.options.keys().eq(answers.options.keys()));
        for ((name, case), want) in cases.options.iter().zip(answers.options.into_values()) {
            count += 1;
            let got = options(&file.to_string_lossy(), &case.r#type, &case.fields);
            let want = match want.error.as_str() {
                "" => Ok(clean(want.fields)),
                _ => Err(want.error),
            };
            let got = got.map(clean);
            if got != want {
                wrong.push(format!("{name}\n  got  {got:?}\n  want {want:?}"));
            }
        }
    }
    assert!(count > 400, "only {count}");
    let shown = wrong.iter().take(20).cloned().collect::<Vec<_>>();
    assert!(
        wrong.is_empty(),
        "{} of {count}:\n{}",
        wrong.len(),
        shown.join("\n")
    );
}
