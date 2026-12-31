//! Holds what is read from a profile to the answers of the reference in `parity/profiles`.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value as JsonValue;

use super::raw::{Ordered, Prefix, Profile, Tunnel};
use super::{Map, Value};
use crate::net::Address;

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

plain!(String bool isize i64 usize u32 u16);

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

impl Json for Option<bool> {
    fn json(&self) -> JsonValue {
        (*self).into()
    }
}

impl Json for Option<Address> {
    fn json(&self) -> JsonValue {
        let text = self.as_ref().map(|address| match &address.zone {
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
