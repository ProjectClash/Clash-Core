//! How fields are shown as JSON, by the names that a profile has for them.

use serde_json::Value as JsonValue;

use super::raw::{MaybeAddress, Ordered, Prefix, Tunnel};
use super::{Map, Value};

/// How the reference writes a field as JSON.
pub(crate) trait Json {
    fn json(&self) -> JsonValue;

    /// The same, but nothing for a value that is zero, as one is that the profile does not name.
    #[cfg(test)]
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
    #[cfg(test)]
    fn shown(&self) -> JsonValue {
        self.json()
    }
}

impl<T: Json> Json for Box<T> {
    fn json(&self) -> JsonValue {
        (**self).json()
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
