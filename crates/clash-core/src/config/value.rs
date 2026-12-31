//! Values of any kind, for the parts of a profile whose fields depend on what they are for.

use std::collections::HashMap;

/// A value as it stands in the profile.
#[derive(Clone, Debug, Default, PartialEq)]
#[allow(missing_docs, reason = "the names say it")]
pub enum Value {
    #[default]
    Null,
    Bool(bool),
    Int(i64),
    /// A number too large for `Int`.
    Uint(u64),
    Float(f64),
    /// A date, with or without a time, as it is written.
    Time(Box<str>),
    Text(Box<str>),
    List(Vec<Value>),
    Map(Map<Value>),
    /// A map with a key that is no text.
    Mixed(Vec<(Value, Value)>),
}

impl Value {
    /// The name of its type in the reference, for errors.
    pub(crate) fn type_name(&self) -> &'static str {
        match self {
            Self::Null => "<nil>",
            Self::Bool(_) => "bool",
            Self::Int(_) => "int",
            Self::Uint(_) => "uint64",
            Self::Float(_) => "float64",
            Self::Time(_) => "time.Time",
            Self::Text(_) => "string",
            Self::List(_) => "[]interface {}",
            Self::Map(_) => "map[string]interface {}",
            Self::Mixed(_) => "map[interface {}]interface {}",
        }
    }

    /// The same without what it is made of.
    pub(crate) fn kind_name(&self) -> &'static str {
        match self {
            Self::Time(_) => "struct",
            Self::List(_) => "slice",
            Self::Map(_) | Self::Mixed(_) => "map",
            _ => self.type_name(),
        }
    }

    /// Writes it as Go prints it: with `%v`, or with `%s`, which complains about everything that is no text.
    pub(crate) fn show(&self, verb: char) -> String {
        let plain = match self {
            Self::Text(text) | Self::Time(text) => return text.to_string(),
            Self::List(items) => {
                let items: Vec<_> = items.iter().map(|item| item.show_inside(verb)).collect();
                return format!("[{}]", items.join(" "));
            }
            Self::Map(map) => {
                let mut pairs: Vec<_> = map.iter().collect();
                pairs.sort_unstable_by_key(|(key, _)| *key);
                let pair =
                    |(key, value): (&str, &Self)| format!("{key}:{}", value.show_inside(verb));
                let pairs: Vec<_> = pairs.into_iter().map(pair).collect();
                return format!("map[{}]", pairs.join(" "));
            }
            Self::Mixed(pairs) => {
                let pair =
                    |(key, value): &(Self, Self)| (key.show_inside(verb), value.show_inside(verb));
                let mut pairs: Vec<_> = pairs.iter().map(pair).collect();
                pairs.sort_unstable();
                let pairs: Vec<_> = pairs.iter().map(|(k, v)| format!("{k}:{v}")).collect();
                return format!("map[{}]", pairs.join(" "));
            }
            Self::Null if verb == 's' => return "%!s(<nil>)".to_owned(),
            Self::Null => "<nil>".to_owned(),
            Self::Bool(value) => value.to_string(),
            Self::Int(number) => number.to_string(),
            Self::Uint(number) => number.to_string(),
            Self::Float(number) => {
                let size = number.abs();
                if size == 0.0 || size.is_nan() || (1e-4..1e6).contains(&size) {
                    number.to_string()
                } else {
                    scientific(*number, 'e')
                }
            }
        };
        if verb == 's' {
            format!("%!s({}={plain})", self.type_name())
        } else {
            plain
        }
    }

    fn show_inside(&self, verb: char) -> String {
        self.show(if *self == Self::Null { 'v' } else { verb })
    }

    /// The texts of a list, or the one text it is. In a list, everything has a text.
    pub(crate) fn texts(&self) -> Result<Vec<String>, String> {
        match self {
            Self::Text(text) => Ok(vec![text.to_string()]),
            Self::List(items) => Ok(items.iter().map(|item| item.show('v')).collect()),
            _ => Err("value format error, must be string or array".to_owned()),
        }
    }
}

impl From<&str> for Value {
    fn from(text: &str) -> Self {
        Self::Text(text.into())
    }
}

impl From<bool> for Value {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<i64> for Value {
    fn from(number: i64) -> Self {
        Self::Int(number)
    }
}

impl From<Map<Self>> for Value {
    fn from(map: Map<Self>) -> Self {
        Self::Map(map)
    }
}

impl<T: Into<Self>> From<Vec<T>> for Value {
    fn from(list: Vec<T>) -> Self {
        Self::List(list.into_iter().map(Into::into).collect())
    }
}

/// Writes a number as `1.5E+00`.
pub(crate) fn scientific(number: f64, letter: char) -> String {
    if number.is_infinite() {
        return if number > 0.0 { "+Inf" } else { "-Inf" }.to_owned();
    }
    let text = format!("{number:e}");
    let Some((digits, power)) = text.split_once('e') else {
        return text;
    };
    let (sign, power) = match power.strip_prefix('-') {
        Some(power) => ('-', power),
        None => ('+', power),
    };
    format!("{digits}{letter}{sign}{power:0>2}")
}

/// Values by name, in the order of the profile.
#[derive(Clone, Debug)]
pub struct Map<T> {
    pairs: Vec<(Box<str>, T)>,
    /// Where each name is. Kept only for a map with more names than are quickly looked through.
    index: HashMap<Box<str>, usize>,
}

/// How many names a map has without an index.
const FEW: usize = 32;

impl<T> Default for Map<T> {
    fn default() -> Self {
        Self {
            pairs: Vec::new(),
            index: HashMap::new(),
        }
    }
}

impl<T: PartialEq> PartialEq for Map<T> {
    fn eq(&self, other: &Self) -> bool {
        self.pairs == other.pairs
    }
}

impl<T> Map<T> {
    /// The value with this name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&T> {
        self.find(name).map(|at| &self.pairs[at].1)
    }

    fn find(&self, name: &str) -> Option<usize> {
        if self.pairs.len() > FEW {
            self.index.get(name).copied()
        } else {
            self.pairs.iter().position(|(key, _)| **key == *name)
        }
    }

    /// All names and values.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = (&str, &T)> {
        self.pairs.iter().map(|(key, value)| (&**key, value))
    }

    /// How many values there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pairs.len()
    }

    /// Whether there is no value.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }

    /// The same with any kind of value.
    pub(crate) fn set(&mut self, name: &str, value: impl Into<T>) {
        self.insert(name, value.into());
    }

    /// Puts a value in the place of the one that has this name, or at the end.
    pub(crate) fn insert(&mut self, name: &str, value: T) {
        if let Some(at) = self.find(name) {
            self.pairs[at].1 = value;
            return;
        }
        self.pairs.push((name.into(), value));
        let indexed = self.index.len();
        if self.pairs.len() > FEW {
            let new = self.pairs.iter().enumerate().skip(indexed);
            (self.index).extend(new.map(|(at, (name, _))| (name.clone(), at)));
        }
    }
}
