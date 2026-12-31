//! Fills the fields of a profile from YAML, as Go's `yaml.v3` fills a struct.
//!
//! A value that does not fit its field is noted and the rest is read on, so that one error tells of all of them.
//! What cannot be read at all, and a word that is no known one, ends the reading with that error alone.

use std::collections::HashSet;

use super::value::{Map, Value};
use crate::Error;
use crate::net::{self, Address};
use crate::yaml::{self, Kind, Node, Value as Plain};

/// An error that ends the reading.
pub type Fatal = String;

/// Something that can be read from YAML.
pub trait Decode {
    /// What an error calls it: the name of the type in the reference.
    fn name() -> String;

    /// Reads a node that is no alias. Gives whether the value was set.
    fn decode(&mut self, node: &Node, decoder: &mut Decoder) -> Result<bool, Fatal>;
}

/// What is kept while a document is read.
#[derive(Default)]
pub struct Decoder {
    errors: Vec<String>,
    /// The keys that are not to be set again, while a map is merged into another.
    merged: Option<HashSet<String>>,
    /// How many values were read, how many of them through an alias, and through how many aliases right now.
    count: usize,
    aliased: usize,
    depth: usize,
}

/// Reads a document into `out`, which keeps what the document does not name.
pub fn read_into(text: &[u8], out: &mut impl Decode) -> Result<(), Error> {
    let Some(node) = yaml::read(text).map_err(Error)? else {
        return Ok(());
    };
    let mut decoder = Decoder::default();
    decoder.read(&node, out).map_err(Error)?;
    if decoder.errors.is_empty() {
        return Ok(());
    }
    let errors = decoder.errors.join("\n  ");
    Err(Error(format!("yaml: unmarshal errors:\n  {errors}")))
}

impl Decoder {
    /// Reads a node. Gives whether the value was set.
    pub fn read(&mut self, node: &Node, out: &mut impl Decode) -> Result<bool, Fatal> {
        self.count += 1;
        self.aliased += usize::from(self.depth > 0);
        // A small file can name so much so many times that no memory would hold it.
        if self.aliased > 100 && self.count > 1000 {
            let share = self.aliased as f64 / self.count as f64;
            let above = (self.count as f64 - 400_000.0).clamp(0.0, 3_600_000.0);
            if share > 0.99 - 0.89 * (above / 3_600_000.0) {
                return Err("yaml: document contains excessive aliasing".to_owned());
            }
        }
        match &node.kind {
            // The place an anchor stands at is no alias.
            Kind::Alias(name, target) if name.is_empty() => out.decode(target, self),
            Kind::Alias(_, target) => {
                self.depth += 1;
                let read = self.read(target, out);
                self.depth -= 1;
                read
            }
            _ => out.decode(node, self),
        }
    }

    /// How many values did not fit so far.
    pub fn errors(&self) -> usize {
        self.errors.len()
    }

    /// Notes that a node does not fit.
    fn mismatch<T: Decode>(&mut self, node: &Node) -> Result<bool, Fatal> {
        let tag = &node.tag;
        let text = match &node.kind {
            Kind::Scalar(text) | Kind::Quoted(text) if tag == "!!seq" || tag == "!!map" => {
                text.clone()
            }
            _ if tag == "!!seq" || tag == "!!map" => String::new(),
            Kind::Scalar(text) | Kind::Quoted(text) => match text.as_bytes() {
                bytes @ [_, _, _, _, _, _, _, _, _, _, _, ..] => {
                    format!(" `{}...`", cut(&bytes[..7]))
                }
                _ => format!(" `{text}`"),
            },
            _ => " ``".to_owned(),
        };
        let (line, name) = (node.line, T::name());
        self.errors.push(format!(
            "line {line}: cannot unmarshal {tag}{text} into {name}"
        ));
        Ok(false)
    }

    /// Notes the keys that a map has more than once.
    fn has_repeated(&mut self, pairs: &[(Node, Node)]) -> bool {
        fn key(node: &Node) -> (u8, &str) {
            match &node.kind {
                Kind::Scalar(text) | Kind::Quoted(text) => (0, text),
                Kind::Alias(name, target) if name.is_empty() => key(target),
                Kind::Alias(name, _) => (1, name),
                Kind::Loop(name) => (1, name),
                Kind::List(_) => (2, ""),
                Kind::Map(_) => (3, ""),
            }
        }
        let mut seen = HashSet::with_capacity(pairs.len());
        if pairs.iter().all(|(node, _)| seen.insert(key(node))) {
            return false;
        }
        for (at, (first, _)) in pairs.iter().enumerate() {
            for (next, _) in &pairs[at + 1..] {
                if key(first) == key(next) {
                    let name = crate::rules::text::quote(key(next).1);
                    self.errors.push(format!(
                        "line {}: mapping key {name} already defined at line {}",
                        next.line, first.line
                    ));
                }
            }
        }
        true
    }

    /// Reads the pairs of a map, and those of the maps it takes in with `<<`. What it names itself goes first.
    fn read_map<K>(
        &mut self,
        pairs: &[(Node, Node)],
        fields: &mut dyn Fields<Key = K>,
    ) -> Result<bool, Fatal> {
        if self.has_repeated(pairs) {
            return Ok(false);
        }
        let mut merged = self.merged.take();
        let mut merge = None;
        for (key, value) in pairs {
            if is_merge(key) {
                merge = Some(value);
                continue;
            }
            let Some((name, key)) = fields.key(key, self)? else {
                continue;
            };
            if let Some(merged) = &mut merged
                && !merged.insert(name)
            {
                continue;
            }
            fields.set(key, value, self)?;
        }
        self.merged = merged;
        let Some(from) = merge else { return Ok(true) };

        let outer = self.merged.take();
        self.merged = Some(match &outer {
            Some(merged) => merged.clone(),
            None => {
                let mut names = HashSet::new();
                for (key, _) in pairs {
                    let mut value = Value::default();
                    if self.read(key, &mut value)? {
                        names.insert(name_of(&value));
                    }
                }
                names
            }
        });
        let no_map = || "yaml: map merge requires map or sequence of maps as the value".to_owned();
        let sources = match &from.target().kind {
            Kind::Map(_) => std::slice::from_ref(from),
            Kind::List(items) if !matches!(&from.kind, Kind::Alias(name, _) if !name.is_empty()) => {
                items
            }
            _ => return Err(no_map()),
        };
        for source in sources {
            let Kind::Map(pairs) = &source.target().kind else {
                return Err(no_map());
            };
            self.read_map(pairs, fields)?;
        }
        self.merged = outer;
        Ok(true)
    }
}

/// What a map is read into.
trait Fields {
    type Key;

    /// Reads a key: a name that tells it from others, and the key itself.
    fn key(
        &mut self,
        node: &Node,
        decoder: &mut Decoder,
    ) -> Result<Option<(String, Self::Key)>, Fatal>;

    fn set(&mut self, key: Self::Key, node: &Node, decoder: &mut Decoder) -> Result<(), Fatal>;
}

fn is_merge(node: &Node) -> bool {
    let node = match &node.kind {
        Kind::Alias(name, target) if name.is_empty() => target,
        _ => node,
    };
    matches!(&node.kind, Kind::Scalar(text) if text == "<<") && node.tag == "!!merge"
}

/// Tells `1` from `'1'`, as the reference does when it merges.
fn name_of(value: &Value) -> String {
    match value {
        Value::Text(text) => format!("s{text}"),
        other => format!("{other:?}"),
    }
}

/// The start of a text, cut without regard to letters: what is left of one comes out as bytes that are none.
fn cut(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_owned(),
        Err(why) => {
            let (text, rest) = bytes.split_at(why.valid_up_to());
            let mut text = String::from_utf8_lossy(text).into_owned();
            text.extend(rest.iter().map(|_| char::REPLACEMENT_CHARACTER));
            text
        }
    }
}

/// Writes a value as Go code, as `%#v` does.
fn go_syntax(value: &Value) -> String {
    let list = |items: Vec<String>| items.join(", ");
    match value {
        Value::Null => "interface {}(nil)".to_owned(),
        Value::Bool(value) => value.to_string(),
        Value::Int(value) => value.to_string(),
        Value::Uint(value) => format!("{value:#x}"),
        Value::Float(value) => value.to_string(),
        Value::Time(text) | Value::Text(text) => crate::rules::text::quote(text),
        Value::List(items) => {
            let items = list(items.iter().map(go_syntax).collect());
            format!("[]interface {{}}{{{items}}}")
        }
        Value::Map(map) => {
            let pair =
                |(key, value)| format!("{}:{}", crate::rules::text::quote(key), go_syntax(value));
            let pairs = list(map.iter().map(pair).collect());
            format!("map[string]interface {{}}{{{pairs}}}")
        }
        Value::Mixed(pairs) => {
            let pair =
                |(key, value): &(Value, Value)| format!("{}:{}", go_syntax(key), go_syntax(value));
            let pairs = list(pairs.iter().map(pair).collect());
            format!("map[interface {{}}]interface {{}}{{{pairs}}}")
        }
    }
}

fn is_null(node: &Node) -> Result<bool, Fatal> {
    Ok(matches!(node.scalar()?, Some((Plain::Null, _))))
}

impl Decode for String {
    fn name() -> String {
        "string".to_owned()
    }

    fn decode(&mut self, node: &Node, decoder: &mut Decoder) -> Result<bool, Fatal> {
        match node.scalar()? {
            Some((Plain::Null, _)) => return Ok(false),
            Some((Plain::Binary(text), _)) => *self = text,
            Some((_, text)) => text.clone_into(self),
            None => return decoder.mismatch::<Self>(node),
        }
        Ok(true)
    }
}

impl Decode for bool {
    fn name() -> String {
        "bool".to_owned()
    }

    fn decode(&mut self, node: &Node, decoder: &mut Decoder) -> Result<bool, Fatal> {
        *self = match node.scalar()? {
            Some((Plain::Null, _)) => return Ok(false),
            Some((Plain::Bool(value), _)) => value,
            Some((Plain::Text, "y" | "Y" | "yes" | "Yes" | "YES" | "on" | "On" | "ON")) => true,
            Some((Plain::Text, "n" | "N" | "no" | "No" | "NO" | "off" | "Off" | "OFF")) => false,
            _ => return decoder.mismatch::<Self>(node),
        };
        Ok(true)
    }
}

macro_rules! numbers {
    ($($type:ty as $name:literal,)+) => {$(
        impl Decode for $type {
            fn name() -> String {
                $name.to_owned()
            }

            fn decode(&mut self, node: &Node, decoder: &mut Decoder) -> Result<bool, Fatal> {
                let number = match node.scalar()? {
                    Some((Plain::Null, _)) => return Ok(false),
                    Some((Plain::Int(number), _)) => Self::try_from(number).ok(),
                    // The part behind the point is dropped.
                    Some((Plain::Float(number), _)) if number.is_finite() => {
                        Self::try_from(number as i128).ok()
                    }
                    _ => None,
                };
                let Some(number) = number else {
                    return decoder.mismatch::<Self>(node);
                };
                *self = number;
                Ok(true)
            }
        }
    )+};
}

numbers! {
    isize as "int",
    i64 as "int64",
    usize as "uint",
    u32 as "uint32",
    u16 as "uint16",
}

impl<T: Decode + Default> Decode for Vec<T> {
    fn name() -> String {
        format!("[]{}", T::name())
    }

    fn decode(&mut self, node: &Node, decoder: &mut Decoder) -> Result<bool, Fatal> {
        let Kind::List(items) = &node.kind else {
            if is_null(node)? {
                self.clear();
                return Ok(true);
            }
            return decoder.mismatch::<Self>(node);
        };
        self.clear();
        self.reserve(items.len());
        for item in items {
            let mut value = T::default();
            if decoder.read(item, &mut value)? {
                self.push(value);
            }
        }
        Ok(true)
    }
}

/// Unset in another way than being empty.
impl<T: Decode + Default> Decode for Option<T> {
    fn name() -> String {
        T::name()
    }

    fn decode(&mut self, node: &Node, decoder: &mut Decoder) -> Result<bool, Fatal> {
        if is_null(node)? {
            *self = None;
            return Ok(true);
        }
        self.get_or_insert_default().decode(node, decoder)
    }
}

impl<T: Decode + Default> Decode for Map<T> {
    fn name() -> String {
        format!("map[string]{}", T::name())
    }

    fn decode(&mut self, node: &Node, decoder: &mut Decoder) -> Result<bool, Fatal> {
        let Kind::Map(pairs) = &node.kind else {
            if is_null(node)? {
                *self = Self::default();
                return Ok(true);
            }
            return decoder.mismatch::<Self>(node);
        };
        decoder.read_map(pairs, self)
    }
}

impl<T: Decode + Default> Fields for Map<T> {
    type Key = String;

    fn key(
        &mut self,
        node: &Node,
        decoder: &mut Decoder,
    ) -> Result<Option<(String, String)>, Fatal> {
        let mut key = String::new();
        let read = decoder.read(node, &mut key)?;
        Ok(read.then(|| (format!("s{key}"), key)))
    }

    fn set(&mut self, key: String, node: &Node, decoder: &mut Decoder) -> Result<(), Fatal> {
        let mut value = T::default();
        let read = decoder.read(node, &mut value)?;
        if read || (node.tag == "!!null" && self.get(&key).is_none()) {
            self.insert(&key, value);
        }
        Ok(())
    }
}

impl Decode for Value {
    fn name() -> String {
        "interface {}".to_owned()
    }

    fn decode(&mut self, node: &Node, decoder: &mut Decoder) -> Result<bool, Fatal> {
        *self = match &node.kind {
            Kind::List(_) => {
                let mut list = Vec::new();
                list.decode(node, decoder)?;
                Self::List(list)
            }
            Kind::Map(pairs) => {
                let is_text = |(key, _): &(Node, Node)| key.tag == "!!str" || key.tag == "!!merge";
                if pairs.iter().all(is_text) {
                    let mut map = Map::default();
                    let read = decoder.read_map(pairs, &mut map)?;
                    *self = Self::Map(map);
                    return Ok(read);
                }
                let mut map = Vec::new();
                let read = decoder.read_map(pairs, &mut map)?;
                *self = Self::Mixed(map);
                return Ok(read);
            }
            _ => match node.scalar()? {
                None | Some((Plain::Null, _)) => Self::Null,
                Some((Plain::Bool(value), _)) => Self::Bool(value),
                Some((Plain::Int(number), _)) => match i64::try_from(number) {
                    Ok(number) => Self::Int(number),
                    Err(_) => Self::Uint(number as u64),
                },
                Some((Plain::Float(number), _)) => Self::Float(number),
                Some((Plain::Timestamp, text)) => Self::Time(text.into()),
                Some((Plain::Binary(text), _)) => Self::Text(text.into()),
                Some((Plain::Merge | Plain::Text, text)) => Self::Text(text.into()),
            },
        };
        Ok(true)
    }
}

impl Fields for Vec<(Value, Value)> {
    type Key = Value;

    fn key(
        &mut self,
        node: &Node,
        decoder: &mut Decoder,
    ) -> Result<Option<(String, Value)>, Fatal> {
        let mut key = Value::default();
        if !decoder.read(node, &mut key)? {
            return Ok(None);
        }
        if matches!(key, Value::List(_) | Value::Map(_) | Value::Mixed(_)) {
            return Err(format!("yaml: invalid map key: {}", go_syntax(&key)));
        }
        Ok(Some((name_of(&key), key)))
    }

    fn set(&mut self, key: Value, node: &Node, decoder: &mut Decoder) -> Result<(), Fatal> {
        let mut value = Value::default();
        if decoder.read(node, &mut value)? {
            match self.iter_mut().find(|(old, _)| *old == key) {
                Some((_, old)) => *old = value,
                None => self.push((key, value)),
            }
        }
        Ok(())
    }
}

/// A map whose order means something. It is read on its own: `<<` is a name like any other.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Ordered(pub Map<Value>);

impl Decode for Ordered {
    fn name() -> String {
        "orderedmap.OrderedMap[string,interface {}]".to_owned()
    }

    fn decode(&mut self, node: &Node, decoder: &mut Decoder) -> Result<bool, Fatal> {
        let Kind::Map(pairs) = &node.kind else {
            if is_null(node)? {
                return Ok(false);
            }
            let kind = if matches!(node.kind, Kind::List(_)) {
                2
            } else {
                8
            };
            return Err(format!("pipeline must contain YAML mapping, has {kind}"));
        };
        for (key, value) in pairs {
            let mut own = Decoder::default();
            let (mut name, mut held) = (String::new(), Value::default());
            own.read(key, &mut name)?;
            if own.errors.is_empty() {
                own.read(value, &mut held)?;
            }
            if !own.errors.is_empty() {
                decoder.errors.append(&mut own.errors);
                return Ok(false);
            }
            self.0.insert(&name, held);
        }
        Ok(true)
    }
}

/// Reads a scalar that has a text form of its own. Any scalar is tried by its text, and one that fails ends it all.
pub fn from_text<T: Decode>(
    out: &mut T,
    node: &Node,
    decoder: &mut Decoder,
    read: impl FnOnce(&str) -> Result<T, String>,
) -> Result<bool, Fatal> {
    let text = match node.scalar()? {
        None => return decoder.mismatch::<T>(node),
        Some((Plain::Null, _)) => return Ok(false),
        Some((Plain::Binary(text), _)) => text,
        Some((_, text)) => text.to_owned(),
    };
    *out = read(&text)?;
    Ok(true)
}

/// Reads an address or a network. The reference takes a map for one without any fields it knows, so that nothing is set.
fn read_address<T: Decode>(
    out: &mut T,
    node: &Node,
    decoder: &mut Decoder,
    read: impl FnOnce(&str) -> Result<T, String>,
) -> Result<bool, Fatal> {
    struct NoFields;

    impl Settings for NoFields {
        fn set(&mut self, _: &str, _: &Node, _: &mut Decoder) -> Result<(), Fatal> {
            Ok(())
        }
    }

    match &node.kind {
        Kind::Map(pairs) => decoder.read_map(pairs, &mut SettingsFields(&mut NoFields)),
        _ => from_text(out, node, decoder, read),
    }
}

/// A network. The empty text gives none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Prefix(pub Option<(std::net::IpAddr, u8)>);

impl Decode for Prefix {
    fn name() -> String {
        "netip.Prefix".to_owned()
    }

    fn decode(&mut self, node: &Node, decoder: &mut Decoder) -> Result<bool, Fatal> {
        read_address(self, node, decoder, |text| match text {
            "" => Ok(Self(None)),
            _ => net::prefix(text).map(|prefix| Self(Some(prefix))),
        })
    }
}

/// An address. The empty text gives none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MaybeAddress(pub Option<Address>);

impl Decode for MaybeAddress {
    fn name() -> String {
        "netip.Addr".to_owned()
    }

    fn decode(&mut self, node: &Node, decoder: &mut Decoder) -> Result<bool, Fatal> {
        read_address(self, node, decoder, |text| match text {
            "" => Ok(Self(None)),
            _ => net::address(text).map(|address| Self(Some(address))),
        })
    }
}

/// Reads the pairs of a map into named fields. Names that are none are passed over.
pub trait Settings {
    /// Reads the field with this name, if there is one.
    fn set(&mut self, name: &str, node: &Node, decoder: &mut Decoder) -> Result<(), Fatal>;
}

struct SettingsFields<'a, T>(&'a mut T);

impl<T: Settings> Fields for SettingsFields<'_, T> {
    type Key = String;

    fn key(
        &mut self,
        node: &Node,
        decoder: &mut Decoder,
    ) -> Result<Option<(String, String)>, Fatal> {
        Map::<Value>::default().key(node, decoder)
    }

    fn set(&mut self, key: String, node: &Node, decoder: &mut Decoder) -> Result<(), Fatal> {
        self.0.set(&key, node, decoder)
    }
}

pub fn read_settings<T: Settings + Decode>(
    out: &mut T,
    node: &Node,
    decoder: &mut Decoder,
) -> Result<bool, Fatal> {
    match &node.kind {
        Kind::Map(pairs) => decoder.read_map(pairs, &mut SettingsFields(out)),
        _ if is_null(node)? => Ok(false),
        _ => decoder.mismatch::<T>(node),
    }
}

/// Declares a struct whose fields have names in a profile, and what they are when it does not name them.
macro_rules! settings {
    ($(
        $(#[$meta:meta])*
        $name:ident as $called:literal {
            $($(#[$field_meta:meta])* $field:ident: $type:ty = $key:literal $(or $default:expr)?,)*
        }
    )+) => {$(
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq)]
        #[allow(missing_docs, reason = "named as in the profile")]
        pub struct $name {
            $($(#[$field_meta])* pub $field: $type,)*
        }

        impl Default for $name {
            fn default() -> Self {
                Self { $($field: settings!(@default $($default)?),)* }
            }
        }

        impl $crate::config::decode::Settings for $name {
            fn set(
                &mut self,
                name: &str,
                node: &$crate::yaml::Node,
                decoder: &mut $crate::config::decode::Decoder,
            ) -> Result<(), $crate::config::decode::Fatal> {
                match name {
                    $($key => drop(decoder.read(node, &mut self.$field)?),)*
                    _ => {}
                }
                Ok(())
            }
        }

        impl $crate::config::decode::Decode for $name {
            fn name() -> String {
                $called.to_owned()
            }

            fn decode(
                &mut self,
                node: &$crate::yaml::Node,
                decoder: &mut $crate::config::decode::Decoder,
            ) -> Result<bool, $crate::config::decode::Fatal> {
                $crate::config::decode::read_settings(self, node, decoder)
            }
        }

        #[cfg(test)]
        impl $crate::config::tests::Json for $name {
            fn json(&self) -> serde_json::Value {
                let mut fields = serde_json::Map::new();
                $(fields.insert($key.to_owned(), self.$field.json());)*
                fields.into()
            }
        }
    )+};
    (@default) => { Default::default() };
    (@default $default:expr) => { $default };
}

/// Declares words that a field may have. Case does not matter.
macro_rules! words {
    ($(
        $(#[$meta:meta])*
        $name:ident as $called:literal, or $error:literal {
            $($(#[$word_meta:meta])* $word:ident = $text:literal,)+
        }
    )+) => {$(
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub enum $name { $($(#[$word_meta])* $word,)+ }

        impl $name {
            /// Finds one by its name.
            #[must_use]
            pub fn from_name(name: &str) -> Option<Self> {
                let name = $crate::rules::text::lower(name);
                $(if name == $text.to_ascii_lowercase() { return Some(Self::$word); })+
                None
            }

            /// Its name.
            #[must_use]
            pub fn name(self) -> &'static str {
                match self { $(Self::$word => $text,)+ }
            }
        }

        impl $crate::config::decode::Decode for $name {
            fn name() -> String {
                $called.to_owned()
            }

            fn decode(
                &mut self,
                node: &$crate::yaml::Node,
                decoder: &mut $crate::config::decode::Decoder,
            ) -> Result<bool, $crate::config::decode::Fatal> {
                $crate::config::decode::from_text(self, node, decoder, |text| {
                    Self::from_name(text).ok_or_else(|| $error.to_owned())
                })
            }
        }

        #[cfg(test)]
        impl $crate::config::tests::Json for $name {
            fn json(&self) -> serde_json::Value {
                Self::name(*self).into()
            }
        }
    )+};
}
