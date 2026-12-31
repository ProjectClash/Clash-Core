//! Fills the fields of an outbound, a group or a provider from a map of values.
//!
//! What they are depends on `type`, so a profile holds them as plain values first. The reference is generous here: a
//! number may stand for a text and a text for a number. All that does not fit is told in one error.

use super::value::{Map, Value};

/// How names of fields are compared, when none is written just so.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Names {
    /// Case does not matter.
    AnyCase,
    /// Nor does it whether `_` or `-` is written.
    AnyDash,
}

/// Something that can be filled from a value.
pub trait Field {
    /// What an error calls it: the name of the type in the reference.
    fn type_name() -> String;

    /// Takes a value. `name` is where it stands, for errors.
    fn fill(&mut self, name: &str, value: &Value, names: Names) -> Result<(), String>;

    fn mismatch(name: &str, value: &Value) -> Result<(), String> {
        let (expected, got) = (Self::type_name(), value.type_name());
        Err(format!(
            "'{name}' expected type '{expected}', got unconvertible type '{got}'"
        ))
    }
}

/// Fields with names of their own.
pub trait Fields {
    /// Takes the fields from a map. Notes what does not fit, and the fields that have to be there and are not.
    fn take(&mut self, from: &Named<'_>, wrong: &mut Vec<String>, missing: &mut Vec<&'static str>);
}

/// A map that fields are taken from.
pub struct Named<'a> {
    name: &'a str,
    pairs: Vec<(&'a str, &'a Value)>,
    names: Names,
}

impl Named<'_> {
    /// Fills one field. Tells whether the map has it.
    pub fn take(&self, field: &str, out: &mut impl Field, wrong: &mut Vec<String>) -> bool {
        let same = |name: &str| match self.names {
            Names::AnyCase => crate::rules::text::equal_fold(name, field),
            Names::AnyDash => crate::rules::text::equal_fold(&name.replace('_', "-"), field),
        };
        let exact = self.pairs.iter().find(|(name, _)| *name == field);
        let Some((_, value)) = exact.or_else(|| self.pairs.iter().find(|(name, _)| same(name)))
        else {
            return false;
        };
        let name = match self.name {
            "" => field.to_owned(),
            name => format!("{name}.{field}"),
        };
        if **value != Value::Null
            && let Err(why) = out.fill(&name, value, self.names)
        {
            wrong.push(why);
        }
        true
    }
}

/// Fills all fields of `out` from the map of an outbound, a group or a provider.
pub fn read<T: Fields>(map: &Map<Value>, names: Names, out: &mut T) -> Result<(), String> {
    let pairs = map.iter().collect();
    read_named(
        &Named {
            name: "",
            pairs,
            names,
        },
        out,
    )
}

fn read_named<T: Fields>(from: &Named<'_>, out: &mut T) -> Result<(), String> {
    let (mut wrong, mut missing) = (Vec::new(), Vec::new());
    out.take(from, &mut wrong, &mut missing);
    if !missing.is_empty() {
        missing.sort_unstable();
        missing.dedup();
        let (name, missing) = (from.name, missing.join(", "));
        wrong.push(format!("'{name}' has unset fields: {missing}"));
    }
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(wrong.join(","))
    }
}

/// Fills a map within a map.
pub fn fill_fields<T: Fields>(
    out: &mut T,
    name: &str,
    value: &Value,
    names: Names,
) -> Result<(), String> {
    let pairs = match value {
        Value::Map(map) => map.iter().collect(),
        Value::Mixed(pairs) => (pairs.iter())
            .filter_map(|(key, value)| match key {
                Value::Text(key) => Some((&**key, value)),
                _ => None,
            })
            .collect(),
        _ => return no_map(name, value),
    };
    read_named(&Named { name, pairs, names }, out)
}

fn no_map(name: &str, value: &Value) -> Result<(), String> {
    let got = value.kind_name();
    Err(format!("'{name}' expected a map, got '{got}'"))
}

impl Field for String {
    fn type_name() -> String {
        "string".to_owned()
    }

    fn fill(&mut self, name: &str, value: &Value, _: Names) -> Result<(), String> {
        *self = match value {
            Value::Text(text) => text.to_string(),
            Value::Int(number) => number.to_string(),
            Value::Uint(number) => number.to_string(),
            Value::Float(number) => super::value::scientific(*number, 'E'),
            _ => return Self::mismatch(name, value),
        };
        Ok(())
    }
}

impl Field for bool {
    fn type_name() -> String {
        "bool".to_owned()
    }

    fn fill(&mut self, name: &str, value: &Value, _: Names) -> Result<(), String> {
        *self = match *value {
            Value::Bool(value) => value,
            Value::Int(number) => number != 0,
            Value::Uint(number) => number != 0,
            _ => return Self::mismatch(name, value),
        };
        Ok(())
    }
}

macro_rules! numbers {
    ($($type:ident as $called:literal, $signed:literal;)+) => {$(
        impl Field for $type {
            fn type_name() -> String {
                $called.to_owned()
            }

            // A number that is too large loses its upper half, as in the reference.
            fn fill(&mut self, name: &str, value: &Value, _: Names) -> Result<(), String> {
                *self = match value {
                    Value::Int(number) => *number as Self,
                    Value::Uint(number) => *number as Self,
                    Value::Float(number) if $signed => *number as i64 as Self,
                    Value::Float(number) => *number as u64 as Self,
                    Value::Text(text) => match integer(text, Self::BITS, $signed) {
                        Ok(number) => number as Self,
                        Err(why) => return Err(format!("cannot parse '{name}' as int: {why}")),
                    },
                    _ => return Self::mismatch(name, value),
                };
                Ok(())
            }
        }
    )+};
}

numbers! {
    isize as "int", true;
    i64 as "int64", true;
    u16 as "uint16", false;
}

/// Reads a number written as in Go: `12`, `0x1f`, `0b11`, `0o17`, `017`, `1_000`.
fn integer(text: &str, bits: u32, signed: bool) -> Result<i128, String> {
    let wrong = |why: &str| {
        let name = if signed { "ParseInt" } else { "ParseUint" };
        let text = crate::rules::text::quote(text);
        Err(format!("strconv.{name}: parsing {text}: {why}"))
    };
    let (negative, digits) = match text.as_bytes() {
        [b'-', rest @ ..] if signed => (true, rest),
        [b'+', rest @ ..] if signed => (false, rest),
        all => (false, all),
    };
    let (base, digits) = match digits {
        [b'0', b'x' | b'X', _, ..] => (16, &digits[2..]),
        [b'0', b'b' | b'B', _, ..] => (2, &digits[2..]),
        [b'0', b'o' | b'O', _, ..] => (8, &digits[2..]),
        // The zero is a digit before a `_`.
        [b'0', ..] => (8, digits),
        _ => (10, digits),
    };
    let has_prefix = text.trim_start_matches(['-', '+']).len() > digits.len();
    let (mut number, mut before) = (0_i128, if has_prefix { b'0' } else { b'_' });
    let mut underscores = true;
    for &digit in digits {
        if digit == b'_' {
            underscores &= before != b'_';
        } else {
            let Some(value) = char::from(digit).to_digit(base) else {
                return wrong("invalid syntax");
            };
            number = number * i128::from(base) + i128::from(value);
            if number >> bits != 0 {
                return wrong("value out of range");
            }
        }
        before = digit;
    }
    if before == b'_' || !underscores {
        return wrong("invalid syntax");
    }
    let number = if negative { -number } else { number };
    let limit = 1_i128 << (bits - 1);
    if signed && !(-limit..limit).contains(&number) {
        return wrong("value out of range");
    }
    Ok(number)
}

/// Unset in another way than being empty.
impl<T: Field + Default> Field for Option<T> {
    fn type_name() -> String {
        T::type_name()
    }

    fn fill(&mut self, name: &str, value: &Value, names: Names) -> Result<(), String> {
        self.get_or_insert_default().fill(name, value, names)
    }
}

impl<T: Field + Default> Field for Vec<T> {
    fn type_name() -> String {
        format!("[]{}", T::type_name())
    }

    fn fill(&mut self, name: &str, value: &Value, names: Names) -> Result<(), String> {
        let Value::List(items) = value else {
            return Err(format!("'{name}' is not a slice"));
        };
        let mut list = Self::with_capacity(items.len());
        for (at, item) in items.iter().enumerate() {
            let mut held = T::default();
            if *item != Value::Null {
                held.fill(&format!("{name}[{at}]"), item, names)?;
            }
            list.push(held);
        }
        *self = list;
        Ok(())
    }
}

impl<T: Field + Default> Field for Map<T> {
    fn type_name() -> String {
        format!("map[string]{}", T::type_name())
    }

    fn fill(&mut self, name: &str, value: &Value, names: Names) -> Result<(), String> {
        let mut wrong = Vec::new();
        let mut add = |key: Result<&str, &Value>, value: &Value| {
            let shown = key.map_or_else(|key| key.show('s'), str::to_owned);
            let name = format!("{name}[{shown}]");
            let mut text = String::new();
            let key = match key {
                Ok(key) => key,
                Err(Value::Null) => "",
                Err(key) => {
                    if let Err(why) = text.fill(&name, key, names) {
                        wrong.push(why);
                        return;
                    }
                    &text
                }
            };
            if *value == Value::Null {
                wrong.push(format!("filed {name} invalid"));
                return;
            }
            let mut held = T::default();
            match held.fill(&name, value, names) {
                Ok(()) => self.insert(key, held),
                Err(why) => wrong.push(why),
            }
        };
        match value {
            Value::Map(map) => map.iter().for_each(|(key, value)| add(Ok(key), value)),
            Value::Mixed(pairs) => pairs.iter().for_each(|(key, value)| match key {
                Value::Text(key) => add(Ok(key), value),
                key => add(Err(key), value),
            }),
            _ => return no_map(name, value),
        }
        if wrong.is_empty() {
            Ok(())
        } else {
            Err(wrong.join(","))
        }
    }
}

impl Field for Value {
    fn type_name() -> String {
        "interface {}".to_owned()
    }

    fn fill(&mut self, _: &str, value: &Value, _: Names) -> Result<(), String> {
        value.clone_into(self);
        Ok(())
    }
}

/// Declares a struct whose fields are filled by name. `must` marks a field that has to be there.
macro_rules! fields {
    ($(
        $(#[$meta:meta])*
        $name:ident as $called:literal {
            $($(#[$field_meta:meta])* $field:ident: $type:ty = $($must:ident)? $key:literal $(or $default:expr)?,)*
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
                Self { $($field: fields!(@default $($default)?),)* }
            }
        }

        impl $crate::config::fields::Fields for $name {
            fn take(
                &mut self,
                from: &$crate::config::fields::Named<'_>,
                wrong: &mut Vec<String>,
                missing: &mut Vec<&'static str>,
            ) {
                $(
                    let found = from.take($key, &mut self.$field, wrong);
                    fields!(@must found, missing, $key $(, $must)?);
                )*
            }
        }

        impl $crate::config::fields::Field for $name {
            fn type_name() -> String {
                $called.to_owned()
            }

            fn fill(
                &mut self,
                name: &str,
                value: &$crate::config::Value,
                names: $crate::config::fields::Names,
            ) -> Result<(), String> {
                $crate::config::fields::fill_fields(self, name, value, names)
            }
        }
    )+};
    (@default) => { Default::default() };
    (@default $default:expr) => { $default };
    (@must $found:ident, $missing:ident, $key:literal) => { let _ = ($found, &$missing); };
    (@must $found:ident, $missing:ident, $key:literal, must) => {
        if !$found {
            $missing.push($key);
        }
    };
}
