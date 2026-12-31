//! YAML as Go's `yaml.v3` reads it, down to the words of its errors: apps show them as they are.
//!
//! No library here agrees with that one on what is refused and why, and a profile comes from anywhere, so nothing in it
//! may end the process.

mod parse;
mod scan;

use std::borrow::Cow;
use std::collections::HashMap;
use std::rc::Rc;

use parse::{Event, Parser, Properties};
use scan::Style;

/// How deep lists and maps may nest. The reference stops at 10,000, and has a stack that grows on demand.
const MAX_DEPTH: usize = 1_000;

/// One value in a document.
#[derive(Debug)]
pub struct Node {
    /// Counted from 1.
    pub line: usize,
    /// Short, as in `!!str`. For a plain word without one, that of what the word stands for.
    pub tag: Cow<'static, str>,
    pub kind: Kind,
}

#[derive(Debug)]
pub enum Kind {
    Scalar(String),
    /// A scalar in quotes, or a block of text: a string, unless its tag says otherwise.
    Quoted(String),
    List(Vec<Node>),
    Map(Vec<(Node, Node)>),
    /// Another name for a value further up.
    Alias(String, Rc<Node>),
    /// Another name for a value that it stands in itself. Nothing can be made of that.
    Loop(String),
}

/// What a scalar stands for.
#[derive(Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i128),
    Float(f64),
    Timestamp,
    Merge,
    Text,
    /// What a word tagged `!!binary` was decoded to.
    Binary(String),
}

impl Value {
    pub fn tag(&self) -> &'static str {
        match self {
            Self::Null => "!!null",
            Self::Bool(_) => "!!bool",
            Self::Int(_) => "!!int",
            Self::Float(_) => "!!float",
            Self::Timestamp => "!!timestamp",
            Self::Merge => "!!merge",
            Self::Text => "!!str",
            Self::Binary(_) => "!!binary",
        }
    }
}

/// A list or map that is still open, and what it holds so far. The keys and values of a map alternate.
struct Open {
    anchor: Option<String>,
    node: Node,
    children: Vec<Node>,
}

/// Reads the first document of `text`. An empty one holds nothing.
pub fn read(text: &[u8]) -> Result<Option<Node>, String> {
    let text = parse::decode(text)?;
    let mut parser = Parser::new(&text);
    let mut anchors: HashMap<String, Option<Rc<Node>>> = HashMap::new();
    let mut open: Vec<Open> = Vec::new();
    loop {
        let (line, event) = parser.next()?;
        let line = line + 1;
        let (anchor, node) = match event {
            Event::DocumentStart => continue,
            Event::End => return Ok(None),
            Event::Alias(anchor) => {
                let (tag, kind) = match anchors.get(&anchor) {
                    Some(Some(target)) => {
                        let target = Rc::clone(target);
                        (target.tag.clone(), Kind::Alias(anchor, target))
                    }
                    Some(None) => ("".into(), Kind::Loop(anchor)),
                    None => return Err(format!("yaml: unknown anchor '{anchor}' referenced")),
                };
                (None, Node { line, tag, kind })
            }
            Event::Scalar(Properties { anchor, tag }, value, style) => {
                let tag = match tag.as_deref() {
                    Some(tag) if tag != "!" => short(tag),
                    _ if style == Style::Plain => plain(&value).tag().into(),
                    _ => "!!str".into(),
                };
                let kind = match style {
                    Style::Plain => Kind::Scalar(value),
                    Style::Quoted => Kind::Quoted(value),
                };
                (anchor, Node { line, tag, kind })
            }
            Event::ListStart(properties) => {
                let kind = Kind::List(Vec::new());
                start(&mut open, &mut anchors, properties, line, kind);
                continue;
            }
            Event::MapStart(properties) => {
                let kind = Kind::Map(Vec::new());
                start(&mut open, &mut anchors, properties, line, kind);
                continue;
            }
            Event::Close => {
                let Some(Open {
                    anchor,
                    mut node,
                    children,
                }) = open.pop()
                else {
                    return Ok(None);
                };
                match &mut node.kind {
                    Kind::List(items) => *items = children,
                    Kind::Map(pairs) => {
                        let mut children = children.into_iter();
                        while let (Some(key), Some(value)) = (children.next(), children.next()) {
                            pairs.push((key, value));
                        }
                    }
                    _ => {}
                }
                (anchor, node)
            }
        };
        let node = match anchor {
            // The value itself becomes the first of its aliases.
            Some(anchor) => {
                let (line, tag, node) = (node.line, node.tag.clone(), Rc::new(node));
                anchors.insert(anchor, Some(Rc::clone(&node)));
                let kind = Kind::Alias(String::new(), node);
                Node { line, tag, kind }
            }
            None => node,
        };
        match open.last_mut() {
            Some(open) => open.children.push(node),
            None => {
                // What follows may show that the document is broken after all.
                parser.next()?;
                return Ok(Some(node));
            }
        }
    }
}

fn start(
    open: &mut Vec<Open>,
    anchors: &mut HashMap<String, Option<Rc<Node>>>,
    Properties { anchor, tag }: Properties,
    line: usize,
    kind: Kind,
) {
    if let Some(anchor) = &anchor {
        anchors.insert(anchor.clone(), None);
    }
    let tag = match tag.as_deref() {
        Some(tag) if tag != "!" => short(tag),
        _ if matches!(kind, Kind::List(_)) => "!!seq".into(),
        _ => "!!map".into(),
    };
    open.push(Open {
        anchor,
        node: Node { line, tag, kind },
        children: Vec::new(),
    });
}

fn short(tag: &str) -> Cow<'static, str> {
    match tag.strip_prefix("tag:yaml.org,2002:") {
        Some(name) => format!("!!{name}").into(),
        None => tag.to_owned().into(),
    }
}

impl Node {
    /// What the node is, or what it is another name for.
    pub fn target(&self) -> &Self {
        let mut node = self;
        while let Kind::Alias(_, target) = &node.kind {
            node = target;
        }
        node
    }

    /// Resolves a scalar: what it stands for, and as what. Gives `None` for a list or a map.
    pub fn scalar(&self) -> Result<Option<(Value, &str)>, String> {
        let text = match &self.kind {
            Kind::Quoted(text) if self.tag == "!!str" => return Ok(Some((Value::Text, text))),
            Kind::Scalar(text) | Kind::Quoted(text) => text,
            Kind::Loop(name) => return Err(format!("yaml: anchor '{name}' value contains itself")),
            _ => return Ok(None),
        };
        let value = match &*self.tag {
            "!!binary" => {
                let bytes =
                    base64(text).ok_or("yaml: !!binary value contains invalid base64 data")?;
                Value::Binary(String::from_utf8_lossy(&bytes).into_owned())
            }
            "!!bool" | "!!int" | "!!float" | "!!null" | "!!timestamp" => {
                let value = match plain(text) {
                    // Only a word without a tag, or with this one, is taken for a time, and none with one for `<<`.
                    Value::Timestamp if self.tag != "!!timestamp" => Value::Text,
                    Value::Merge => Value::Text,
                    Value::Int(number) if self.tag == "!!float" => Value::Float(number as f64),
                    value => value,
                };
                if value.tag() != self.tag {
                    let (is, not) = (value.tag(), &self.tag);
                    return Err(format!("yaml: cannot decode {is} `{text}` as a {not}"));
                }
                value
            }
            _ => Value::Text,
        };
        Ok(Some((value, text)))
    }
}

/// Resolves a word that is not quoted and has no tag.
pub fn plain(word: &str) -> Value {
    let Some(first) = word.bytes().next() else {
        return Value::Null;
    };
    match word {
        "true" | "True" | "TRUE" => return Value::Bool(true),
        "false" | "False" | "FALSE" => return Value::Bool(false),
        "~" | "null" | "Null" | "NULL" => return Value::Null,
        ".nan" | ".NaN" | ".NAN" => return Value::Float(f64::NAN),
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" => {
            return Value::Float(f64::INFINITY);
        }
        "-.inf" | "-.Inf" | "-.INF" => return Value::Float(f64::NEG_INFINITY),
        "<<" => return Value::Merge,
        _ => {}
    }
    match first {
        b'.' => without_underscores(word)
            .and_then(|word| float(&word))
            .map_or(Value::Text, Value::Float),
        b'0'..=b'9' | b'+' | b'-' => {
            if is_timestamp(word) {
                return Value::Timestamp;
            }
            let digits = word.replace('_', "");
            if let Some(number) = integer(&digits) {
                return Value::Int(number);
            }
            float(&digits).map_or(Value::Text, Value::Float)
        }
        _ => Value::Text,
    }
}

/// Takes out the underscores of a number, each of which has to stand between two digits.
pub fn without_underscores(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let is_digit = |at: usize| bytes.get(at).is_some_and(u8::is_ascii_digit);
    let mut places = text.match_indices('_');
    let right = places.all(|(at, _)| at > 0 && is_digit(at - 1) && is_digit(at + 1));
    right.then(|| text.replace('_', ""))
}

/// Reads what fits into 64 bits, signed or not, in the notations of Go.
fn integer(digits: &str) -> Option<i128> {
    let (negative, number) = match digits.as_bytes().first()? {
        b'-' => (true, &digits[1..]),
        b'+' => (false, &digits[1..]),
        _ => (false, digits),
    };
    let prefix = |lower: &str, upper: &str| {
        number
            .strip_prefix(lower)
            .or_else(|| number.strip_prefix(upper))
    };
    let prefixed = digits.starts_with("0b") || digits.starts_with("0o");
    let (base, number) = if let Some(rest) = prefix("0x", "0X") {
        (16, rest)
    } else if let Some(rest) = prefix("0b", "0B") {
        (2, rest)
    } else if let Some(rest) = prefix("0o", "0O") {
        (8, rest)
    } else if number.len() > 1 && number.starts_with('0') {
        (8, &number[1..])
    } else {
        (10, number)
    };
    // Behind `0b` and `0o` the reference reads a number of its own, which may have a sign.
    let (negative, digits_alone) = match number.strip_prefix('-') {
        Some(rest) if prefixed => (true, rest),
        _ => (
            negative,
            number
                .strip_prefix('+')
                .filter(|_| prefixed)
                .unwrap_or(number),
        ),
    };
    if !digits_alone.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let value = i128::from(u64::from_str_radix(digits_alone, base).ok()?);
    let value = if negative { -value } else { value };
    let signed = digits.starts_with(['-', '+']) || number.starts_with(['-', '+']);
    (value >= i128::from(i64::MIN) && (!signed || value <= i128::from(i64::MAX))).then_some(value)
}

/// `[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?`
fn float(word: &str) -> Option<f64> {
    let body = word.strip_prefix(['-', '+']).unwrap_or(word);
    let (number, exponent) = match body.split_once(['e', 'E']) {
        Some((number, exponent)) => (number, Some(exponent)),
        None => (body, None),
    };
    let digits = |text: &str| text.bytes().all(|b| b.is_ascii_digit());
    let some = |text: &str| !text.is_empty() && digits(text);
    let plain = match number.split_once('.') {
        Some(("", fraction)) => some(fraction),
        Some((whole, fraction)) => some(whole) && digits(fraction),
        None => some(number),
    };
    let scaled = exponent.is_none_or(|e| some(e.strip_prefix(['-', '+']).unwrap_or(e)));
    let value: f64 = (plain && scaled).then(|| word.parse().ok())??;
    value.is_finite().then_some(value)
}

/// `2006-1-2`, alone or with a time after it.
fn is_timestamp(word: &str) -> bool {
    let number = |text: &str, longest: usize, range: std::ops::RangeInclusive<u32>| {
        (1..=longest).contains(&text.len())
            && text.bytes().all(|b| b.is_ascii_digit())
            && text.parse().is_ok_and(|n| range.contains(&n))
    };
    let date_and_time = |word: &str| -> Option<bool> {
        let (year, rest) = word.split_once('-')?;
        if year.len() != 4 || !year.bytes().all(|b| b.is_ascii_digit()) {
            return Some(false);
        }
        let (month, rest) = rest.split_once('-')?;
        let end = rest
            .bytes()
            .position(|b| !b.is_ascii_digit())
            .unwrap_or(rest.len());
        let (day, time) = rest.split_at(end);
        let year: u32 = year.parse().ok()?;
        let days = match month.parse().ok()? {
            4 | 6 | 9 | 11 => 30,
            2 if year.is_multiple_of(4) && !year.is_multiple_of(100)
                || year.is_multiple_of(400) =>
            {
                29
            }
            2 => 28,
            _ => 31,
        };
        if !number(month, 2, 1..=12) || !number(day, 2, 1..=days) {
            return Some(false);
        }
        if time.is_empty() {
            return Some(true);
        }
        let zoned = time.starts_with(['T', 't']);
        let mut time = time.strip_prefix(['T', 't', ' '])?;
        if zoned {
            time = if let Some(time) = time.strip_suffix('Z') {
                time
            } else {
                let at = time.len().checked_sub(6)?;
                let (time, zone) = (time.get(..at)?, time.get(at..)?);
                let (hours, minutes) = zone.strip_prefix(['+', '-'])?.split_once(':')?;
                if hours.len() != 2 || !number(hours, 2, 0..=24) || !number(minutes, 2, 0..=60) {
                    return Some(false);
                }
                time
            };
        }
        let mut parts = time.splitn(3, ':');
        let (hours, minutes, seconds) = (parts.next()?, parts.next()?, parts.next()?);
        let (seconds, fraction) = seconds.split_once(['.', ',']).unwrap_or((seconds, "0"));
        Some(
            number(hours, 2, 0..=23)
                && number(minutes, 2, 0..=59)
                && number(seconds, 2, 0..=59)
                && !fraction.is_empty()
                && fraction.bytes().all(|b| b.is_ascii_digit()),
        )
    };
    date_and_time(word).unwrap_or(false)
}

fn base64(text: &str) -> Option<Vec<u8>> {
    let text: Vec<u8> = text
        .bytes()
        .filter(|b| !matches!(b, b'\n' | b'\r'))
        .collect();
    if !text.len().is_multiple_of(4) {
        return None;
    }
    let mut bytes = Vec::with_capacity(text.len() / 4 * 3);
    let groups = text.len() / 4;
    for (index, group) in text.as_chunks::<4>().0.iter().enumerate() {
        let filled = match group {
            [.., b'=', b'='] if index + 1 == groups => 2,
            [.., b'='] if index + 1 == groups => 3,
            _ => 4,
        };
        let mut value = 0;
        for &byte in &group[..filled] {
            let digit = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => return None,
            };
            value = value << 6 | u32::from(digit);
        }
        value <<= 6 * (4 - filled);
        bytes.extend_from_slice(&value.to_be_bytes()[1..filled]);
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_resolve_as_in_yaml_v3() {
        for (word, want) in [
            ("", Value::Null),
            ("~", Value::Null),
            ("True", Value::Bool(true)),
            ("yes", Value::Text),
            ("on", Value::Text),
            ("12", Value::Int(12)),
            ("+12", Value::Int(12)),
            ("-1_000", Value::Int(-1000)),
            ("0x1F", Value::Int(31)),
            ("0o17", Value::Int(15)),
            ("017", Value::Int(15)),
            ("0b11", Value::Int(3)),
            ("-0b11", Value::Int(-3)),
            ("0o-17", Value::Int(-15)),
            ("-0o-17", Value::Text),
            ("0x-1", Value::Text),
            ("089", Value::Float(89.0)),
            ("18446744073709551615", Value::Int(u64::MAX.into())),
            (
                "18446744073709551616",
                Value::Float(18_446_744_073_709_551_616.0),
            ),
            ("1.5", Value::Float(1.5)),
            ("1.", Value::Float(1.0)),
            (".5", Value::Float(0.5)),
            ("1e3", Value::Float(1000.0)),
            ("1e", Value::Text),
            ("-", Value::Text),
            (".", Value::Text),
            ("1.2.3", Value::Text),
            ("2020-01-01", Value::Timestamp),
            ("2020-1-1", Value::Timestamp),
            ("2020-13-01", Value::Text),
            ("2023-02-29", Value::Text),
            ("2020-01-01 10:20:30", Value::Timestamp),
            ("2020-01-01T10:20:30Z", Value::Timestamp),
            ("2020-01-01T10:20:30.5+08:00", Value::Timestamp),
            ("2020-01-01T10:20:30", Value::Text),
            ("<<", Value::Merge),
        ] {
            assert_eq!(plain(word), want, "{word}");
        }
    }

    #[test]
    fn nesting_has_an_end() {
        assert!(read("[".repeat(100_000).as_bytes()).is_err());
        assert!(read("- ".repeat(100_000).as_bytes()).is_err());
    }
}
