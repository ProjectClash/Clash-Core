//! YAML as Go's `yaml.v3` reads it.
//!
//! The scanner is a port of libyaml, which that library is one of too, so both see the same tokens in the same text.
//! What a plain word stands for is decided here, by its rules.

use std::collections::HashMap;
use std::rc::Rc;

use libyaml_safer::{Event, EventData, Parser, ScalarStyle};

/// How deep lists and maps may nest. The reference stops at 10,000, and has a stack that grows on demand.
const MAX_DEPTH: usize = 1_000;

/// One value in a document.
#[derive(Debug)]
pub struct Node {
    /// Short, as in `!!str`. For a plain word without one, what the word resolves to.
    pub tag: String,
    pub kind: Kind,
}

#[derive(Debug)]
pub enum Kind {
    Scalar(String),
    List(Vec<Rc<Node>>),
    Map(Vec<(Rc<Node>, Rc<Node>)>),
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
}

impl Value {
    fn tag(&self) -> &'static str {
        match self {
            Self::Null => "!!null",
            Self::Bool(_) => "!!bool",
            Self::Int(_) => "!!int",
            Self::Float(_) => "!!float",
            Self::Timestamp => "!!timestamp",
            Self::Merge => "!!merge",
            Self::Text => "!!str",
        }
    }
}

/// A list or map that is still open: its anchor and what it holds so far. The keys and values of a map alternate.
type Open = (Option<String>, Node, Vec<Rc<Node>>);

/// Reads the first document of `text`. An empty one holds nothing.
pub fn read(text: &[u8]) -> Result<Option<Rc<Node>>, String> {
    let mut parser = Parser::new();
    parser.set_input(text);
    let mut anchors: HashMap<String, Option<Rc<Node>>> = HashMap::new();
    let mut open: Vec<Open> = Vec::new();
    loop {
        let event: Event = parser.parse().map_err(|why| format!("yaml: {why}"))?;
        let (anchor, node) = match event.data {
            EventData::StreamStart { .. } | EventData::DocumentStart { .. } => continue,
            EventData::StreamEnd | EventData::DocumentEnd { .. } => return Ok(None),
            EventData::Alias { anchor } => {
                let node = match anchors.get(&anchor) {
                    Some(Some(node)) => Rc::clone(node),
                    Some(None) => {
                        return Err(format!("yaml: anchor '{anchor}' value contains itself"));
                    }
                    None => return Err(format!("yaml: unknown anchor '{anchor}' referenced")),
                };
                (None, node)
            }
            EventData::Scalar {
                anchor,
                tag,
                value,
                style,
                ..
            } => {
                let tag = match tag.as_deref() {
                    Some(tag) if tag != "!" => short(tag),
                    _ if style == ScalarStyle::Plain => plain(&value).tag().to_owned(),
                    _ => "!!str".to_owned(),
                };
                let kind = Kind::Scalar(value);
                (anchor, Rc::new(Node { tag, kind }))
            }
            EventData::SequenceStart { anchor, tag, .. } => {
                let kind = Kind::List(Vec::new());
                start(&mut open, &mut anchors, anchor, tag, "!!seq", kind)?;
                continue;
            }
            EventData::MappingStart { anchor, tag, .. } => {
                let kind = Kind::Map(Vec::new());
                start(&mut open, &mut anchors, anchor, tag, "!!map", kind)?;
                continue;
            }
            EventData::SequenceEnd | EventData::MappingEnd => {
                let Some((anchor, mut node, children)) = open.pop() else {
                    return Ok(None);
                };
                match &mut node.kind {
                    Kind::Scalar(_) => {}
                    Kind::List(items) => *items = children,
                    Kind::Map(pairs) => {
                        let mut children = children.into_iter();
                        while let (Some(key), Some(value)) = (children.next(), children.next()) {
                            pairs.push((key, value));
                        }
                    }
                }
                (anchor, Rc::new(node))
            }
        };
        if let Some(anchor) = anchor {
            anchors.insert(anchor, Some(Rc::clone(&node)));
        }
        match open.last_mut() {
            Some((.., children)) => children.push(node),
            None => return Ok(Some(node)),
        }
    }
}

fn start(
    open: &mut Vec<Open>,
    anchors: &mut HashMap<String, Option<Rc<Node>>>,
    anchor: Option<String>,
    tag: Option<String>,
    default: &str,
    kind: Kind,
) -> Result<(), String> {
    if open.len() == MAX_DEPTH {
        return Err(format!("yaml: exceeded max depth of {MAX_DEPTH}"));
    }
    if let Some(anchor) = &anchor {
        anchors.insert(anchor.clone(), None);
    }
    let tag = match tag.as_deref() {
        Some(tag) if tag != "!" => short(tag),
        _ => default.to_owned(),
    };
    open.push((anchor, Node { tag, kind }, Vec::new()));
    Ok(())
}

fn short(tag: &str) -> String {
    match tag.strip_prefix("tag:yaml.org,2002:") {
        Some(name) => format!("!!{name}"),
        None => tag.to_owned(),
    }
}

impl Node {
    /// What a scalar is as a string: any scalar is one, as it is written, and null is the empty one.
    pub fn text(&self) -> Option<String> {
        let Kind::Scalar(text) = &self.kind else {
            return None;
        };
        match self.tag.as_str() {
            "!!null" => (plain(text) == Value::Null).then(String::new),
            "!!binary" => String::from_utf8(base64(text)?).ok(),
            tag @ ("!!bool" | "!!int" | "!!float" | "!!timestamp") => {
                let value = plain(text);
                let fits = value.tag() == tag || (tag == "!!float" && value.tag() == "!!int");
                fits.then(|| text.clone())
            }
            _ => Some(text.clone()),
        }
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
        b'.' => float(word).map_or(Value::Text, Value::Float),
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
    if !number.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let value = i128::from(u64::from_str_radix(number, base).ok()?);
    let value = if negative { -value } else { value };
    let signed = digits.starts_with(['-', '+']);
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

    fn first(text: &str) -> Rc<Node> {
        read(text.as_bytes()).expect(text).expect(text)
    }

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
    fn a_document_becomes_nodes() {
        let node = first("a: &x [1, 'b', !!binary aGk=]\nb: *x\n");
        let Kind::Map(pairs) = &node.kind else {
            panic!("{node:?}")
        };
        assert!(Rc::ptr_eq(&pairs[0].1, &pairs[1].1));
        let Kind::List(items) = &pairs[0].1.kind else {
            panic!("{node:?}")
        };
        let texts: Vec<_> = items.iter().map(|item| item.text()).collect();
        assert_eq!(
            texts,
            [Some("1".into()), Some("b".into()), Some("hi".into())]
        );
        assert!(read(b"").expect("empty").is_none());
        assert!(read(b"a: *x").is_err());
        assert!(read(b"a: &x [*x]").is_err());
    }

    #[test]
    fn nesting_has_an_end() {
        assert!(read("[".repeat(100_000).as_bytes()).is_err());
        assert!(read("- ".repeat(100_000).as_bytes()).is_err());
    }
}
