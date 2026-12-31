//! Writes a value as Go's `yaml.v3` does, for the rare text that is made of a list or a map.

use std::cmp::Ordering;

use super::super::Value;
use crate::yaml::{self, Value as Plain};

/// Writes a value, without the line break behind it.
pub fn write(value: &Value) -> String {
    let mut out = String::new();
    write_at(value, 0, false, &mut out);
    out
}

/// Writes a value from where `out` ends. Further lines begin after `indent` spaces.
fn write_at(value: &Value, indent: usize, in_list: bool, out: &mut String) {
    let line = |out: &mut String| {
        out.push('\n');
        out.push_str(&" ".repeat(indent));
    };
    // How far the lines below go in: past the `- ` of a list, or to the next multiple of four.
    let below = |in_list: bool| {
        if in_list {
            indent + 2
        } else {
            (indent + 4) / 4 * 4
        }
    };
    match value {
        Value::List(items) if items.is_empty() => out.push_str("[]"),
        Value::Map(map) if map.is_empty() => out.push_str("{}"),
        Value::List(items) => {
            for (at, item) in items.iter().enumerate() {
                if at > 0 {
                    line(out);
                }
                out.push_str("- ");
                write_at(item, below(true), true, out);
            }
        }
        Value::Map(map) => {
            let mut pairs: Vec<_> = map.iter().collect();
            pairs.sort_by(|(left, _), (right, _)| natural(left, right));
            for (at, (key, item)) in pairs.into_iter().enumerate() {
                if at > 0 {
                    line(out);
                }
                let nests = match item {
                    Value::List(items) => !items.is_empty(),
                    Value::Map(map) => !map.is_empty(),
                    _ => false,
                };
                if key.contains(['\n', '\r', '\u{85}']) || key.len() > 128 {
                    out.push_str("? ");
                    write_text(key, below(false), out);
                    line(out);
                    out.push(':');
                    // What follows is indented from here.
                    let space = if nests { below(false) - indent - 1 } else { 1 };
                    out.push_str(&" ".repeat(space));
                    write_at(item, below(false), false, out);
                    continue;
                }
                write_text(key, 0, out);
                out.push(':');
                if nests {
                    out.push('\n');
                    out.push_str(&" ".repeat(below(false)));
                } else {
                    out.push(' ');
                }
                write_at(item, below(false), false, out);
            }
        }
        Value::Text(text) => {
            let lines = if in_list { indent } else { indent.max(4) };
            write_text(text, lines, out);
        }
        Value::Null => out.push_str("null"),
        Value::Float(number) if number.is_nan() => out.push_str(".nan"),
        Value::Float(number) if number.is_infinite() => {
            out.push_str(if *number > 0.0 { ".inf" } else { "-.inf" });
        }
        other => out.push_str(&other.show('v')),
    }
}

/// Writes a text plainly if it can be read again that way, or in quotes, or with a line for each of its own.
fn write_text(text: &str, indent: usize, out: &mut String) {
    let is_broken = text.contains(|c| c != '\n' && c != '\t' && is_odd(c));
    let around = text.starts_with([' ', '\n']) || text.ends_with([' ', '\n']);
    if text.contains('\n') {
        if !is_broken && !text.ends_with(' ') && !text.contains(" \n") {
            return write_lines(text, indent, out);
        }
        return write_quoted(text, out);
    }
    if !means_text(text) {
        return write_quoted(text, out);
    }
    let has_tab = text.contains('\t');
    if !around && !is_broken && !has_tab && !has_signs(text) {
        out.push_str(text);
    } else if is_broken || has_tab {
        write_quoted(text, out);
    } else {
        out.push('\'');
        out.push_str(&text.replace('\'', "''"));
        out.push('\'');
    }
}

fn write_lines(text: &str, indent: usize, out: &mut String) {
    out.push('|');
    if text.starts_with([' ', '\n']) {
        out.push('4');
    }
    let ends = text.trim_end_matches('\n');
    match text.len() - ends.len() {
        0 => out.push('-'),
        1 if !ends.is_empty() => {}
        _ => out.push('+'),
    }
    for line in text.strip_suffix('\n').unwrap_or(text).split('\n') {
        out.push('\n');
        if !line.is_empty() {
            out.push_str(&" ".repeat(indent));
            out.push_str(line);
        }
    }
}

/// Whether the reference takes a letter for one that cannot be printed. It never prints a line separator as it does.
fn is_odd(c: char) -> bool {
    c.is_control() || matches!(c, '\u{2028}' | '\u{2029}' | '\u{feff}' | '\u{fffe}'..)
}

fn write_quoted(text: &str, out: &mut String) {
    // The reference looks for a byte order mark at the start, whichever letter it is at.
    let all = text.starts_with('\u{feff}');
    out.push('"');
    for c in text.chars() {
        if !all && !is_odd(c) && c != '"' && c != '\\' {
            out.push(c);
            continue;
        }
        out.push('\\');
        match c {
            '"' | '\\' => out.push(c),
            '\n' => out.push('n'),
            '\t' => out.push('t'),
            '\r' => out.push('r'),
            '\0' => out.push('0'),
            '\x07' => out.push('a'),
            '\x08' => out.push('b'),
            '\x0b' => out.push('v'),
            '\x0c' => out.push('f'),
            '\x1b' => out.push('e'),
            '\u{85}' => out.push('N'),
            '\u{a0}' => out.push('_'),
            '\u{2028}' => out.push('L'),
            '\u{2029}' => out.push('P'),
            c => out.push_str(&match u32::from(c) {
                code @ 0..=0xff => format!("x{code:02X}"),
                code @ 0..=0xffff => format!("u{code:04X}"),
                code => format!("U{code:08X}"),
            }),
        }
    }
    out.push('"');
}

/// Whether a text is one when it stands without quotes, in the version 1.1 of YAML too.
fn means_text(text: &str) -> bool {
    const WORDS: [&str; 16] = [
        "y", "Y", "yes", "Yes", "YES", "on", "On", "ON", "n", "N", "no", "No", "NO", "off", "Off",
        "OFF",
    ];
    matches!(yaml::plain(text), Plain::Text | Plain::Merge)
        && !WORDS.contains(&text)
        && !is_base_60(text)
}

/// `12:30:45`, which was a number once.
fn is_base_60(text: &str) -> bool {
    let text = text.strip_prefix(['-', '+']).unwrap_or(text);
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    let mut parts = whole.split(':');
    let first = parts.next().unwrap_or_default();
    let digits = |text: &str| {
        text.bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'_')
    };
    let is_part = |part: &str| match part.as_bytes() {
        [one] => one.is_ascii_digit(),
        [ten, one] => (b'0'..=b'5').contains(ten) && one.is_ascii_digit(),
        _ => false,
    };
    let mut parts = parts.peekable();
    first.starts_with(|c: char| c.is_ascii_digit())
        && digits(first)
        && digits(fraction)
        && parts.peek().is_some()
        && parts.all(is_part)
}

/// Whether something in a text would mean more than itself.
fn has_signs(text: &str) -> bool {
    let first = text.chars().next().unwrap_or_default();
    text.starts_with("---")
        || text.starts_with("...")
        || "#,[]{}&*!|>'\"%@`".contains(first)
        || matches!(
            text.as_bytes(),
            [b'?' | b':' | b'-', b' ', ..] | [b'?' | b':' | b'-']
        )
        || text.contains(": ")
        || text.contains(" #")
        || text.ends_with(':')
}

/// Sorts names so that `a2` comes before `a10`, and signs before letters.
fn natural(left: &str, right: &str) -> Ordering {
    let (a, b): (Vec<char>, Vec<char>) = (left.chars().collect(), right.chars().collect());
    let Some(at) = a.iter().zip(&b).position(|(a, b)| a != b) else {
        return a.len().cmp(&b.len());
    };
    let after_digit = at > 0 && a[at - 1].is_numeric();
    match (a[at].is_alphabetic(), b[at].is_alphabetic()) {
        (true, true) => return a[at].cmp(&b[at]),
        (true, false) if after_digit => return Ordering::Less,
        (true, false) => return Ordering::Greater,
        (false, true) if after_digit => return Ordering::Greater,
        (false, true) => return Ordering::Less,
        (false, false) => {}
    }
    // Zeros at the start of a number tell nothing, but those within one do.
    let digits_before = a[..at].iter().rev().take_while(|c| c.is_ascii_digit());
    let within = (a[at] == '0' || b[at] == '0') && digits_before.clone().any(|c| *c != '0');
    let number = |text: &[char]| {
        let digits = text[at..].iter().map_while(|c| c.to_digit(10));
        let count = digits.clone().count();
        let start = i64::from(within);
        let add = |all: i64, digit| all.wrapping_mul(10).wrapping_add(i64::from(digit));
        (digits.fold(start, add), count)
    };
    number(&a).cmp(&number(&b)).then(a[at].cmp(&b[at]))
}
