//! Patterns in the grammar of Go's `regexp`, for a library that reads most of it the same way.
//!
//! Each is read in full here, and written again in the words of that library. So what may be in it, and what an error
//! says, are Go's.

use regex_automata::meta::Regex;

/// How often something may be repeated, all repetitions of it taken together.
const MAX_REPEATS: u32 = 1000;
/// How deep a pattern may nest because of repetitions of repetitions.
const MAX_WRAPS: u32 = 100;

/// A pattern, and the names of its groups with their numbers.
pub type Named = (Regex, Vec<(String, usize)>);

/// Compiles a pattern, or says why it cannot be.
pub fn compile(pattern: &str) -> Result<Regex, String> {
    compile_named(pattern).map(|(regex, _)| regex)
}

/// Does the same and keeps the names. Several groups may have the same.
pub fn compile_named(pattern: &str) -> Result<Named, String> {
    let error = |why: String| format!("error parsing regexp: {why}");
    let mut reader = Reader {
        whole: pattern,
        rest: pattern,
        out: String::with_capacity(pattern.len() * 2),
        flags: Flags::default(),
        last: None,
        groups: Vec::new(),
        count: 0,
        names: Vec::new(),
    };
    reader.read().map_err(error)?;
    // What is still refused here nests too deep or takes too much memory.
    let regex =
        Regex::new(&reader.out).map_err(|_| error(format!("expression too large: `{pattern}`")))?;
    Ok((regex, reader.names))
}

#[derive(Clone, Copy, Default)]
struct Flags {
    any_case: bool,
    lines: bool,
    dot_takes_all: bool,
    lazy: bool,
}

/// What an operator such as `*` repeats.
#[derive(Clone, Copy)]
struct Atom {
    start: usize,
    /// How often its innermost part may be repeated.
    repeats: u32,
    /// How many repetitions it is made of.
    wraps: u32,
}

struct Group {
    start: usize,
    flags: Flags,
    /// The most repetitions of any part so far.
    repeats: u32,
}

struct Reader<'a> {
    whole: &'a str,
    rest: &'a str,
    out: String,
    flags: Flags,
    last: Option<Atom>,
    groups: Vec<Group>,
    /// How many groups there are that keep what they match.
    count: usize,
    names: Vec<(String, usize)>,
}

fn wrong<T>(why: &str, what: &str) -> Result<T, String> {
    Err(format!("{why}: `{what}`"))
}

const BAD_ESCAPE: &str = "invalid escape sequence";
const BAD_RANGE: &str = "invalid character class range";

impl<'a> Reader<'a> {
    fn read(&mut self) -> Result<(), String> {
        // Where the repetition before this one began, if nothing stands between them.
        let mut repeated = None;
        // The most repetitions of any part of the whole.
        self.groups.push(Group {
            start: 0,
            flags: self.flags,
            repeats: 1,
        });
        while let Some(c) = self.rest.chars().next() {
            let before = self.rest;
            let was_repeated = repeated.take();
            self.rest = &self.rest[c.len_utf8()..];
            match c {
                '(' => self.open(before)?,
                ')' => self.close()?,
                '|' => {
                    self.out.push('|');
                    self.last = None;
                }
                '^' if self.flags.lines => self.atom("(?m:^)"),
                '$' if self.flags.lines => self.atom("(?m:$)"),
                '.' if self.flags.dot_takes_all => self.atom("(?s:.)"),
                '^' | '$' | '.' => self.atom(c.encode_utf8(&mut [0; 4])),
                '[' => self.class(before)?,
                '*' | '+' | '?' => {
                    self.repeat(before, c.encode_utf8(&mut [0; 4]), was_repeated)?;
                    repeated = Some(was_repeated.unwrap_or(before));
                }
                '{' => match count(self.rest) {
                    None => self.literal('{'),
                    Some(inside) => {
                        self.rest = &self.rest[inside.len() + 1..];
                        let what = &before[..inside.len() + 2];
                        if !is_allowed(inside) {
                            return wrong("invalid repeat count", what);
                        }
                        self.repeat(before, what, was_repeated)?;
                        repeated = Some(was_repeated.unwrap_or(before));
                    }
                },
                '\\' => self.escape(before)?,
                c => self.literal(c),
            }
        }
        if self.groups.len() > 1 {
            return wrong("missing closing )", self.whole);
        }
        Ok(())
    }

    /// Writes something that can be repeated.
    fn atom(&mut self, text: &str) {
        self.last = Some(Atom {
            start: self.out.len(),
            repeats: 1,
            wraps: 0,
        });
        self.out.push_str(text);
    }

    fn literal(&mut self, c: char) {
        let text = match u32::from(c) {
            code if self.flags.any_case && c.is_alphabetic() => format!("(?i:\\x{{{code:x}}})"),
            _ if c.is_ascii_punctuation() => format!("\\{c}"),
            _ => c.to_string(),
        };
        self.atom(&text);
    }

    fn open(&mut self, before: &'a str) -> Result<(), String> {
        let mut flags = self.flags;
        let mut keeps = true;
        if let Some(rest) = before.strip_prefix("(?") {
            let name = rest.strip_prefix("P<").or_else(|| rest.strip_prefix('<'));
            // Too short a rest is no name to Go.
            if let Some(name) = name.filter(|name| !name.is_empty()) {
                let Some((name, rest)) = name.split_once('>') else {
                    return wrong("invalid named capture", before);
                };
                let is_part = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
                if name.is_empty() || !name.bytes().all(is_part) {
                    let what = &before[..before.len() - rest.len()];
                    return wrong("invalid named capture", what);
                }
                self.names.push((name.to_owned(), self.count + 1));
                self.rest = rest;
            } else {
                self.rest = rest;
                keeps = false;
                if !self.read_flags(before, &mut flags)? {
                    self.flags = flags;
                    return Ok(());
                }
            }
        }
        self.groups.push(Group {
            start: self.out.len(),
            flags: self.flags,
            repeats: 1,
        });
        self.count += usize::from(keeps);
        self.out.push_str(if keeps { "(" } else { "(?:" });
        self.flags = flags;
        self.last = None;
        Ok(())
    }

    /// Reads what stands behind `(?`. Tells whether a group begins with it.
    fn read_flags(&mut self, before: &str, flags: &mut Flags) -> Result<bool, String> {
        let (mut on, mut some) = (true, false);
        while let Some(c) = self.rest.chars().next() {
            self.rest = &self.rest[c.len_utf8()..];
            let flag = match c {
                'i' => &mut flags.any_case,
                'm' => &mut flags.lines,
                's' => &mut flags.dot_takes_all,
                'U' => &mut flags.lazy,
                '-' if on => {
                    (on, some) = (false, false);
                    continue;
                }
                ':' | ')' if on || some => return Ok(c == ':'),
                _ => break,
            };
            *flag = on;
            some = true;
        }
        let what = &before[..before.len() - self.rest.len()];
        wrong("invalid or unsupported Perl syntax", what)
    }

    fn close(&mut self) -> Result<(), String> {
        let repeats = self.repeats_so_far();
        let group = self.groups.pop();
        let (Some(group), false) = (group, self.groups.is_empty()) else {
            return wrong("unexpected )", self.whole);
        };
        self.out.push(')');
        self.flags = group.flags;
        self.last = Some(Atom {
            start: group.start,
            repeats,
            wraps: 0,
        });
        self.note(repeats);
        Ok(())
    }

    fn repeats_so_far(&self) -> u32 {
        self.groups.last().map_or(1, |group| group.repeats)
    }

    fn note(&mut self, repeats: u32) {
        if let Some(group) = self.groups.last_mut() {
            group.repeats = group.repeats.max(repeats);
        }
    }

    fn repeat(&mut self, before: &str, sign: &str, was: Option<&str>) -> Result<(), String> {
        let mut lazy = self.flags.lazy;
        if let Some(rest) = self.rest.strip_prefix('?') {
            self.rest = rest;
            lazy = !lazy;
        }
        let what = |from: &'_ str| from[..from.len() - self.rest.len()].to_owned();
        if let Some(was) = was {
            return wrong("invalid nested repetition operator", &what(was));
        }
        let Some(mut atom) = self.last else {
            return wrong("missing argument to repetition operator", &what(before));
        };
        if let Some(inside) = sign.strip_prefix('{') {
            let (low, high) = bounds(inside.trim_end_matches('}'));
            atom.repeats = match high.unwrap_or(low) {
                0 => 1,
                most => atom.repeats.saturating_mul(most),
            };
            if (low >= 2 || high >= Some(2)) && atom.repeats > MAX_REPEATS {
                return wrong("invalid repeat count", &what(before));
            }
            self.note(atom.repeats);
        }
        if atom.wraps > 0 {
            if atom.wraps > MAX_WRAPS {
                return wrong("expression nests too deeply", self.whole);
            }
            self.out.insert_str(atom.start, "(?:");
            self.out.push(')');
        }
        atom.wraps += 1;
        self.last = Some(atom);
        self.out.push_str(sign);
        if lazy {
            self.out.push('?');
        }
        Ok(())
    }

    fn escape(&mut self, before: &'a str) -> Result<(), String> {
        let behind = self.rest;
        let letter = behind.chars().next();
        self.rest = behind.get(1..).unwrap_or_default();
        match letter {
            Some('A') => self.atom(r"\A"),
            Some('z') => self.atom(r"\z"),
            Some('b') => self.atom(r"(?-u:\b)"),
            Some('B') => self.atom(r"(?-u:\B)"),
            Some('C') => return wrong(BAD_ESCAPE, r"\C"),
            Some('Q') => {
                let (text, rest) = self.rest.split_once(r"\E").unwrap_or((self.rest, ""));
                self.rest = rest;
                text.chars().for_each(|c| self.literal(c));
            }
            _ => {
                self.rest = before;
                let mut set = String::new();
                if self.set(&mut set)? {
                    let set = self.with_case(&format!("[{set}]"));
                    self.atom(&set);
                } else {
                    let code = self.letter()?;
                    match char::from_u32(code) {
                        Some(c) => self.literal(c),
                        // Half a letter, which no text has.
                        None => self.atom("[a&&b]"),
                    }
                }
            }
        }
        Ok(())
    }

    fn with_case(&self, text: &str) -> String {
        if self.flags.any_case {
            format!("(?i:{text})")
        } else {
            text.to_owned()
        }
    }

    /// Reads `\pL`, `\d` and their like, if one stands here, as it is written within a class.
    fn set(&mut self, out: &mut String) -> Result<bool, String> {
        let here = self.rest;
        let Some(behind) = here.strip_prefix('\\') else {
            return Ok(false);
        };
        let mut letters = behind.chars();
        let Some(letter) = letters.next() else {
            return Ok(false);
        };
        if let 'p' | 'P' = letter {
            let behind = letters.as_str();
            let (name, rest) = if let Some(inside) = behind.strip_prefix('{') {
                inside
                    .split_once('}')
                    .ok_or(())
                    .or_else(|()| wrong(BAD_RANGE, here))?
            } else {
                behind.split_at(behind.chars().next().map_or(0, char::len_utf8))
            };
            let bare = name.strip_prefix('^').unwrap_or(name);
            let negated = (letter == 'P') != (bare.len() < name.len());
            let Some(known) = property(bare) else {
                return wrong(BAD_RANGE, &here[..here.len() - rest.len()]);
            };
            out.push_str(if negated { r"\P" } else { r"\p" });
            out.push_str(&format!("{{{known}}}"));
            self.rest = rest;
            return Ok(true);
        }
        let set = match letter.to_ascii_lowercase() {
            'd' => "0-9",
            's' => r"\t\n\x0C\r ",
            'w' => "0-9A-Za-z_",
            _ => return Ok(false),
        };
        let sign = if letter.is_ascii_uppercase() { "^" } else { "" };
        out.push_str(&format!("[{sign}{set}]"));
        self.rest = letters.as_str();
        Ok(true)
    }

    /// Reads a letter that is written as an escape.
    fn letter(&mut self) -> Result<u32, String> {
        let before = self.rest;
        let mut letters = before[1..].chars();
        let Some(c) = letters.next() else {
            return wrong("trailing backslash at end of expression", "");
        };
        let code = match c {
            '0'..='7' if c == '0' || letters.as_str().starts_with(|c| ('0'..='7').contains(&c)) => {
                let mut code = u32::from(c) - u32::from('0');
                for _ in 0..2 {
                    let mut ahead = letters.clone();
                    let Some(digit) = ahead.next().and_then(|c| c.to_digit(8)) else {
                        break;
                    };
                    code = code * 8 + digit;
                    letters = ahead;
                }
                Some(code)
            }
            'x' => hexadecimal(&mut letters),
            'a' => Some(7),
            'f' => Some(12),
            'n' => Some(10),
            'r' => Some(13),
            't' => Some(9),
            'v' => Some(11),
            c if c.is_ascii() && !c.is_ascii_alphanumeric() => Some(u32::from(c)),
            _ => None,
        };
        self.rest = letters.as_str();
        match code {
            Some(code) => Ok(code),
            None => wrong(BAD_ESCAPE, &before[..before.len() - self.rest.len()]),
        }
    }

    /// Reads a class such as `[^a-z\d]`, from after its `[`.
    fn class(&mut self, before: &str) -> Result<(), String> {
        let mut out = String::from("[");
        let negated = self.rest.starts_with('^');
        if negated {
            out.push('^');
            self.rest = &self.rest[1..];
        }
        let empty = out.len();
        let mut first = true;
        while first || !self.rest.starts_with(']') {
            first = false;
            if self.rest.len() > 2 && self.rest.starts_with("[:") {
                // The longest name has six letters. Looking further is only to say what is wrong.
                if let Some(at) = self.rest[2..].find(":]") {
                    let (name, rest) = self.rest.split_at(at + 4);
                    if !is_posix(name) {
                        return wrong(BAD_RANGE, name);
                    }
                    out.push_str(name);
                    self.rest = rest;
                    continue;
                }
            }
            if self.set(&mut out)? {
                continue;
            }
            let start = self.rest;
            let low = self.member(before)?;
            let mut high = low;
            let ahead = self.rest.strip_prefix('-');
            if let Some(rest) = ahead.filter(|rest| !rest.is_empty() && !rest.starts_with(']')) {
                self.rest = rest;
                high = self.member(before)?;
                if high < low {
                    return wrong(BAD_RANGE, &start[..start.len() - self.rest.len()]);
                }
            }
            // Halves of letters stand in no text.
            let low = if (0xd800..0xe000).contains(&low) {
                0xe000
            } else {
                low
            };
            let high = if (0xd800..0xe000).contains(&high) {
                0xd7ff
            } else {
                high
            };
            if low <= high {
                out.push_str(&format!("\\x{{{low:x}}}-\\x{{{high:x}}}"));
            }
        }
        self.rest = &self.rest[1..];
        if out.len() == empty {
            self.atom(if negated { "(?s:.)" } else { "[a&&b]" });
            return Ok(());
        }
        out.push(']');
        let out = self.with_case(&out);
        self.atom(&out);
        Ok(())
    }

    fn member(&mut self, class: &str) -> Result<u32, String> {
        let Some(c) = self.rest.chars().next() else {
            return wrong("missing closing ]", class);
        };
        if c == '\\' {
            return self.letter();
        }
        self.rest = &self.rest[c.len_utf8()..];
        Ok(u32::from(c))
    }
}

/// Reads `41` or `{1f600}`.
fn hexadecimal(letters: &mut std::str::Chars<'_>) -> Option<u32> {
    let first = letters.next()?;
    if first != '{' {
        let second = letters.next();
        return Some(first.to_digit(16)? * 16 + second?.to_digit(16)?);
    }
    let mut code = None;
    loop {
        let c = letters.next()?;
        if c == '}' {
            return code;
        }
        let next = code.unwrap_or(0) * 16 + c.to_digit(16)?;
        code = Some(next).filter(|code| *code <= 0x0010_ffff);
        code?;
    }
}

/// What stands in `{2}`, `{2,}` or `{2,3}`, from after the `{`. Anything else is no count.
fn count(rest: &str) -> Option<&str> {
    let end = rest.find(|c: char| !c.is_ascii_digit() && c != ',')?;
    let inside = &rest[..end];
    let is_number = |text: &str| {
        text.bytes().all(|byte| byte.is_ascii_digit()) && (text == "0" || !text.starts_with('0'))
    };
    let (low, high) = inside.split_once(',').unwrap_or((inside, ""));
    let is_count =
        rest[end..].starts_with('}') && !low.is_empty() && is_number(low) && is_number(high);
    is_count.then_some(inside)
}

/// The bounds of a count, the upper of which may be missing.
fn bounds(count: &str) -> (u32, Option<u32>) {
    let number = |text: &str| text.parse().unwrap_or(u32::MAX);
    match count.split_once(',') {
        None => (number(count), Some(number(count))),
        Some((low, "")) => (number(low), None),
        Some((low, high)) => (number(low), Some(number(high))),
    }
}

/// Whether something may be repeated that often.
fn is_allowed(count: &str) -> bool {
    let (low, high) = bounds(count);
    low <= MAX_REPEATS && high.is_none_or(|high| low <= high && high <= MAX_REPEATS)
}

fn is_posix(name: &str) -> bool {
    let name = name.trim_matches(['[', ':', ']']);
    let name = name.strip_prefix('^').unwrap_or(name);
    [
        "alnum", "alpha", "ascii", "blank", "cntrl", "digit", "graph", "lower", "print", "punct",
        "space", "upper", "word", "xdigit",
    ]
    .contains(&name)
}

/// Finds a category or a script, and says how the library calls it.
fn property(name: &str) -> Option<String> {
    let is_part = |c: char| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_');
    if name.is_empty() || !name.chars().all(is_part) {
        return None;
    }
    ["gc", "sc"]
        .map(|kind| format!("{kind}={name}"))
        .into_iter()
        .find(|name| Regex::new(&format!(r"\p{{{name}}}")).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_mean_what_they_mean_in_go() {
        for (pattern, text, want) in [
            (r"^\d$", "１", false),
            (r"^[\d]$", "7", true),
            (r"^[\W]$", "é", true),
            (r"^x{,2}$", "x{,2}", true),
            (r"^x{2}$", "xx", true),
            (r"^\p{Han}\x{61}[\p{Han}]$", "例a子", true),
            (r"^\.{2}$", "..", true),
            (r"^x{2,3}$", "xxx", true),
            (r"^{}$", "{}", true),
            (r"^[]a]$", "]", true),
            (r"^[^]a]$", "]", false),
            (r"^[a&&b]+$", "a&b", true),
            (r"^[a\-z]+$", "a-z", true),
            (r"^[+--]+$", "+,-", true),
            (r"^[\x{61}-c]$", "-", false),
            (r"^[\x61-c]$", "b", true),
            (r"^\Qa.b", "a.b", true),
            (r"^\Qa.b\Ec$", "axbc", false),
            (r"^[[:digit:]_]+$", "1_", true),
            (r"a\b", "a例", true),
        ] {
            let regex = compile(pattern).unwrap_or_else(|why| panic!("{pattern}: {why}"));
            assert_eq!(regex.is_match(text), want, "{pattern} on {text}");
        }
    }

    #[test]
    fn what_go_refuses_is_refused() {
        for pattern in [
            "(", ")", "[a", "[z-a]", "*", "a\\", "[\\", "[", "[^", r"\8", "x{3,2}",
        ] {
            let why = compile(pattern).expect_err(pattern);
            assert!(why.starts_with("error parsing regexp: "), "{why}");
        }
    }
}
