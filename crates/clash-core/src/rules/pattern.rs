//! Regular expressions as mihomo reads them.
//!
//! mihomo uses regexp2, which has the grammar of .NET. The library here has another, and the same text can mean
//! something else in it without a word: `[a&&b]`, `a{,3}` and `$` do. So a pattern is read by .NET's grammar and written
//! again in terms the two share. A pattern regexp2 refuses is refused in its words.
//!
//! Known to differ: `ſ` counts as an `s` when case is ignored, and constructs that no rule is likely to hold
//! (balancing groups, two groups of one name, numbered groups beside unnumbered ones, a repeated look around) are refused.

use std::fmt::Write as _;

use fancy_regex::{Regex, RegexBuilder};

/// Compiles a pattern. The error is mihomo's.
pub fn compile(pattern: &str, ignore_case: bool) -> Result<Regex, String> {
    let refused = |why: String| format!("error parsing regexp: {why} in `{pattern}`");
    let translated = translate(pattern).map_err(refused)?;
    // The library gives up on a text after a number of steps, where regexp2 on its own would try for ever.
    RegexBuilder::new(&translated)
        .case_insensitive(ignore_case)
        .build()
        .map_err(|why| refused(why.to_string()))
}

/// Replaces what a pattern matches in a text, as .NET does.
#[derive(Clone, Debug)]
pub struct Replacer {
    regex: Regex,
    parts: Vec<Part>,
}

/// What a match is replaced with.
#[derive(Clone, Debug, PartialEq)]
enum Part {
    Text(String),
    Group(usize),
    /// What stands before the match, and behind it.
    Before,
    Behind,
    /// The whole text.
    All,
}

impl Replacer {
    /// Takes `$1`, `${name}`, `$&`, `` $` ``, `$'`, `$+`, `$_` and `$$` in `with` for what they stand for.
    pub fn new(pattern: &str, with: &str) -> Result<Self, String> {
        let regex = compile(pattern, false)?;
        let mut groups = Groups::default();
        let mut translator = Translator::new(pattern, &mut groups, true);
        translator.run()?;
        let mut parts = Vec::new();
        let (mut text, mut rest) = (String::new(), with);
        while let Some((before, after)) = rest.split_once('$') {
            text.push_str(before);
            match groups.named_in(after) {
                Some((part, length)) => {
                    if !text.is_empty() {
                        parts.push(Part::Text(std::mem::take(&mut text)));
                    }
                    parts.push(part);
                    rest = &after[length..];
                }
                None => {
                    text.push('$');
                    rest = after.strip_prefix('$').unwrap_or(after);
                }
            }
        }
        text.push_str(rest);
        if !text.is_empty() {
            parts.push(Part::Text(text));
        }
        Ok(Self { regex, parts })
    }

    /// Replaces every match.
    pub fn replace(&self, text: &str) -> String {
        let (mut out, mut done, mut from) = (String::new(), 0, 0);
        while let Ok(Some(found)) = self.regex.captures_from_pos(text, from) {
            let Some(whole) = found.get(0) else { break };
            out.push_str(&text[done..whole.start()]);
            for part in &self.parts {
                out.push_str(match part {
                    Part::Text(text) => text,
                    Part::Group(number) => found.get(*number).map_or("", |group| group.as_str()),
                    Part::Before => &text[..whole.start()],
                    Part::Behind => &text[whole.end()..],
                    Part::All => text,
                });
            }
            done = whole.end();
            from = done;
            if whole.start() == whole.end() {
                // An empty match is only found once at a place.
                let Some(next) = text[from..].chars().next() else {
                    break;
                };
                from += next.len_utf8();
            }
        }
        out + &text[done..]
    }
}

impl Groups {
    /// Finds what stands behind a `$`, and how long it is.
    fn named_in(&self, text: &str) -> Option<(Part, usize)> {
        let part = match text.chars().next()? {
            '&' => Part::Group(0),
            '`' => Part::Before,
            '\'' => Part::Behind,
            '_' => Part::All,
            // The last group, which is the whole match if there is none.
            '+' => Part::Group(self.by_number(self.0.len()).unwrap_or_default()),
            '{' => {
                let end = text.find('}')?;
                let name = &text[1..end];
                let group = if name.starts_with(|c: char| c.is_ascii_digit()) {
                    self.numbered(name.parse().ok()?)
                } else {
                    self.by_name(name)
                };
                return Some((Part::Group(group?), end + 1));
            }
            c if c.is_ascii_digit() => {
                let length = text.bytes().take_while(u8::is_ascii_digit).count();
                return Some((
                    Part::Group(self.numbered(text[..length].parse().ok()?)?),
                    length,
                ));
            }
            _ => return None,
        };
        Some((part, 1))
    }

    fn numbered(&self, number: usize) -> Option<usize> {
        if number == 0 {
            Some(0)
        } else {
            self.by_number(number)
        }
    }
}

fn translate(pattern: &str) -> Result<String, String> {
    let mut groups = Groups::default();
    // The first pass only counts the groups, since a pattern may refer to one before it opens.
    let mut first = Translator::new(pattern, &mut groups, true);
    first.run()?;
    let mut second = Translator::new(pattern, &mut groups, false);
    second.run()?;
    Ok(second.out)
}

/// The capturing groups in the order they open, `None` for one without a name.
#[derive(Default)]
struct Groups(Vec<Option<String>>);

impl Groups {
    /// .NET numbers the groups without a name first, and then those with one.
    fn by_number(&self, number: usize) -> Option<usize> {
        if let Some(at) = self.by_name(&number.to_string()) {
            return Some(at);
        }
        let named = |name: &&(usize, &Option<String>)| name.1.is_some();
        let all: Vec<_> = self.0.iter().enumerate().collect();
        let unnamed = all.iter().filter(|group| !named(group));
        unnamed
            .chain(all.iter().filter(named))
            .nth(number.checked_sub(1)?)
            .map(|(at, _)| at + 1)
    }

    fn by_name(&self, name: &str) -> Option<usize> {
        self.0
            .iter()
            .position(|group| group.as_deref() == Some(name))
            .map(|at| at + 1)
    }
}

#[derive(Clone, Copy, Default)]
struct Options {
    multiline: bool,
    single_line: bool,
    named_only: bool,
    spaced: bool,
}

/// What stands before a quantifier.
#[derive(Clone, Copy, PartialEq)]
enum Before {
    Nothing,
    Quantifier,
    /// Something that takes up text, or a group.
    Unit,
    /// A place in the text, and where it was written: repeating it changes nothing.
    Place(usize),
}

struct Translator<'a> {
    rest: std::str::Chars<'a>,
    pattern: &'a str,
    groups: &'a mut Groups,
    counting: bool,
    options: Options,
    /// The options outside each open group.
    open: Vec<Options>,
    out: String,
}

impl<'a> Translator<'a> {
    fn new(pattern: &'a str, groups: &'a mut Groups, counting: bool) -> Self {
        Self {
            rest: pattern.chars(),
            pattern,
            groups,
            counting,
            options: Options::default(),
            open: Vec::new(),
            out: String::new(),
        }
    }

    fn peek(&self) -> Option<char> {
        self.rest.clone().next()
    }

    fn eat(&mut self, text: &str) -> bool {
        let Some(rest) = self.rest.as_str().strip_prefix(text) else {
            return false;
        };
        self.rest = rest.chars();
        true
    }

    fn eat_while(&mut self, wanted: impl Fn(char) -> bool) -> &'a str {
        let text = self.rest.as_str();
        let end = text.find(|c| !wanted(c)).unwrap_or(text.len());
        self.rest = text[end..].chars();
        &text[..end]
    }

    fn at(&self) -> usize {
        self.pattern.len() - self.rest.as_str().len()
    }

    fn run(&mut self) -> Result<(), String> {
        let mut before = Before::Nothing;
        loop {
            self.skip_blank()?;
            if let Some((least, most)) = self.quantifier() {
                match before {
                    Before::Nothing => return Err("missing argument to repetition operator".into()),
                    Before::Quantifier => return Err("invalid nested repetition operator".into()),
                    Before::Unit | Before::Place(_) if most.is_some_and(|most| most < least) => {
                        return Err("invalid repeat count".into());
                    }
                    Before::Unit => {
                        let most = most.map_or(String::new(), |most| most.to_string());
                        let _ = write!(self.out, "{{{least},{most}}}");
                    }
                    Before::Place(start) if least == 0 => self.out.truncate(start),
                    Before::Place(_) => {}
                }
                self.skip_blank()?;
                if self.eat("?") && before == Before::Unit {
                    self.out.push('?');
                }
                before = Before::Quantifier;
                continue;
            }
            let start = self.out.len();
            let Some(c) = self.rest.next() else { break };
            before = Before::Unit;
            match c {
                '\\' => {
                    if self.escape()? {
                        before = Before::Place(start);
                    }
                }
                '[' => {
                    let class = self.class()?;
                    self.out.push_str(&class);
                }
                '(' => {
                    self.group()?;
                    before = Before::Nothing;
                }
                ')' => {
                    self.options = self.open.pop().ok_or("unexpected )")?;
                    self.out.push(')');
                }
                '|' => {
                    self.out.push('|');
                    before = Before::Nothing;
                }
                '^' | '$' => {
                    self.out.push_str(match (c, self.options.multiline) {
                        ('^', false) => r"\A",
                        ('^', true) => "(?m:^)",
                        (_, false) => r"\Z",
                        (_, true) => "(?m:$)",
                    });
                    before = Before::Place(start);
                }
                '.' => self.out.push_str(if self.options.single_line {
                    "(?s:.)"
                } else {
                    r"[^\n]"
                }),
                c => literal(&mut self.out, c),
            }
        }
        if self.open.is_empty() {
            Ok(())
        } else {
            Err("missing closing )".into())
        }
    }

    /// Skips comments, and blanks where the `x` option allows them.
    fn skip_blank(&mut self) -> Result<(), String> {
        loop {
            if self.eat("(?#") {
                self.eat_while(|c| c != ')');
                if !self.eat(")") {
                    return Err("unterminated comment".into());
                }
            } else if self.options.spaced && self.peek().is_some_and(char::is_whitespace) {
                self.rest.next();
            } else if self.options.spaced && self.eat("#") {
                self.eat_while(|c| c != '\n');
            } else {
                return Ok(());
            }
        }
    }

    /// Reads a quantifier. A `{` that does not start one is a letter like any other.
    fn quantifier(&mut self) -> Option<(u32, Option<u32>)> {
        for (sign, range) in [("*", (0, None)), ("+", (1, None)), ("?", (0, Some(1)))] {
            if self.eat(sign) {
                return Some(range);
            }
        }
        let start = self.rest.clone();
        let mut read = || {
            let number = |digits: &str| digits.parse().unwrap_or(i32::MAX as u32);
            if !self.eat("{") {
                return None;
            }
            let least = self.eat_while(|c| c.is_ascii_digit());
            if least.is_empty() {
                return None;
            }
            let mut most = Some(number(least));
            if self.eat(",") {
                let digits = self.eat_while(|c| c.is_ascii_digit());
                most = (!digits.is_empty()).then(|| number(digits));
            }
            self.eat("}").then_some((number(least), most))
        };
        let read = read();
        if read.is_none() {
            self.rest = start;
        }
        read
    }

    /// Reads what follows a `(`. Options such as `(?i)` open no group.
    fn group(&mut self) -> Result<(), String> {
        let start = self.at();
        let outside = self.options;
        if !self.rest.as_str().starts_with('?') || self.rest.as_str().starts_with("?)") {
            if self.options.named_only {
                self.out.push_str("(?:");
            } else {
                self.capture(None)?;
            }
            self.open.push(outside);
            return Ok(());
        }
        self.rest.next();
        let unknown = |this: &Self| {
            Err(format!(
                "unrecognized grouping construct: ({}",
                &this.pattern[start..this.at()]
            ))
        };
        for simple in [":", "=", "!", ">", "<=", "<!"] {
            if self.eat(simple) {
                let _ = write!(self.out, "(?{simple}");
                self.open.push(outside);
                return Ok(());
            }
        }
        if self.eat("(") {
            // `(?(condition)yes|no)`: the condition closes first, and then the whole.
            self.out.push_str("(?(");
            self.open.extend([outside, outside]);
            return Ok(());
        }
        for (opening, closing) in [("<", '>'), ("'", '\'')] {
            if !self.eat(opening) {
                continue;
            }
            let Some(c) = self.peek() else {
                return unknown(self);
            };
            if c == '-' {
                return Err("balancing groups are not supported".into());
            }
            let name = self.eat_while(is_word);
            match self.peek() {
                _ if name.is_empty() => return Err(BAD_NAME.into()),
                None => return unknown(self),
                Some('-') => return Err("balancing groups are not supported".into()),
                Some(c) if c != closing => return Err(BAD_NAME.into()),
                Some(_) => self.rest.next(),
            };
            if name.bytes().all(|b| b == b'0') {
                return Err("capture number cannot be zero".into());
            }
            self.capture(Some(name))?;
            self.open.push(outside);
            return Ok(());
        }

        let mut on = true;
        let mut case = None;
        while let Some(c) = self.peek() {
            match c.to_ascii_lowercase() {
                '-' => on = false,
                '+' => on = true,
                'i' => case = Some(on),
                'm' => self.options.multiline = on,
                'n' => self.options.named_only = on,
                's' => self.options.single_line = on,
                'x' => self.options.spaced = on,
                _ => break,
            }
            self.rest.next();
        }
        let case = match case {
            Some(true) => "(?i",
            Some(false) => "(?-i",
            None => "(?",
        };
        match self.rest.next() {
            Some(')') => {
                if case != "(?" {
                    let _ = write!(self.out, "{case})");
                }
                Ok(())
            }
            Some(':') => {
                let _ = write!(self.out, "{case}:");
                self.open.push(outside);
                Ok(())
            }
            _ => unknown(self),
        }
    }

    fn capture(&mut self, name: Option<&str>) -> Result<(), String> {
        if self.counting {
            let numbered = |name: &str| name.bytes().all(|b| b.is_ascii_digit());
            self.groups.0.push(name.map(str::to_owned));
            let names = || self.groups.0.iter().flatten();
            if names().filter(|known| Some(known.as_str()) == name).count() > 1
                || names().any(|name| numbered(name)) && self.groups.0.contains(&None)
            {
                return Err("groups that share a number are not supported".into());
            }
        }
        self.out.push('(');
        Ok(())
    }

    /// Reads what follows a `\` outside a class. Returns whether it is a place and takes up no text.
    fn escape(&mut self) -> Result<bool, String> {
        let Some(c) = self.peek() else {
            return Err(r"illegal \ at end of pattern".into());
        };
        match c {
            'b' | 'B' | 'A' | 'G' | 'Z' | 'z' | 'd' | 'D' | 'w' | 'W' | 's' | 'S' => {
                self.rest.next();
                self.out.push('\\');
                self.out.push(c);
                return Ok("bBAGZz".contains(c));
            }
            'p' | 'P' => {
                self.rest.next();
                let property = self.property(c)?;
                self.out.push_str(&property);
                return Ok(false);
            }
            _ => {}
        }
        if let Some(group) = self.reference()? {
            let _ = write!(self.out, r"(?:\{group})");
        } else {
            let c = self.char_escape()?;
            literal(&mut self.out, c);
        }
        Ok(false)
    }

    /// Reads a reference to a group. `None` leaves the text for [`Self::char_escape`].
    fn reference(&mut self) -> Result<Option<usize>, String> {
        let start = self.rest.clone();
        let find = |this: &Self, found: Option<usize>, why: String| match found {
            None if !this.counting => Err(why),
            found => Ok(Some(found.unwrap_or(1))),
        };
        let digits = self.eat_while(|c| c.is_ascii_digit());
        if !digits.is_empty() && !digits.starts_with('0') {
            let found = digits
                .parse()
                .ok()
                .and_then(|number| self.groups.by_number(number));
            if found.is_some() || digits.len() == 1 {
                return find(
                    self,
                    found,
                    format!("reference to undefined group number {digits}"),
                );
            }
        }
        self.rest = start.clone();
        let keyed = self.eat("k");
        for (opening, closing) in [("<", ">"), ("'", "'")] {
            if self.eat(opening) {
                let name = self.eat_while(is_word);
                if !name.is_empty() && self.eat(closing) {
                    if let Ok(number) = name.parse() {
                        let found = self.groups.by_number(number);
                        return find(
                            self,
                            found,
                            format!("reference to undefined group number {number}"),
                        );
                    }
                    let found = self.groups.by_name(name);
                    return find(
                        self,
                        found,
                        format!("reference to undefined group name {name}"),
                    );
                }
            }
        }
        if keyed {
            return Err(r"malformed \k<...> named back reference".into());
        }
        self.rest = start;
        Ok(None)
    }

    fn property(&mut self, sign: char) -> Result<String, String> {
        const INCOMPLETE: &str = r"incomplete \p{X} character escape";
        let name = if self.eat("{") {
            if self.rest.as_str().chars().nth(1).is_none() {
                return Err(INCOMPLETE.into());
            }
            let name = self.eat_while(|c| is_word(c) || c == '-');
            if !self.eat("}") {
                return Err(INCOMPLETE.into());
            }
            name.to_owned()
        } else {
            self.rest.next().ok_or(INCOMPLETE)?.to_string()
        };
        let property = format!(r"\{sign}{{{name}}}");
        // The library here is lax with names: it takes `han` and `IsHan` for `Han`.
        let exact = name.starts_with(|c: char| c.is_ascii_uppercase()) && !name.starts_with("Is");
        if !exact || Regex::new(&property).is_err() {
            return Err(format!(
                "unknown unicode category, script, or property '{name}'"
            ));
        }
        Ok(property)
    }

    /// Reads the escape of a single character, without its `\`.
    fn char_escape(&mut self) -> Result<char, String> {
        let c = self.rest.next().ok_or(r"illegal \ at end of pattern")?;
        Ok(match c {
            '0'..='7' => {
                let mut value = c as u32 - '0' as u32;
                for _ in 0..2 {
                    let Some(digit) = self.peek().and_then(|c| c.to_digit(8)) else {
                        break;
                    };
                    value = value * 8 + digit;
                    self.rest.next();
                }
                char::from((value & 0xff) as u8)
            }
            'x' if self.eat("{") => {
                let digits = self.eat_while(|c| c.is_ascii_hexdigit());
                if !self.eat("}") {
                    return Err("missing closing }".into());
                }
                if digits.is_empty() {
                    return Err(HEX.into());
                }
                u32::from_str_radix(digits, 16)
                    .ok()
                    .and_then(char::from_u32)
                    .ok_or("hex values may not be larger than 0x10FFFF")?
            }
            'x' => self.hex(2)?,
            'u' => self.hex(4)?,
            'a' => '\u{7}',
            'b' => '\u{8}',
            'e' => '\u{1b}',
            'f' => '\u{c}',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'v' => '\u{b}',
            'c' => {
                let c = self.rest.next().ok_or("missing control character")?;
                match c.to_ascii_uppercase() {
                    c @ '@'..='_' => char::from(c as u8 - b'@'),
                    _ => return Err("unrecognized control character".into()),
                }
            }
            c if is_word(c) => return Err(format!(r"unrecognized escape sequence \{c}")),
            c => c,
        })
    }

    fn hex(&mut self, count: usize) -> Result<char, String> {
        let rest = self.rest.as_str();
        let digits = rest
            .get(..count)
            .filter(|text| text.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or(HEX)?;
        self.rest = rest[count..].chars();
        // Half of a surrogate pair is no character, and matches none.
        Ok(u32::from_str_radix(digits, 16)
            .ok()
            .and_then(char::from_u32)
            .unwrap_or('\u{fffd}'))
    }

    /// Reads a class after its `[`, and returns it written out.
    fn class(&mut self) -> Result<String, String> {
        const UNCLOSED: &str = "unterminated [] set";
        let mut items = String::from(if self.eat("^") { "[^" } else { "[" });
        let mut first = true;
        // The start of a range whose end is still to come.
        let mut from = None;
        let minus = loop {
            let mut c = self.rest.next().ok_or(UNCLOSED)?;
            let (is_first, mut plain) = (std::mem::take(&mut first), true);
            if c == ']' && !is_first {
                break None;
            }
            if c == '\\' && self.peek().is_some() {
                if let Some(c @ ('d' | 'D' | 's' | 'S' | 'w' | 'W' | 'p' | 'P')) = self.peek() {
                    self.rest.next();
                    if from.is_some() {
                        return Err(format!(r"cannot include class \{c} in character range"));
                    }
                    if "pP".contains(c) {
                        items.push_str(&self.property(c)?);
                    } else {
                        items.push('\\');
                        items.push(c);
                    }
                    continue;
                }
                if self.eat("-") {
                    literal(&mut items, '-');
                    continue;
                }
                c = self.char_escape()?;
                plain = false;
            } else if c == '[' && from.is_none() && self.rest.as_str().starts_with(':') {
                // `[:alpha:]` is read over: only its `[` counts.
                let start = self.rest.clone();
                self.eat(":");
                self.eat("^");
                self.eat_while(is_word);
                if !self.eat(":]") {
                    self.rest = start;
                }
            }
            let rest = self.rest.as_str();
            if let Some(start) = from.take() {
                if c == '[' && plain && !is_first {
                    // Not a range after all: `[a-[b]]` is `a` without `b`.
                    literal(&mut items, start);
                    break Some(self.class()?);
                }
                if start > c {
                    return Err(format!("[{start}-{c}] range in reverse order"));
                }
                literal(&mut items, start);
                items.push('-');
                literal(&mut items, c);
            } else if rest.starts_with('-') && rest[1..].starts_with(|c| c != ']') {
                from = Some(c);
                self.rest.next();
            } else if c == '-' && plain && !is_first && rest.starts_with('[') {
                self.rest.next();
                break Some(self.class()?);
            } else {
                literal(&mut items, c);
            }
        };
        if matches!(items.as_str(), "[" | "[^") {
            // Nothing is left of it, so it holds nothing.
            items.push_str(r"&&\n");
        }
        items.push(']');
        let Some(minus) = minus else { return Ok(items) };
        match self.rest.next() {
            Some(']') => Ok(format!("[{items}--{minus}]")),
            Some(_) => Err("a subtraction must be the last element in a character class".into()),
            None => Err(UNCLOSED.into()),
        }
    }
}

const HEX: &str = "insufficient hexadecimal digits";
const BAD_NAME: &str = "invalid group name: group names must begin with a word character and have a matching terminator";

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Writes a character so that it stands for itself, whatever the library would make of it.
fn literal(out: &mut String, c: char) {
    if c.is_alphanumeric() {
        out.push(c);
    } else {
        let _ = write!(out, r"\x{{{:x}}}", c as u32);
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;

    fn finds(pattern: &str, text: &str) -> bool {
        let regex = compile(pattern, true).unwrap_or_else(|why| panic!("{why}"));
        regex.is_match(text).expect("an answer")
    }

    #[test]
    fn unnamed_groups_are_numbered_first() {
        assert!(finds(r"^(?<n>a)(b)\1$", "abb"));
        assert!(finds(r"^(?<n>a)(b)\2$", "aba"));
        assert!(finds(r"^(?<n>a)(b)\k<n>\k'2'$", "abaa"));
    }

    #[test]
    fn groups_that_share_a_number_are_refused() {
        for pattern in ["(?<n>a)(?<n>b)", "(?<1>a)(b)", "(b)(?<2>a)"] {
            assert!(compile(pattern, true).is_err(), "{pattern}");
        }
        for pattern in [
            "(?<n>a)(?<m>b)",
            "(?<1>a)(?<2>b)",
            "(?<n>a)(?:b)",
            "(?<n>a)(b)",
            "(a)(b)",
        ] {
            assert!(finds(&format!("^{pattern}$"), "ab"), "{pattern}");
        }
    }

    #[test]
    fn a_subtraction_takes_away() {
        assert!(finds("^[a-z-[aeiou]]+$", "xyz"));
        assert!(!finds("^[a-z-[aeiou]]+$", "xaz"));
        assert!(finds("^[^x-[y]]$", "z"));
        assert!(!finds("^[^x-[y]]$", "y"));
    }

    #[test]
    fn options_end_with_their_group() {
        assert!(finds("^(?:(?-i)A)b$", "AB"));
        assert!(!finds("^(?:(?-i)A)b$", "aB"));
        assert!(finds("^(?x: a b # both\n)c$", "abc"));
        assert!(finds("(?m)^b$", "a\nb\nc"));
        assert!(!finds("^b$", "a\nb\nc"));
    }

    #[test]
    fn a_pattern_cannot_hold_up_the_core() {
        let regex = compile("(a+)+$", true).expect("a pattern");
        let start = Instant::now();
        assert!(
            !regex
                .is_match(&format!("{}!", "a".repeat(200)))
                .unwrap_or(false)
        );
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
    }
}
