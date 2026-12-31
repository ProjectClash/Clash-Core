//! Patterns in the grammar of Go's `regexp`, for a library that reads most of it the same way.
//!
//! What differs: there `\d`, `\w`, `\s` and `\b` know ASCII only, a class holds no other class and no operators, a
//! brace that is no count stands for itself, and `\Q…\E` quotes.

use std::iter::Peekable;
use std::str::Chars;

use regex_automata::meta::Regex;

/// Compiles a pattern, or says why it cannot be, starting as Go does.
pub fn compile(pattern: &str) -> Result<Regex, String> {
    let error = |why: String| format!("error parsing regexp: {why}");
    let translated = translate(pattern).map_err(error)?;
    Regex::new(&translated).map_err(|why| {
        let why = match why.syntax_error() {
            Some(why) => why.to_string(),
            None => why.to_string(),
        };
        let last = why.lines().last().unwrap_or_default();
        error(last.trim_start_matches("error: ").to_owned())
    })
}

fn translate(pattern: &str) -> Result<String, String> {
    let mut out = String::with_capacity(pattern.len() + 8);
    let mut rest = pattern.chars().peekable();
    while let Some(c) = rest.next() {
        match c {
            '\\' => match rest.next() {
                None => return Err("trailing backslash at end of expression: ``".to_owned()),
                Some('Q') => quoted(&mut out, &mut rest),
                Some('b') => out.push_str(r"(?-u:\b)"),
                Some('B') => out.push_str(r"(?-u:\B)"),
                Some(letter) => match perl(letter) {
                    Some((inside, true)) => out.push_str(&format!("[{inside}]")),
                    Some((inside, false)) => out.push_str(&format!("[^{inside}]")),
                    None => {
                        out.extend(['\\', letter]);
                        braces(&mut out, &mut rest);
                    }
                },
            },
            '[' => class(&mut out, &mut rest)?,
            '{' if !is_count(rest.clone()) => out.push_str(r"\{"),
            '}' if !out_ends_with_count(&out) => out.push_str(r"\}"),
            _ => out.push(c),
        }
    }
    Ok(out)
}

fn quoted(out: &mut String, rest: &mut Peekable<Chars<'_>>) {
    while let Some(c) = rest.next() {
        if c == '\\' && rest.peek() == Some(&'E') {
            rest.next();
            return;
        }
        literal(out, c);
    }
}

fn literal(out: &mut String, c: char) {
    if c.is_ascii_punctuation() {
        out.push('\\');
    }
    out.push(c);
}

/// Copies what belongs to an escape such as `\p{Han}`.
fn braces(out: &mut String, rest: &mut Peekable<Chars<'_>>) {
    let takes = out.ends_with(['p', 'P', 'x']);
    if takes && rest.peek() == Some(&'{') {
        for c in rest.by_ref() {
            out.push(c);
            if c == '}' {
                return;
            }
        }
    }
}

/// What `\d` and its like stand for, and whether that or everything else.
fn perl(letter: char) -> Option<(&'static str, bool)> {
    let inside = match letter.to_ascii_lowercase() {
        'd' => "0-9",
        'w' => "0-9A-Za-z_",
        's' => r"\t\n\x0C\r ",
        _ => return None,
    };
    Some((inside, letter.is_ascii_lowercase()))
}

/// Tells whether `{` starts `{2}`, `{2,}` or `{2,3}`.
fn is_count(rest: Peekable<Chars<'_>>) -> bool {
    let inside: String = rest.take_while(|&c| c != '}').collect();
    let digits = |text: &str| text.bytes().all(|b| b.is_ascii_digit());
    let (low, high) = inside.split_once(',').unwrap_or((&inside, ""));
    !low.is_empty() && digits(low) && digits(high)
}

/// Tells whether the `{` that is still open was kept as a count.
fn out_ends_with_count(out: &str) -> bool {
    out.rfind('{').is_some_and(|at| {
        !out[..at].ends_with('\\')
            && out[at + 1..]
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b',')
    })
}

/// Translates a class, from after its `[`.
fn class(out: &mut String, rest: &mut Peekable<Chars<'_>>) -> Result<(), String> {
    const OPEN: &str = "missing closing ]";
    out.push('[');
    if rest.next_if_eq(&'^').is_some() {
        out.push('^');
    }
    let mut first = true;
    loop {
        let c = rest.next().ok_or(OPEN)?;
        if c == ']' && !first {
            out.push(']');
            return Ok(());
        }
        first = false;
        if c == '[' && rest.peek() == Some(&':') {
            let name: String = rest.clone().take_while(|&c| c != ']').collect();
            if name.len() > 1 && name.ends_with(':') {
                out.push_str(&format!("[{name}]"));
                rest.nth(name.chars().count());
                continue;
            }
        }
        let Some(low) = member(out, c, rest)? else {
            continue;
        };
        let mut ahead = rest.clone();
        if ahead.next() != Some('-') || matches!(ahead.next(), None | Some(']')) {
            continue;
        }
        rest.next();
        let c = rest.next().ok_or(OPEN)?;
        out.push('-');
        let start = out.len();
        let high = member(out, c, rest)?;
        if high.is_none_or(|high| high < low) {
            return Err(format!(
                "invalid character class range: `{low}-{}`",
                out[start..].trim_start_matches('\\')
            ));
        }
    }
}

/// Translates one member of a class. Gives the letter if it is a single one that may start or end a range.
fn member(
    out: &mut String,
    c: char,
    rest: &mut Peekable<Chars<'_>>,
) -> Result<Option<char>, String> {
    if c != '\\' {
        literal(out, c);
        return Ok(Some(c));
    }
    let letter = rest.next().ok_or("missing closing ]")?;
    match perl(letter) {
        Some((inside, true)) => out.push_str(inside),
        Some((inside, false)) => out.push_str(&format!("[^{inside}]")),
        None if letter == 'x' => {
            let code: String = if rest.next_if_eq(&'{').is_some() {
                rest.by_ref().take_while(|&c| c != '}').collect()
            } else {
                rest.by_ref().take(2).collect()
            };
            let c = u32::from_str_radix(&code, 16).ok().and_then(char::from_u32);
            let c = c.ok_or_else(|| format!("invalid escape sequence: `\\x{code}`"))?;
            literal(out, c);
            return Ok(Some(c));
        }
        None => {
            out.extend(['\\', letter]);
            if letter.is_ascii_punctuation() {
                return Ok(Some(letter));
            }
            braces(out, rest);
        }
    }
    Ok(None)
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
