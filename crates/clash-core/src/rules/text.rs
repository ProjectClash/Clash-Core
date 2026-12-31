//! Text compared the way Go compares it: one character for one character.

/// Lower-cases as Go's `strings.ToLower`. Rust's own turns `İ` into two characters, Go's into `i`.
pub fn lower(text: &str) -> String {
    if text.is_ascii() {
        return text.to_ascii_lowercase();
    }
    text.chars().map(lower_char).collect()
}

/// Upper-cases as Go's `strings.ToUpper`, which leaves a character alone that would become several.
pub fn upper(text: &str) -> String {
    if text.is_ascii() {
        return text.to_ascii_uppercase();
    }
    text.chars().map(upper_char).collect()
}

/// Compares as Go's `strings.EqualFold`.
pub fn equal_fold(a: &str, b: &str) -> bool {
    a.chars().map(fold).eq(b.chars().map(fold))
}

fn lower_char(c: char) -> char {
    c.to_lowercase().next().unwrap_or(c)
}

fn upper_char(c: char) -> char {
    let mut upper = c.to_uppercase();
    match (upper.next(), upper.next()) {
        (Some(single), None) => single,
        _ => c,
    }
}

fn fold(c: char) -> char {
    match c {
        // The Turkish letters stand for themselves alone.
        'İ' | 'ı' => c,
        _ => lower_char(upper_char(c)),
    }
}

/// Quotes as Go's `%q`.
pub fn quote(text: &str) -> String {
    let mut out = String::from('"');
    for c in text.chars() {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            '\x07' => out.push_str("\\a"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x0b' => out.push_str("\\v"),
            _ if c.is_ascii_control() => out.push_str(&format!("\\x{:02x}", u32::from(c))),
            // Those Rust would not show either, except the marks that only join the letter before them.
            _ if c != '\'' && c.escape_debug().len() > 1 && !c.is_alphanumeric() => {
                let code = u32::from(c);
                out.push_str(&if code < 0x1_0000 {
                    format!("\\u{code:04x}")
                } else {
                    format!("\\U{code:08x}")
                });
            }
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Quotes bytes in the same way. One that belongs to no letter becomes `\xff`.
pub fn quote_bytes(bytes: &[u8]) -> String {
    let mut out = String::from('"');
    for chunk in bytes.utf8_chunks() {
        let valid = quote(chunk.valid());
        out.push_str(&valid[1..valid.len() - 1]);
        out.extend(chunk.invalid().iter().map(|byte| format!("\\x{byte:02x}")));
    }
    out.push('"');
    out
}

/// Matches `*` for any run and `?` for one. As in mihomo, `?` is one byte: a letter outside ASCII takes several.
pub fn wildcard(pattern: &str, text: &str) -> bool {
    let (pattern, text) = (pattern.as_bytes(), text.as_bytes());
    let (mut p, mut t) = (0, 0);
    // The last `*`, and where the text it stands for ends so far.
    let mut star = None;
    while t < text.len() {
        match pattern.get(p) {
            Some(b'*') => {
                star = Some((p, t));
                p += 1;
            }
            Some(&byte) if byte == b'?' || byte == text[t] => {
                p += 1;
                t += 1;
            }
            _ => {
                let Some((at, end)) = star else { return false };
                star = Some((at, end + 1));
                p = at + 1;
                t = end + 1;
            }
        }
    }
    pattern[p..].iter().all(|&byte| byte == b'*')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letters_map_one_to_one() {
        assert_eq!(lower("İK"), "ik");
        assert_eq!(upper("straße"), "STRAßE");
        assert!(equal_fold("ſafari", "SAFARI"));
        assert!(equal_fold("ς", "Σ"));
        assert!(!equal_fold("ı", "i"));
        assert!(!equal_fold("İ", "i"));
        assert!(!equal_fold("a", "ab"));
    }

    #[test]
    fn quotes_as_go_does() {
        assert_eq!(quote("a\t\"b'\\ 例"), r#""a\t\"b'\\ 例""#);
        assert_eq!(quote("\u{1}\u{a0}\u{feff}"), r#""\x01\u00a0\ufeff""#);
    }

    #[test]
    fn a_wildcard_tries_every_run() {
        assert!(wildcard("*ab", "aab"));
        assert!(wildcard("a*b*c", "a-b-b-c"));
        assert!(wildcard("", ""));
        assert!(!wildcard("", "a"));
        assert!(!wildcard("a?", "a"));
        // Quadratic at worst, never exponential.
        assert!(!wildcard(&"*a".repeat(50), &"b".repeat(5000)));
    }
}
