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
