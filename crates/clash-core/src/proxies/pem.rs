//! The blocks of a PEM, as Go reads them: what is damaged is passed over, and so is all that is between them. Only if there is
//! a colon in a label, or in the line of an end, does Go take that line for a field, and may find nothing behind it.

use std::ops::Range;

use crate::base64::{Letters, decode};

const BEGIN: &str = "-----BEGIN ";
const END: &str = "-----END ";
const DASHES: &str = "-----";

/// Parts a text after its first line. What is blank at the end of the line does not count.
fn line(text: &str) -> (&str, &str) {
    let (line, rest) = match text.split_once('\n') {
        Some((line, rest)) => (line.strip_suffix('\r').unwrap_or(line), rest),
        None => (text, ""),
    };
    (line.trim_end_matches([' ', '\t']), rest)
}

/// Every block that can be read, with its label.
pub fn blocks(text: &str) -> Vec<(&str, Vec<u8>)> {
    let mut found = Vec::new();
    let mut from = 0;
    // A block goes from the last beginning in front of an end to that end. Both have a line for themselves.
    while let Some(length) = text[from..].find(&format!("\n{END}")) {
        let part = from..from + length + 1;
        from = part.end + END.len();
        if let Some(block) = block(text, part) {
            found.push(block);
            from = text.len() - line(&text[from..]).1.len();
        }
    }
    found
}

/// Reads the last block that begins in a part of a text. An end is behind that part.
fn block(text: &str, part: Range<usize>) -> Option<(&str, Vec<u8>)> {
    let start = part.start + text[part.clone()].rfind(BEGIN)?;
    if start > part.start && !text[..start].ends_with('\n') {
        return None;
    }
    let (label, mut held) = line(&text[start + BEGIN.len()..part.end]);
    let label = label.strip_suffix(DASHES)?;
    if line(&text[part.end + END.len()..]).0.strip_suffix(DASHES)? != label {
        return None;
    }
    // Fields like those of a mail come first. Something has to come behind them.
    while let (field, rest) = line(held)
        && field.contains(':')
    {
        if rest.is_empty() {
            return None;
        }
        held = rest;
    }
    let mut digits = held.as_bytes().to_vec();
    digits.retain(|byte| !b" \t".contains(byte));
    Some((label, decode(&digits, Letters::Standard, true).ok()?))
}

#[cfg(test)]
mod tests {
    use super::blocks;

    /// Go 1.27 was asked the same of two million texts that were made and damaged by chance.
    #[test]
    fn what_is_damaged_is_passed_over() {
        const GOOD: &str = "-----BEGIN A-----\nAQI=\n-----END A-----\n";
        for (text, expected) in [
            (GOOD, 1),
            (GOOD.trim_end(), 1),
            (&GOOD.repeat(3), 3),
            (&GOOD.replace('\n', "\r\n"), 1),
            (&GOOD.replace('\n', " \t\n"), 1),
            (&GOOD.replace("AQI=", "A Q\nI\t="), 1),
            (&format!("words\n{GOOD}more words"), 1),
            // Fields, with an empty line behind them or none.
            (&GOOD.replace("AQI=", "Comment: x\nOther: y: z\n\nAQI="), 1),
            (&GOOD.replace("AQI=", "Comment: x\nAQI="), 1),
            (&GOOD.replace("AQI=", "Comment: x"), 0),
            // One that is cut off has the end of the next one, which begins later.
            (&format!("-----BEGIN A-----\nAQ\n{GOOD}"), 1),
            (&format!("{GOOD}-----BEGIN A-----\nAQ"), 1),
            (&format!("{}{GOOD}", GOOD.replace('=', "!")), 1),
            (&format!("{}{GOOD}", GOOD.replace('=', "")), 1),
            (&format!("{}{GOOD}", GOOD.replace("END A", "END B")), 1),
            (
                &format!("{}{GOOD}", GOOD.replace("END A-----", "END A----- x")),
                1,
            ),
            (
                &format!("{}{GOOD}", GOOD.replace("BEGIN A-----", "BEGIN A")),
                1,
            ),
            // Both lines begin where a line does.
            (&format!(" {GOOD}"), 0),
            (&GOOD.replace("\n-----END", " -----END"), 0),
            (&format!("{GOOD}-----END {GOOD}"), 1),
            (&format!(" -----BEGIN A-----\n-----END {GOOD}"), 1),
            (&format!("{}\r", GOOD.trim_end()), 0),
            ("", 0),
        ] {
            let found = blocks(text);
            assert_eq!(found.len(), expected, "{text:?}");
            assert!(found.iter().all(|it| *it == ("A", vec![1, 2])), "{text:?}");
        }
    }

    #[test]
    fn a_label_is_all_of_it() {
        for label in ["", "A", "ONE OF MORE WORDS"] {
            // With an empty line between the two, or without.
            for empty in ["", "\n"] {
                let text = format!("-----BEGIN {label}-----\n{empty}-----END {label}-----\n");
                assert_eq!(blocks(&text), [(label, vec![])]);
            }
        }
    }
}
