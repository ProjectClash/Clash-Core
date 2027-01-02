//! `cases.json` holds what the sniffers of the reference say to greetings and requests: to every length of each, from one
//! byte on. An answer goes up to the length next to it. `+1` is one byte more than there is.

use std::collections::BTreeMap;

use serde::Deserialize;

use super::{Found, http, tls};

#[derive(Deserialize)]
struct Case {
    bytes: String,
    answers: Vec<(usize, String)>,
}

type Look = fn(&[u8]) -> Found;

fn cases(kind: &str) -> BTreeMap<String, Case> {
    let all: BTreeMap<String, BTreeMap<String, Case>> =
        serde_json::from_str(include_str!("cases.json")).expect("cases");
    all.into_iter()
        .find(|(name, _)| name == kind)
        .expect("it")
        .1
}

fn from_hex(text: &str) -> Vec<u8> {
    let digit = |at: usize| u8::from_str_radix(&text[at..at + 2], 16).expect("hex");
    (0..text.len()).step_by(2).map(digit).collect()
}

/// Greetings, and requests whose letters stand for one byte each.
fn inputs() -> impl Iterator<Item = (String, Vec<u8>, Case, Look)> {
    let greetings = cases("tls").into_iter().map(|(name, case)| {
        let bytes = from_hex(&case.bytes);
        (name, bytes, case, tls as Look)
    });
    let requests = cases("http").into_iter().map(|(name, case)| {
        let bytes = case.bytes.chars().map(|letter| letter as u8).collect();
        (name, bytes, case, http as Look)
    });
    greetings.chain(requests)
}

fn shown(found: Found, length: usize) -> String {
    match found {
        Found::Name(name) => format!("name {name}"),
        Found::Nothing => "nothing".to_owned(),
        Found::More(more) if more == length + 1 => "+1".to_owned(),
        Found::More(more) => format!("more {more}"),
    }
}

#[test]
fn every_length_is_answered_as_in_the_reference() {
    let mut count = 0;
    for (name, bytes, case, look) in inputs() {
        let mut length = 1;
        for (end, expected) in &case.answers {
            while length <= *end {
                let found = shown(look(&bytes[..length]), length);
                assert_eq!(found, *expected, "{name}: {length} bytes");
                length += 1;
            }
        }
        assert_eq!(length, bytes.len() + 1, "{name}");
        count += 1;
    }
    assert_eq!(count, 113);
}

#[test]
fn who_waits_for_what_is_asked_for_gets_an_answer() {
    for (name, bytes, case, look) in inputs() {
        let mut length = 0;
        let found = loop {
            match look(&bytes[..length]) {
                Found::More(more) => {
                    assert!(more > length, "{name}: {length} bytes are no news");
                    if more > bytes.len() {
                        break "more";
                    }
                    length = more;
                }
                Found::Name(_) => break "name",
                Found::Nothing => break "nothing",
            }
        };
        let (_, last) = case.answers.last().expect("one");
        let last = last.replace("+1", "more");
        assert!(last.starts_with(found), "{name}: {found}");
    }
}

/// Numbers that look like chance, and are the same each time.
struct Mixed(u64);

impl Mixed {
    fn next(&mut self) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as usize
    }
}

#[test]
fn nothing_makes_it_panic_or_wait_for_what_is_there() {
    let mut mixed = Mixed(1);
    for (name, bytes, _, _) in inputs() {
        for _ in 0..2000 {
            let mut bytes = bytes.clone();
            for _ in 0..=mixed.next() % 4 {
                let at = mixed.next() % bytes.len();
                match mixed.next() % 3 {
                    0 => bytes[at] = mixed.next() as u8,
                    1 => bytes[at] = [0, 255][mixed.next() % 2],
                    _ => bytes.truncate(at.max(1)),
                }
            }
            for found in [tls(&bytes), http(&bytes)] {
                match found {
                    // A record is 16 KiB long at most.
                    Found::More(more) => {
                        let length = bytes.len();
                        assert!((length + 1..=length + 16_389).contains(&more), "{name}");
                    }
                    Found::Name(name) => assert!(name.is_ascii() && !name.is_empty()),
                    Found::Nothing => {}
                }
            }
        }
    }
    assert_eq!((tls(b""), http(b"")), (Found::More(5), Found::More(1)));
}

#[test]
fn a_greeting_may_be_cut_into_any_records() {
    let whole = from_hex(&cases("tls")["plain"].bytes);
    let greeting = &whole[5..];
    for length in 1..=greeting.len() {
        let record = |part: &[u8]| {
            let length = (part.len() as u16).to_be_bytes();
            [&[22, 3, 1][..], &length, part].concat()
        };
        let cut: Vec<_> = greeting.chunks(length).flat_map(record).collect();
        let found = tls(&cut);
        assert_eq!(found, Found::Name("example.com".to_owned()), "{length}");
    }
}

/// A record holds 16 KiB at most, and that much it may hold.
#[test]
fn a_record_may_be_as_long_as_it_can() {
    for (length, is_read) in [(16_383, true), (16_384, true), (16_385, false)] {
        // The name stands behind something long that nobody looks at.
        let name = b"\0\0\0\x10\0\x0e\0\0\x0bexample.com";
        let around = [&[1, 0, 0, 0, 3, 3][..], &[0; 32], &[0, 0, 2, 0, 0, 1, 0]].concat();
        let padding = length - around.len() - 2 - 4 - name.len();
        let short = |number: usize| (number as u16).to_be_bytes();
        let extensions = [&short(21), &short(padding), &vec![0; padding][..], name].concat();
        let mut greeting = [&around[..], &short(extensions.len()), &extensions].concat();
        greeting[2..4].copy_from_slice(&short(length - 4));
        assert_eq!(greeting.len(), length);
        let record = [&[22, 3, 1][..], &short(greeting.len()), &greeting].concat();
        let found = tls(&record);
        let name = Found::Name("example.com".to_owned());
        assert_eq!(
            found,
            if is_read { name } else { Found::Nothing },
            "{length}"
        );
    }
}
