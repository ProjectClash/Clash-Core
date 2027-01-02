//! What the program is told when it is started.

use std::collections::HashMap;

/// A word that takes a value, and the variable that holds it if the word is not there.
const VALUES: &[(&str, &str, &str)] = &[
    ("d", "CLASH_HOME_DIR", "set configuration directory"),
    ("f", "CLASH_CONFIG_FILE", "specify configuration file"),
    (
        "config",
        "CLASH_CONFIG_STRING",
        "specify base64-encoded configuration string",
    ),
    (
        "age-secret-key",
        "CLASH_AGE_SECRET_KEY",
        "specify age secret key to decrypt configuration",
    ),
    (
        "ext-ui",
        "CLASH_OVERRIDE_EXTERNAL_UI_DIR",
        "override external ui directory",
    ),
    (
        "ext-ctl",
        "CLASH_OVERRIDE_EXTERNAL_CONTROLLER",
        "override external controller address",
    ),
    (
        "ext-ctl-tls",
        "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_TLS",
        "override external controller tls address",
    ),
    (
        "ext-ctl-unix",
        "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_UNIX",
        "override external controller unix address",
    ),
    (
        "secret",
        "CLASH_OVERRIDE_SECRET",
        "override secret for RESTful API",
    ),
];

/// A word that stands alone.
const SWITCHES: &[(&str, &str)] = &[
    ("t", "test configuration and exit"),
    ("v", "show current version"),
];

/// What was said.
#[derive(Debug, Default)]
pub struct Flags {
    values: HashMap<&'static str, String>,
    switches: Vec<&'static str>,
}

/// Why there is nothing to do.
#[derive(Debug, PartialEq, Eq)]
pub enum Stop {
    /// Help was asked for.
    Help,
    /// Something was said that means nothing.
    Wrong(String),
}

impl Flags {
    /// Reads words as mihomo does: with one dash or two, and a value behind a `=` or as the next word. The first word
    /// that is none of them ends it.
    pub fn read(
        words: impl IntoIterator<Item = String>,
        variable: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, Stop> {
        let mut flags = Self::default();
        for (name, held_by, _) in VALUES {
            if let Some(value) = variable(held_by) {
                flags.values.insert(name, value);
            }
        }
        let mut words = words.into_iter();
        while let Some(word) = words.next() {
            let Some(name) = word.strip_prefix('-').filter(|name| !name.is_empty()) else {
                break;
            };
            let name = name.strip_prefix('-').unwrap_or(name);
            if name.is_empty() {
                break;
            }
            let (name, value) = match name.split_once('=') {
                Some((name, value)) => (name, Some(value.to_owned())),
                None => (name, None),
            };
            if name.is_empty() || name.starts_with('-') {
                return Err(Stop::Wrong(format!("bad flag syntax: {word}")));
            }
            if let Some((name, ..)) = VALUES.iter().find(|known| known.0 == name) {
                let Some(value) = value.or_else(|| words.next()) else {
                    return Err(Stop::Wrong(format!("flag needs an argument: -{name}")));
                };
                flags.values.insert(name, value);
            } else if let Some((name, _)) = SWITCHES.iter().find(|known| known.0 == name) {
                let is_on = match value.as_deref() {
                    None | Some("1" | "t" | "T" | "true" | "TRUE" | "True") => true,
                    Some("0" | "f" | "F" | "false" | "FALSE" | "False") => false,
                    Some(value) => {
                        return Err(Stop::Wrong(format!(
                            "invalid boolean value {value:?} for -{name}: parse error"
                        )));
                    }
                };
                flags.switches.retain(|known| known != name);
                if is_on {
                    flags.switches.push(name);
                }
            } else if name == "h" || name == "help" {
                return Err(Stop::Help);
            } else {
                return Err(Stop::Wrong(format!(
                    "flag provided but not defined: -{name}"
                )));
            }
        }
        Ok(flags)
    }

    /// The value of a word, or nothing.
    pub fn value(&self, name: &str) -> &str {
        self.values.get(name).map_or("", String::as_str)
    }

    /// Whether a word was there.
    pub fn has(&self, name: &str) -> bool {
        self.switches.contains(&name)
    }
}

/// What the program can be told.
pub fn usage() -> String {
    let values = (VALUES.iter()).map(|(name, held_by, what)| {
        format!("  -{name} string\n    \t{what} (or the variable {held_by})\n")
    });
    let switches = (SWITCHES.iter()).map(|(name, what)| format!("  -{name}\t{what}\n"));
    let mut all: Vec<_> = values.chain(switches).collect();
    all.sort();
    format!("Usage of clash:\n{}", all.concat())
}

#[cfg(test)]
mod tests {
    use super::{Flags, Stop};

    fn read(words: &[&str]) -> Result<Flags, Stop> {
        let variable = |name: &str| (name == "CLASH_HOME_DIR").then(|| "/from/variable".to_owned());
        Flags::read(words.iter().map(|word| (*word).to_owned()), variable)
    }

    #[test]
    fn words_go_before_variables() {
        assert_eq!(read(&[]).unwrap().value("d"), "/from/variable");
        for words in [
            &["-d", "/a"][..],
            &["--d", "/a"],
            &["-d=/a"],
            &["--d=/a", "x", "-d=/b"],
        ] {
            assert_eq!(read(words).unwrap().value("d"), "/a", "{words:?}");
        }
        assert_eq!(read(&["-d="]).unwrap().value("d"), "");
        assert_eq!(read(&["-f", "-"]).unwrap().value("f"), "-");
    }

    #[test]
    fn switches_take_no_word() {
        let flags = read(&["-t", "-f", "x"]).unwrap();
        assert!(flags.has("t") && !flags.has("v"));
        assert_eq!(flags.value("f"), "x");
        assert!(!read(&["-t", "-t=false"]).unwrap().has("t"));
        assert!(!read(&["--", "-t"]).unwrap().has("t"));
    }

    #[test]
    fn unknown_words_stop_it() {
        assert_eq!(read(&["-help"]).unwrap_err(), Stop::Help);
        for (words, why) in [
            (&["-d"][..], "flag needs an argument: -d"),
            (&["-nope"], "flag provided but not defined: -nope"),
            (&["---d"], "bad flag syntax: ---d"),
            (&["-=d"], "bad flag syntax: -=d"),
            (
                &["-t=2"],
                r#"invalid boolean value "2" for -t: parse error"#,
            ),
        ] {
            assert_eq!(read(words).unwrap_err(), Stop::Wrong(why.to_owned()));
        }
    }
}
