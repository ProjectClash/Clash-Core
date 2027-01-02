//! Holds what is done about missing and broken data files to the answers of the reference in `parity/downloads`.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use clash_core::config::raw::{COMPATIBLE_WITH, Profile};
use clash_core::config::{Config, Surroundings};
use clash_core::geo::{FetchError, Geo, Host, Request};
use serde::Deserialize;

mod common;

use common::{bytes, read, said};

const SERVER: &str = "127.0.0.1:9";

#[derive(Deserialize)]
struct Cases {
    profiles: BTreeMap<String, Case>,
}

#[derive(Deserialize)]
struct Case {
    profile: String,
    home: BTreeMap<String, String>,
    web: BTreeMap<String, Vec<String>>,
}

#[derive(Deserialize)]
struct Answers {
    files: BTreeMap<String, String>,
    profiles: BTreeMap<String, Answer>,
}

#[derive(Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
struct Answer {
    error: String,
    asked: Vec<String>,
    home: BTreeMap<String, String>,
}

type Files = BTreeMap<String, Vec<u8>>;

fn content(files: &Files, name: &str) -> Vec<u8> {
    if let Some(text) = name.strip_prefix("text:") {
        return text.into();
    }
    if let Some((count, name)) = name
        .strip_prefix("first:")
        .and_then(|rest| rest.split_once(':'))
    {
        return files[name][..count.parse().expect("a number")].to_vec();
    }
    files[name].clone()
}

/// A web that has nothing but the pages of a case.
struct Web {
    pages: BTreeMap<String, Vec<String>>,
    files: Arc<Files>,
    asked: Mutex<Vec<(String, String)>>,
}

impl Host for Web {
    fn fetch(&self, request: &Request, out: &mut dyn Write) -> Result<(), FetchError> {
        let address = request.url.strip_prefix("http://").expect("http");
        let address = address
            .rsplit_once('@')
            .map_or(address, |(_, address)| address);
        let Some(path) = address.strip_prefix(SERVER) else {
            assert_eq!(address, "127.0.0.1:0/", "no other server");
            let why = "dial tcp 127.0.0.1:0: connect: connection refused";
            return Err(FetchError::NoAnswer(why.to_owned()));
        };
        let path = if path.is_empty() { "/" } else { path };
        let mut line = format!("GET {path} as {}", request.user_agent);
        if let Some((name, password)) = &request.login {
            line.push_str(&format!(" by {name} with {password}"));
        }
        let mut asked = self.asked.lock().expect("no panic");
        let turn = asked.iter().filter(|(known, _)| known == path).count();
        asked.push((path.to_owned(), line));
        let pages = self.pages.get(path).filter(|pages| !pages.is_empty());
        let Some(pages) = pages else {
            return Err(FetchError::NoAnswer("EOF".to_owned()));
        };
        let page = &pages[turn.min(pages.len() - 1)];
        let (page, is_cut) = match page.strip_prefix("cut:") {
            Some(page) => (page, true),
            None => (page.as_str(), false),
        };
        let body = content(&self.files, page.strip_prefix("404:").unwrap_or(page));
        let body = &body[..if is_cut { body.len() / 2 } else { body.len() }];
        out.write_all(body).expect("written");
        if is_cut {
            return Err(FetchError::CutShort("unexpected EOF".to_owned()));
        }
        Ok(())
    }
}

/// An address as this core shows it in an error: its scheme and host. What stands behind may be a key, and so may the name of
/// a user, which the reference shows with the whole path and query.
fn without_keys(error: &str) -> String {
    if let Some((before, _)) = error.split_once("parse \"") {
        return format!("{before}the address is no URL");
    }
    let Some((before, rest)) = error.split_once("Get \"") else {
        return error.to_owned();
    };
    let rest = rest.replace("$HIDDEN", "$WEB");
    let (url, behind) = rest.split_once('"').expect("a second quote");
    let (scheme, rest) = url.split_once("//").unwrap_or((url, ""));
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let shown = match &rest[..end] {
        "" => match scheme.split_once([':', '/']) {
            Some(("", _)) => String::new(),
            Some((name, _)) if name.starts_with('$') => name.to_owned(),
            Some((name, _)) => format!("{name}:"),
            None => String::new(),
        },
        host => format!("{scheme}//{host}"),
    };
    format!("{before}Get \"{shown}\"{behind}")
}

/// Reads the profile of a case with a folder of its own.
fn load(case: &Case, files: &Arc<Files>, home: &Path) -> Answer {
    fs::create_dir_all(home).expect("a folder");
    for (name, from) in &case.home {
        fs::write(home.join(name), content(files, from)).expect("a file");
    }
    let web = Arc::new(Web {
        pages: case.web.clone(),
        files: Arc::clone(files),
        asked: Mutex::default(),
    });
    let host: Arc<dyn Host> = Arc::<Web>::clone(&web);
    let surroundings = Surroundings {
        home: home.to_owned(),
        geo: Geo::in_folder(home, host),
        ..Surroundings::default()
    };
    // Parted, as nothing in this repository may look like a link with a login.
    let login = ["http://", "me:p%40w", "@", SERVER].concat();
    let text = (case.profile)
        .replace("$WEB", &format!("http://{SERVER}"))
        .replace("$LOGIN", &login);
    let config =
        Profile::read(text.as_bytes()).and_then(|profile| Config::new(profile, &surroundings));
    let error = config.err().map(|why| {
        said(&why)
            .replace(&format!("http://{SERVER}"), "$WEB")
            .replace(SERVER, "$HOST")
            .replace(&*home.to_string_lossy(), "$HOME")
    });
    let describe = |path: PathBuf| {
        let text = fs::read(path).expect("a file");
        let name = files.iter().find(|(_, file)| **file == text);
        match name {
            Some((name, _)) => name.clone(),
            None if std::str::from_utf8(&text).is_ok_and(|text| text == "broken") => {
                "text:broken".to_owned()
            }
            None => format!("{} bytes", text.len()),
        }
    };
    let left = fs::read_dir(home).expect("the folder").map(|file| {
        let file = file.expect("an entry");
        let name = file.file_name().into_string().expect("a name");
        (name, describe(file.path()))
    });
    let left = left.collect();
    fs::remove_dir_all(home).expect("removed");
    let asked = web
        .asked
        .lock()
        .expect("no panic")
        .drain(..)
        .map(|(_, line)| line)
        .collect();
    Answer {
        error: error.unwrap_or_default(),
        asked,
        home: left,
    }
}

/// The reference takes a database that is still broken, and exits when the first connection asks it. This core refuses it.
const TAKEN_BROKEN: &[&str] = &["broken-web", "broken-both", "other-file"];
/// A file whose name is not written as usual is replaced where it is. The reference takes it away first, looks for
/// `GeoSite.dat` by the old name and fails.
const OLD_NAME: &str = "broken-other-case";
/// The first of two files is the one that is asked, and so the one that is replaced. The reference takes it away and
/// replaces the other one.
const TWO: &[&str] = &["two", "two-broken"];
/// What came is broken, something else or not all of it, or nothing came. Then the folder stays as it was. The reference has
/// taken away by then what was there, and leaves what it got.
const NOTHING_GOOD: &[&str] = &[
    "broken-web",
    "broken-both",
    "other-file",
    "no-answer-broken",
    "cut",
    "cut-broken",
];
/// Most files of `short/` end early. Nobody can see that of those which end where a list does, as the last two do.
const LOOK_WHOLE: &[&str] = &[
    "short/list-16",
    "short/site-22",
    "short/list-32",
    "short/site-53",
];

#[test]
fn missing_and_broken_files_are_fetched() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../parity/downloads");
    let homes = std::env::temp_dir().join(format!("clash-core-downloads-{}", std::process::id()));
    let (mut count, mut wrong) = (0, Vec::new());
    for entry in fs::read_dir(root.join("cases")).expect("cases") {
        let file = entry.expect("an entry").file_name();
        let cases: Cases = read(&root.join("cases").join(&file));
        let answers: Answers = read(&root.join("answers").join(&file));
        let files = answers
            .files
            .iter()
            .map(|(name, text)| (name.clone(), bytes(text)));
        let files = Arc::new(files.collect::<Files>());
        assert!(cases.profiles.keys().eq(answers.profiles.keys()));
        for ((name, case), mut want) in cases.profiles.iter().zip(answers.profiles.into_values()) {
            count += 1;
            for line in &mut want.asked {
                // What the reference calls itself unless it is built for a release.
                *line = line.replace(
                    "clash.meta/1.10.0",
                    &format!("clash.meta/{COMPATIBLE_WITH}"),
                );
            }
            want.error = without_keys(&want.error);
            let mut got = load(case, &files, &homes.join(count.to_string()));
            let (kind, what) = name.split_once('/').expect("two parts");
            if ["asn", "country"].contains(&kind) && TAKEN_BROKEN.contains(&what) {
                assert!(want.error.is_empty(), "{name} is refused now");
                assert_ne!(got.error, "", "{name} is not refused");
                got.error.clear();
            }
            if what == OLD_NAME {
                assert_eq!(got.error, "", "{name}");
                want.error.clear();
                let usual = |(name, text): (String, String)| (name.to_lowercase(), text);
                got.home = got.home.into_iter().map(usual).collect();
                want.home = want.home.into_iter().map(usual).collect();
            }
            if TWO.contains(&what) {
                let new = want.home.remove("geoip.db").expect(name);
                want.home.clone_from(&case.home);
                want.home.insert("Country.mmdb".to_owned(), new);
            }
            let is_short = kind == "short" && !LOOK_WHOLE.contains(&name.as_str());
            if NOTHING_GOOD.contains(&what) || is_short {
                assert!(
                    want.home != case.home || what == "broken-both",
                    "{name} leaves the folder as it was now"
                );
                want.home.clone_from(&case.home);
            }
            if got != want {
                wrong.push(format!("{name}\n  got  {got:?}\n  want {want:?}"));
            }
        }
    }
    assert!(count > 100, "only {count}");
    let shown = wrong.iter().take(20).cloned().collect::<Vec<_>>();
    assert!(
        wrong.is_empty(),
        "{} of {count}:\n{}",
        wrong.len(),
        shown.join("\n")
    );
}
