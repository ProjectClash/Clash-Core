//! Holds what providers fetch, keep and give to groups and rules to the answers of the reference in `parity/providers`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clash_core::Core;
use clash_core::config::raw::{COMPATIBLE_WITH, Profile};
use clash_core::config::{Config, Outbound, Source, Surroundings};
use serde::Deserialize;
use tokio::time::sleep;

mod common;

use common::read;

#[derive(Deserialize)]
struct Cases {
    profiles: BTreeMap<String, Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    profile: String,
    #[serde(default)]
    home: BTreeMap<String, String>,
    #[serde(default)]
    pages: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    renews: usize,
}

#[derive(Deserialize)]
struct Answers {
    profiles: BTreeMap<String, Answer>,
}

#[derive(Debug, Default, Deserialize, PartialEq)]
struct Answer {
    groups: BTreeMap<String, Vec<String>>,
    rules: BTreeMap<String, i64>,
    files: BTreeMap<String, String>,
    asked: Vec<String>,
}

type Asked = Arc<Mutex<Vec<(String, String)>>>;

/// Serves the pages of a case, and notes what it is asked for.
fn serve(pages: &BTreeMap<String, Vec<String>>) -> (String, Asked) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
    let address = listener.local_addr().expect("an address").to_string();
    let (asked, pages) = (Asked::default(), pages.clone());
    let (own, host) = (Arc::clone(&asked), address.clone());
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let (pages, asked, host) = (pages.clone(), Arc::clone(&own), host.clone());
            std::thread::spawn(move || answer(&stream, &pages, &asked, &host));
        }
    });
    (address, asked)
}

fn answer(stream: &TcpStream, pages: &BTreeMap<String, Vec<String>>, asked: &Asked, host: &str) {
    let lines = BufReader::new(stream).lines().map_while(Result::ok);
    let mut head: Vec<_> = lines.take_while(|line| !line.is_empty()).collect();
    let Some(line) = head.first().and_then(|line| line.strip_suffix(" HTTP/1.1")) else {
        return;
    };
    let line = line.to_owned();
    let path = line.split(' ').nth(1).unwrap_or_default().to_owned();
    head.remove(0);
    let at = head.iter().position(|field| field.starts_with("Host: "));
    assert_eq!(head.remove(at.expect("a host")), format!("Host: {host}"));
    head.sort();
    head.insert(0, line);
    let turn = {
        let mut asked = asked.lock().expect("no panic");
        let turn = asked.iter().filter(|(known, _)| *known == path).count();
        asked.push((
            path.clone(),
            head.join("\n").replace(COMPATIBLE_WITH, "$version"),
        ));
        turn
    };
    let missing = vec!["404\n\n".to_owned()];
    let pages = pages.get(&path).unwrap_or(&missing);
    let page = &pages[turn.min(pages.len() - 1)];
    let (head, body) = page.split_once("\n\n").unwrap_or((page, ""));
    let (status, fields) = head.split_once('\n').unwrap_or((head, ""));
    let fields: String = (fields.lines())
        .map(|field| format!("{field}\r\n"))
        .collect();
    let length = body.len();
    let text = format!("HTTP/1.1 {status} Shown\r\n{fields}Content-Length: {length}\r\n\r\n{body}");
    let mut stream = stream;
    let _ = stream.write_all(text.as_bytes());
}

/// The files in a folder. One that has a digest for its name is shown with what that is of.
fn files(folder: &Path, home: &Path, digests: &[(String, String)]) -> BTreeMap<String, String> {
    let mut all = BTreeMap::new();
    for file in fs::read_dir(folder).expect("a folder").flatten() {
        let path = file.path();
        if path.is_dir() {
            all.extend(files(&path, home, digests));
            continue;
        }
        let mut name = path
            .strip_prefix(home)
            .expect("below")
            .to_str()
            .expect("text")
            .to_owned();
        // What this core keeps beside a file, as the reference does in `cache.db`.
        if name.ends_with(".note") {
            continue;
        }
        for (digest, shown) in digests {
            name = name.replace(digest, shown);
        }
        all.insert(name, fs::read_to_string(&path).expect("a file"));
    }
    all
}

fn config(profile: &str, home: &Path) -> Config {
    let profile = Profile::read(profile.as_bytes()).expect("a profile");
    let surroundings = Surroundings {
        home: home.to_owned(),
        ..Surroundings::default()
    };
    Config::new(profile, &surroundings).expect("a config")
}

/// The providers that have a file: whether they are for rules, and their names.
fn with_files(config: &Config) -> Vec<(bool, String)> {
    let proxies = config.outbounds.providers.values();
    let proxies = proxies.map(|one| (false, &one.source, &one.name));
    let rules = config
        .rule_providers
        .values()
        .map(|one| (true, &one.source, &one.name));
    let all = proxies
        .chain(rules)
        .filter(|(_, source, _)| **source != Source::Inline);
    all.map(|(is_rules, _, name)| (is_rules, name.clone()))
        .collect()
}

async fn play(case: &Case, home: PathBuf) -> Answer {
    let _ = fs::remove_dir_all(&home);
    fs::create_dir_all(&home).expect("a folder");
    for (name, text) in &case.home {
        fs::write(home.join(name), text).expect("a file");
    }
    let (address, asked) = serve(&case.pages);
    let fill = |text: &str| text.replace("$server", &address).replace("$login", "me:pw");
    let profile = fill(&case.profile);
    let first = config(&profile, &home);
    let all = with_files(&first);
    let core = Core::new_in(first, &home).expect("a core");
    let mut lines = core.hub.now().log.listen();
    core.open().await;
    // Whoever had no file to begin with tells what came of it.
    let mut told = Vec::new();
    for _ in 0..500 {
        while let Ok(line) = lines.try_recv() {
            told.push(line.text);
        }
        let is_told = |name: &str| {
            let words = ["'s content", " pull error"];
            told.iter().any(|line| {
                words
                    .iter()
                    .any(|word| line.contains(&format!("] {name}{word}")))
            })
        };
        let has_file = |is_rules: bool, name: &str| {
            let config = core.hub.now();
            let config = config.config();
            let source = match is_rules {
                true => &config.rule_providers[name].source,
                false => &config.outbounds.providers[name].source,
            };
            match source {
                Source::File(_) => true,
                // Those that could be used are not fetched, and nobody says so.
                Source::Http { path: Some(_), .. } => {
                    case.home.len() == 1 && case.home.values().all(|text| text.ends_with("}]\n"))
                }
                _ => false,
            }
        };
        if all
            .iter()
            .all(|(is_rules, name)| is_told(name) || has_file(*is_rules, name))
        {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    for _ in 0..case.renews {
        for (is_rules, name) in &all {
            // What goes wrong is seen by what there is then.
            let _ = match is_rules {
                true => core.renew_rules(name).await,
                false => core.renew_proxies(name).await,
            };
        }
    }
    let tunnel = core.hub.now();
    let sets = &tunnel.config().lists.rule_sets;
    let rules = sets
        .iter()
        .map(|(name, set)| (name.clone(), set.count()))
        .collect();

    // Groups have what the next start finds.
    let next = Core::new_in(config(&profile, &home), &home).expect("a core");
    let next = next.hub.now();
    let outbounds = &next.config().outbounds;
    let groups = outbounds.by_name.values().filter_map(|one| match &**one {
        Outbound::Group(group) if group.name != "GLOBAL" => {
            let members = outbounds.members(group);
            let names = members.iter().map(|one| one.name().to_owned()).collect();
            Some((group.name.clone(), names))
        }
        _ => None,
    });
    let mut asked: Vec<_> = {
        let asked = asked.lock().expect("no panic");
        asked.iter().map(|(_, text)| text.clone()).collect()
    };
    asked.sort();
    let words = case.profile.split(['\'', '"', ' ', ',', '{', '}']);
    let digests: Vec<_> = words
        .filter(|word| word.contains("$server"))
        .map(|word| {
            use md5::{Digest, Md5};
            let digest = Md5::digest(fill(word).as_bytes());
            let digest = digest.iter().map(|byte| format!("{byte:02x}")).collect();
            (digest, format!("digest of {word}"))
        })
        .collect();
    let answer = Answer {
        groups: groups.collect(),
        rules,
        files: files(&home, &home, &digests),
        asked,
    };
    let _ = fs::remove_dir_all(&home);
    answer
}

/// What this core does not send on purpose: where it was pointed from, as that address may hold a key, and that it could unpack
/// what is packed, as it cannot.
const NOT_SENT: [&str; 2] = ["Referer: ", "Accept-Encoding: gzip"];

/// Here the profile has a `global-ua`, which is emptied before providers can ask for it. So its requests tell the usual name.
const USUAL_NAME: &str = "agent-of-the-profile";

#[tokio::test]
async fn providers_come_to_what_the_reference_has() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../parity/providers");
    let (mut count, mut wrong) = (0, Vec::new());
    for entry in fs::read_dir(root.join("cases")).expect("cases") {
        let file = entry.expect("an entry").file_name();
        let cases: Cases = read(&root.join("cases").join(&file));
        let mut answers: Answers = read(&root.join("answers").join(&file));
        assert!(cases.profiles.keys().eq(answers.profiles.keys()));
        for (name, case) in &cases.profiles {
            let known = answers.profiles.get_mut(name).expect("an answer");
            for asked in &mut known.asked {
                let lines = asked
                    .lines()
                    .filter(|line| !NOT_SENT.iter().any(|one| line.starts_with(one)));
                *asked = lines.collect::<Vec<_>>().join("\n");
                if name == USUAL_NAME {
                    assert!(asked.contains("User-Agent: mine"));
                    *asked = asked.replace("mine", "clash.meta/$version");
                }
            }
            known.asked.sort();
            let home =
                Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("provider-parity-{name}"));
            let own = play(case, home).await;
            if own != *known {
                wrong.push(format!("{name}:\n{own:#?}\nbut the reference:\n{known:#?}"));
            }
            count += 1;
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {count} differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert!(count > 25);
}
