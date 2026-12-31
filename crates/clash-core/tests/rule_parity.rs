//! Holds the rules to the answers of the reference core in `parity/rules`.

use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::Path;

use clash_core::rules::{Connection, Inbound, Looked, Need, Network, Rule, SubRules};
use serde::Deserialize;
use serde::de::DeserializeOwned;

/// Rules this core is known to answer differently, and why that is accepted.
const DIFFERENT: &[&str] = &[
    // The library counts U+017F, the long s, as an `s` when case is ignored. No host or program is named with one.
    "PROCESS-NAME-REGEX,^SAFARI$,A",
];

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Cases {
    connections: BTreeMap<String, Input>,
    #[serde(default)]
    sub_rules: BTreeMap<String, Vec<String>>,
    rules: Vec<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields, default)]
struct Input {
    network: String,
    r#type: String,
    host: String,
    sniff_host: String,
    src_ip: String,
    dst_ip: String,
    src_port: u16,
    dst_port: u16,
    in_port: u16,
    in_name: String,
    in_user: String,
    rematch_name: String,
    uid: u32,
    process: String,
    process_path: String,
    dscp: u8,
}

#[derive(Deserialize)]
struct Answers {
    rules: Vec<Answer>,
}

#[derive(Debug, Default, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case", deny_unknown_fields, default)]
struct Answer {
    rule: String,
    error: String,
    r#type: String,
    payload: String,
    target: String,
    matches: BTreeMap<String, String>,
    resolves: Vec<String>,
    finds_process: Vec<String>,
}

fn read<T: DeserializeOwned>(path: &Path) -> T {
    let text = fs::read_to_string(path).unwrap_or_else(|why| panic!("{}: {why}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|why| panic!("{}: {why}", path.display()))
}

fn connection(input: &Input) -> Connection {
    // The zone of an address plays no part in any rule, and Rust's addresses have none.
    let ip = |text: &str| -> Option<IpAddr> {
        let text = text.split('%').next()?;
        (!text.is_empty()).then(|| text.parse().expect("an address"))
    };
    Connection {
        network: match input.network.as_str() {
            "tcp" => Network::Tcp,
            "udp" => Network::Udp,
            other => panic!("network {other}"),
        },
        inbound: match input.r#type.as_str() {
            "" => Inbound::Http,
            name => Inbound::from_name(&name.to_uppercase()).expect("an inbound"),
        },
        host: input.host.clone(),
        sniffed_host: input.sniff_host.clone(),
        src_ip: ip(&input.src_ip),
        dst_ip: ip(&input.dst_ip),
        src_port: input.src_port,
        dst_port: input.dst_port,
        in_port: input.in_port,
        in_name: input.in_name.clone(),
        in_user: input.in_user.clone(),
        rematch_name: input.rematch_name.clone(),
        uid: input.uid,
        process: input.process.clone(),
        process_path: input.process_path.clone(),
        dscp: input.dscp,
    }
}

fn answer(line: &str, connections: &BTreeMap<String, Connection>, sub_rules: &SubRules) -> Answer {
    let rule = match Rule::parse(line) {
        Ok(rule) => rule,
        Err(why) => {
            return Answer {
                rule: line.to_owned(),
                error: why.to_string(),
                ..Answer::default()
            };
        }
    };
    let mut answer = Answer {
        rule: line.to_owned(),
        r#type: rule.kind().to_string(),
        payload: rule.payload().to_owned(),
        target: rule.target().to_owned(),
        ..Answer::default()
    };
    for (name, connection) in connections {
        let mut looked = Looked::default();
        let target = loop {
            match rule.apply(connection, looked, sub_rules) {
                Ok(target) => break target,
                Err(Need::Address) => {
                    assert!(!looked.address, "{line} asks for the address again");
                    looked.address = true;
                    answer.resolves.push(name.clone());
                }
                Err(Need::Process) => {
                    assert!(!looked.process, "{line} asks for the process again");
                    looked.process = true;
                    answer.finds_process.push(name.clone());
                }
            }
        };
        if let Some(target) = target {
            answer.matches.insert(name.clone(), target.to_owned());
        }
    }
    answer
}

#[test]
fn rules_answer_as_the_reference_does() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../parity/rules");
    let (mut count, mut wrong, mut different) = (0, Vec::new(), Vec::new());
    for entry in fs::read_dir(root.join("cases")).expect("cases") {
        let name = entry.expect("an entry").file_name();
        let cases: Cases = read(&root.join("cases").join(&name));
        let answers: Answers = read(&root.join("answers").join(&name));
        let connections = cases
            .connections
            .iter()
            .map(|(name, input)| (name.clone(), connection(input)))
            .collect();
        let sub_rules = cases
            .sub_rules
            .iter()
            .map(|(name, lines)| {
                (
                    name.clone(),
                    lines
                        .iter()
                        .map(|line| Rule::parse(line).expect("a sub-rule"))
                        .collect(),
                )
            })
            .collect();
        assert_eq!(cases.rules.len(), answers.rules.len(), "{}", name.display());
        for (line, mut want) in cases.rules.iter().zip(answers.rules) {
            assert_eq!(*line, want.rule);
            count += 1;
            // Only Linux and Android tell the owner of a connection by number, and the answers are Linux's.
            if line.starts_with("UID,") && !cfg!(any(target_os = "linux", target_os = "android")) {
                want = Answer {
                    rule: line.clone(),
                    error: "uid rule not support this platform".to_owned(),
                    ..Answer::default()
                };
            }
            let got = answer(line, &connections, &sub_rules);
            if got == want {
                continue;
            }
            if DIFFERENT.contains(&line.as_str()) {
                different.push(line.clone());
                continue;
            }
            wrong.push(format!("want {want:#?}\ngot {got:#?}"));
        }
    }
    assert!(count > 300, "only {count} rules were compared");
    assert!(
        wrong.is_empty(),
        "{} of {count} rules differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert_eq!(
        different, DIFFERENT,
        "a listed difference is gone; take it off the list"
    );
}

#[test]
fn nesting_has_an_end() {
    let line = format!(
        "{}(NETWORK,TCP){},A",
        "NOT,((".repeat(5_000),
        "))".repeat(5_000)
    );
    let why = Rule::parse(&line).expect_err("too deep").to_string();
    assert_eq!(why, "logic rules are nested too deep");
}
