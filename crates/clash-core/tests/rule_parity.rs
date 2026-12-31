//! Holds the rules to the answers of the reference core in `parity/rules`.

use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use clash_core::geo::{Data, Geo};
use clash_core::rules::{
    Behavior, Connection, Format, Inbound, Lists, Looked, Need, Network, Rule, RuleList, RuleSet,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;

/// Rules this core is known to answer differently, and why that is accepted.
const DIFFERENT: &[&str] = &[
    // The library counts U+017F, the long s, as an `s` when case is ignored. No host or program is named with one.
    "PROCESS-NAME-REGEX,^SAFARI$,A",
];

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Cases {
    connections: BTreeMap<String, Input>,
    #[serde(default)]
    sub_rules: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    rule_sets: BTreeMap<String, RuleSetFile>,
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
struct RuleSetFile {
    behavior: String,
    #[serde(default)]
    format: String,
    #[serde(default)]
    text: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Answers {
    /// The data files, made by the oracle, in base64.
    #[serde(default)]
    files: BTreeMap<String, String>,
    #[serde(default)]
    rule_sets: BTreeMap<String, RuleSetAnswer>,
    rules: Vec<Answer>,
}

#[derive(Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
struct RuleSetAnswer {
    data: String,
    error: String,
    count: i64,
    warnings: Vec<String>,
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

/// What an error says behind the name of this core.
fn said(why: &clash_core::Error) -> String {
    let text = why.to_string();
    text.strip_prefix("Clash Core: ")
        .expect("our name")
        .to_owned()
}

fn bytes(base64: &str) -> Vec<u8> {
    let digits = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (mut bytes, mut value, mut bits) = (Vec::new(), 0_u32, 0);
    for byte in base64.trim_end_matches('=').bytes() {
        let digit = digits.iter().position(|&digit| digit == byte);
        value = value << 6 | u32::try_from(digit.expect("base64")).expect("a digit");
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((value >> bits & 0xff) as u8);
        }
    }
    bytes
}

fn geo(files: &BTreeMap<String, String>) -> Geo {
    let mut geo = Geo::default();
    for (name, base64) in files {
        let file: Data = Arc::new(bytes(base64));
        geo = match name.as_str() {
            "GeoSite.dat" => geo.with_sites(file),
            "GeoIP.dat" => geo.with_address_lists(file),
            "geoip.metadb" => geo.with_countries(file).expect(name),
            "ASN.mmdb" => geo.with_asn(file).expect(name),
            _ => panic!("{name}"),
        };
    }
    geo
}

/// Reads a rule set from its text, or from the bytes the oracle made of it.
fn rule_set(file: &RuleSetFile, data: &str, geo: &Geo) -> (RuleSetAnswer, Option<RuleSet>) {
    let mut warnings = Vec::new();
    let data = if data.is_empty() {
        file.text.clone().into_bytes()
    } else {
        bytes(data)
    };
    let set = Behavior::from_name(&file.behavior).and_then(|behavior| {
        let format = Format::from_name(&file.format)?;
        RuleSet::read(&data, behavior, format, geo, &mut |why| warnings.push(why))
    });
    let mut answer = RuleSetAnswer {
        warnings,
        ..RuleSetAnswer::default()
    };
    match set {
        Ok(set) => {
            answer.count = set.count();
            (answer, Some(set))
        }
        Err(why) => {
            answer.error = said(&why);
            // Without a behavior or a format there is no provider, and the profile is refused.
            let behavior = Behavior::from_name(&file.behavior).ok();
            let set = behavior.filter(|_| Format::from_name(&file.format).is_ok());
            (answer, set.map(RuleSet::empty))
        }
    }
}

/// Searching a list has to give, from every start, what trying its rules in order gives.
fn search(list: &RuleList, connections: &BTreeMap<String, Connection>, lists: &Lists) {
    let all = [(false, false), (true, false), (false, true), (true, true)];
    for (name, connection) in connections {
        for looked in all.map(|(address, process)| Looked { address, process }) {
            for from in 0..=list.rules().len() {
                let mut want = Ok(None);
                for (at, rule) in list.rules().iter().enumerate().skip(from) {
                    match rule.apply(connection, looked, lists) {
                        Ok(None) => {}
                        Ok(Some(target)) => {
                            want = Ok(Some((at, target)));
                            break;
                        }
                        Err(need) => {
                            want = Err(need);
                            break;
                        }
                    }
                }
                let got = list.find(from, connection, looked, lists);
                assert_eq!(got, want, "{name} from {from}, {looked:?}");
            }
        }
    }
}

fn answer(
    line: &str,
    connections: &BTreeMap<String, Connection>,
    lists: &Lists,
    geo: &Geo,
) -> Answer {
    let rule = match Rule::parse(line, geo) {
        Ok(rule) => rule,
        Err(why) => {
            return Answer {
                rule: line.to_owned(),
                error: said(&why),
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
            match rule.apply(connection, looked, lists) {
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
        let geo = geo(&answers.files);
        let mut lists = Lists::default();
        for (name, lines) in &cases.sub_rules {
            let parse = |line: &String| Rule::parse(line, &geo).expect("a sub-rule");
            let rules = lines.iter().map(parse).collect();
            lists.sub_rules.insert(name.clone(), RuleList::new(rules));
        }
        assert!(cases.rule_sets.keys().eq(answers.rule_sets.keys()));
        for ((set, file), mut want) in cases.rule_sets.iter().zip(answers.rule_sets.into_values()) {
            let data = std::mem::take(&mut want.data);
            // This one comes from the lookup of a list and not from the rule set. This core keeps no log yet.
            want.warnings
                .retain(|warning| !warning.starts_with("Load GeoIP rule: "));
            let (got, read) = rule_set(file, &data, &geo);
            if got != want {
                wrong.push(format!(
                    "{} {set}\nwant {want:#?}\ngot {got:#?}",
                    name.display()
                ));
            }
            if let Some(read) = read {
                lists.rule_sets.insert(set.clone(), Arc::new(read));
            }
        }
        let rules = cases
            .rules
            .iter()
            .filter_map(|line| Rule::parse(line, &geo).ok());
        search(&RuleList::new(rules.collect()), &connections, &lists);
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
            let got = answer(line, &connections, &lists, &geo);
            if got == want {
                continue;
            }
            if DIFFERENT.contains(&line.as_str()) {
                different.push(line.clone());
                continue;
            }
            wrong.push(format!("{}\nwant {want:#?}\ngot {got:#?}", name.display()));
        }
    }
    assert!(count > 700, "only {count} rules were compared");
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
    let why = Rule::parse(&line, &Geo::default()).expect_err("too deep");
    let why = said(&why);
    assert_eq!(why, "logic rules are nested too deep");
}
