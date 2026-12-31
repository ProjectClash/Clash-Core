//! Holds what is read from a profile to the answers of the reference in `parity/profiles`.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value as JsonValue;

use super::decode::read_into;
use super::expression::Expression;
use super::fields::{self, Names, Pattern};
use super::listeners::ListenerOptions;
use super::proxy_options::SingMux;
use super::raw::{MaybeAddress, Ordered, Prefix, Profile, Tunnel};
use super::share_links;
use super::{Bytes, IpVersion, Map, ProxyKind, ProxyOptions, Value};
use super::{Outbound, ProxyProvider, Surroundings};
use crate::age::{self, Keys};
use crate::rules::text::{quote, quote_bytes};

/// What an error says behind the name of this core.
fn said(why: &crate::Error) -> String {
    let text = why.to_string();
    text.strip_prefix("Clash Core: ")
        .expect("our name")
        .to_owned()
}

/// How the reference writes a field as JSON.
pub trait Json {
    fn json(&self) -> JsonValue;

    /// The same, but nothing for a value that is zero, as one is that the profile does not name.
    fn shown(&self) -> JsonValue {
        match self.json() {
            JsonValue::Bool(false) => JsonValue::Null,
            JsonValue::String(text) if text.is_empty() => JsonValue::Null,
            JsonValue::Number(number) if number.as_f64() == Some(0.0) => JsonValue::Null,
            json => json,
        }
    }
}

macro_rules! plain {
    ($($type:ty)+) => {$(
        impl Json for $type {
            fn json(&self) -> JsonValue {
                self.clone().into()
            }
        }
    )+};
}

plain!(String bool isize i32 i64 usize u8 u16 u32 u64);

impl Json for f64 {
    fn json(&self) -> JsonValue {
        Value::Float(*self).json()
    }
}

impl<T: Json> Json for Vec<T> {
    fn json(&self) -> JsonValue {
        self.iter().map(Json::json).collect()
    }
}

impl<T: Json> Json for Map<T> {
    fn json(&self) -> JsonValue {
        let fields = self
            .iter()
            .map(|(key, value)| (key.to_owned(), value.json()));
        JsonValue::Object(fields.collect())
    }
}

impl Json for Ordered {
    fn json(&self) -> JsonValue {
        self.0.json()
    }
}

impl<T: Json> Json for Option<T> {
    fn json(&self) -> JsonValue {
        self.as_ref().map_or(JsonValue::Null, Json::json)
    }

    // One that is set is no zero, whatever it is set to.
    fn shown(&self) -> JsonValue {
        self.json()
    }
}

impl<T: Json> Json for Box<T> {
    fn json(&self) -> JsonValue {
        (**self).json()
    }
}

impl Json for Bytes {
    fn json(&self) -> JsonValue {
        self.0.json()
    }
}

impl Json for Expression {
    fn json(&self) -> JsonValue {
        self.source.json()
    }
}

impl Json for Pattern {
    fn json(&self) -> JsonValue {
        self.0.json()
    }
}

impl Json for IpVersion {
    fn json(&self) -> JsonValue {
        match self {
            Self::Dual => "dual",
            Self::V4Only => "ipv4",
            Self::V6Only => "ipv6",
            Self::V4First => "ipv4-prefer",
            Self::V6First => "ipv6-prefer",
        }
        .into()
    }
}

impl Json for MaybeAddress {
    fn json(&self) -> JsonValue {
        let text = self.0.as_ref().map(|address| match &address.zone {
            Some(zone) => format!("{}%{zone}", address.ip),
            None => address.ip.to_string(),
        });
        text.unwrap_or_default().into()
    }
}

impl Json for Prefix {
    fn json(&self) -> JsonValue {
        (self.0.map(|(ip, bits)| format!("{ip}/{bits}")))
            .unwrap_or_default()
            .into()
    }
}

impl Json for Tunnel {
    fn json(&self) -> JsonValue {
        self.0.json()
    }
}

impl Json for Value {
    fn json(&self) -> JsonValue {
        match self {
            Self::Null => JsonValue::Null,
            Self::Bool(value) => (*value).into(),
            Self::Int(value) => (*value).into(),
            Self::Uint(value) => (*value).into(),
            Self::Float(value) if value.fract() == 0.0 && value.abs() < 1e15 => {
                (*value as i64).into()
            }
            Self::Float(value) => (*value).into(),
            Self::Time(text) | Self::Text(text) => (**text).into(),
            Self::List(list) => list.json(),
            Self::Map(map) => map.json(),
            Self::Mixed(pairs) => {
                let text = |key: &Value| match key.json() {
                    JsonValue::String(text) => text,
                    other => other.to_string(),
                };
                let fields = pairs.iter().map(|(key, value)| (text(key), value.json()));
                JsonValue::Object(fields.collect())
            }
        }
    }
}

/// Where the reference names a field in JSON otherwise than in YAML.
fn renamed(mut fields: JsonValue) -> JsonValue {
    if let Some(fields) = fields.as_object_mut()
        && let Some(rules) = fields.remove("rules")
    {
        fields.insert("rule".to_owned(), rules);
    }
    fields
}

/// As in the oracle: leaves out of every map what is nothing or holds nothing.
fn clean(value: JsonValue) -> JsonValue {
    match value {
        JsonValue::Array(items) if items.is_empty() => JsonValue::Null,
        JsonValue::Array(items) => items.into_iter().map(clean).collect(),
        JsonValue::Object(fields) => {
            let fields = fields.into_iter().map(|(key, value)| (key, clean(value)));
            let fields: serde_json::Map<_, _> =
                fields.filter(|(_, value)| !value.is_null()).collect();
            if fields.is_empty() {
                JsonValue::Null
            } else {
                fields.into()
            }
        }
        other => other,
    }
}

/// As in the oracle: nothing and zero are the same.
fn is_empty(value: &JsonValue) -> bool {
    match value {
        JsonValue::Null => true,
        JsonValue::Bool(value) => !value,
        JsonValue::Number(number) => number.as_f64() == Some(0.0),
        JsonValue::String(text) => text.is_empty(),
        JsonValue::Array(items) => items.is_empty(),
        JsonValue::Object(fields) => fields.values().all(is_empty),
    }
}

/// As in the oracle: what of `now` was not there before, and null for what was and is empty now.
fn difference(before: &JsonValue, now: &JsonValue) -> JsonValue {
    if is_empty(before) && is_empty(now) || before == now {
        return JsonValue::Null;
    }
    let (JsonValue::Object(before), JsonValue::Object(fields)) = (before, now) else {
        return if is_empty(now) {
            JsonValue::Null
        } else {
            now.clone()
        };
    };
    let mut result = serde_json::Map::new();
    for (key, value) in fields {
        let old = before.get(key).unwrap_or(&JsonValue::Null);
        if !(is_empty(old) && is_empty(value) || old == value) {
            result.insert(key.clone(), difference(old, value));
        }
    }
    for (key, value) in before {
        if !fields.contains_key(key) && !is_empty(value) {
            result.insert(key.clone(), JsonValue::Null);
        }
    }
    result.into()
}

/// As in the oracle: leaves out every field that is empty.
fn solid(value: JsonValue) -> JsonValue {
    let JsonValue::Object(fields) = value else {
        return value;
    };
    let fields = fields.into_iter().filter(|(_, value)| !is_empty(value));
    JsonValue::Object(fields.map(|(key, value)| (key, solid(value))).collect())
}

#[derive(Deserialize)]
struct Cases {
    profiles: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct Answers {
    profiles: BTreeMap<String, Answer>,
}

#[derive(Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
struct Answer {
    error: String,
    fields: JsonValue,
}

fn read<T: DeserializeOwned>(path: &Path) -> T {
    let text = std::fs::read_to_string(path).expect("a file");
    serde_json::from_str(&text).unwrap_or_else(|why| panic!("{}: {why}", path.display()))
}

#[test]
fn profiles_are_read_as_the_reference_reads_them() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../parity/profiles");
    let empty = clean(renamed(Profile::default().json()));
    let (mut count, mut wrong) = (0, Vec::new());
    for entry in std::fs::read_dir(root.join("cases")).expect("cases") {
        let name = entry.expect("an entry").file_name();
        let cases: Cases = read(&root.join("cases").join(&name));
        let mut answers: Answers = read(&root.join("answers").join(&name));
        assert!(cases.profiles.keys().eq(answers.profiles.keys()));
        for (name, text) in &cases.profiles {
            count += 1;
            let want = answers.profiles.remove(name).expect("an answer");
            let got = match Profile::read(text.as_bytes()) {
                Ok(profile) => {
                    let mut fields = clean(renamed(profile.json()));
                    if text.is_empty() {
                        // The oracle is not a release, which would name its own version here.
                        fields["global-ua"] = "clash.meta/1.10.0".into();
                        fields = solid(fields);
                    } else {
                        fields = difference(&empty, &fields);
                    }
                    let error = String::new();
                    Answer { error, fields }
                }
                Err(why) => Answer {
                    error: said(&why),
                    ..Answer::default()
                },
            };
            if got != want {
                wrong.push(format!("{name}: {text:?}\nwant {want:?}\ngot  {got:?}"));
            }
        }
    }
    assert!(count > 600, "only {count} profiles were compared");
    assert!(
        wrong.is_empty(),
        "{} of {count} profiles differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[derive(Deserialize)]
struct OptionCases {
    options: BTreeMap<String, OptionCase>,
}

#[derive(Deserialize)]
struct OptionCase {
    r#type: String,
    fields: JsonValue,
}

#[derive(Deserialize)]
struct OptionAnswers {
    options: BTreeMap<String, OptionAnswer>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OptionAnswer {
    #[serde(default)]
    error: String,
    #[serde(default)]
    fields: JsonValue,
}

fn options(file: &str, kind: &str, fields: &JsonValue) -> Result<JsonValue, String> {
    // JSON is YAML too, and the fields of a profile are read from that.
    let text = format!("proxies: [{fields}]");
    let profile = Profile::read(text.as_bytes()).map_err(|why| said(&why))?;
    let map = &profile.proxies[0];
    if file.contains("listeners") {
        let options = ListenerOptions::read(kind, map)?.ok_or("no type")?;
        return Ok(options.json());
    }
    if kind == "smux" {
        let mut options = SingMux::default();
        fields::read(map, Names::AnyDash, &mut options)?;
        return Ok(options.json());
    }
    let kind = ProxyKind::from_name(kind).ok_or("no type")?;
    ProxyOptions::read(kind, map).map(|options| options.json())
}

#[test]
fn options_are_read_as_the_reference_does() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../parity/options");
    let (mut count, mut wrong) = (0, Vec::new());
    for entry in std::fs::read_dir(root.join("cases")).expect("cases") {
        let file = entry.expect("an entry").file_name();
        let cases: OptionCases = read(&root.join("cases").join(&file));
        let answers: OptionAnswers = read(&root.join("answers").join(&file));
        assert!(cases.options.keys().eq(answers.options.keys()));
        for ((name, case), want) in cases.options.iter().zip(answers.options.into_values()) {
            count += 1;
            let got = options(&file.to_string_lossy(), &case.r#type, &case.fields);
            let want = match want.error.as_str() {
                "" => Ok(clean(want.fields)),
                _ => Err(want.error),
            };
            let got = got.map(clean);
            if got != want {
                wrong.push(format!("{name}\n  got  {got:?}\n  want {want:?}"));
            }
        }
    }
    assert!(count > 400, "only {count}");
    let shown = wrong.iter().take(20).cloned().collect::<Vec<_>>();
    assert!(
        wrong.is_empty(),
        "{} of {count}:\n{}",
        wrong.len(),
        shown.join("\n")
    );
}

#[derive(Deserialize)]
struct LinkCases {
    #[serde(default)]
    links: BTreeMap<String, Subscription>,
    #[serde(default)]
    files: BTreeMap<String, ProviderFile>,
}

#[derive(Deserialize)]
struct ProviderFile {
    provider: String,
    #[serde(default)]
    text: String,
    links: Option<Subscription>,
}

/// Links, one a line, each parted at `://`.
#[derive(Deserialize)]
struct Subscription {
    lines: Vec<Vec<String>>,
    #[serde(default)]
    base64: String,
}

impl Subscription {
    fn text(&self) -> String {
        let lines: Vec<_> = self.lines.iter().map(|parts| parts.join("://")).collect();
        let text = lines.join("\n");
        if self.base64.is_empty() {
            return text;
        }
        let digits = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for group in text.as_bytes().chunks(3) {
            let held = group
                .iter()
                .fold(0_usize, |held, byte| held << 8 | usize::from(*byte));
            let held = held << (8 * (3 - group.len()));
            for place in 0..=group.len() {
                out.push(char::from(digits[held >> (18 - 6 * place) & 63]));
            }
            if self.base64 == "padded" {
                out.push_str(&"=".repeat(3 - group.len()));
            }
        }
        out
    }
}

#[derive(Deserialize)]
struct LinkAnswers {
    #[serde(default)]
    links: BTreeMap<String, LinkAnswer>,
    #[serde(default)]
    files: BTreeMap<String, LinkAnswer>,
}

#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct LinkAnswer {
    #[serde(default)]
    error: String,
    #[serde(default)]
    proxies: Vec<JsonValue>,
}

impl LinkAnswer {
    fn of(read: Result<Vec<JsonValue>, String>) -> Self {
        let (error, proxies) = match read {
            Ok(proxies) => (String::new(), proxies),
            Err(why) => (why, Vec::new()),
        };
        Self { error, proxies }
    }
}

/// Puts one word in the place of a browser, as the oracle does, and writes all numbers alike.
fn hide_browser(value: &mut JsonValue) {
    match value {
        JsonValue::Number(number) => *value = number.as_f64().into(),
        JsonValue::Array(items) => items.iter_mut().for_each(hide_browser),
        JsonValue::Object(fields) => {
            for (name, value) in fields {
                match value {
                    JsonValue::String(text)
                        if name == "User-Agent" && text.starts_with("Mozilla/") =>
                    {
                        "a browser".clone_into(text);
                    }
                    value => hide_browser(value),
                }
            }
        }
        _ => {}
    }
}

fn read_provider(provider: &str, text: &str) -> Result<Vec<JsonValue>, String> {
    let line = |outbound: &Outbound| {
        let Outbound::Proxy(proxy) = outbound else {
            panic!("a provider has proxies alone");
        };
        let common = proxy.options.common().map(|(_, common)| common.clone());
        let common = common.unwrap_or_default();
        format!(
            "{}: {} tfo {} mptcp {} mark {} interface {} dialer {}",
            proxy.name,
            proxy.kind.name(),
            common.tfo,
            common.mptcp,
            common.routing_mark,
            quote(&common.interface_name),
            quote(proxy.dialer().unwrap_or_default()),
        )
    };
    let mut fields = Map::<Value>::default();
    read_into(provider.as_bytes(), &mut fields).map_err(|why| why.0)?;
    fields.set("type", "file");
    fields.set("path", "a.txt");
    let proxies = ProxyProvider::read("test", &fields, &Surroundings::default())
        .and_then(|provider| provider.read_file(text.as_bytes()))
        .map_err(|why| why.0)?;
    Ok(proxies.iter().map(|one| line(one).into()).collect())
}

/// Links with a cipher that mihomo does not know, or a key that does not fit it. It decodes them once more in another way,
/// and what comes out cannot work either.
const LINKS_READ_DIFFERENTLY: &[&str] = &["ss/29", "ss/32", "ss/35"];

#[test]
fn provider_files_are_read_as_the_reference_does() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../parity/links");
    let (mut count, mut wrong) = (0, Vec::new());
    for entry in std::fs::read_dir(root.join("cases")).expect("cases") {
        let file = entry.expect("an entry").file_name();
        let cases: LinkCases = read(&root.join("cases").join(&file));
        let mut answers: LinkAnswers = read(&root.join("answers").join(&file));
        let known = answers
            .links
            .values_mut()
            .flat_map(|answer| &mut answer.proxies);
        known.for_each(hide_browser);
        assert!(cases.links.keys().eq(answers.links.keys()));
        assert!(cases.files.keys().eq(answers.files.keys()));
        let links = cases.links.iter().map(|(name, links)| {
            let read = share_links::read(links.text().as_bytes());
            let json = |fields: Map<Value>| {
                let mut json = fields.json();
                hide_browser(&mut json);
                json
            };
            let read = read.map(|all| all.into_iter().map(json).collect());
            (name, read, &answers.links[name])
        });
        let files = cases.files.iter().map(|(name, file)| {
            let links = file.links.as_ref().map(Subscription::text);
            let text = links.unwrap_or_else(|| file.text.clone());
            let read = read_provider(&file.provider, &text);
            (name, read, &answers.files[name])
        });
        for (name, read, want) in links.chain(files) {
            count += 1;
            let got = LinkAnswer::of(read);
            // Where the reference crashes, this core has to refuse the file, in words of its own.
            let crashed =
                want.error.starts_with("the reference crashes: ") && !got.error.is_empty();
            if LINKS_READ_DIFFERENTLY.contains(&name.as_str()) {
                assert_ne!(got, *want, "{name} does not differ any more");
            } else if got != *want && !crashed {
                wrong.push(format!("{name}\n  got  {got:?}\n  want {want:?}"));
            }
        }
    }
    assert!(count > 300, "only {count}");
    let shown = wrong.iter().take(20).cloned().collect::<Vec<_>>();
    assert!(
        wrong.is_empty(),
        "{} of {count}:\n{}",
        wrong.len(),
        shown.join("\n")
    );
}

#[derive(Deserialize)]
struct ExpressionCases {
    proxy: String,
    expressions: Vec<String>,
}

#[derive(Deserialize)]
struct ExpressionAnswers {
    expressions: Vec<ExpressionAnswer>,
}

#[derive(Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
struct ExpressionAnswer {
    error: String,
    /// Those of which chance picks one.
    errors: Vec<String>,
    set: BTreeMap<String, JsonValue>,
    gone: Vec<String>,
}

/// Writes a value so that JSON keeps its type.
fn typed(value: &Value) -> JsonValue {
    let one = |name: &str| JsonValue::from_iter([(name, value.show('v'))]);
    match value {
        Value::Map(map) => map
            .iter()
            .map(|(name, value)| (name, typed(value)))
            .collect(),
        Value::List(items) => items.iter().map(typed).collect(),
        Value::Float(_) => one("float"),
        Value::Time(_) | Value::Mixed(_) => one("other"),
        Value::Null => JsonValue::Null,
        Value::Bool(value) => (*value).into(),
        Value::Int(number) => (*number).into(),
        Value::Uint(number) => (*number).into(),
        Value::Text(text) => text.to_string().into(),
    }
}

/// What a profile says before the reason that an expression cannot be read.
const EXPRESSION_ERROR: &str = "cannot parse 'x' as provider.OverrideExpr: ";

fn apply_expression(before: &Map<Value>, source: &str) -> Result<ExpressionAnswer, String> {
    let mut expression = Expression::default();
    let source: Value = source.into();
    super::fields::Field::fill(&mut expression, "x", &source, Names::AnyCase)?;
    let mut after = before.clone();
    expression.apply(&mut after)?;
    let is_new =
        |(name, value): &(&str, JsonValue)| before.get(name).map(typed).as_ref() != Some(value);
    let names = before.iter().map(|(name, _)| name);
    let mut gone: Vec<_> = names
        .filter(|name| after.get(name).is_none())
        .map(str::to_owned)
        .collect();
    gone.sort_unstable();
    Ok(ExpressionAnswer {
        set: (after.iter())
            .map(|(name, value)| (name, typed(value)))
            .filter(is_new)
            .map(|(name, value)| (name.to_owned(), value))
            .collect(),
        gone,
        ..ExpressionAnswer::default()
    })
}

#[test]
fn expressions_do_what_they_do_in_the_reference() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../parity/expressions");
    let (mut count, mut wrong) = (0, Vec::new());
    for entry in std::fs::read_dir(root.join("cases")).expect("cases") {
        let file = entry.expect("an entry").file_name();
        let cases: ExpressionCases = read(&root.join("cases").join(&file));
        let answers: ExpressionAnswers = read(&root.join("answers").join(&file));
        assert_eq!(cases.expressions.len(), answers.expressions.len());
        let mut proxy = Map::<Value>::default();
        read_into(cases.proxy.as_bytes(), &mut proxy).expect("a proxy");
        for (source, want) in cases.expressions.iter().zip(&answers.expressions) {
            count += 1;
            let got = apply_expression(&proxy, source).unwrap_or_else(|error| ExpressionAnswer {
                error: error
                    .strip_prefix(EXPRESSION_ERROR)
                    .unwrap_or(&error)
                    .to_owned(),
                ..ExpressionAnswer::default()
            });
            // Where the reference crashes, or works on with a value that is none, this core has to refuse.
            let is_odd = want.error.starts_with("the reference crashes: ")
                || want.error.contains("provider.overrideNoMatch")
                || want
                    .set
                    .values()
                    .any(|value| value.to_string().contains("\"other\""));
            let is_odd = is_odd && !got.error.is_empty();
            if got != *want && !is_odd && !want.errors.contains(&got.error) {
                wrong.push(format!("{source}\n  got  {got:?}\n  want {want:?}"));
            }
        }
    }
    assert!(count > 500, "only {count}");
    let shown = wrong.iter().take(20).cloned().collect::<Vec<_>>();
    assert!(
        wrong.is_empty(),
        "{} of {count}:\n{}",
        wrong.len(),
        shown.join("\n")
    );
}

#[derive(Deserialize)]
struct AgeCases {
    files: BTreeMap<String, AgeFile>,
}

#[derive(Deserialize)]
struct AgeFile {
    keys: Vec<Vec<String>>,
    text: Vec<String>,
}

#[derive(Deserialize)]
struct AgeAnswers {
    files: BTreeMap<String, AgeAnswer>,
}

#[derive(Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
struct AgeAnswer {
    key: String,
    error: String,
    text: String,
}

fn open_file(file: &AgeFile) -> AgeAnswer {
    let mut keys = Keys::default();
    for parts in &file.keys {
        match Keys::read(&parts.concat()) {
            Ok(more) => keys = keys.and(&more),
            Err(why) => {
                return AgeAnswer {
                    key: why.0,
                    ..AgeAnswer::default()
                };
            }
        }
    }
    match age::decrypt(file.text.join("\n").as_bytes(), &keys) {
        Err(why) => AgeAnswer {
            error: why.0.replacen("decrypt config error: ", "", 1),
            ..AgeAnswer::default()
        },
        Ok(text) => {
            let end = text.len().saturating_sub(5);
            let text = match text.len() {
                0..=100 => String::from_utf8_lossy(&text).into_owned(),
                length => {
                    let (from, to) = (quote_bytes(&text[..5]), quote_bytes(&text[end..]));
                    format!("{length} bytes from {from} to {to}")
                }
            };
            AgeAnswer {
                text,
                ..AgeAnswer::default()
            }
        }
    }
}

#[test]
fn encrypted_files_open_as_in_the_reference() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../parity/age");
    let (mut count, mut wrong) = (0, Vec::new());
    for entry in std::fs::read_dir(root.join("cases")).expect("cases") {
        let file = entry.expect("an entry").file_name();
        let cases: AgeCases = read(&root.join("cases").join(&file));
        let answers: AgeAnswers = read(&root.join("answers").join(&file));
        assert!(cases.files.keys().eq(answers.files.keys()));
        for (name, file) in &cases.files {
            count += 1;
            let (got, want) = (open_file(file), &answers.files[name]);
            if got != *want {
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

/// Opens with the key that the profile names, or with one of the core's own.
#[test]
fn profiles_and_providers_may_be_encrypted() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../parity/age/cases/files.json");
    let cases: AgeCases = read(&root);
    let file = &cases.files["opens/0-0"];
    let (text, key) = (file.text.join("\n"), file.keys[0].concat());
    let keys = Keys::read(&key).expect("a key");
    let profile = Profile::read_encrypted(text.as_bytes(), &keys).expect("a profile");
    assert_eq!(profile.mode.name(), "direct");
    let refused = Profile::read(text.as_bytes()).expect_err("no key");
    assert_eq!(
        said(&refused),
        "decrypt config error: no identities specified"
    );

    let read = |own: &str, keys: &Keys| {
        let mut fields = Map::<Value>::default();
        for (name, value) in [("type", "file"), ("path", "a.txt"), ("age-secret-key", own)] {
            fields.set(name, value);
        }
        let surroundings = Surroundings {
            keys: keys.clone(),
            ..Surroundings::default()
        };
        let provider = ProxyProvider::read("test", &fields, &surroundings).expect("a provider");
        said(
            &provider
                .read_file(text.as_bytes())
                .expect_err("it holds no proxies"),
        )
    };
    let opened = "file must have a `proxies` field";
    assert_eq!(read(&key, &Keys::default()), opened);
    assert_eq!(read("", &keys), opened);
    assert_eq!(
        read("", &Keys::default()),
        "decrypt config error: no identities specified"
    );
}
