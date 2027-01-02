//! How data files are found, fetched, replaced and put in use.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, SystemTime};

use clash_core::DirectWeb;
use clash_core::config::raw::Profile;
use clash_core::config::{Config, Surroundings};
use clash_core::geo::{Data, FetchError, Geo, Host, Missing, Needed, Request};
use clash_core::rules::{Connection, Looked};
use serde::Deserialize;

mod common;

/// A folder of a test, which goes with it.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let (process, count) = (std::process::id(), COUNT.fetch_add(1, Relaxed));
        let path = std::env::temp_dir().join(format!("clash-core-geo-files-{process}-{count}"));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn config(profile: &str, geo: &Geo) -> Result<Config, String> {
    let surroundings = Surroundings {
        geo: geo.clone(),
        ..Surroundings::default()
    };
    Profile::read(profile.as_bytes())
        .and_then(|profile| Config::new(profile, &surroundings))
        .map_err(|why| why.to_string())
}

/// A server that gives these answers, one to each connection, and then goes.
fn server(answers: Vec<String>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    thread::spawn(move || {
        for answer in answers {
            let mut stream = BufReader::new(listener.accept().unwrap().0);
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") && stream.read_line(&mut head).unwrap() > 0 {}
            stream.get_mut().write_all(answer.as_bytes()).unwrap();
        }
    });
    address
}

/// Neither where a file is nor where a server points to gets into an error, whatever goes wrong on the way.
#[test]
fn no_error_shows_more_than_scheme_and_host() {
    let moved =
        |to: &str| format!("HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n");
    let gone = server(Vec::new());
    for answers in [
        vec![],
        vec!["HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort".to_owned()],
        vec!["no answer at all\r\n\r\n".to_owned()],
        vec!["HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\nno".to_owned(); 2],
        vec![moved("https://127.0.0.1:0/hopkey?sign=hopkey")],
        vec![moved("http://127.0.0.1:x/hopkey?sign=hopkey")],
        vec![moved("http://127.0.0.1/%zz/hopkey?sign=hopkey")],
        vec![moved("http://127.0.0.1/a hopkey#%zz")],
        vec![moved("/hopkey/%zz")],
        vec![moved("gopher:hopkey#%zz hopkey")],
        vec![moved(&format!("http://{gone}/hopkey"))],
        vec![moved(
            &["http://hopkey", ":hopkey", "@127.0.0.1:x/"].concat(),
        )],
        vec![moved("/again/hopkey"); 11],
    ] {
        for (rule, which) in [
            ("GEOSITE,cn", "geosite"),
            ("GEOIP,cn", "mmdb"),
            ("IP-ASN,1", "asn"),
        ] {
            let told = |rest: &str| {
                let address = server(answers.clone());
                let login = ["http://loginkey", ":wordkey", "@", &address].concat();
                let folder = Folder::new();
                let geo = Geo::in_folder(&folder.0, Arc::new(DirectWeb));
                let url = format!("{login}/pathkey/a?sign=querykey");
                config(&format!("geox-url: {{{which}: '{url}'}}\n{rest}"), &geo)
            };
            let refused = told(&format!("rules: ['{rule},DIRECT']")).unwrap_err();
            let set = format!("{{type: inline, behavior: classical, payload: ['{rule}']}}");
            let warned = told(&format!("rule-providers: {{a: {set}}}")).unwrap();
            let [warned] = &warned.warnings[..] else {
                panic!("{:?}", warned.warnings);
            };
            println!("{refused}");
            for why in [&refused, warned] {
                for key in [
                    "loginkey", "wordkey", "pathkey", "querykey", "sign", "hopkey", "again",
                ] {
                    assert!(!why.contains(key), "{why} for {answers:?}");
                }
                let is_broken = format!("{answers:?}").contains("404");
                assert!(
                    why.contains("can't download") || is_broken,
                    "{why} for {answers:?}"
                );
            }
        }
    }
}

/// Made-up files of `parity/`. `GeoSite.dat` has the lists `cn`, with `cn.example` and all below it, and `ads`, with
/// `ads.example` alone. In the others `192.0.2.0/24` belongs to `cn` and to AS64496.
fn made_up() -> BTreeMap<String, Vec<u8>> {
    let mut files = files_of(&parity("downloads/answers/geodata.json"));
    files.extend(files_of(&parity("rules/answers/asn-geolite.json")));
    files
}

fn parity(path: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../parity");
    root.join(path)
}

/// The data files that the reference was asked with.
fn files_of(answers: &Path) -> BTreeMap<String, Vec<u8>> {
    #[derive(Deserialize)]
    struct Answers {
        #[serde(default)]
        files: BTreeMap<String, String>,
    }
    let files = common::read::<Answers>(answers).files.into_iter();
    files
        .map(|(name, text)| (name, common::bytes(&text)))
        .collect()
}

/// A web with a page for each file, or none.
#[derive(Default)]
struct Web {
    pages: BTreeMap<String, Vec<u8>>,
    asked: Mutex<Vec<String>>,
}

impl Web {
    fn of(pages: BTreeMap<String, Vec<u8>>) -> Self {
        Self {
            pages,
            ..Self::default()
        }
    }

    fn asked(&self) -> Vec<String> {
        std::mem::take(&mut self.asked.lock().unwrap())
    }
}

impl Host for Web {
    fn fetch(&self, request: &Request, out: &mut dyn Write) -> Result<(), FetchError> {
        let name = request.url.strip_prefix("https://files.example/").unwrap();
        assert_eq!(request.user_agent, "made-up agent");
        self.asked.lock().unwrap().push(name.to_owned());
        let Some(page) = self.pages.get(name) else {
            return Err(FetchError::NoAnswer("no route".to_owned()));
        };
        out.write_all(page).unwrap();
        Ok(())
    }
}

/// Reading a profile for an extension may not come here.
struct NoWeb;

impl Host for NoWeb {
    fn fetch(&self, request: &Request, _: &mut dyn Write) -> Result<(), FetchError> {
        panic!("{request:?} was asked for");
    }
}

const URLS: &str = "global-ua: made-up agent
geox-url:
  geosite: https://files.example/GeoSite.dat
  geoip: https://files.example/GeoIP.dat
  mmdb: https://files.example/geoip.metadb
  asn: https://files.example/ASN.mmdb
";

fn in_extension(folder: &Folder) -> Geo {
    Geo::in_folder(&folder.0, Arc::new(NoWeb)).when_missing(Missing::Later)
}

/// Which rules fit a connection to a name, and then one to an address.
fn fitting(config: &Config, name: &str, ip: &str) -> Vec<usize> {
    let looked = Looked {
        address: true,
        process: true,
    };
    let address: IpAddr = ip.parse().unwrap();
    let named = Connection {
        host: name.to_owned(),
        ..Connection::default()
    };
    let numbered = Connection {
        dst_ip: Some(address),
        src_ip: Some(address),
        ..Connection::default()
    };
    let rules = config.rules.rules().iter().enumerate();
    let fit = rules.filter(|(_, rule)| {
        [&named, &numbered].into_iter().any(|connection| {
            let fits = rule.apply(connection, looked, &config.lists);
            fits.unwrap().is_some()
        })
    });
    fit.map(|(at, _)| at).collect()
}

const RULES: [&str; 8] = [
    "GEOSITE,cn",
    "GEOSITE,!cn",
    "GEOSITE,ads@x",
    "GEOIP,cn",
    "GEOIP,!cn",
    "SRC-GEOIP,cn",
    "IP-ASN,64496",
    "IP-ASN,0",
];

fn profile(rules: &[&str], more: &str) -> String {
    let rules = rules.iter().map(|rule| format!("'{rule},DIRECT'"));
    let rules = rules.collect::<Vec<_>>().join(", ");
    format!("{URLS}{more}rules: [{rules}]\n")
}

fn needed(geo: &Geo) -> Vec<(&'static str, bool)> {
    let pair = |Needed { name, is_there }| (name, is_there);
    geo.needed().into_iter().map(pair).collect()
}

fn names(folder: &Folder) -> Vec<String> {
    let files = fs::read_dir(&folder.0).unwrap();
    let mut names: Vec<_> = files
        .map(|file| file.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// No rule whose file is missing fits, turned round or not. Once the files were fetched the same rules do, and the profile is
/// not read again.
#[test]
fn an_extension_starts_without_a_network() {
    let more = "dns: {enable: true, enhanced-mode: fake-ip, nameserver: [192.0.2.1], \
                fake-ip-filter: ['geosite:cn']}\n\
                rule-providers: {set: {type: inline, behavior: classical, payload: ['GEOSITE,cn']}}\n";
    let rules = [&RULES[..], &["RULE-SET,set"]].concat();
    for (mode, countries, fit, fit_others) in [
        // Of a database `!cn` is a country that is none.
        (false, "geoip.metadb", vec![0, 3, 5, 6, 8], vec![1, 7]),
        (true, "GeoIP.dat", vec![0, 3, 5, 6, 8], vec![1, 4, 7]),
    ] {
        let folder = Folder::new();
        let geo = in_extension(&folder);
        let more = format!("geodata-mode: {mode}\n{more}");
        let config = config(&profile(&rules, &more), &geo).unwrap();
        for (name, ip) in [("a.cn.example", "192.0.2.1"), ("b.example", "203.0.113.1")] {
            assert_eq!(fitting(&config, name, ip), [0; 0]);
            assert!(!config.dns.real_ip.has(name, &config.lists));
        }
        let all = ["GeoSite.dat", countries, "ASN.mmdb"];
        assert_eq!(needed(&config.geo), all.map(|name| (name, false)));
        assert_eq!(config.warnings, [""; 0]);
        assert_eq!(names(&folder), [""; 0]);

        // Nothing changes as long as there is no network.
        let gone = Web::default();
        let wrong = config.geo.fetch_missing(&gone);
        let wrong: Vec<_> = wrong.iter().map(ToString::to_string).collect();
        assert_eq!(wrong.len(), 3);
        let why =
            r#"Clash Core: can't download GeoSite.dat: Get "https://files.example": no route"#;
        assert_eq!(wrong[0], why);
        assert_eq!(gone.asked(), all);
        assert_eq!(fitting(&config, "b.example", "203.0.113.1"), [0; 0]);
        assert_eq!(names(&folder), [""; 0]);

        let web = Web::of(made_up());
        assert_eq!(config.geo.fetch_missing(&web), []);
        assert_eq!(web.asked(), all);
        assert_eq!(fitting(&config, "a.cn.example", "192.0.2.1"), fit);
        assert_eq!(fitting(&config, "b.example", "203.0.113.1"), fit_others);
        assert!(config.dns.real_ip.has("a.cn.example", &config.lists));
        assert_eq!(needed(&config.geo), all.map(|name| (name, true)));

        assert_eq!(config.geo.fetch_missing(&web), []);
        assert_eq!(web.asked(), [""; 0]);
    }
}

/// Each kind of file with a rule on it, the name that fits and the address.
const KINDS: [(&str, &str, bool); 4] = [
    ("GeoSite.dat", "GEOSITE,cn", false),
    ("GeoIP.dat", "GEOIP,cn", true),
    ("geoip.metadb", "GEOIP,cn", false),
    ("ASN.mmdb", "IP-ASN,64496", false),
];

fn kind_profile(rule: &str, mode: bool) -> String {
    profile(&[rule], &format!("geodata-mode: {mode}\n"))
}

/// Whether the only rule of a profile fits what it is about.
fn works(config: &Config) -> bool {
    !fitting(config, "a.cn.example", "192.0.2.1").is_empty()
}

/// A file that is cut, empty or something else does not hold up an extension, is no reason to refuse the profile, and stays
/// until a good one is there. Nothing bad ever takes the place of anything.
#[test]
fn only_a_good_file_takes_the_place_of_another() {
    let files = made_up();
    for (name, rule, mode) in KINDS {
        let good = &files[name];
        let mut bad: Vec<Vec<u8>> = vec![
            vec![],
            b"<html>404</html>".to_vec(),
            b"broken".to_vec(),
            [&good[..], b"x"].concat(),
            vec![0; good.len()],
        ];
        // At the end of a list nobody can see that a file is cut.
        let ends_a_list = [22, 16].map(|end| good.get(..end).map(<[u8]>::to_vec));
        bad.extend((1..good.len()).map(|end| good[..end].to_vec()));
        bad.extend(
            files
                .iter()
                .filter(|(other, _)| *other != name)
                .map(|(_, file)| file.clone()),
        );
        if name.ends_with(".dat") {
            bad.retain(|bad| !ends_a_list.contains(&Some(bad.clone())));
        }
        let text = kind_profile(rule, mode);
        for bad in bad {
            let shown = format!("{name} with {} bytes", bad.len());
            let folder = Folder::new();
            let path = folder.0.join(name);
            fs::write(&path, &bad).unwrap();
            let config = config(&text, &in_extension(&folder)).expect(&shown);
            assert!(!works(&config), "{shown}");
            assert_eq!(needed(&config.geo), [(name, false)], "{shown}");

            let again = Web::of([(name.to_owned(), bad.clone())].into());
            for web in [Web::default(), again] {
                assert_eq!(config.geo.fetch_missing(&web).len(), 1, "{shown}");
                assert_eq!(web.asked(), [name]);
                assert!(!works(&config), "{shown}");
                assert_eq!(fs::read(&path).unwrap(), bad);
                assert_eq!(names(&folder), [name]);
            }
            assert_eq!(config.geo.fetch_missing(&Web::of(files.clone())), []);
            assert!(works(&config), "{shown}");
            assert_eq!(fs::read(&path).unwrap(), *good);
            assert_eq!(names(&folder), [name]);
        }
    }
}

/// A file of lists, each with one domain.
fn lists(lists: &[(&str, u8, &str)]) -> Vec<u8> {
    let field = |key: u8, content: &[u8]| {
        let length = u8::try_from(content.len()).unwrap();
        [&[key << 3 | 2, length][..], content].concat()
    };
    let list = |&(name, kind, value): &(&str, u8, &str)| {
        let domain = [&[8, kind][..], &field(2, value.as_bytes())].concat();
        let list = [field(1, name.as_bytes()), field(2, &domain)].concat();
        field(1, &list)
    };
    lists.iter().flat_map(list).collect()
}

/// A file may be whole and still be one that the core cannot use, as its list `cn` is missing or cannot be read. It is no
/// reason to refuse a profile, and takes the place of none.
#[test]
fn a_file_without_a_good_list_is_not_good() {
    for bad in [
        lists(&[("ADS", 3, "ads.example")]),
        lists(&[("CN", 1, "("), ("ADS", 3, "ads.example")]),
        lists(&[("CN", 3, "a..b")]),
    ] {
        let folder = Folder::new();
        let path = folder.0.join("GeoSite.dat");
        fs::write(&path, &bad).unwrap();
        let text = profile(&["GEOSITE,cn"], "");
        let config = config(&text, &in_extension(&folder)).unwrap();
        assert_eq!(config.geo.fetch_missing(&Web::of(made_up())), []);
        assert!(works(&config));

        let web = Web::of([("GeoSite.dat".to_owned(), bad)].into());
        fs::write(&path, "broken").unwrap();
        let config = self::config(&text, &in_extension(&folder)).unwrap();
        assert_eq!(config.geo.fetch_missing(&web).len(), 1);
        assert_eq!(fs::read(&path).unwrap(), b"broken");
        let host: Arc<dyn Host> = Arc::new(web);
        let _ = self::config(&text, &Geo::in_folder(&folder.0, host));
        assert_eq!(fs::read(&path).unwrap(), b"broken");
    }
}

/// Any other list that is missing or cannot be read costs its own rules, and holds up no extension either. As a program the
/// core refuses the profile, as the reference does.
#[test]
fn a_bad_list_holds_up_no_extension() {
    let folder = Folder::new();
    let file = lists(&[("CN", 3, "a.cn.example"), ("ADS", 1, "(")]);
    fs::write(folder.0.join("GeoSite.dat"), file).unwrap();
    fs::write(folder.0.join("GeoIP.dat"), &made_up()["GeoIP.dat"]).unwrap();
    for rule in ["GEOSITE,ads", "GEOSITE,!nope", "GEOIP,zz", "GEOIP,!zz"] {
        let text = profile(&[rule, "GEOSITE,cn"], "geodata-mode: true\n");
        let as_program = Geo::in_folder(&folder.0, Arc::new(NoWeb));
        assert!(config(&text, &as_program).is_err(), "{rule}");
        let config = config(&text, &in_extension(&folder)).expect(rule);
        assert_eq!(fitting(&config, "a.cn.example", "192.0.2.1"), [1], "{rule}");
        assert_eq!(config.geo.fetch_missing(&NoWeb).len(), 1, "{rule}");
        assert_eq!(config.geo.fetch_missing(&NoWeb), []);
        assert_eq!(fitting(&config, "a.cn.example", "192.0.2.1"), [1], "{rule}");
    }
}

/// A file that is there is used at once, and the web is not asked, by whatever name it is there.
#[test]
fn a_file_that_is_there_is_not_fetched() {
    let files = made_up();
    for (name, rule, mode) in KINDS {
        for called in [name.to_owned(), name.to_uppercase()] {
            let text = kind_profile(rule, mode);
            let folder = Folder::new();
            let before = config(&text, &in_extension(&folder)).unwrap();
            fs::write(folder.0.join(&called), &files[name]).unwrap();
            for missing in [Missing::Later, Missing::Fetched] {
                let geo = Geo::in_folder(&folder.0, Arc::new(NoWeb)).when_missing(missing);
                let config = config(&text, &geo).unwrap();
                assert!(works(&config), "{called}");
                assert_eq!(needed(&config.geo), [(name, true)]);
                assert_eq!(config.geo.fetch_missing(&NoWeb), []);
            }
            // It came while the core was at work.
            assert!(!works(&before));
            assert_eq!(before.geo.fetch_missing(&NoWeb), []);
            assert!(works(&before), "{called}");
            assert_eq!(names(&folder), [called]);
        }
    }
}

/// Of each format there is a file, and none is taken for a broken one.
#[test]
fn every_format_is_known_to_be_whole() {
    let mut count = 0;
    for entry in fs::read_dir(parity("rules/answers")).unwrap() {
        let answers = entry.unwrap().path();
        for (name, file) in files_of(&answers) {
            let Some((_, rule, mode)) = KINDS.into_iter().find(|(known, ..)| *known == name) else {
                continue;
            };
            let folder = Folder::new();
            fs::write(folder.0.join(&name), file).unwrap();
            let config = config(&kind_profile(rule, mode), &in_extension(&folder)).unwrap();
            let shown = answers.display();
            assert_eq!(needed(&config.geo), [(&*name, true)], "{shown}");
            count += 1;
        }
    }
    assert!(count > 10, "only {count}");
}

/// What a file does not have is said, and costs only the rules that ask for it.
#[test]
fn a_list_that_is_in_no_file_is_told_once() {
    let folder = Folder::new();
    let text = profile(
        &["GEOSITE,nope", "GEOSITE,!nope", "GEOSITE,cn", "GEOIP,zz"],
        "geodata-mode: true\n",
    );
    let config = config(&text, &in_extension(&folder)).unwrap();
    let web = Web::of(made_up());
    let wrong = config.geo.fetch_missing(&web);
    let wrong: Vec<_> = wrong.iter().map(ToString::to_string).collect();
    assert_eq!(
        wrong,
        [
            "Clash Core: load GeoSite data error, failed to decode geodata file: GeoSite.dat, base error: \
             list nope not found in GeoSite.dat",
            "Clash Core: [GeoIP] failed to decode geodata file: GeoIP.dat, base error: \
             country code zz not found in GeoIP.dat",
        ]
    );
    assert_eq!(fitting(&config, "a.cn.example", "192.0.2.1"), [2]);
    assert_eq!(config.geo.fetch_missing(&web), []);
}

/// What can be seen without the file is refused as ever.
#[test]
fn a_wrong_rule_is_refused_without_its_file() {
    let folder = Folder::new();
    for (rule, mode, why) in [
        (
            "GEOSITE,!",
            false,
            "load GeoSite data error, country code could not be empty",
        ),
        (
            "GEOSITE,@x",
            false,
            "load GeoSite data error, empty listname in rule: @x",
        ),
        ("GEOIP,", true, "missing subsequent parameters: GEOIP"),
    ] {
        let text = kind_profile(rule, mode);
        let error = config(&text, &in_extension(&folder))
            .map(|_| ())
            .unwrap_err();
        assert!(error.ends_with(why), "{error}");
    }
}

/// An app can ask which files a profile needs. Nothing is opened for that, and nobody is asked.
#[test]
fn the_files_that_a_profile_needs_are_known() {
    for (text, names) in [
        ("rules: ['DOMAIN,a.example,DIRECT']", &[][..]),
        ("rules: ['GEOIP,lan,DIRECT']", &[]),
        ("rules: ['GEOIP,cn,DIRECT']", &["geoip.metadb"]),
        (
            "{geodata-mode: true, rules: ['GEOIP,cn,DIRECT']}",
            &["GeoIP.dat"],
        ),
        ("sub-rules: {a: ['NOT,((IP-ASN,1)),DIRECT']}", &["ASN.mmdb"]),
        (
            "{dns: {enable: true, nameserver-policy: {'geosite:cn': 192.0.2.1}, nameserver: [192.0.2.1]}}",
            &["GeoSite.dat"],
        ),
        (
            "{rules: ['SRC-IP-ASN,1,DIRECT', 'GEOSITE,nope,DIRECT', 'SRC-GEOIP,!cn,DIRECT']}",
            &["GeoSite.dat", "geoip.metadb", "ASN.mmdb"],
        ),
    ] {
        let geo = Geo::unopened();
        let config = config(text, &geo).expect(text);
        let names: Vec<_> = names.iter().map(|&name| (name, false)).collect();
        assert_eq!(needed(&geo), names, "{text}");
        assert!(!works(&config));
        assert_eq!(geo.fetch_missing(&NoWeb), []);
    }
}

/// A web that answers once it is told to.
struct SlowWeb {
    web: Web,
    begun: mpsc::Sender<()>,
    goes: Mutex<mpsc::Receiver<()>>,
}

impl Host for SlowWeb {
    fn fetch(&self, request: &Request, out: &mut dyn Write) -> Result<(), FetchError> {
        self.begun.send(()).unwrap();
        self.goes.lock().unwrap().recv().unwrap();
        self.web.fetch(request, out)
    }
}

/// While a file is on its way, rules are asked and profiles are read. Two who want it fetch it once.
#[test]
fn nobody_waits_for_a_file_that_is_on_its_way() {
    let folder = Folder::new();
    let (begun, has_begun) = mpsc::channel();
    let (go, goes) = mpsc::channel();
    let slow = SlowWeb {
        web: Web::of(made_up()),
        begun,
        goes: Mutex::new(goes),
    };
    let geo = in_extension(&folder);
    let text = profile(&["GEOSITE,cn"], "");
    let first = config(&text, &geo).unwrap();
    thread::scope(|scope| {
        let fetching = [0; 2].map(|_| scope.spawn(|| first.geo.fetch_missing(&slow)));
        has_begun.recv().unwrap();
        let second = config(&text, &geo).unwrap();
        assert!(!works(&first) && !works(&second));
        // The other one waits for its turn. If it did not, it would have to be told to go on as well.
        let is_alone = has_begun.recv_timeout(Duration::from_millis(200)).is_err();
        go.send(()).unwrap();
        go.send(()).unwrap();
        assert!(is_alone);
        for done in fetching {
            assert_eq!(done.join().unwrap(), []);
        }
        // It came too late to be seen when the first one began, and the file was there when it was its turn.
        assert!(works(&first) && works(&second));
    });
    assert_eq!(slow.web.asked(), ["GeoSite.dat"]);
}

/// Counts how often a file is opened.
#[derive(Default)]
struct Opened(AtomicUsize);

impl Host for Opened {
    fn fetch(&self, request: &Request, out: &mut dyn Write) -> Result<(), FetchError> {
        NoWeb.fetch(request, out)
    }

    fn open(&self, path: &Path) -> std::io::Result<Data> {
        self.0.fetch_add(1, Relaxed);
        NoWeb.open(path)
    }
}

/// A profile may have thousands of rules on one file. It is looked for once, and again when the profile is read again.
#[test]
fn a_profile_looks_once_for_a_file() {
    let folder = Folder::new();
    let path = folder.0.join("GeoSite.dat");
    fs::write(&path, "broken").unwrap();
    let opened = Arc::new(Opened::default());
    let host: Arc<dyn Host> = Arc::<Opened>::clone(&opened);
    let geo = Geo::in_folder(&folder.0, host).when_missing(Missing::Later);
    let text = profile(&["GEOSITE,cn", "GEOSITE,ads", "GEOSITE,!cn"], "");
    let before = config(&text, &geo).unwrap();
    assert_eq!(opened.0.load(Relaxed), 1);
    fs::write(&path, &made_up()["GeoSite.dat"]).unwrap();
    assert!(works(&config(&text, &geo).unwrap()));
    assert_eq!(opened.0.load(Relaxed), 2);
    assert!(!works(&before));
    assert_eq!(before.geo.fetch_missing(&NoWeb), []);
    assert!(works(&before));
    assert_eq!(opened.0.load(Relaxed), 2);
}

/// Nothing is fetched for a profile that is gone.
#[test]
fn a_file_that_no_rule_needs_any_more_is_not_fetched() {
    let folder = Folder::new();
    let geo = in_extension(&folder);
    drop(config(&profile(&RULES, ""), &geo).unwrap());
    assert_eq!(geo.fetch_missing(&NoWeb), []);
}

/// Reading profiles again and again leaves no file mapped.
#[cfg(target_os = "linux")]
#[test]
fn what_was_mapped_is_given_back() {
    let folder = Folder::new();
    for (name, file) in made_up() {
        fs::write(folder.0.join(name), file).unwrap();
    }
    let name = folder.0.file_name().unwrap().to_str().unwrap();
    let mapped = || {
        let maps = fs::read_to_string("/proc/self/maps").unwrap();
        maps.lines().filter(|line| line.contains(name)).count()
    };
    let text = profile(&RULES, "");
    let config = config(&text, &in_extension(&folder)).unwrap();
    assert_eq!(mapped(), 3);
    drop(config);
    assert_eq!(mapped(), 0);
}

/// What is written is for its owner only, and what a process that was killed left behind goes.
#[test]
fn nothing_is_left_lying_around() {
    let folder = Folder::new();
    let long_ago = SystemTime::now() - Duration::from_hours(2);
    let made = |name: &str, time: SystemTime| {
        let file = fs::File::create(folder.0.join(name)).unwrap();
        file.set_modified(time).unwrap();
    };
    let left = [
        "GeoSite.dat.1-0-123.part",
        "GeoSite.dat.1-0-123.part.1-1-124.part",
        "GeoSite.dat.part",
    ];
    left.iter().for_each(|name| made(name, long_ago));
    for (name, time) in [
        ("GeoSite.dat.2-0-123.part", SystemTime::now()),
        ("GeoSite.dat.mine.part", long_ago),
        ("GeoIP.dat.1-0-123.part", long_ago),
        ("GeoSite.dat.1-0-123", long_ago),
    ] {
        made(name, time);
    }
    let web = Arc::new(Web::of(made_up()));
    let geo = Geo::in_folder(&folder.0, Arc::<Web>::clone(&web));
    assert!(works(&config(&profile(&["GEOSITE,cn"], ""), &geo).unwrap()));
    assert_eq!(
        names(&folder),
        [
            "GeoIP.dat.1-0-123.part",
            "GeoSite.dat",
            "GeoSite.dat.1-0-123",
            "GeoSite.dat.2-0-123.part",
            "GeoSite.dat.mine.part",
        ]
    );
    // The copy that is mapped may be left behind as well, when nothing is fetched.
    left.iter().for_each(|name| made(name, long_ago));
    assert!(works(
        &config(&profile(&["GEOSITE,cn"], ""), &in_extension(&folder)).unwrap()
    ));
    assert_eq!(names(&folder).len(), 5);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file = fs::metadata(folder.0.join("GeoSite.dat")).unwrap();
        assert_eq!(file.permissions().mode() & 0o777, 0o600);
    }
}

/// Files are lists of everybody, and lie where others may write. Whatever somebody does to one that is in use, the core goes
/// on with what it opened.
#[test]
fn a_file_may_change_while_it_is_in_use() {
    let files = made_up();
    for (name, rule, mode) in KINDS {
        let folder = Folder::new();
        let path = folder.0.join(name);
        fs::write(&path, &files[name]).unwrap();
        let geo = Geo::in_folder(&folder.0, Arc::new(NoWeb));
        let text = kind_profile(rule, mode);
        let first = config(&text, &geo).unwrap();
        for change in ["cut", "overwritten", "gone"] {
            match change {
                "cut" => drop(fs::File::create(&path).unwrap()),
                "overwritten" => fs::write(&path, vec![0xff; 1 << 20]).unwrap(),
                _ => fs::remove_file(&path).unwrap(),
            }
            assert!(works(&first), "{name} {change}");
            // It is asked for its lists again.
            assert!(works(&config(&text, &geo).unwrap()), "{name} {change}");
        }
    }
}
