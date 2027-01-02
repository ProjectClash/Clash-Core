//! How data files are found, fetched, replaced and put in use.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::thread;

use clash_core::DirectWeb;
use clash_core::config::raw::Profile;
use clash_core::config::{Config, Surroundings};
use clash_core::geo::Geo;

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
