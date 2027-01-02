//! The files of providers: how they come, what they may do, and what is left of them. The servers are on this machine, and some
//! of them mean no good.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use clash_core::config::raw::Profile;
use clash_core::config::{Config, Surroundings};
use clash_core::{Core, Speaks, log};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::broadcast::Receiver;
use tokio::time::sleep;

/// A folder of its own, which is gone at the end.
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn write(&self, name: &str, text: impl AsRef<[u8]>) {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn read(&self, name: &str) -> Option<String> {
        fs::read_to_string(self.0.join(name)).ok()
    }

    /// Makes a file look as if it was written long ago.
    fn age(&self, name: &str, seconds: u64) {
        let file = fs::File::options().append(true).open(self.0.join(name));
        let time = SystemTime::now() - Duration::from_secs(seconds);
        file.unwrap().set_modified(time).unwrap();
    }

    fn is_new(&self, name: &str) -> bool {
        let changed = fs::metadata(self.0.join(name)).unwrap().modified().unwrap();
        changed
            .elapsed()
            .is_ok_and(|age| age < Duration::from_secs(60))
    }

    /// The names of all files, but not of the notes.
    fn all(&self) -> Vec<String> {
        fn walk(folder: &Path, home: &Path, all: &mut Vec<String>) {
            for file in fs::read_dir(folder).unwrap().flatten() {
                let path = file.path();
                if path.is_dir() {
                    walk(&path, home, all);
                } else if path.extension().is_none_or(|end| end != "note") {
                    all.push(
                        path.strip_prefix(home)
                            .unwrap()
                            .to_str()
                            .unwrap()
                            .to_owned(),
                    );
                }
            }
        }
        let mut all = Vec::new();
        walk(&self.0, &self.0, &mut all);
        all.sort();
        all
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// What a server does for one request.
type Play = dyn Fn(&str, usize, &mut TcpStream) + Send + Sync;

/// A server of files.
struct Server {
    port: u16,
    /// The heads of the requests, in the order in which they came.
    asked: Arc<Mutex<Vec<String>>>,
}

impl Server {
    /// Plays for each request by its path and by how many there were for it before.
    fn start(play: impl Fn(&str, usize, &mut TcpStream) + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let asked = Arc::<Mutex<Vec<String>>>::default();
        let (all, play): (_, Arc<Play>) = (Arc::clone(&asked), Arc::new(play));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let (Ok(mut stream), all, play) = (stream, Arc::clone(&all), Arc::clone(&play))
                else {
                    return;
                };
                std::thread::spawn(move || {
                    let mut head = String::new();
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    while !head.ends_with("\r\n\r\n") {
                        if reader.read_line(&mut head).unwrap_or(0) == 0 {
                            return;
                        }
                    }
                    let path = head.split(' ').nth(1).unwrap().to_owned();
                    let turn = {
                        let mut all = all.lock().unwrap();
                        let start = format!("GET {path} ");
                        let turn = all.iter().filter(|one| one.starts_with(&start)).count();
                        all.push(head);
                        turn
                    };
                    play(&path, turn, &mut stream);
                    let _ = stream.shutdown(Shutdown::Write);
                });
            }
        });
        Self { port, asked }
    }

    /// Gives the same pages again and again, and 404 for all others.
    fn of(pages: &[(&str, &str)]) -> Self {
        let pages: BTreeMap<_, _> = (pages.iter())
            .map(|(path, page)| ((*path).to_owned(), (*page).to_owned()))
            .collect();
        Self::start(move |path, _, stream| match pages.get(path) {
            Some(page) => answer(stream, "200 OK", "", page),
            None => answer(stream, "404 Not Found", "", "nothing here\n"),
        })
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }

    fn count(&self) -> usize {
        self.asked.lock().unwrap().len()
    }
}

fn answer(stream: &mut TcpStream, status: &str, more: &str, body: &str) {
    let length = body.len();
    let head = format!("HTTP/1.1 {status}\r\n{more}Content-Length: {length}\r\n\r\n");
    let _ = stream.write_all(format!("{head}{body}").as_bytes());
}

/// Waits until the other side leaves.
fn hold(stream: &mut TcpStream) {
    let _ = stream.read_to_end(&mut Vec::new());
}

fn config(profile: &str, home: &Folder) -> Config {
    let profile = Profile::read(profile.as_bytes()).expect("a profile");
    let surroundings = Surroundings {
        home: home.0.clone(),
        ..Surroundings::default()
    };
    Config::new(profile, &surroundings).expect("a config")
}

/// A core with what it says.
struct Running {
    core: Core,
    lines: Receiver<log::Line>,
    said: Vec<String>,
}

impl Running {
    async fn start(profile: &str, home: &Folder) -> Self {
        let core = Core::new_in(config(profile, home), &home.0).expect("a core");
        let lines = core.hub.now().log.listen();
        core.open().await;
        Self {
            core,
            lines,
            said: Vec::new(),
        }
    }

    /// Reads what was said until now.
    fn listen(&mut self) -> &[String] {
        while let Ok(line) = self.lines.try_recv() {
            self.said.push(line.text);
        }
        &self.said
    }

    /// How many lines with a text there are.
    fn heard(&mut self, text: &str) -> usize {
        self.listen()
            .iter()
            .filter(|line| line.contains(text))
            .count()
    }

    async fn hear(&mut self, text: &str) {
        for _ in 0..1000 {
            if self.heard(text) > 0 {
                return;
            }
            sleep(Duration::from_millis(20)).await;
        }
        panic!("never said: {text}: {:#?}", self.said);
    }

    fn rules(&self, name: &str) -> i64 {
        self.core.hub.now().config().lists.rule_sets[name].count()
    }

    /// The proxies that a provider had when the profile was put to work.
    fn proxies(&self, name: &str) -> Vec<String> {
        let tunnel = self.core.hub.now();
        let provider = &tunnel.config().outbounds.providers[name];
        provider
            .proxies
            .iter()
            .map(|one| one.name().to_owned())
            .collect()
    }
}

async fn until(what: &str, mut is_so: impl FnMut() -> bool) {
    for _ in 0..1000 {
        if is_so() {
            return;
        }
        sleep(Duration::from_millis(20)).await;
    }
    panic!("never: {what}");
}

/// A list of proxies, and one of domains.
const PROXIES: &str = "proxies:\n- {name: one, type: direct}\n- {name: two, type: direct}\n";
const DOMAINS: &str = "one.example\ntwo.example\n";

fn rules(name: &str, port: u16, path: &str, more: &str) -> String {
    format!(
        "  {name}: {{type: http, behavior: domain, format: text, url: 'http://127.0.0.1:{port}{path}'{more}}}\n"
    )
}

fn proxies(name: &str, port: u16, path: &str, more: &str) -> String {
    format!("  {name}: {{type: http, url: 'http://127.0.0.1:{port}{path}'{more}}}\n")
}

#[tokio::test]
async fn files_come_while_the_core_is_at_work() {
    let home = Folder::new("files_come_while_the_core_is_at_work");
    // Each byte takes its time.
    let server = Server::start(|path, _, stream| {
        let body = if path == "/p" { PROXIES } else { DOMAINS };
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
        for piece in format!("{head}{body}").as_bytes().chunks(8) {
            stream.write_all(piece).unwrap();
            std::thread::sleep(Duration::from_millis(40));
        }
    });
    let port = server.port;
    let profile = format!(
        "proxy-providers:\n{}rule-providers:\n{}",
        proxies("far", port, "/p", ", path: far.yaml"),
        rules(
            "names",
            port,
            "/r",
            ", path: lists/names.txt, payload: [stand.example]"
        ),
    );
    let mut core = Running::start(&profile, &home).await;
    // It did not wait.
    assert_eq!(core.rules("names"), 1, "what stands in");
    core.hear("names's content update").await;
    core.hear("far's content update").await;
    assert_eq!(core.rules("names"), 2);
    assert_eq!(home.read("far.yaml").unwrap(), PROXIES);
    assert_eq!(home.read("lists/names.txt").unwrap(), DOMAINS);
    assert_eq!(home.all(), ["far.yaml", "lists/names.txt"]);
    assert_eq!(server.count(), 2);

    // The next start has them from the first moment, and asks nobody.
    drop(core);
    let core = Running::start(&profile, &home).await;
    assert_eq!(core.rules("names"), 2);
    assert_eq!(core.proxies("far"), ["one", "two"]);
    sleep(Duration::from_millis(300)).await;
    assert_eq!(server.count(), 2);
}

#[tokio::test]
async fn a_start_without_a_network_uses_what_lies_on_the_disk() {
    let home = Folder::new("a_start_without_a_network");
    home.write("old.yaml", PROXIES);
    home.age("old.yaml", 5000);
    home.write("old.txt", DOMAINS);
    // Nobody listens there any more.
    let port = {
        let gone = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        gone.local_addr().unwrap().port()
    };
    let profile = format!(
        "proxy-providers:\n{}{}rule-providers:\n{}{}",
        proxies("old", port, "/a", ", path: old.yaml, interval: 60"),
        proxies("new", port, "/b", ", path: new.yaml"),
        rules("names", port, "/c", ", path: old.txt"),
        rules("none", port, "/d", ", path: none.txt"),
    );
    let mut core = Running::start(&profile, &home).await;
    assert_eq!(core.proxies("old"), ["one", "two"]);
    assert_eq!((core.rules("names"), core.rules("none")), (2, 0));
    core.hear("old not updated for a long time, force refresh")
        .await;
    for name in ["old", "new", "none"] {
        core.hear(&format!("{name} pull error: ")).await;
    }
    assert_eq!(core.proxies("old"), ["one", "two"]);
    assert_eq!(home.all(), ["old.txt", "old.yaml"]);
    assert!(!home.is_new("old.yaml"), "it is as old as before");
}

#[tokio::test]
async fn what_a_server_gets_wrong_costs_no_good_file() {
    let home = Folder::new("what_a_server_gets_wrong");
    let page = "<html>\n<body>log in</body>\n</html>\n";
    let server = Server::start(move |path, _, stream| match path {
        "/cut" => {
            let _ =
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\nthree.example\n");
        }
        "/cut-chunks" => {
            let chunk =
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\ne\r\nthree.example\n\r\n";
            let _ = stream.write_all(chunk);
        }
        "/broken-chunks" => {
            let chunk = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\ne\r\nthree.example\nxx0\r\n\r\n";
            let _ = stream.write_all(chunk);
        }
        "/endless" => {
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
            while stream
                .write_all("three.example\n".repeat(1000).as_bytes())
                .is_ok()
            {}
        }
        "/long" => {
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 999999999999\r\n\r\n");
            hold(stream);
        }
        "/page" => answer(stream, "200 OK", "", page),
        "/json" => answer(stream, "200 OK", "", "{\"error\":\"expired\"}\n"),
        "/empty" => answer(stream, "200 OK", "", ""),
        "/comment" => answer(stream, "200 OK", "", "# nothing\n"),
        "/none" => answer(stream, "204 No Content", "", ""),
        "/gone" => answer(stream, "410 Gone", "", "three.example\n"),
        "/not-asked" => answer(stream, "304 Not Modified", "", ""),
        "/round" => answer(stream, "302 Found", "Location: /round\r\n", ""),
        "/packed" => {
            let body = b"\x1f\x8b\x08\x00three.example\nfour.example\n";
            let head = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 31\r\n\r\n";
            let _ = stream.write_all(&[&head[..], body].concat());
        }
        "/sentence" => answer(
            stream,
            "200 OK",
            "",
            "Too many requests, please try again later\n",
        ),
        "/long-line" => {
            let head = format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;{}",
                "x".repeat(50_000)
            );
            let _ = stream.write_all(head.as_bytes());
            hold(stream);
        }
        "/long-trailer" => {
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\ne\r\nthree.example\n\r\n0\r\n");
            let _ = stream.write_all("a: b\r\n".repeat(1000).as_bytes());
            hold(stream);
        }
        "/no-http" => drop(stream.write_all(b"220 smtp.example\r\n\r\n")),
        _ => {}
    });
    let bad = [
        "cut",
        "cut-chunks",
        "broken-chunks",
        "endless",
        "long",
        "page",
        "json",
        "empty",
        "comment",
        "none",
        "gone",
        "not-asked",
        "round",
        "no-http",
        "packed",
        "sentence",
        "long-line",
        "long-trailer",
        "nothing",
    ];
    let mut profile = "rule-providers:\n".to_owned();
    for name in bad {
        home.write(&format!("r/{name}"), DOMAINS);
        home.age(&format!("r/{name}"), 5000);
        let more = format!(", path: r/{name}, interval: 60, size-limit: 1000000");
        profile += &rules(name, server.port, &format!("/{name}"), &more);
    }
    profile += "proxy-providers:\n";
    for name in ["page", "empty", "cut", "json"] {
        home.write(&format!("p/{name}"), PROXIES);
        home.age(&format!("p/{name}"), 5000);
        let more = format!(", path: p/{name}, interval: 60");
        profile += &proxies(
            &format!("p-{name}"),
            server.port,
            &format!("/{name}?p"),
            &more,
        );
    }
    let before = home.all();
    let mut core = Running::start(&profile, &home).await;
    for name in bad {
        core.hear(&format!("{name} pull error: ")).await;
        assert_eq!(core.rules(name), 2, "{name}");
        assert_eq!(home.read(&format!("r/{name}")).unwrap(), DOMAINS, "{name}");
    }
    for name in ["page", "empty", "cut", "json"] {
        core.hear(&format!("p-{name} pull error: ")).await;
        assert_eq!(home.read(&format!("p/{name}")).unwrap(), PROXIES, "{name}");
    }
    until("nothing is left behind", || home.all() == before).await;
}

#[tokio::test]
async fn a_file_may_not_be_endless_without_a_limit_of_the_profile() {
    let home = Folder::new("a_file_may_not_be_endless");
    let server = Server::start(|_, _, stream| {
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 134217729\r\n\r\n");
        hold(stream);
    });
    let profile = format!(
        "rule-providers:\n{}",
        rules("long", server.port, "/", ", path: a")
    );
    let mut core = Running::start(&profile, &home).await;
    core.hear("long pull error: the file is longer than 134217728 bytes")
        .await;
}

#[tokio::test]
async fn servers_that_are_slow_hold_up_nobody() {
    let home = Folder::new("servers_that_are_slow");
    let slow = Server::start(|path, _, stream| {
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
        // One says hardly anything, and four are as quick as they have to be.
        let (piece, pause) = match path {
            "/0" => ("#", 200),
            _ => (&*"# nothing\n".repeat(2000), 250),
        };
        while stream.write_all(piece.as_bytes()).is_ok() {
            std::thread::sleep(Duration::from_millis(pause));
        }
    });
    let good = Server::of(&[("/r", DOMAINS)]);
    let mut profile = "rule-providers:\n".to_owned();
    for name in ["0", "1", "2", "3", "4"] {
        profile += &rules(
            &format!("s{name}"),
            slow.port,
            &format!("/{name}"),
            &format!(", path: '{name}'"),
        );
    }
    profile += &rules("zz", good.port, "/r", ", path: zz");
    let begun = Instant::now();
    let mut core = Running::start(&profile, &home).await;
    for _ in 0..2250 {
        if core.rules("zz") == 2 && core.heard("s0 pull error: context deadline exceeded") > 0 {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(core.rules("zz"), 2, "after {:?}", begun.elapsed());
    assert_eq!(core.heard("s0 pull error: context deadline exceeded"), 1);
    assert_eq!(core.heard("s1 pull error"), 0);
}

#[tokio::test]
async fn what_an_app_asks_for_waits_for_no_other_server() {
    let home = Folder::new("what_an_app_asks_for");
    let silent = Server::start(|_, _, stream| hold(stream));
    let good = Server::of(&[("/r", DOMAINS)]);
    let mut profile = "rule-providers:\n".to_owned();
    for name in ["a", "b", "c", "d"] {
        profile += &rules(name, silent.port, &format!("/{name}"), "");
    }
    profile += &rules("zz", good.port, "/r", "");
    home.write("zz", DOMAINS);
    let profile = profile.replace("/r'}", "/r', path: zz}");
    let core = Running::start(&profile, &home).await;
    until("all places are taken", || silent.count() == 4).await;
    let asked = tokio::time::timeout(Duration::from_secs(10), core.core.renew_rules("zz"));
    assert!(!asked.await.expect("it waits for the others").unwrap());
}

#[tokio::test]
async fn servers_that_say_nothing_hold_up_nobody() {
    let home = Folder::new("servers_that_say_nothing");
    let silent = Server::start(|path, _, stream| {
        if path == "/half" {
            let _ =
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\nthree.example\n");
        }
        hold(stream);
    });
    let good = Server::of(&[("/r", DOMAINS)]);
    let mut profile = "rule-providers:\n".to_owned();
    for name in ["s1", "s2", "s3"] {
        profile += &rules(name, silent.port, &format!("/{name}"), "");
    }
    profile += &rules("half", silent.port, "/half", "");
    profile += &rules("zz", good.port, "/r", "");
    let begun = Instant::now();
    let mut core = Running::start(&profile, &home).await;
    assert!(begun.elapsed() < Duration::from_secs(5));
    // Even if they take all the room there is, it is free again after a while.
    for _ in 0..1500 {
        if core.rules("zz") == 2 {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(core.rules("zz"), 2);
    for name in ["s1", "s2", "s3", "half"] {
        core.hear(&format!("{name} pull error: context deadline exceeded"))
            .await;
    }
    assert!(
        begun.elapsed() < Duration::from_secs(30),
        "{:?}",
        begun.elapsed()
    );
}

#[tokio::test]
async fn what_did_not_change_is_not_written_again() {
    use std::os::unix::fs::MetadataExt;

    let home = Folder::new("what_did_not_change");
    let server = Server::start(|path, _, stream| {
        let more = if path == "/tag" {
            "ETag: \"v 1\"\r\n"
        } else {
            ""
        };
        answer(stream, "200 OK", more, DOMAINS);
    });
    let profile = |port: u16| {
        format!(
            "rule-providers:\n{}{}",
            rules("tag", port, "/tag", ", path: tag.txt, interval: 60"),
            rules("plain", port, "/plain", ", path: plain.txt, interval: 60"),
        )
    };
    let mut core = Running::start(&profile(server.port), &home).await;
    core.hear("tag's content update").await;
    core.hear("plain's content update").await;
    drop(core);
    let place = |name: &str| fs::metadata(home.0.join(name)).unwrap().ino();
    let before = ["tag.txt", "plain.txt"].map(place);

    // With a tag the server need not send the file again. This one does all the same.
    let mut core = Running::start(&profile(server.port), &home).await;
    assert!(
        core.core
            .renew_rules("tag")
            .await
            .is_ok_and(|is_new| !is_new)
    );
    assert!(
        core.core
            .renew_rules("plain")
            .await
            .is_ok_and(|is_new| !is_new)
    );
    let asked = server.asked();
    assert!(!asked[0].contains("If-None-Match") && !asked[1].contains("If-None-Match"));
    assert!(
        asked[2].contains("\r\nIf-None-Match: \"v 1\"\r\n"),
        "{}",
        asked[2]
    );
    assert!(!asked[3].contains("If-None-Match"));
    assert_eq!(["tag.txt", "plain.txt"].map(place), before);
    assert_eq!(core.heard("content update"), 0);
    drop(core);

    // What someone else wrote there is not what the server means by its tag.
    home.write("tag.txt", "other.example\n");
    let core = Running::start(&profile(server.port), &home).await;
    assert_eq!(core.rules("tag"), 1);
    assert!(
        core.core
            .renew_rules("tag")
            .await
            .is_ok_and(|is_new| is_new)
    );
    assert!(!server.asked()[4].contains("If-None-Match"));
    assert_eq!(core.rules("tag"), 2);
}

#[tokio::test]
async fn a_server_may_say_that_nothing_changed() {
    let home = Folder::new("a_server_may_say_that_nothing_changed");
    let server = Server::start(|_, turn, stream| match turn {
        0 => answer(stream, "200 OK", "ETag: W/\"a\"\r\n", DOMAINS),
        1 | 2 => answer(stream, "304 Not Modified", "ETag: W/\"a\"\r\n", ""),
        _ => answer(stream, "200 OK", "ETag: W/\"b\"\r\n", "one.example\n"),
    });
    let profile = |more: &str| {
        let rules = rules("names", server.port, "/", ", path: n.txt, interval: 60");
        format!("{more}rule-providers:\n{rules}")
    };
    let mut core = Running::start(&profile(""), &home).await;
    core.hear("names's content update").await;
    let changed = || {
        fs::metadata(home.0.join("n.txt"))
            .unwrap()
            .modified()
            .unwrap()
    };
    let before = changed();
    for turn in 1..3 {
        sleep(Duration::from_millis(20)).await;
        assert!(
            core.core
                .renew_rules("names")
                .await
                .is_ok_and(|is_new| !is_new)
        );
        let asked = &server.asked()[turn];
        assert!(asked.contains("\r\nIf-None-Match: W/\"a\"\r\n"), "{asked}");
        assert_eq!(core.rules("names"), 2);
    }
    assert!(changed() > before, "it is as new as the answer");
    assert!(
        core.core
            .renew_rules("names")
            .await
            .is_ok_and(|is_new| is_new)
    );
    assert_eq!(core.rules("names"), 1);
    drop(core);

    // It lasts beyond the end of the core, and a profile may want none of it.
    let core = Running::start(&profile(""), &home).await;
    core.core.renew_rules("names").await.unwrap();
    assert!(server.asked()[4].contains("If-None-Match: W/\"b\""));
    drop(core);
    // Another address knows nothing of that tag, even if its file has the same place.
    let other = Server::of(&[("/other", DOMAINS)]);
    let rules = rules("names", other.port, "/other", ", path: n.txt");
    let core = Running::start(&format!("rule-providers:\n{rules}"), &home).await;
    assert_eq!(core.rules("names"), 1);
    assert!(core.core.renew_rules("names").await.unwrap());
    assert!(!other.asked()[0].contains("If-None-Match"));
    drop(core);
    let core = Running::start(&profile("etag-support: false\n"), &home).await;
    core.core.renew_rules("names").await.unwrap();
    assert!(!server.asked()[5].contains("If-None-Match"));
}

#[tokio::test]
async fn one_address_is_asked_once_for_all() {
    let home = Folder::new("one_address_is_asked_once_for_all");
    let server = Server::of(&[("/a", PROXIES), ("/b", DOMAINS)]);
    let port = server.port;
    let header = ", header: {x-key: [k], User-Agent: [me]}";
    let profile = format!(
        "proxy-providers:\n{}{}{}{}rule-providers:\n{}{}{}",
        proxies("all", port, "/a", ""),
        proxies("first", port, "/a", ", filter: one"),
        proxies("other", port, "/a", ", path: other.yaml, filter: two"),
        proxies("none", port, "/a", ", path: none.yaml, filter: three"),
        rules("names", port, "/b", ", path: z.txt"),
        rules("again", port, "/b", ""),
        rules("with-key", port, "/b", &format!("{header}, path: key.txt")),
    );
    let mut core = Running::start(&profile, &home).await;
    for name in ["all", "first", "other", "names", "again", "with-key"] {
        core.hear(&format!("{name}'s content update")).await;
    }
    core.hear("none pull error: doesn't match any proxy, please check your filter")
        .await;
    let mut asked = server.asked();
    asked.sort();
    assert_eq!(asked.len(), 3, "{asked:#?}");
    let with = |path: &str, fields: &str| {
        format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{fields}\r\n")
    };
    let usual = "User-Agent: clash.meta/v1.19.36\r\n";
    assert_eq!(asked[0], with("/a", usual));
    assert_eq!(asked[1], with("/b", usual));
    assert_eq!(asked[2], with("/b", "User-Agent: me\r\nX-Key: k\r\n"));
    assert_eq!(home.all().len(), 5, "{:?}", home.all());
    assert_eq!(home.read("other.yaml").unwrap(), PROXIES);
    assert!(home.read("none.yaml").is_none());
    drop(core);
    let core = Running::start(&profile, &home).await;
    assert_eq!(core.proxies("all"), ["one", "two"]);
    assert_eq!(core.proxies("first"), ["one"]);
    assert_eq!(core.proxies("other"), ["two"]);
}

#[tokio::test]
async fn nobody_goes_around_the_proxy_of_a_provider() {
    let home = Folder::new("nobody_goes_around_the_proxy");
    let server = Server::of(&[("/r", DOMAINS)]);
    let port = server.port;
    let gone = {
        let gone = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        gone.local_addr().unwrap().port()
    };
    let profile = format!(
        "proxies: [{{name: dead, type: vless, server: 127.0.0.1, port: {gone}, uuid: a}}]
rules: ['MATCH,DIRECT']
rule-providers:
{}{}{}{}",
        rules("refused", port, "/r", ", proxy: REJECT, path: a"),
        rules("unknown", port, "/r", ", proxy: nobody, path: b"),
        rules("dead", port, "/r", ", proxy: dead, path: c"),
        rules("fine", port, "/r", ", proxy: DIRECT, path: d"),
    );
    let mut core = Running::start(&profile, &home).await;
    core.hear("fine's content update").await;
    for name in ["refused", "unknown", "dead"] {
        core.hear(&format!("{name} pull error: ")).await;
        assert_eq!(core.rules(name), 0);
    }
    assert_eq!(server.count(), 1);

    // Without a proxy the rules decide, as for everyone else.
    let refused = format!(
        "rules: ['MATCH,REJECT']\nrule-providers:\n{}",
        rules("ruled", port, "/r", ", path: e")
    );
    core.core.change(config(&refused, &home)).await.unwrap();
    core.hear("ruled pull error: ").await;
    assert_eq!(server.count(), 1);
}

#[tokio::test]
async fn a_server_that_points_elsewhere_passes_no_login_on() {
    let home = Folder::new("a_server_that_points_elsewhere");
    let other = Server::of(&[("/file", DOMAINS)]);
    let to = other.port;
    let server = Server::start(move |path, _, stream| {
        let place = match path {
            "/near" => "Location: /next\r\n".to_owned(),
            _ => format!("Location: http://localhost:{to}/file\r\n"),
        };
        answer(stream, "307 Temporary Redirect", &place, "");
    });
    let header = ", path: a.txt, header: {Cookie: [c], X-Own: [x]}";
    let url = format!(
        "http://{}@127.0.0.1:{}/near",
        ["me", "secret"].join(":"),
        server.port
    );
    let profile = format!(
        "hosts: {{localhost: 127.0.0.1}}\nrule-providers:\n  a: {{type: http, behavior: domain, format: text, url: '{url}'{header}}}\n"
    );
    let mut core = Running::start(&profile, &home).await;
    core.hear("a's content update").await;
    let login = "Authorization: Basic bWU6c2VjcmV0\r\n";
    let near = server.asked();
    assert!(
        near[0].contains(login) && near[0].contains("Cookie: c\r\n"),
        "{near:?}"
    );
    assert!(
        near[1].starts_with("GET /next ") && near[1].contains("Cookie: c\r\n"),
        "{near:?}"
    );
    let far = &other.asked()[0];
    assert!(
        !far.contains("Authorization") && !far.contains("Cookie"),
        "{far}"
    );
    assert!(far.contains("X-Own: x\r\n"), "{far}");
}

#[tokio::test]
async fn no_key_of_an_address_is_told() {
    let home = Folder::new("no_key_of_an_address_is_told");
    let server = Server::start(|path, _, stream| match path {
        path if path.contains("status") => answer(stream, "403 key-in-words", "", "key-in-body"),
        path if path.contains("list") => answer(stream, "200 OK", "ETag: key-in-tag\r\n", DOMAINS),
        path if path.contains("round") => {
            answer(
                stream,
                "302 Found",
                "Location: http://127.0.0.1:1/key-in-place?a=key-in-query\r\n",
                "",
            );
        }
        path if path.contains("odd") => answer(
            stream,
            "302 Found",
            "Location: http://[key-in-place\r\n",
            "",
        ),
        path if path.contains("echo") => answer(
            stream,
            "200 OK",
            "",
            &format!("no such file: {path}\n{path} a/b\n"),
        ),
        path if path.contains("type") => {
            let body = format!("proxies: [{{name: a, type: '{path}'}}]\n");
            answer(stream, "200 OK", "", &body);
        }
        _ => answer(stream, "200 OK", "", "key-in-body: [\n"),
    });
    let port = server.port;
    let mut profile = "log-level: debug\nrule-providers:\n".to_owned();
    let (mut names, mut count) = (Vec::new(), 0);
    let mut add = |kind: &str, url: String| {
        count += 1;
        let name = format!("n{count}");
        profile +=
            &format!("  {name}: {{type: http, behavior: domain, format: {kind}, url: '{url}'}}\n");
        names.push(name);
    };
    let login = ["key-in-name", "key-in-word"].join(":");
    for path in ["status", "list", "round", "odd", "broken", "echo"] {
        add(
            "mrs",
            format!("http://{login}@127.0.0.1:{port}/key-in-path/{path}?a=key-in-query#key-in-end"),
        );
        add(
            "text",
            format!("http://127.0.0.1:{port}/key-in-path/{path}"),
        );
    }
    add(
        "text",
        "http://127.0.0.1:1/key-in-path?key-in-query".to_owned(),
    );
    add(
        "text",
        "ftp://127.0.0.1:1/key-in-path?key-in-query".to_owned(),
    );
    add("text", "http://127.0.0.1:key-in-port/".to_owned());
    add("text", "key-in-all".to_owned());
    let address = format!("http://127.0.0.1:{port}/key-in-path/type?a=key-in-query");
    profile += &format!(
        "  nets: {{type: http, behavior: ipcidr, format: text, url: 'http://127.0.0.1:{port}/key-in-path/echo'}}\n"
    );
    profile += &format!("proxy-providers:\n  kind: {{type: http, url: '{address}'}}\n");
    names.extend(["nets", "kind"].map(str::to_owned));
    let mut core = Running::start(&profile, &home).await;
    until("all are done", || {
        let done = |name: &String| core.heard(&format!("[Provider] {name}")) > 0;
        let names = names.clone();
        names.iter().map(done).filter(|is| *is).count() == names.len()
    })
    .await;
    let told: Vec<_> = core
        .listen()
        .iter()
        .filter(|line| line.contains("key-in"))
        .collect();
    assert!(told.is_empty(), "{told:#?}");
}

#[tokio::test]
async fn two_profiles_follow_each_other_while_something_comes() {
    let home = Folder::new("two_profiles_follow_each_other");
    let open = Arc::new(AtomicUsize::new(0));
    let gate = Arc::clone(&open);
    let server = Server::start(move |path, turn, stream| {
        if path == "/slow" && turn == 0 {
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 28\r\n\r\nold.example\n");
            while gate.load(Relaxed) == 0 {
                std::thread::sleep(Duration::from_millis(5));
            }
            let _ = stream.write_all(b"old.two.example\n");
            return;
        }
        answer(stream, "200 OK", "", DOMAINS);
    });
    let port = server.port;
    let slow = rules("slow", port, "/slow", ", path: shared.txt");
    let first = format!(
        "rule-providers:\n{slow}{}",
        rules("left", port, "/left", "")
    );
    let mut core = Running::start(&first, &home).await;
    core.hear("left's content update").await;
    until("something came", || {
        home.all().iter().any(|name| name.ends_with(".part"))
    })
    .await;
    assert!(
        home.all().iter().any(|name| name.starts_with("rules/")),
        "{:?}",
        home.all()
    );

    let second = format!(
        "rule-providers:\n{}",
        rules("other", port, "/slow", ", path: shared.txt")
    );
    let begun = Instant::now();
    core.core.change(config(&second, &home)).await.unwrap();
    assert!(
        begun.elapsed() < Duration::from_secs(5),
        "{:?}",
        begun.elapsed()
    );
    core.hear("other's content update").await;
    open.store(1, Relaxed);
    sleep(Duration::from_millis(200)).await;
    assert_eq!(core.rules("other"), 2);
    // What only the first one named is gone, and so is what came for it.
    assert_eq!(home.all(), ["shared.txt"]);
    assert_eq!(home.read("shared.txt").unwrap(), DOMAINS);
    assert_eq!(core.heard("slow"), 0, "{:?}", core.said);
}

#[tokio::test]
async fn what_is_still_read_for_an_earlier_profile_is_dropped() {
    let home = Folder::new("what_is_still_read_for_an_earlier_profile");
    let large: String = (0..200_000).map(|n| format!("n{n}.example\n")).collect();
    let server = Server::of(&[("/large", &large)]);
    let profile = format!(
        "rule-providers:\n{}",
        rules("large", server.port, "/large", ", path: large.txt")
    );
    let core = Running::start(&profile, &home).await;
    let is_read = || home.all().iter().any(|name| name.ends_with(".building"));
    for _ in 0..20_000 {
        if is_read() {
            break;
        }
        sleep(Duration::from_millis(1)).await;
    }
    assert!(is_read(), "it was too quick");
    let first = core.core.hub.now();
    core.core
        .change(config("mixed-port: 0", &home))
        .await
        .unwrap();
    // The thread that reads it holds the earlier profile until it is done.
    until("it is done", || Arc::strong_count(&first) == 1).await;
    assert!(home.all().is_empty(), "{:?}", home.all());
    assert_eq!(first.config().lists.rule_sets["large"].count(), 0);
}

#[tokio::test]
async fn files_that_nobody_names_are_taken_away() {
    let home = Folder::new("files_that_nobody_names");
    let server = Server::of(&[("/a", DOMAINS), ("/b", DOMAINS)]);
    let port = server.port;
    let old = "0123456789abcdef0123456789abcdef";
    for name in ["proxies/", "rules/"] {
        for end in ["", ".part", ".building", ".note", ".note.part"] {
            home.write(&format!("{name}{old}{end}"), "old");
        }
    }
    // These are not from the core, or someone chose their place.
    let others = [
        "rules/mine.txt",
        "rules/0123456789abcdef0123456789abcdef.txt",
        "named.txt",
        "proxies/ABCDEF01234567890123456789abcdef",
    ];
    others.iter().for_each(|name| home.write(name, DOMAINS));
    let profile = |paths: &[&str]| {
        let all = paths.iter().map(|path| rules(&path[1..], port, path, ""));
        format!("rule-providers:\n{}", all.collect::<String>())
    };
    let mut core = Running::start(&profile(&["/a", "/b"]), &home).await;
    core.hear("a's content update").await;
    core.hear("b's content update").await;
    let mut wanted = others.map(str::to_owned).to_vec();
    wanted.sort();
    until("the old ones are gone", || {
        home.all().len() == wanted.len() + 2
    })
    .await;
    let both = home.all();
    core.core
        .change(config(&profile(&["/a"]), &home))
        .await
        .unwrap();
    until("one of them is gone", || {
        home.all().len() == wanted.len() + 1
    })
    .await;
    assert_eq!(core.rules("a"), 2);
    // One that is refused takes nothing away.
    core.core
        .change(config("mixed-port: 0", &home))
        .await
        .unwrap();
    until("all of them are gone", || home.all() == wanted).await;
    assert!(wanted.iter().all(|name| both.contains(name)));
}

#[tokio::test]
async fn what_failed_is_tried_again_once_a_way_out_works() {
    let home = Folder::new("what_failed_is_tried_again");
    let server = Server::start(|path, turn, stream| match (path, turn) {
        ("/late", 1..) | ("/fine", _) => answer(stream, "200 OK", "", DOMAINS),
        _ => answer(stream, "503 Service Unavailable", "", ""),
    });
    let echo = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let target = echo.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = echo.accept().await {
            stream.write_all(b"hello").await.unwrap();
        }
    });
    let port = server.port;
    let profile = format!(
        "mixed-port: {}\nrule-providers:\n{}{}",
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port(),
        rules("late", port, "/late", ", path: late.txt, interval: 3600"),
        rules("never", port, "/never", ", path: never.txt"),
    );
    let mut core = Running::start(&profile, &home).await;
    core.hear("late pull error: the server answers with status 503")
        .await;
    core.hear("never pull error: the server answers with status 503")
        .await;
    sleep(Duration::from_millis(2500)).await;
    let count = |path: &str| {
        server
            .asked()
            .iter()
            .filter(|head| head.starts_with(&format!("GET {path} ")))
            .count()
    };
    assert!(
        count("/late") <= 2 && count("/never") <= 2,
        "{:?}",
        server.asked()
    );

    // A connection of a client comes through.
    let [(Speaks::Mixed, address)] = core.core.hub.ports()[..] else {
        panic!("no port");
    };
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let asked = format!("CONNECT {target} HTTP/1.1\r\n\r\n");
    stream.write_all(asked.as_bytes()).await.unwrap();
    stream.read_exact(&mut [0; 44]).await.unwrap();
    core.hear("late's content update").await;
    sleep(Duration::from_millis(2500)).await;
    // Once is enough. After that the pauses grow.
    assert_eq!((count("/late"), count("/never")), (2, 2));
    core.core.network_changed();
    until("it is tried after another network", || count("/never") == 3).await;
}

#[tokio::test]
async fn an_app_renews_one_and_hands_a_file_over() {
    let home = Folder::new("an_app_renews_one");
    let server = Server::start(|path, turn, stream| match (path, turn) {
        ("/r", 0) => answer(stream, "200 OK", "", "one.example\n"),
        ("/r", _) => answer(stream, "200 OK", "", DOMAINS),
        _ => answer(
            stream,
            "200 OK",
            "",
            "proxies: [{name: new, type: direct}]\n",
        ),
    });
    home.write("own.txt", "one.example\n");
    home.write("far.yaml", PROXIES);
    let profile = format!(
        "rule-providers:\n{}{}{}proxy-providers:\n{}  in: {{type: inline, payload: [{{name: x, type: direct}}]}}\n",
        rules("same", server.port, "/r", ", path: r.txt"),
        "  own: {type: file, behavior: domain, format: text, path: own.txt}\n",
        "  gone: {type: file, behavior: domain, format: text, path: gone.txt}\n",
        proxies("same", server.port, "/p", ", path: far.yaml"),
    );
    let core = Core::new_in(config(&profile, &home), &home.0).unwrap();
    core.watch_files(false);
    assert!(core.renew_rules("same").await.is_err(), "it is not open");
    core.open().await;
    let count = |name: &str| core.hub.now().config().lists.rule_sets[name].count();
    until("the first one is there", || count("same") == 1).await;
    assert!(core.renew_rules("same").await.unwrap());
    assert_eq!(count("same"), 2);
    assert!(!core.renew_rules("same").await.unwrap());
    assert!(core.renew_proxies("same").await.unwrap());
    assert!(home.read("far.yaml").unwrap().contains("new"));
    for name in ["nobody", "in"] {
        assert!(core.renew_proxies(name).await.is_err(), "{name}");
    }

    // Nobody looks at the file by itself here.
    home.write("own.txt", DOMAINS);
    sleep(Duration::from_millis(2500)).await;
    assert_eq!(count("own"), 1);
    assert!(core.renew_rules("own").await.unwrap());
    assert_eq!(count("own"), 2);
    assert!(core.renew_rules("gone").await.is_err());

    let given = home.0.join("given");
    for (text, wanted) in [
        ("a.example\nb.example\nc.example\n", Some(3)),
        ("<html>", None),
    ] {
        fs::write(&given, text).unwrap();
        let taken = core.hand_over_rules("same", &given).await;
        assert_eq!(taken.ok(), wanted.map(|_| true), "{text}");
        assert_eq!(
            (count("same"), home.read("r.txt").unwrap().lines().count()),
            (3, 3)
        );
    }
    fs::write(&given, PROXIES).unwrap();
    assert!(core.hand_over_proxies("same", &given).await.unwrap());
    assert!(!core.hand_over_proxies("same", &given).await.unwrap());
    assert_eq!(home.read("far.yaml").unwrap(), PROXIES);
    assert_eq!(
        core.hub.now().config().outbounds.providers["same"]
            .proxies
            .len(),
        2
    );
    fs::write(&given, "a.example\n").unwrap();
    assert!(core.hand_over_rules("gone", &given).await.unwrap());
    assert_eq!(
        (count("gone"), home.read("gone.txt").unwrap().as_str()),
        (1, "a.example\n")
    );
    assert!(
        core.hand_over_rules("same", &home.0.join("missing"))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn files_of_this_machine_are_read_again_once_they_change() {
    let home = Folder::new("files_of_this_machine");
    home.write("a.txt", "one.example\n");
    home.age("a.txt", 5000);
    let profile = "rule-providers:
  a: {type: file, behavior: domain, format: text, path: a.txt}
  late: {type: file, behavior: domain, format: text, path: sub/late.txt}
  empty: {type: file, behavior: domain, format: text, path: empty.txt}
";
    home.write("empty.txt", "");
    let mut core = Running::start(profile, &home).await;
    core.hear("late: its file is of no use: ").await;
    assert_eq!(core.rules("a"), 1);
    assert!(!home.is_new("a.txt"), "it is not the core's");
    home.write("a.txt", DOMAINS);
    home.write("sub/late.txt", DOMAINS);
    core.hear("a's content update").await;
    core.hear("late's content update").await;
    assert_eq!((core.rules("a"), core.rules("late")), (2, 2));

    // One that someone is still writing is left alone until it is done.
    let (mut text, mut longest) = (String::new(), Duration::ZERO);
    for number in 0..12 {
        text += &format!("n{number}.example\n");
        let begun = Instant::now();
        home.write("sub/late.txt", &text);
        sleep(Duration::from_millis(300)).await;
        longest = longest.max(begun.elapsed());
    }
    until("it is read", || core.rules("late") == 12).await;
    // If this machine stood still for a while, it looked as if it was done.
    if longest < Duration::from_millis(900) {
        assert_eq!(core.heard("late's content update"), 2);
    }
    // A link may be made to lead to a newer file.
    home.write("new", "1.example\n2.example\n3.example\n");
    std::os::unix::fs::symlink("new", home.0.join("link")).unwrap();
    fs::rename(home.0.join("link"), home.0.join("a.txt")).unwrap();
    until("it is read by its new name", || core.rules("a") == 3).await;
    let given = home.0.join("given");
    fs::write(&given, DOMAINS).unwrap();
    assert!(core.core.hand_over_rules("a", &given).await.unwrap());
    assert_eq!(home.read("new").unwrap(), DOMAINS, "the link stays one");
    assert!(
        fs::symlink_metadata(home.0.join("a.txt"))
            .unwrap()
            .is_symlink()
    );
    fs::remove_file(home.0.join("a.txt")).unwrap();
    sleep(Duration::from_millis(2500)).await;
    assert_eq!(core.rules("a"), 2, "what was there stays in use");
    assert_eq!(core.heard("a's content update"), 3);
}

#[tokio::test]
async fn each_provider_has_its_own_limit() {
    let home = Folder::new("each_provider_has_its_own_limit");
    let server = Server::of(&[("/r", DOMAINS)]);
    let profile = format!(
        "rule-providers:\n{}{}{}",
        rules(
            "short",
            server.port,
            "/r",
            ", path: short.txt, size-limit: 10"
        ),
        rules(
            "exact",
            server.port,
            "/r",
            ", path: exact.txt, size-limit: 24"
        ),
        rules("any", server.port, "/r", ", path: any.txt"),
    );
    let mut core = Running::start(&profile, &home).await;
    core.hear("short pull error: the file is longer than 10 bytes")
        .await;
    core.hear("any's content update").await;
    assert_eq!(
        (core.rules("short"), core.rules("exact"), core.rules("any")),
        (0, 2, 2)
    );
    assert_eq!(home.all(), ["any.txt", "exact.txt"]);
    drop(core);
    // It is about what comes. A copy that is there is used, however long it is.
    home.write("short.txt", DOMAINS);
    assert_eq!(Running::start(&profile, &home).await.rules("short"), 2);
}

#[tokio::test]
async fn a_disk_that_takes_nothing_stops_nobody() {
    let home = Folder::new("a_disk_that_takes_nothing");
    // Where the folder should be is a file.
    home.write("blocked", "");
    let server = Server::of(&[("/r", DOMAINS)]);
    let profile = format!(
        "rule-providers:\n{}{}",
        rules(
            "bad",
            server.port,
            "/r",
            ", path: blocked/r.txt, header: {X: [y]}"
        ),
        rules("good", server.port, "/r", ", path: good.txt"),
    );
    let mut core = Running::start(&profile, &home).await;
    core.hear("bad pull error: ").await;
    core.hear("good's content update").await;
    assert_eq!((core.rules("bad"), core.rules("good")), (0, 2));
}

/// Says to the program of this test that it is to be the one that is killed, and where its files are.
const VICTIM: &str = "PROVIDERS_TEST_VICTIM";

/// This is no test, but what the next one kills.
#[tokio::test]
async fn victim() {
    let Ok(place) = std::env::var(VICTIM) else {
        return;
    };
    let (home, profile) = (
        Folder(place.clone().into()),
        fs::read_to_string(place + "/profile").unwrap(),
    );
    let _core = Running::start(&profile, &home).await;
    sleep(Duration::from_secs(60)).await;
}

/// Starts a core in a process of its own, and kills that as soon as something is made of a file.
fn kill_while_it_builds(home: &Folder, profile: &str) {
    home.write("profile", profile);
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "victim", "--nocapture"])
        .env(VICTIM, &home.0)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    // The mark is there a moment before it says something, and nothing is read before that.
    let is_building = || {
        let mut marks = home.all();
        marks.retain(|name| name.ends_with(".building"));
        marks
            .iter()
            .any(|name| home.read(name).is_some_and(|mark| !mark.is_empty()))
    };
    let end = Instant::now() + Duration::from_secs(60);
    while !is_building() {
        assert!(Instant::now() < end, "nothing was made");
    }
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(is_building(), "it was done before it was killed");
    fs::remove_file(home.0.join("profile")).unwrap();
}

#[tokio::test]
async fn a_file_that_ended_the_process_is_passed_over() {
    let home = Folder::new("a_file_that_ended_the_process");
    // It takes a while to read.
    let large: Arc<str> = (0..400_000)
        .map(|n| format!("n{n}.example\n"))
        .collect::<String>()
        .into();
    let (body, is_other) = (Arc::clone(&large), Arc::new(AtomicUsize::new(0)));
    let changed = Arc::clone(&is_other);
    let server = Server::start(move |_, _, stream| {
        let body = if changed.load(Relaxed) == 0 {
            &*body
        } else {
            DOMAINS
        };
        answer(stream, "200 OK", "", body);
    });
    let profile = format!(
        "rule-providers:\n{}",
        rules(
            "large",
            server.port,
            "/",
            ", path: large.txt, interval: 3600"
        ),
    );
    let why = "the core ended while it read the same one";

    // First while it came from the web.
    kill_while_it_builds(&home, &profile);
    assert_eq!(home.all(), ["large.txt.building", "large.txt.part"]);
    let mut core = Running::start(&profile, &home).await;
    core.hear(&format!("large pull error: {why}")).await;
    assert_eq!((server.count(), core.rules("large")), (2, 0));
    assert!(home.all().is_empty(), "{:?}", home.all());
    is_other.store(1, Relaxed);
    assert!(core.core.renew_rules("large").await.unwrap());
    assert_eq!(core.rules("large"), 2);
    drop(core);

    // Then from the disk.
    fs::remove_file(home.0.join("large.txt")).unwrap();
    home.write("disk.txt", &*large);
    let profile =
        "rule-providers:\n  disk: {type: file, behavior: domain, format: text, path: disk.txt}\n";
    kill_while_it_builds(&home, profile);
    let mut core = Running::start(profile, &home).await;
    core.hear(&format!("disk: its file is of no use: {why}"))
        .await;
    assert_eq!(core.rules("disk"), 0);
    assert!(core.core.renew_rules("disk").await.is_err());
    drop(core);
    // That holds for each start from then on, until it is another file.
    let core = Running::start(profile, &home).await;
    assert_eq!(core.rules("disk"), 0);
    home.write("disk.txt", large.replace("n0.example", "m0.example"));
    assert!(core.core.renew_rules("disk").await.unwrap());
    assert_eq!(core.rules("disk"), 400_000);
}

#[tokio::test]
async fn who_was_read_beside_a_file_that_ended_the_process_is_not_to_blame() {
    let home = Folder::new("who_was_read_beside");
    let mut profile = "rule-providers:\n".to_owned();
    for name in ["a", "b", "c"] {
        home.write(name, DOMAINS);
        profile +=
            &format!("  {name}: {{type: file, behavior: domain, format: text, path: {name}}}\n");
    }
    // What a process leaves that ends while it reads a file.
    let mark = |name: &str| {
        let file = fs::metadata(home.0.join(name)).unwrap();
        let changed = file
            .modified()
            .unwrap()
            .duration_since(SystemTime::UNIX_EPOCH);
        let text = format!("kept {} {}", file.len(), changed.unwrap().as_nanos());
        home.write(&format!("{name}.building"), text);
    };
    let counts = async || {
        let core = Running::start(&profile, &home).await;
        ["a", "b", "c"].map(|name| core.rules(name))
    };
    ["a", "b"].into_iter().for_each(mark);
    assert_eq!(counts().await, [2, 2, 2]);
    assert_eq!(home.all(), ["a", "b", "c"]);
    mark("b");
    assert_eq!(counts().await, [2, 0, 2]);
    // One for another file than the one that is there says nothing.
    mark("a");
    home.write("a", "one.example\n");
    assert_eq!(counts().await, [1, 0, 2]);
    home.write("b", "one.example\n");
    assert_eq!(counts().await, [1, 1, 2]);
}
