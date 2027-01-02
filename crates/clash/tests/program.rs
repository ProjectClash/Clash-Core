//! Runs the program and connects through it.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Output, Stdio};
use std::time::Duration;
use std::{env, fs, thread};

/// A folder of its own, which is gone at the end.
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn program(home: &Folder, words: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_clash"));
    command.arg("-d").arg(&home.0).args(words);
    command.stdin(Stdio::null());
    command
}

fn text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// A program at work, which ends with the test.
struct Running {
    child: Child,
    lines: BufReader<ChildStdout>,
}

impl Running {
    fn start(home: &Folder, profile: &str) -> Self {
        fs::write(home.0.join("config.yaml"), profile).unwrap();
        let mut child = program(home, &[]).stdout(Stdio::piped()).spawn().unwrap();
        let lines = BufReader::new(child.stdout.take().unwrap());
        Self { child, lines }
    }

    /// Waits for a line, and gives what is behind `text` in it.
    fn wait_for(&mut self, text: &str) -> String {
        loop {
            let mut line = String::new();
            assert_ne!(
                self.lines.read_line(&mut line).unwrap(),
                0,
                "no line with {text}"
            );
            if let Some((_, rest)) = line.split_once(text) {
                return rest.trim_end().trim_end_matches('"').to_owned();
            }
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

#[test]
fn profiles_are_tested() {
    let home = Folder::new("profiles_are_tested");
    let output = program(&home, &["-t"]).output().unwrap();
    assert!(output.status.success());
    assert!(text(&output).ends_with("test is successful\n"));
    let first = fs::read_to_string(home.0.join("config.yaml")).unwrap();
    assert_eq!(first, "mixed-port: 7890");

    fs::write(home.0.join("config.yaml"), "rules: [NOPE]").unwrap();
    let output = program(&home, &["-t"]).output().unwrap();
    assert!(!output.status.success());
    let said = text(&output);
    assert!(said.contains("level=error msg=\"Clash Core: rules[0] [NOPE] error: "));
    assert!(said.ends_with("test failed\n"), "{said}");

    let output = program(&home, &["-t", "-config", "bW9kZTogZGlyZWN0"]).output();
    assert!(output.unwrap().status.success());
}

/// A file is empty for a moment while it is written, and a profile with nothing in it would close every port.
#[test]
fn an_empty_profile_is_refused() {
    let home = Folder::new("an_empty_profile_is_refused");
    let file = home.0.join("config.yaml");
    fs::write(&file, "").unwrap();
    let why = format!("configuration file {} is empty", file.display());
    for (words, wanted) in [
        (&["-t"][..], why.as_str()),
        (&["-t", "-f", "config.yaml"], why.as_str()),
        (&["-t", "-f", "-"], "the configuration is empty"),
        (&["-t", "-config", "\n"], "the configuration is empty"),
    ] {
        let output = program(&home, words).current_dir(&home.0).output().unwrap();
        assert!(!output.status.success(), "{words:?}");
        let said = text(&output);
        let wanted = format!("level=error msg=\"{wanted}\"\n");
        assert!(said.contains(&wanted), "{words:?}: {said}");
        assert!(said.ends_with("test failed\n"), "{words:?}: {said}");
    }
    let mut core = Running::start(&home, "");
    // A core that starts all the same would run until someone stops it.
    for _ in 0..500 {
        if core.child.try_wait().unwrap().is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let status = core.child.try_wait().unwrap();
    assert!(status.is_some_and(|status| !status.success()), "{status:?}");
    assert_eq!(core.wait_for("Parse config error: "), why);

    // What is there but says nothing is a profile.
    fs::write(&file, "\n").unwrap();
    let output = program(&home, &["-t"]).output().unwrap();
    assert!(output.status.success());
}

#[test]
fn connections_go_through() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = server.local_addr().unwrap();
    thread::spawn(move || {
        let (mut stream, _) = server.accept().unwrap();
        let mut asked = [0; 4];
        stream.read_exact(&mut asked).unwrap();
        stream.write_all(&asked).unwrap();
    });
    let home = Folder::new("connections_go_through");
    let port = free_port();
    let mut core = Running::start(&home, &format!("mixed-port: {port}"));
    core.wait_for("Mixed(http+socks) proxy listening at: ");
    let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(client, "CONNECT {target} HTTP/1.1\r\n\r\nping").unwrap();
    let mut answer = String::new();
    client.read_to_string(&mut answer).unwrap();
    let want = "HTTP/1.1 200 Connection established\r\n\r\nping";
    assert_eq!(answer, want);
    core.wait_for("using DIRECT");
}

#[test]
fn files_outside_are_refused() {
    let home = Folder::new("files_outside_are_refused");
    let outside = Folder::new("files_outside");
    let file = outside.0.join("list.yaml");
    fs::write(&file, "payload: [example.com]").unwrap();
    let file = file.display();
    let provider =
        format!("rule-providers: {{a: {{type: file, behavior: domain, path: '{file}'}}}}");
    fs::write(home.0.join("config.yaml"), provider).unwrap();
    let test = |name: &str, value: &str| {
        let mut command = program(&home, &["-t"]);
        command
            .env_remove("SAFE_PATHS")
            .env_remove("SKIP_SAFE_PATH_CHECK")
            .env(name, value);
        command.output().unwrap()
    };
    let refused = test("OTHER", "");
    assert!(!refused.status.success());
    assert!(text(&refused).contains("path is not subpath of home directory or SAFE_PATHS"));
    assert!(!test("SKIP_SAFE_PATH_CHECK", "0").status.success());
    assert!(test("SKIP_SAFE_PATH_CHECK", "1").status.success());
    assert!(
        test("SAFE_PATHS", outside.0.to_str().unwrap())
            .status
            .success()
    );
}

#[cfg(unix)]
#[test]
fn a_changed_profile_is_read_again() {
    let home = Folder::new("a_changed_profile_is_read_again");
    let (first, second) = (free_port(), free_port());
    let mut core = Running::start(&home, &format!("socks-port: {first}"));
    core.wait_for("SOCKS proxy listening at: ");
    let again = |core: &Running, profile: &str| {
        fs::write(home.0.join("config.yaml"), profile).unwrap();
        let asked = Command::new("kill")
            .args(["-HUP", &core.child.id().to_string()])
            .status();
        assert!(asked.unwrap().success());
    };
    again(&core, "port: x");
    core.wait_for("Parse config error: ");
    assert!(TcpStream::connect(("127.0.0.1", first)).is_ok());
    again(&core, "");
    // The next line, whatever it says.
    let said = core.wait_for("msg=");
    assert!(said.contains("Parse config error: "), "{said}");
    assert!(said.ends_with("config.yaml is empty"), "{said}");
    assert!(TcpStream::connect(("127.0.0.1", first)).is_ok());
    again(&core, &format!("port: {second}"));
    core.wait_for("The profile was read again");
    assert!(TcpStream::connect(("127.0.0.1", second)).is_ok());
    assert!(TcpStream::connect(("127.0.0.1", first)).is_err());
}

/// What is odd about a profile and what has no effect are told of at the start and each time it is read again.
#[cfg(unix)]
#[test]
fn a_profile_is_warned_about_each_time() {
    let home = Folder::new("a_profile_is_warned_about_each_time");
    let profile = |name: &str| {
        let port = free_port();
        format!("hosts: {{'{name}': 192.0.2.1}}\nntp: {{enable: true}}\nsocks-port: {port}")
    };
    let mut core = Running::start(&home, &profile("a..b"));
    for (at, name) in ["a..b", "c..d", "e..f"].into_iter().enumerate() {
        if at > 0 {
            fs::write(home.0.join("config.yaml"), profile(name)).unwrap();
            let asked = Command::new("kill")
                .args(["-HUP", &core.child.id().to_string()])
                .status();
            assert!(asked.unwrap().success());
        }
        // This line comes last and in any case, so that the test ends if another one is missing.
        let mut said = String::new();
        while !said.contains("proxy listening at: ") {
            assert_ne!(core.lines.read_line(&mut said).unwrap(), 0, "{said}");
        }
        let warnings = said.lines().filter(|line| line.contains("level=warning"));
        let warnings = warnings.collect::<Vec<_>>();
        for wanted in [name, "ntp: "] {
            let count = warnings.iter().filter(|line| line.contains(wanted));
            assert_eq!(count.count(), 1, "{wanted}: {said}");
        }
    }
}

#[cfg(unix)]
#[test]
fn it_ends_when_it_is_asked_to() {
    let home = Folder::new("it_ends_when_it_is_asked_to");
    let port = free_port();
    let mut core = Running::start(&home, &format!("socks-port: {port}"));
    core.wait_for("SOCKS proxy listening at: ");
    let asked = Command::new("kill")
        .arg(core.child.id().to_string())
        .status();
    assert!(asked.unwrap().success());
    assert!(core.child.wait().unwrap().success());
}

/// Asks the API of a core, and gives the head and the body of its answer.
fn ask(port: u16, asked: &str) -> String {
    let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    write!(
        client,
        "{asked} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer pw\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut answer = String::new();
    client.read_to_string(&mut answer).unwrap();
    answer
}

#[test]
fn words_go_before_the_profile() {
    let home = Folder::new("words_go_before_the_profile");
    let port = free_port();
    let door = format!("127.0.0.1:{port}");
    fs::write(
        home.0.join("config.yaml"),
        "external-controller: 192.0.2.1:1\nsecret: other",
    )
    .unwrap();
    let mut command = program(&home, &["-ext-ctl", &door, "-secret", "pw"]);
    let mut child = command.stdout(Stdio::piped()).spawn().unwrap();
    let lines = BufReader::new(child.stdout.take().unwrap());
    let mut core = Running { child, lines };
    assert_eq!(core.wait_for("RESTful API listening at: "), door);
    assert!(ask(port, "GET /version").starts_with("HTTP/1.1 200 OK"));
}

#[test]
fn the_api_can_start_it_anew() {
    let home = Folder::new("the_api_can_start_it_anew");
    let port = free_port();
    let mut core = Running::start(&home, &format!("external-controller: 127.0.0.1:{port}"));
    core.wait_for("RESTful API listening at: ");
    // The new one reads what is there now.
    let profile = format!("external-controller: 127.0.0.1:{port}\nrules: ['MATCH,REJECT']");
    fs::write(home.0.join("config.yaml"), profile).unwrap();
    assert!(ask(port, "POST /restart").ends_with("{\"status\":\"ok\"}\n"));
    core.wait_for("RESTful API listening at: ");
    assert!(ask(port, "GET /rules").contains("REJECT"));
}

/// Goes to real pages. Only machines of CI are sure to have a way to them.
#[test]
fn the_web_is_there() {
    if env::var_os("CI").is_none() {
        return;
    }
    let dns = |servers: &str| {
        format!(
            "dns: {{enable: true, default-nameserver: [1.1.1.1, 8.8.8.8], nameserver: [{servers}]}}"
        )
    };
    for (name, dns) in [
        ("system", String::new()),
        ("udp", dns("1.1.1.1, 8.8.8.8")),
        ("tcp", dns("'tcp://1.1.1.1', 'tcp://8.8.8.8'")),
        ("tls", dns("'tls://one.one.one.one', 'tls://dns.google'")),
        (
            "https",
            dns("'https://cloudflare-dns.com/dns-query', 'https://dns.google/dns-query'"),
        ),
    ] {
        let home = Folder::new(&format!("the_web_is_there_{name}"));
        let (port, door) = (free_port(), free_port());
        let mut core = Running::start(
            &home,
            &format!("mixed-port: {port}\nexternal-controller: 127.0.0.1:{door}\n{dns}"),
        );
        core.wait_for("Mixed(http+socks) proxy listening at: ");
        // The way that groups find out which proxy is the fastest.
        let page = "https://www.gstatic.com/generate_204&timeout=20000&expected=204";
        let delay = ask(door, &format!("GET /proxies/DIRECT/delay?url={page}"));
        assert!(delay.contains("{\"delay\":"), "{name}: {delay}");
        for (proxy, page) in [
            ("http", "http://example.com/"),
            ("http", "https://example.com/"),
            ("socks4a", "https://example.com/"),
            ("socks5h", "https://example.com/"),
        ] {
            let output = Command::new("curl")
                .args(["--silent", "--show-error", "--fail", "--noproxy", ""])
                .args(["--max-time", "20", "--retry", "3", "--retry-all-errors"])
                .args(["--proxy", &format!("{proxy}://127.0.0.1:{port}"), page])
                .output()
                .unwrap();
            let why = String::from_utf8_lossy(&output.stderr).into_owned();
            assert!(output.status.success(), "{name} {proxy} {page}: {why}");
            assert!(
                text(&output).contains("Example Domain"),
                "{name} {proxy} {page}"
            );
            core.wait_for("using DIRECT");
        }
    }
}
