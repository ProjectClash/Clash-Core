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

/// Goes to real pages. Only machines of CI are sure to have a way to them.
#[test]
fn the_web_is_there() {
    if env::var_os("CI").is_none() {
        return;
    }
    let home = Folder::new("the_web_is_there");
    let port = free_port();
    let mut core = Running::start(&home, &format!("mixed-port: {port}"));
    core.wait_for("Mixed(http+socks) proxy listening at: ");
    for proxy in ["http", "socks4a", "socks5", "socks5h"] {
        for page in ["http://example.com/", "https://example.com/"] {
            let output = Command::new("curl")
                .args(["--silent", "--show-error", "--fail", "--noproxy", ""])
                .args(["--max-time", "20", "--retry", "3", "--retry-all-errors"])
                .args(["--proxy", &format!("{proxy}://127.0.0.1:{port}"), page])
                .output()
                .unwrap();
            let why = String::from_utf8_lossy(&output.stderr).into_owned();
            assert!(output.status.success(), "{proxy} {page}: {why}");
            assert!(text(&output).contains("Example Domain"), "{proxy} {page}");
            core.wait_for("using DIRECT");
        }
    }
}
