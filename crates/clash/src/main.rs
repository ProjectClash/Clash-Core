//! The Clash core as a program.

mod flags;

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::SystemTime;
use std::{env, fs, io};

use clash_core::age::Keys;
use clash_core::config::raw::{LogLevel, Profile};
use clash_core::config::{Config, Surroundings};
use clash_core::geo::Geo;
use clash_core::{Core, DirectWeb, Error, log};

use flags::{Flags, Stop};

fn main() -> ExitCode {
    let flags = match Flags::read(env::args().skip(1), |name| env::var(name).ok()) {
        Ok(flags) => flags,
        Err(Stop::Help) => {
            eprint!("{}", flags::usage());
            return ExitCode::SUCCESS;
        }
        Err(Stop::Wrong(why)) => {
            eprint!("{why}\n{}", flags::usage());
            return ExitCode::from(2);
        }
    };
    if flags.has("v") {
        let (system, machine) = (env::consts::OS, env::consts::ARCH);
        println!("Clash Core {} {system} {machine}", clash_core::VERSION);
        return ExitCode::SUCCESS;
    }
    match run(flags) {
        Ok(()) => ExitCode::SUCCESS,
        Err((level, why)) => {
            say(level, &why);
            ExitCode::FAILURE
        }
    }
}

/// Writes a line of the log.
fn say(level: LogLevel, text: &str) {
    // Nobody can be told that nobody can be told.
    let _ = writeln!(
        io::stdout(),
        "{}",
        log::written(SystemTime::now(), level, text)
    );
}

fn run(flags: Flags) -> Result<(), (LogLevel, String)> {
    let fatal = |what: &'static str| {
        move |why: &dyn ToString| (LogLevel::Error, format!("{what}: {}", why.to_string()))
    };
    let home = match flags.value("d") {
        "" => usual_home(),
        home => absolute(home),
    };
    let keys = match flags.value("age-secret-key") {
        "" => Keys::default(),
        keys => Keys::read(keys).map_err(|why| fatal("Parse age-secret-key error")(&why))?,
    };
    let mut place = None;
    let (text, shown) = match (flags.value("config"), flags.value("f")) {
        ("", "-") => {
            let mut text = Vec::new();
            (io::stdin().read_to_end(&mut text))
                .map_err(|why| fatal("Initial configuration error")(&why))?;
            (text, home.join("config.yaml"))
        }
        ("", file) => {
            let file = match file {
                "" => home.join("config.yaml"),
                file => absolute(file),
            };
            first_start(&home, &file)
                .map_err(|why| fatal("Initial configuration directory error")(&why))?;
            let text = fs::read(&file).map_err(|why| fatal("Parse config error")(&why))?;
            place = Some(file.clone());
            (text, file)
        }
        (text, _) => {
            let text = clash_core::from_base64(text)
                .map_err(|why| fatal("Initial configuration error")(&why))?;
            (text, home.join("config.yaml"))
        }
    };
    let only_tests = flags.has("t");
    // The whole profile may be one of them.
    drop(flags);
    // `file` is where the text is from, if it is from one.
    let read = |text: Vec<u8>, file: Option<&Path>| match file {
        // Someone may be writing it just now.
        Some(file) if text.is_empty() => {
            Err(format!("configuration file {} is empty", file.display()))
        }
        None if text.is_empty() => Err("the configuration is empty".to_owned()),
        _ => read(text, home.clone(), keys.clone()).map_err(|why| why.to_string()),
    };
    let read_again = |file: &Path| {
        let text = fs::read(file).map_err(|why| why.to_string())?;
        read(text, Some(file))
    };
    let config = read(text, place.as_deref());
    if only_tests {
        let shown = shown.display();
        return match config {
            Ok(_) => {
                println!("configuration file {shown} test is successful");
                Ok(())
            }
            Err(why) => {
                say(LogLevel::Error, &why);
                println!("configuration file {shown} test failed");
                std::process::exit(1);
            }
        };
    }
    let config = config.map_err(|why| fatal("Parse config error")(&why))?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|why| fatal("Start error")(&why))?;
    runtime.block_on(serve(config, || place.as_deref().map(read_again)))
}

/// Says what is odd about a profile.
fn warn(config: &Config) {
    for why in &config.warnings {
        say(LogLevel::Warning, why);
    }
}

/// Runs a core until the system asks it to stop. `again` reads the profile once more, if it is in a file.
async fn serve(
    config: Config,
    again: impl Fn() -> Option<Result<Config, String>>,
) -> Result<(), (LogLevel, String)> {
    warn(&config);
    let core = Core::new(config).map_err(|why| (LogLevel::Error, why.to_string()))?;
    // Not the profile, which takes much room and may be replaced.
    let log = Arc::clone(&core.hub.now().log);
    let mut lines = log.listen();
    let writer = tokio::spawn(async move {
        use tokio::sync::broadcast::error::RecvError;
        loop {
            match lines.recv().await {
                Ok(line) if log.shows(line.level) => say(line.level, &line.text),
                Ok(_) => {}
                Err(RecvError::Lagged(count)) => {
                    say(LogLevel::Warning, &format!("{count} lines were left out"));
                }
                Err(RecvError::Closed) => break,
            }
        }
    });
    let mut signals = Signals::new();
    core.open().await;
    while signals.next().await == Asked::ToReadAgain {
        // It may have to fetch a file, for which this thread cannot wait.
        let changed = match tokio::task::block_in_place(&again) {
            None => continue,
            Some(Ok(config)) => {
                warn(&config);
                core.change(config).await.map_err(|why| why.to_string())
            }
            Some(Err(why)) => Err(why),
        };
        match changed {
            Ok(()) => say(LogLevel::Info, "The profile was read again"),
            Err(why) => say(LogLevel::Error, &format!("Parse config error: {why}")),
        }
    }
    core.close().await;
    writer.abort();
    Ok(())
}

/// What the system asks for.
#[derive(PartialEq, Eq)]
#[cfg_attr(not(unix), allow(dead_code, reason = "nobody can ask for it"))]
enum Asked {
    ToStop,
    ToReadAgain,
}

/// Without them the system ends the program by itself, which is as good.
#[cfg(unix)]
struct Signals(Option<[tokio::signal::unix::Signal; 3]>);

#[cfg(unix)]
impl Signals {
    fn new() -> Self {
        use tokio::signal::unix::{SignalKind, signal};
        let kinds = [
            SignalKind::terminate(),
            SignalKind::interrupt(),
            SignalKind::hangup(),
        ];
        let [Ok(end), Ok(stop), Ok(again)] = kinds.map(signal) else {
            return Self(None);
        };
        Self(Some([end, stop, again]))
    }

    async fn next(&mut self) -> Asked {
        let Some([end, stop, again]) = &mut self.0 else {
            return std::future::pending().await;
        };
        tokio::select! {
            _ = end.recv() => Asked::ToStop,
            _ = stop.recv() => Asked::ToStop,
            _ = again.recv() => Asked::ToReadAgain,
        }
    }
}

#[cfg(not(unix))]
struct Signals;

#[cfg(not(unix))]
impl Signals {
    fn new() -> Self {
        Self
    }

    async fn next(&mut self) -> Asked {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
        Asked::ToStop
    }
}

/// Makes of a profile what the core works with. Its text goes as soon as its fields are read.
fn read(text: Vec<u8>, home: PathBuf, keys: Keys) -> Result<Config, Error> {
    let profile = Profile::read_encrypted(&text, &keys)?;
    drop(text);
    let mut safe_paths: Vec<_> = env::var_os("SAFE_PATHS")
        .map(|all| env::split_paths(&all).collect())
        .unwrap_or_default();
    safe_paths.retain(|path: &PathBuf| !path.as_os_str().is_empty());
    if env::var("SKIP_SAFE_PATH_CHECK").is_ok_and(|value| value == "1" || value == "true") {
        safe_paths.push(PathBuf::from("/"));
    }
    let surroundings = Surroundings {
        geo: Geo::in_folder(home.clone(), Arc::new(DirectWeb)),
        home,
        safe_paths,
        keys,
        addresses: if_addrs::get_if_addrs()
            .ok()
            .map(|all| all.iter().map(if_addrs::Interface::ip).collect()),
    };
    Config::new(profile, &surroundings)
}

/// Where the core keeps its files if nobody says otherwise.
fn usual_home() -> PathBuf {
    let home = env::home_dir().unwrap_or_default().join(".config/clash");
    match env::var_os("XDG_CONFIG_HOME") {
        Some(all) if !home.exists() => PathBuf::from(all).join("clash"),
        _ => home,
    }
}

fn absolute(path: &str) -> PathBuf {
    env::current_dir().unwrap_or_default().join(path)
}

/// Makes the folder and a profile to begin with, if there are none.
fn first_start(home: &Path, file: &Path) -> Result<(), String> {
    fs::create_dir_all(home).map_err(|why| {
        let home = home.display();
        format!("can't create config directory {home}: {why}")
    })?;
    if !file.exists() {
        say(
            LogLevel::Info,
            "Can't find config, create a initial config file",
        );
        fs::write(file, "mixed-port: 7890")
            .map_err(|why| format!("can't create file {}: {why}", file.display()))?;
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::net::{TcpListener, TcpStream};
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::mpsc::{Receiver, channel};
    use std::time::{Duration, Instant};
    use std::{env, fs, process, thread};

    use super::{Flags, run};

    /// How long the text of a profile is. The allocators of Linux get what is as large as this from the system by itself, and
    /// give it back at once when it goes.
    const LONG: usize = 36 << 20;
    /// All else that the program takes for a profile that says next to nothing is far below this.
    const LIMIT: usize = LONG / 2;
    const PATIENCE: Duration = Duration::from_secs(60);

    /// A folder of its own, which is gone at the end.
    struct Folder(PathBuf);

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// How much memory of this process is in use, in bytes.
    fn in_use() -> usize {
        let status = fs::read_to_string("/proc/self/status").unwrap();
        let line = status.lines().find_map(|line| line.strip_prefix("VmRSS:"));
        let number = line.unwrap().trim().strip_suffix(" kB").unwrap();
        number.parse::<usize>().unwrap() * 1024
    }

    /// Starts the program within this process. It ends with the test.
    fn start(words: Vec<String>) {
        let flags = Flags::read(words, |_| None).unwrap();
        thread::spawn(move || run(flags));
    }

    fn free_port() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    }

    fn wait_until(what: &str, is_so: impl Fn() -> bool) {
        let end = Instant::now() + PATIENCE;
        while !is_so() {
            assert!(Instant::now() < end, "{what}");
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// A server that has no file for anybody. It tells how much memory was in use each time it was asked for one.
    fn web() -> (u16, Receiver<usize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (sender, asked) = channel();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = BufReader::new(stream.unwrap());
                let mut head = String::new();
                while !head.ends_with("\r\n\r\n") && stream.read_line(&mut head).unwrap() > 0 {}
                sender.send(in_use()).unwrap();
                let answer = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
                stream.get_mut().write_all(answer).unwrap();
            }
        });
        (port, asked)
    }

    /// It is one test, as both would count what the other one holds.
    #[test]
    fn the_text_of_a_profile_goes_once_it_is_read() {
        let home = Folder(env::temp_dir().join(format!("clash-text-{}", process::id())));
        fs::create_dir_all(&home.0).unwrap();
        let write = |profile: &str| {
            let text = format!("{profile}\n#{}\n", "x".repeat(LONG));
            fs::write(home.0.join("config.yaml"), text).unwrap();
        };
        let read_again = || {
            let asked = Command::new("kill")
                .args(["-HUP", &process::id().to_string()])
                .status();
            assert!(asked.unwrap().success());
        };
        let before = in_use();
        let is_gone = |when: &str, now: usize| {
            let more = now.saturating_sub(before);
            assert!(more < LIMIT, "{when}: {more} bytes more, {LIMIT} at most");
        };
        let words = || vec!["-d".to_owned(), home.0.to_str().unwrap().to_owned()];
        let serves = |port| {
            let connects = || TcpStream::connect(("127.0.0.1", port)).is_ok();
            wait_until("the port does not open", connects);
        };
        // While something is made of the fields the core may wait for a file from the web, for a long time.
        let (web, asked) = web();
        let waits = format!(
            "geox-url: {{geosite: 'http://127.0.0.1:{web}/'}}\nrules: ['GEOSITE,a,DIRECT']"
        );

        let port = free_port();
        write(&format!("mixed-port: {port}"));
        start(words());
        serves(port);
        is_gone("at work", in_use());

        write(&waits);
        read_again();
        let now = asked.recv_timeout(PATIENCE).unwrap();
        is_gone("while it waits for a file", now);

        let port = free_port();
        write(&format!("mixed-port: {port}"));
        read_again();
        serves(port);
        is_gone("read again", in_use());

        // `mode: direct`, a new line, `#x`, and then `xxx` again and again.
        let text = format!("bW9kZTogZGlyZWN0CiN4{}", "eHh4".repeat(LONG / 3));
        start([words(), vec!["-config".to_owned(), text]].concat());
        let limit = before + LIMIT;
        wait_until("what came as a word stays", || in_use() < limit);
    }
}
