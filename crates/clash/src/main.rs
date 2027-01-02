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
    match run(&flags) {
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

fn run(flags: &Flags) -> Result<(), (LogLevel, String)> {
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
    // `file` is where the text is from, if it is from one.
    let read = |text: &[u8], file: Option<&Path>| match file {
        // Someone may be writing it just now.
        Some(file) if text.is_empty() => {
            Err(format!("configuration file {} is empty", file.display()))
        }
        None if text.is_empty() => Err("the configuration is empty".to_owned()),
        _ => read(text, home.clone(), keys.clone()).map_err(|why| why.to_string()),
    };
    let read_again = |file: &Path| {
        let text = fs::read(file).map_err(|why| why.to_string())?;
        read(&text, Some(file))
    };
    let config = read(&text, place.as_deref());
    if flags.has("t") {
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

fn read(text: &[u8], home: PathBuf, keys: Keys) -> Result<Config, Error> {
    let profile = Profile::read_encrypted(text, &keys)?;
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
