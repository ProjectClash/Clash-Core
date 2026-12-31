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
use clash_core::geo::{FetchError, Geo, Host, Request};
use clash_core::{Core, Error, log};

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
            (text, file)
        }
        (text, _) => {
            let text = clash_core::from_base64(text)
                .map_err(|why| fatal("Initial configuration error")(&why))?;
            (text, home.join("config.yaml"))
        }
    };
    let config = read(&text, home, keys);
    if flags.has("t") {
        let shown = shown.display();
        return match config {
            Ok(_) => {
                println!("configuration file {shown} test is successful");
                Ok(())
            }
            Err(why) => {
                say(LogLevel::Error, &why.to_string());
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
    runtime.block_on(serve(config));
    Ok(())
}

/// Runs a core until the system asks it to stop.
async fn serve(config: Config) {
    for why in &config.warnings {
        say(LogLevel::Warning, why);
    }
    let mut core = Core::new(config);
    let tunnel = Arc::clone(&core.tunnel);
    let mut lines = tunnel.log.listen();
    let writer = tokio::spawn(async move {
        use tokio::sync::broadcast::error::RecvError;
        loop {
            match lines.recv().await {
                Ok(line) if tunnel.log.shows(line.level) => say(line.level, &line.text),
                Ok(_) => {}
                Err(RecvError::Lagged(count)) => {
                    say(LogLevel::Warning, &format!("{count} lines were left out"));
                }
                Err(RecvError::Closed) => break,
            }
        }
    });
    core.open().await;
    asked_to_stop().await;
    drop(core);
    writer.abort();
}

#[cfg(unix)]
async fn asked_to_stop() {
    use tokio::signal::unix::{SignalKind, signal};
    // Without a handler the system ends the program by itself, which is as good.
    if let (Ok(mut one), Ok(mut other)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) {
        tokio::select! {
            _ = one.recv() => {}
            _ = other.recv() => {}
        }
    } else {
        std::future::pending::<()>().await;
    }
}

#[cfg(not(unix))]
async fn asked_to_stop() {
    if tokio::signal::ctrl_c().await.is_err() {
        std::future::pending::<()>().await;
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
        geo: Geo::in_folder(home.clone(), Arc::new(Web)),
        home,
        safe_paths,
        keys,
        addresses: if_addrs::get_if_addrs()
            .ok()
            .map(|all| all.iter().map(if_addrs::Interface::ip).collect()),
    };
    Config::new(profile, &surroundings)
}

/// The way to files on the web.
struct Web;

impl Host for Web {
    fn fetch(&self, _: &Request, _: &mut dyn Write) -> Result<(), FetchError> {
        Err(FetchError::NoAnswer(
            "downloads are not supported yet".to_owned(),
        ))
    }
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
