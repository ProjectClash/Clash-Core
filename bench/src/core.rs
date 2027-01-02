//! The two programs: how they are built and started, and what the system says about them.

use std::ffi::OsStr;
use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use std::{env, fs};

use crate::load::{self, Target};
use crate::relay::Way;
use crate::{Result, wait_for};

/// Where both cores listen, one after the other. The profiles name it.
pub const PORT: u16 = 17_890;

/// Starts a core and says which process it is. It ends with the program that holds the other end of the input, however that
/// ends, so that none is left behind on the port. What a terminal sends to all at once is not for this one.
const WATCHED: &str = r#"trap '' HUP INT QUIT TERM; "$0" "$@" >"$LOG" 2>&1 & exec 2>/dev/null; echo $!; read -r _; kill -9 $!; wait $!"#;
/// What the folders of both are called.
const SIDES: [&str; 2] = ["ours", "theirs"];
/// How much of what a core said is shown if it fails.
const LAST_LINES: usize = 10;

pub struct Binaries {
    files: [PathBuf; 2],
    pub names: [String; 2],
    /// Only this run has it, so that another one changes nothing here.
    folder: PathBuf,
}

impl Binaries {
    /// Builds what is not given: this core as it is here, and mihomo in the version that `parity/` compares with.
    pub fn find(ours: Option<PathBuf>, theirs: Option<PathBuf>) -> Result<Self> {
        // What is given may be where the other one is built, so that it is read first.
        let read = |file: Option<PathBuf>| {
            let read =
                |file: PathBuf| fs::read(&file).map_err(|why| format!("{}: {why}", file.display()));
            file.map(read).transpose()
        };
        let (ours, theirs) = (read(ours)?, read(theirs)?);
        // `cargo run` says where it was started. What was compiled in may be another copy of the repository.
        let here = env::var_os("CARGO_MANIFEST_DIR");
        let here = here.map_or(env!("CARGO_MANIFEST_DIR").into(), PathBuf::from);
        let root = here.parent().ok_or("bench/ is in no folder")?;
        let target = here.join("target");
        fs::create_dir_all(&target)?;
        let both = [
            ours.map_or_else(|| Ok(fs::read(build_ours(root)?)?), Ok::<_, crate::Error>)?,
            theirs.map_or_else(
                || Ok(fs::read(build_mihomo(root, &target)?)?),
                Ok::<_, crate::Error>,
            )?,
        ];
        Self::keep(&target.join(format!("run-{}", std::process::id())), &both)
    }

    /// Writes both programs into a folder. How many pages of its file a program has depends on how the system came to keep that
    /// file, so that both come there in the same way: one program in two files differed by 1 MB, always.
    fn keep(folder: &Path, both: &[Vec<u8>; 2]) -> Result<Self> {
        let files = SIDES.map(|side| folder.join(side).join("core"));
        for (file, bytes) in files.iter().zip(both) {
            fs::create_dir_all(file.parent().ok_or("no folder")?)?;
            fs::write(file, bytes)?;
            fs::set_permissions(file, fs::Permissions::from_mode(0o755))?;
        }
        let names = [version(&files[0])?, version(&files[1])?];
        Ok(Self {
            files,
            names,
            folder: folder.to_owned(),
        })
    }

    pub fn name(&self, side: usize) -> &str {
        &self.names[side]
    }

    /// The folder of a core, with this profile in it.
    fn home(&self, side: usize, profile: &str) -> Result<PathBuf> {
        let home = self.folder.join(SIDES[side]);
        fs::create_dir_all(&home)?;
        fs::write(home.join("config.yaml"), profile)?;
        Ok(home)
    }

    /// Says what went wrong with a core, and what it said last.
    fn failed(&self, side: usize, what: &str) -> crate::Error {
        let log = self.folder.join(SIDES[side]).join("log");
        let log = fs::read(log).unwrap_or_default();
        let log = String::from_utf8_lossy(&log);
        let lines: Vec<_> = log.lines().collect();
        let last = lines[lines.len().saturating_sub(LAST_LINES)..].join("\n");
        format!("{} {what}:\n{last}", self.names[side]).into()
    }

    /// Has a core read a profile and end, and says how long that took.
    pub fn only_read(&self, side: usize, profile: &str) -> Result<Duration> {
        let home = self.home(side, profile)?;
        let log = fs::File::create(home.join("log"))?;
        let mut command = alone(&self.files[side]);
        (command.arg("-d").arg(&home).arg("-t"))
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log);
        let start = Instant::now();
        let status = command.status()?;
        let took = start.elapsed();
        if status.success() {
            Ok(took)
        } else {
            Err(self.failed(side, "refuses the profile"))
        }
    }

    /// Starts a relay that is no more than that, as a program of its own, so that its time is its own as well.
    pub fn relay(&self, way: Way, echo: &[SocketAddr]) -> Result<Running> {
        let mut command = alone("sh");
        command.args(["-c", WATCHED]).arg(env::current_exe()?);
        command.args(["--relay", way.name()]);
        command.env("LOG", self.folder.join("relay.log"));
        Self::ready(&mut command, echo, || "the relay ended".into())
    }

    /// Starts a core, and waits until a connection to `echo` goes all the way. That it listens says less: mihomo closes what
    /// comes before all of it has started.
    pub fn start(&self, side: usize, profile: &str, echo: &[SocketAddr]) -> Result<Running> {
        let home = self.home(side, profile)?;
        let mut command = alone("sh");
        command.args(["-c", WATCHED]).arg(&self.files[side]);
        command.arg("-d").arg(&home).env("LOG", home.join("log"));
        Self::ready(&mut command, echo, || self.failed(side, "ended"))
    }

    fn ready(
        command: &mut Command,
        echo: &[SocketAddr],
        ended: impl Fn() -> crate::Error,
    ) -> Result<Running> {
        if TcpStream::connect(("127.0.0.1", PORT)).is_ok() {
            return Err(format!("something listens on port {PORT} already").into());
        }
        let core = Running::watched(command)?;
        wait_for("a core to pass something on", || {
            if core.is_over() {
                return Err(ended());
            }
            Ok(load::alone(Some(PORT), Target::address(echo), 1).is_ok())
        })?;
        Ok(core)
    }
}

impl Drop for Binaries {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.folder);
    }
}

/// A command that knows nothing of whoever runs this. Both cores take a profile of the user out of variables, and would run it.
fn alone(program: impl AsRef<OsStr>) -> Command {
    let mut command = Command::new(program);
    command.env_clear();
    command.envs(env::var_os("PATH").map(|path| ("PATH", path)));
    command
}

/// Builds this core, and asks where it is: settings of cargo may put it anywhere.
fn build_ours(root: &Path) -> Result<PathBuf> {
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let said = said(Command::new(cargo).current_dir(root).args([
        "build",
        "--release",
        "--locked",
        "--message-format=json-render-diagnostics",
        "-p",
        "clash",
    ]))?;
    program(&said).ok_or("cargo does not say where the program is".into())
}

/// Finds the last program in what cargo says.
fn program(said: &str) -> Option<PathBuf> {
    let (_, rest) = said.rsplit_once(r#""executable":""#)?;
    let (mut path, mut letters) = (String::new(), rest.chars());
    loop {
        match letters.next()? {
            '"' => return Some(path.into()),
            '\\' => path.push(letters.next().filter(|one| r#""\/"#.contains(*one))?),
            one => path.push(one),
        }
    }
}

/// The level of x86-64 that mihomo is built for. Its usual release wants the third one. Where the CPU has less, people take
/// the one for all.
fn level() -> Option<&'static str> {
    let cpus = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let flags = cpus.lines().find(|line| line.starts_with("flags"));
    let flags: Vec<_> = flags.unwrap_or_default().split_whitespace().collect();
    let is_third = ["avx2", "bmi2", "fma", "abm", "movbe"]
        .iter()
        .all(|flag| flags.contains(flag));
    cfg!(target_arch = "x86_64").then_some(if is_third { "v3" } else { "v1" })
}

/// What `parity/oracle` is built with is mihomo as a library, whose sums `go.sum` holds there. The program is built out
/// of the same folder, as `go` says it is, with the flags of its releases.
fn build_mihomo(root: &Path, folder: &Path) -> Result<PathBuf> {
    const MODULE: &str = "github.com/metacubex/mihomo";
    let oracle = root.join("parity/oracle");
    let go = || {
        let mut go = Command::new("go");
        go.current_dir(&oracle);
        go
    };
    ran(go().args(["mod", "download", MODULE]))?;
    let source = said(go().args(["list", "-m", "-f", "{{.Dir}}", MODULE]))?;
    let version = said(go().args(["list", "-m", "-f", "{{.Version}}", MODULE]))?;
    let level = level().unwrap_or_default();
    let file = folder.join(format!("mihomo-{version}{level}"));
    if !file.exists() {
        let named = format!("-w -s -X {MODULE}/constant.Version={version}");
        ran(Command::new("go")
            .current_dir(source)
            .env("CGO_ENABLED", "0")
            .env("GOAMD64", level)
            .args(["build", "-trimpath", "-tags", "with_gvisor", "-ldflags"])
            .args([&named, "-o"])
            .args([&file, Path::new(".")]))?;
    }
    Ok(file)
}

fn version(file: &Path) -> Result<String> {
    let all = said(alone(file).arg("-v"))?;
    Ok(all.lines().next().unwrap_or_default().trim().to_owned())
}

/// Runs a command, whose words go where those of this program go.
fn ran(command: &mut Command) -> Result<()> {
    let status =
        (command.stdout(Stdio::null()).status()).map_err(|why| format!("{command:?}: {why}"))?;
    if !status.success() {
        return Err(format!("{command:?}: {status}").into());
    }
    Ok(())
}

fn said(command: &mut Command) -> Result<String> {
    let output =
        (command.stderr(Stdio::inherit()).output()).map_err(|why| format!("{command:?}: {why}"))?;
    if !output.status.success() {
        return Err(format!("{command:?}: {}", output.status).into());
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

/// A core at work, which ends with this.
pub struct Running {
    shell: Child,
    core: u32,
    pub port: u16,
}

impl Running {
    /// `command` has to say which process the core is, and to end it when its input does.
    fn watched(command: &mut Command) -> Result<Self> {
        let mut shell = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut line = String::new();
        let said = shell.stdout.take().ok_or("no output")?;
        BufReader::new(said).read_line(&mut line)?;
        Ok(Self {
            shell,
            core: line.trim().parse()?,
            port: PORT,
        })
    }

    /// Whether it ended by itself. Nobody has asked for its end yet, so that the system still has a line for it.
    fn is_over(&self) -> bool {
        let stat = self.proc("stat").unwrap_or_default();
        stat.rsplit_once(')')
            .is_none_or(|(_, rest)| rest.trim_start().starts_with('Z'))
    }

    fn proc(&self, file: &str) -> Result<String> {
        let path = format!("/proc/{}/{file}", self.core);
        fs::read_to_string(&path).map_err(|why| format!("{path}: {why}").into())
    }

    /// How long its threads have been at work, for itself and in the system.
    pub fn cpu(&self) -> Result<Duration> {
        cpu(&self.proc("stat")?)
    }

    /// Memory in MB: what is its own and cannot be read from a file again, and all that is there.
    pub fn memory(&self) -> Result<(f64, f64)> {
        let status = self.proc("status")?;
        Ok((field(&status, "RssAnon:")?, field(&status, "VmRSS:")?))
    }

    /// How many files and connections it has open.
    pub fn files(&self) -> Result<usize> {
        let path = format!("/proc/{}/fd", self.core);
        Ok(fs::read_dir(path)?.count())
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        drop(self.shell.stdin.take());
        let _ = self.shell.wait();
    }
}

fn cpu(stat: &str) -> Result<Duration> {
    // The name of a program may hold anything, and is in brackets. Linux counts in hundredths here, whatever it does inside.
    let (_, rest) = stat.rsplit_once(')').ok_or("no name in stat")?;
    let fields: Vec<_> = rest.split_ascii_whitespace().collect();
    let [user, system] = [11, 12].map(|at| fields.get(at).and_then(|ticks| ticks.parse().ok()));
    let ticks: u64 = user
        .zip(system)
        .map(|(user, system): (u64, u64)| user + system)
        .ok_or("no times in stat")?;
    Ok(Duration::from_millis(ticks * 10))
}

fn field(status: &str, name: &str) -> Result<f64> {
    let line = status.lines().find_map(|line| line.strip_prefix(name));
    let kb = line.and_then(|line| line.trim().strip_suffix("kB")?.trim().parse::<f64>().ok());
    Ok(kb.ok_or(format!("no {name} in status"))? * 1024.0 / 1e6)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_time_is_found_whatever_the_name() {
        let stat = "7 (a) b (c) S 1 7 7 0 -1 4194560 100 0 0 0 150 25 0 0 20 0 3 0 5 0 0";
        assert_eq!(cpu(stat).unwrap(), Duration::from_millis(1_750));
        assert!(cpu("7 (a) S 1").is_err());
    }

    #[test]
    fn cargo_says_where_the_program_is() {
        let said = r#"{"executable":null}
{"executable":"/a \"b\"/c\\d/clash","fresh":true}
{"reason":"build-finished"}"#;
        assert_eq!(program(said).unwrap(), Path::new(r#"/a "b"/c\d/clash"#));
        assert_eq!(program(r#"{"executable":null}"#), None);
    }

    #[test]
    fn a_core_ends_with_this_and_is_seen_to_end() {
        let log = env::temp_dir().join(format!("bench-log-{}", std::process::id()));
        let start = |words: &[&str]| {
            let mut command = alone("sh");
            command.args(["-c", WATCHED]).args(words).env("LOG", &log);
            Running::watched(&mut command).unwrap()
        };
        let long = start(&["sleep", "1000"]);
        let is_there = |core: u32| Path::new(&format!("/proc/{core}")).exists();
        let core = long.core;
        assert!(is_there(core) && !long.is_over());
        assert!(long.files().unwrap() > 0 && long.memory().unwrap().1 > 0.0);
        // As when a terminal is closed.
        for signal in ["-HUP", "-INT", "-TERM"] {
            let shell = long.shell.id().to_string();
            assert!(
                Command::new("kill")
                    .args([signal, &shell])
                    .status()
                    .unwrap()
                    .success()
            );
        }
        drop(long);
        assert!(!is_there(core));
        let told = start(&["sh", "-c", "set; exit 1"]);
        wait_for("its end", || Ok(told.is_over())).unwrap();
        let told = fs::read_to_string(&log).unwrap();
        assert!(told.contains("PATH=") && !told.contains("CARGO"), "{told}");
        let short = start(&["sh", "-c", "echo no; exit 1"]);
        wait_for("its end", || Ok(short.is_over())).unwrap();
        assert_eq!(fs::read_to_string(&log).unwrap(), "no\n");
        fs::remove_file(&log).unwrap();
    }

    #[test]
    fn a_run_has_programs_of_its_own() {
        let folder = env::temp_dir().join(format!("bench-run-{}", std::process::id()));
        let program = |name: &str| format!("#!/bin/sh\necho {name}\necho more\n").into_bytes();
        let both = Binaries::keep(&folder, &[program("one"), program("two")]).unwrap();
        assert_eq!(both.names, ["one", "two"]);
        assert!(folder.exists());
        drop(both);
        assert!(!folder.exists());
        let why = Binaries::find(Some("/no/such/file".into()), None)
            .err()
            .unwrap();
        assert!(why.to_string().starts_with("/no/such/file: "), "{why}");
    }

    #[test]
    fn memory_is_in_millions_of_bytes() {
        let status = "Name:\ta\nVmRSS:\t    2000 kB\nRssAnon:\t    1000 kB\n";
        assert_eq!(field(status, "RssAnon:").unwrap(), 1.024);
        assert!(field(status, "RssFile:").is_err());
    }
}
