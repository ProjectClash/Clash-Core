//! The two programs: how they are built and started, and what the system says about them.

use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use std::{env, fs};

use crate::load::{self, Target};
use crate::{Result, wait_for};

/// Where both cores listen, one after the other. The profiles name it.
pub const PORT: u16 = 17_890;

/// Both get as many files as the system allows at all, as mihomo takes them by itself and this core does not yet.
const RAISED: &str = "ulimit -n \"$(ulimit -Hn)\" && exec \"$0\" \"$@\"";

pub struct Binaries {
    files: [PathBuf; 2],
    pub names: [String; 2],
    folder: PathBuf,
}

impl Binaries {
    /// Builds what is not given: this core as it is here, and mihomo in the version that `parity/` compares with.
    pub fn find(ours: Option<PathBuf>, theirs: Option<PathBuf>) -> Result<Self> {
        let here = Path::new(env!("CARGO_MANIFEST_DIR"));
        let root = here.parent().ok_or("bench/ is in no folder")?;
        let folder = here.join("target/work");
        fs::create_dir_all(&folder)?;
        let files = [
            ours.map_or_else(|| build_ours(root), Ok)?,
            theirs.map_or_else(|| build_mihomo(root, &folder), Ok)?,
        ]
        .map(|file| file.canonicalize().map_err(|why| (file, why)));
        let files = match files {
            [Ok(ours), Ok(theirs)] => [ours, theirs],
            [Err((file, why)), _] | [_, Err((file, why))] => {
                return Err(format!("{}: {why}", file.display()).into());
            }
        };
        let names = [version(&files[0])?, version(&files[1])?];
        Ok(Self {
            files,
            names,
            folder,
        })
    }

    pub fn name(&self, side: usize) -> &str {
        &self.names[side]
    }

    fn command(&self, side: usize, profile: &str) -> Result<Command> {
        let home = self.folder.join(["ours", "theirs"][side]);
        fs::create_dir_all(&home)?;
        let file = home.join("config.yaml");
        fs::write(&file, profile)?;
        let mut command = Command::new("sh");
        command
            .args(["-c", RAISED])
            .arg(&self.files[side])
            .arg("-d")
            .arg(&home)
            .arg("-f")
            .arg(&file)
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        Ok(command)
    }

    /// Has a core read a profile and end, and says how long that took.
    pub fn only_read(&self, side: usize, profile: &str) -> Result<Duration> {
        let mut command = self.command(side, profile)?;
        let start = Instant::now();
        let status = command.arg("-t").status()?;
        let took = start.elapsed();
        if !status.success() {
            return Err(format!("{} refuses the profile", self.names[side]).into());
        }
        Ok(took)
    }

    /// Starts a core, and waits until a connection to `echo` goes all the way. That it listens says less: mihomo closes what
    /// comes before all of it has started.
    pub fn start(&self, side: usize, profile: &str, echo: &[SocketAddr]) -> Result<Running> {
        if TcpStream::connect(("127.0.0.1", PORT)).is_ok() {
            return Err(format!("something listens on port {PORT} already").into());
        }
        let child = self.command(side, profile)?.spawn()?;
        let mut core = Running { child, port: PORT };
        wait_for("a core to pass something on", || {
            match core.child.try_wait()? {
                Some(status) => Err(format!("{} ended: {status}", self.names[side]).into()),
                None => Ok(load::alone(Some(PORT), Target::address(echo), 1).is_ok()),
            }
        })?;
        Ok(core)
    }
}

fn build_ours(root: &Path) -> Result<PathBuf> {
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    ran(Command::new(cargo).current_dir(root).args([
        "build",
        "--release",
        "--locked",
        "-p",
        "clash",
    ]))?;
    let target = env::var_os("CARGO_TARGET_DIR").map_or(root.join("target"), |to| root.join(to));
    Ok(target.join("release/clash"))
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
    let file = folder.join(format!("mihomo-{version}"));
    if !file.exists() {
        let named = format!("-w -s -X {MODULE}/constant.Version={version}");
        ran(Command::new("go")
            .current_dir(source)
            .env("CGO_ENABLED", "0")
            .args(["build", "-trimpath", "-tags", "with_gvisor", "-ldflags"])
            .args([&named, "-o"])
            .args([&file, Path::new(".")]))?;
    }
    Ok(file)
}

fn version(file: &Path) -> Result<String> {
    let all = said(Command::new(file).arg("-v"))?;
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
    child: Child,
    pub port: u16,
}

impl Running {
    fn proc(&self, file: &str) -> Result<String> {
        let path = format!("/proc/{}/{file}", self.child.id());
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
        let path = format!("/proc/{}/fd", self.child.id());
        Ok(fs::read_dir(path)?.count())
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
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
    fn memory_is_in_millions_of_bytes() {
        let status = "Name:\ta\nVmRSS:\t    2000 kB\nRssAnon:\t    1000 kB\n";
        assert_eq!(field(status, "RssAnon:").unwrap(), 1.024);
        assert!(field(status, "RssFile:").is_err());
    }
}
