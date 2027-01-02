//! Runs this core and mihomo one after the other on this machine, with the same profile, and compares them.

mod core;
mod files;
mod load;
mod profile;
mod report;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};
use std::{env, thread};

use crate::core::{Binaries, Running};
use crate::load::{Servers, Target};
use crate::report::{Better, Report};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

const USAGE: &str = "\
Usage: cargo run --release --manifest-path bench/Cargo.toml -- [OPTION]...

  --runs N       how often each core is measured, 5 if left out
  --seconds N    how long data goes each time, 3 if left out
  --strict       ends with 3 if this core is worse in anything, for which it takes 6 runs or more
  --ours FILE    a program to measure in place of this core, as it is here
  --theirs FILE  a program to measure in place of mihomo: an older build of this core, for one
";

/// How many connections are open and quiet when memory is looked at.
const QUIET: [usize; 2] = [500, 2_000];
/// How many connections carry data at the same time, for the cases with many.
const MANY: usize = 64;
/// How many connections are made one after the other, to see how long one takes.
const ALONE: usize = 2_000;
/// How many are made by several at the same time, to see how many there can be.
const CROWD: usize = 10_000;

struct Options {
    runs: usize,
    time: Duration,
    is_strict: bool,
    ours: Option<PathBuf>,
    theirs: Option<PathBuf>,
}

fn main() -> ExitCode {
    let options = match options(env::args().skip(1)) {
        Ok(Some(options)) => options,
        Ok(None) => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(why) => {
            eprint!("{why}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(&options) {
        Ok(is_worse) if is_worse && options.is_strict => ExitCode::from(3),
        Ok(_) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("{why}");
            ExitCode::FAILURE
        }
    }
}

fn options(mut words: impl Iterator<Item = String>) -> Result<Option<Options>> {
    let mut options = Options {
        runs: 5,
        time: Duration::from_secs(3),
        is_strict: false,
        ours: None,
        theirs: None,
    };
    while let Some(word) = words.next() {
        if matches!(word.as_str(), "-h" | "--help") {
            return Ok(None);
        }
        let mut value = || words.next().ok_or(format!("{word} needs a value"));
        match word.as_str() {
            "--runs" => options.runs = value()?.parse::<usize>()?.max(1),
            "--seconds" => options.time = Duration::from_secs(value()?.parse::<u64>()?.max(1)),
            "--strict" => options.is_strict = true,
            "--ours" => options.ours = Some(value()?.into()),
            "--theirs" => options.theirs = Some(value()?.into()),
            _ => return Err(format!("{word} is not known").into()),
        }
    }
    if options.is_strict && options.runs < report::STRICT {
        return Err(format!("--strict needs --runs {} or more", report::STRICT).into());
    }
    Ok(Some(options))
}

/// Gives whether this core is worse in anything.
fn run(options: &Options) -> Result<bool> {
    files::raise()?;
    let binaries = Binaries::find(options.ours.clone(), options.theirs.clone())?;
    let servers = Servers::start()?;
    let mut report = Report::default();
    for run in 0..options.runs {
        // What the machine does meanwhile should not always hit the same one.
        let order = if run % 2 == 0 { [0, 1] } else { [1, 0] };
        for side in order {
            eprintln!(
                "run {} of {}: {}",
                run + 1,
                options.runs,
                binaries.name(side)
            );
            let mut add = |what: &str, unit, better, value| {
                report.add(side, what, unit, better, value);
            };
            let in_step = |step| move |why| format!("{step}: {why}");
            reading(&binaries, side, &servers, &mut add).map_err(in_step("reading"))?;
            let core = binaries.start(side, &profile::small(servers.address), &servers.echo)?;
            traffic(Some(&core), &servers, options.time, &mut add).map_err(in_step("traffic"))?;
            drop(core);
            quiet(&binaries, side, &servers, &mut add).map_err(in_step("quiet"))?;
            matching(&binaries, side, &servers, &mut add).map_err(in_step("matching"))?;
        }
        let mut add = |what: &str, unit, better, value| report.add(2, what, unit, better, value);
        traffic(None, &servers, options.time, &mut add)?;
    }
    print!("{}", report::machine());
    let Options { runs, time, .. } = options;
    println!("{runs} runs, data for {} s each time", time.as_secs());
    println!("\n{}", report.table(&binaries.names));
    Ok(report.is_worse())
}

type Add<'a> = &'a mut dyn FnMut(&str, &'static str, Better, f64);

/// How long it takes to read a profile, with the start and the end of the program.
fn reading(binaries: &Binaries, side: usize, servers: &Servers, add: Add) -> Result<()> {
    for (what, text) in [
        ("read a small profile", profile::small(servers.address)),
        ("read a large profile", profile::large(servers.address)),
    ] {
        let time = binaries.only_read(side, &text)?;
        add(what, "ms", Better::Less, time.as_secs_f64() * 1e3);
    }
    Ok(())
}

/// Data and new connections through `DIRECT`, or without a core, which is as much as this machine and the load allow.
fn traffic(core: Option<&Running>, servers: &Servers, time: Duration, add: Add) -> Result<()> {
    let port = core.map(|core| core.port);
    let cpu = || core.map(Running::cpu).transpose();
    // Whatever is made only once is not what is looked for.
    load::alone(port, Target::address(&servers.echo), 200)?;

    for (count, how) in [(1, "1 connection"), (MANY, "64 connections")] {
        for way in ["down", "up"] {
            let before = cpu()?;
            let flow = match way {
                "down" => load::down(port, servers, count, time),
                _ => load::up(port, servers, count, time),
            };
            let (bytes, took) = flow.map_err(|why| format!("{way}, {how}: {why}"))?;
            let cpu = cpu()?.zip(before).map(|(after, before)| after - before);
            let gb = bytes as f64 / 1e9;
            let what = format!("{way}, {how}");
            add(&what, "GB/s", Better::More, gb / took.as_secs_f64());
            if let Some(cpu) = cpu {
                let what = format!("{what}: CPU");
                add(&what, "s/GB", Better::Less, cpu.as_secs_f64() / gb);
            }
        }
    }

    let mut times = load::alone(port, Target::address(&servers.echo), ALONE)?;
    times.sort_unstable();
    for (what, at) in [
        ("first byte of a new connection, median", ALONE / 2),
        (
            "first byte of a new connection, 99 of 100",
            ALONE * 99 / 100,
        ),
    ] {
        add(what, "µs", Better::Less, times[at].as_secs_f64() * 1e6);
    }
    let took = load::crowd(port, Target::address(&servers.echo), CROWD)?;
    add(
        "new connections",
        "per s",
        Better::More,
        CROWD as f64 / took.as_secs_f64(),
    );
    Ok(())
}

/// Memory with connections that are open and say nothing.
fn quiet(binaries: &Binaries, side: usize, servers: &Servers, add: Add) -> Result<()> {
    let core = binaries.start(side, &profile::small(servers.address), &servers.echo)?;
    let mut look = |core: &Running, what: &str| -> Result<()> {
        let (own, all) = core.memory()?;
        add(&format!("memory, {what}"), "MB", Better::Less, own);
        add(
            &format!("memory with shared, {what}"),
            "MB",
            Better::Less,
            all,
        );
        Ok(())
    };
    thread::sleep(Duration::from_secs(3));
    look(&core, "no connection")?;
    let files = core.files()?;
    let mut open = Vec::new();
    for count in QUIET {
        while open.len() < count {
            open.push(load::quiet(Some(core.port), servers.quiet, open.len())?);
        }
        thread::sleep(Duration::from_secs(3));
        look(&core, &format!("{count} quiet connections"))?;
        if !load::are_open(&open)? {
            return Err("the core closed connections that were quiet".into());
        }
    }
    let files = (core.files()?.saturating_sub(files)) as f64 / open.len() as f64;
    drop(open);
    servers.let_go();
    thread::sleep(Duration::from_secs(10));
    look(&core, "10 s after they are closed")?;
    add(
        "files open for each connection",
        "files",
        Better::Less,
        files,
    );
    Ok(())
}

/// What it costs to find the way for a connection: with no rule but the last, and with many before it.
fn matching(binaries: &Binaries, side: usize, servers: &Servers, add: Add) -> Result<()> {
    let mut cost = Vec::new();
    for (what, text) in [
        ("small", profile::small(servers.address)),
        ("large", profile::large(servers.address)),
    ] {
        let core = binaries.start(side, &text, &servers.echo)?;
        load::crowd(Some(core.port), Target::name(&servers.echo), 1_000)?;
        let before = core.cpu()?;
        load::crowd(Some(core.port), Target::name(&servers.echo), CROWD)?;
        let each = (core.cpu()? - before).as_secs_f64() * 1e6 / CROWD as f64;
        add(
            &format!("CPU for a new connection, {what} profile"),
            "µs",
            Better::Less,
            each,
        );
        cost.push(each);
        if what == "large" {
            let (own, _) = core.memory()?;
            add("memory, large profile", "MB", Better::Less, own);
        }
    }
    add(
        "of it for the rules of the large profile",
        "µs",
        Better::Less,
        (cost[1] - cost[0]).max(0.0),
    );
    Ok(())
}

/// Waits until `done` says so.
fn wait_for(what: &str, mut done: impl FnMut() -> Result<bool>) -> Result<()> {
    let start = Instant::now();
    while !done()? {
        if start.elapsed() > Duration::from_secs(60) {
            return Err(format!("waited a minute for {what}").into());
        }
        thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_wants_enough_runs() {
        let read = |words: &str| options(words.split_whitespace().map(str::to_owned));
        assert!(read("--strict").is_err());
        assert!(read("--strict --runs 5").is_err());
        assert!(read("--runs 6 --strict").unwrap().unwrap().is_strict);
        assert_eq!(read("--runs 1").unwrap().unwrap().runs, 1);
        assert!(read("--help").unwrap().is_none());
        assert!(read("--runs").is_err() && read("--runs x").is_err() && read("x").is_err());
    }

    /// Only of what there is for each second more is better.
    #[test]
    fn every_line_knows_what_is_better() {
        let servers = Servers::start().unwrap();
        let mut all = Vec::new();
        let mut add = |what: &str, unit, better, value: f64| {
            assert!(value > 0.0 && value.is_finite(), "{what}: {value}");
            all.push((what.to_owned(), unit, better));
        };
        traffic(None, &servers, Duration::from_millis(50), &mut add).unwrap();
        assert_eq!(all.len(), 7);
        for (what, unit, better) in all {
            let is_more = ["GB/s", "per s"].contains(&unit);
            assert_eq!(better == Better::More, is_more, "{what}");
        }
    }
}
