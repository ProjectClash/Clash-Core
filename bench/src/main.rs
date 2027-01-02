//! Runs this core and mihomo one after the other on this machine, with the same profile, and compares them.

mod core;
mod files;
mod load;
mod profile;
mod relay;
mod report;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};
use std::{env, thread};

use crate::core::{Binaries, Running};
use crate::load::{Servers, Target};
use crate::relay::Way;
use crate::report::{NO_CORE, Report};

type Error = Box<dyn std::error::Error + Send + Sync>;
type Result<T> = std::result::Result<T, Error>;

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
    // How this program starts itself once more.
    let mut words = env::args().skip(1);
    if words.next().as_deref() == Some("--relay") {
        let ended = relay::serve(&words.next().unwrap_or_default());
        return status(&ended.map(|()| false), false);
    }
    match options(env::args().skip(1)) {
        Ok(Some(options)) => status(&run(&options), options.is_strict),
        Ok(None) => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprint!("{why}\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// What this ends with, if this core is worse in anything or not.
fn status(is_worse: &Result<bool>, is_strict: bool) -> ExitCode {
    match is_worse {
        Ok(true) if is_strict => ExitCode::from(3),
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
    let mut report = Report::default();
    let ended = measure(options, &binaries, &mut report);
    // What was measured until something went wrong took minutes, and may say why.
    if !report.is_empty() {
        print!("{}", report::machine());
        let Options { runs, time, .. } = options;
        println!("{runs} runs, data for {} s each time", time.as_secs());
        if ended.is_err() {
            println!("\n**Not all of them went to their end.**");
        }
        println!("\n{}", report.table(&binaries.names));
    }
    ended.map(|()| report.is_worse())
}

fn measure(options: &Options, binaries: &Binaries, report: &mut Report) -> Result<()> {
    let servers = Servers::start()?;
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
            let mut add = |what: &str, unit, value| report.add(side, what, unit, value);
            // A core that ended says why in its log.
            let in_step =
                |step| move |why: Error| binaries.failed(side, &format!("failed at {step}: {why}"));
            reading(binaries, side, &servers, &mut add)?;
            let core = binaries.start(side, &profile::small(servers.address), &servers.echo)?;
            traffic(Some(&core), &servers, options.time, &mut add).map_err(in_step("traffic"))?;
            drop(core);
            quiet(binaries, side, &servers, &mut add).map_err(in_step("quiet"))?;
            matching(binaries, side, &servers, &mut add).map_err(in_step("matching"))?;
        }
        for (at, way) in Way::ALL.into_iter().enumerate() {
            eprintln!(
                "run {} of {}: bare relay, {}",
                run + 1,
                options.runs,
                way.name()
            );
            let mut add = |what: &str, unit, value| report.add(2 + at, what, unit, value);
            let relay = binaries.relay(way, &servers.echo)?;
            traffic(Some(&relay), &servers, options.time, &mut add)?;
        }
        let mut add = |what: &str, unit, value| report.add(NO_CORE, what, unit, value);
        traffic(None, &servers, options.time, &mut add)?;
    }
    Ok(())
}

/// Takes what was measured, its unit, and how much it was.
type Add<'a> = &'a mut dyn FnMut(&str, &'static str, f64);

/// How long it takes to read a profile, with the start and the end of the program.
fn reading(binaries: &Binaries, side: usize, servers: &Servers, add: Add) -> Result<()> {
    for (what, text) in [
        ("read a small profile", profile::small(servers.address)),
        ("read a large profile", profile::large(servers.address)),
    ] {
        let time = binaries.only_read(side, &text)?;
        add(what, "ms", time.as_secs_f64() * 1e3);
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
            add(&what, "GB/s", gb / took.as_secs_f64());
            if let Some(cpu) = cpu {
                let what = format!("{what}: CPU");
                add(&what, "s/GB", cpu.as_secs_f64() / gb);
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
        add(what, "µs", times[at].as_secs_f64() * 1e6);
    }
    let took = load::crowd(port, Target::address(&servers.echo), CROWD)?;
    add(
        "new connections",
        "per s",
        CROWD as f64 / took.as_secs_f64(),
    );
    Ok(())
}

/// Memory with connections that are open and say nothing.
fn quiet(binaries: &Binaries, side: usize, servers: &Servers, add: Add) -> Result<()> {
    let core = binaries.start(side, &profile::small(servers.address), &servers.echo)?;
    let mut look = |core: &Running, what: &str| -> Result<()> {
        let (own, all) = core.memory()?;
        add(&format!("memory, {what}"), "MB", own);
        add(&format!("memory with shared, {what}"), "MB", all);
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
    add("files open for each connection", "files", files);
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
            each,
        );
        cost.push(each);
        if what == "large" {
            let (own, _) = core.memory()?;
            add("memory, large profile", "MB", own);
        }
    }
    add(
        "of it for the rules of the large profile",
        "µs",
        // Below zero is noise, and has to look like it.
        cost[1] - cost[0],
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

    #[test]
    fn only_a_core_that_is_worse_ends_with_three() {
        let shown = |is_worse, is_strict| format!("{:?}", status(&is_worse, is_strict));
        let is = |code: u8| format!("{:?}", ExitCode::from(code));
        assert_eq!(shown(Ok(true), true), is(3));
        assert_eq!(shown(Ok(true), false), is(0));
        assert_eq!(shown(Ok(false), true), is(0));
        assert_eq!(shown(Err("no".into()), true), is(1));
    }

    #[test]
    fn every_line_has_a_number() {
        let servers = Servers::start().unwrap();
        let mut all = Vec::new();
        let mut add = |what: &str, unit, value: f64| {
            assert!(value > 0.0 && value.is_finite(), "{what}: {value}");
            all.push(unit);
        };
        traffic(None, &servers, Duration::from_millis(500), &mut add).unwrap();
        assert_eq!(all, ["GB/s", "GB/s", "GB/s", "GB/s", "µs", "µs", "per s"]);
    }
}
