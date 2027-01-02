//! How many files may be open. Every connection is at least one, and both ends of it are here.

use std::os::unix::process::CommandExt;
use std::process::Command;
use std::{env, fs};

use crate::{QUIET, Result};

/// How many files a core needs for a connection at most: mihomo has two connections and two pipes.
const EACH: usize = 6;
/// What else may be open.
const OTHERS: usize = 500;

/// Starts this program again with as many as the system allows, unless it has them. The cores get the same, as mihomo takes
/// them by itself and this core does not yet.
pub fn raise() -> Result<()> {
    let limits = fs::read_to_string("/proc/self/limits")?;
    let (now, most) = limit(&limits).ok_or("the system does not say how many files may be open")?;
    let needed = EACH * QUIET[QUIET.len() - 1] + OTHERS;
    if most < needed {
        return Err(format!("this needs {needed} open files, and the system allows {most}").into());
    }
    if now == most {
        return Ok(());
    }
    let mut again = Command::new("sh");
    again.args(["-c", r#"ulimit -n "$(ulimit -Hn)" && exec "$0" "$@""#]);
    Err(again
        .arg(env::current_exe()?)
        .args(env::args_os().skip(1))
        .exec()
        .into())
}

/// Reads how many there may be now, and at most.
fn limit(limits: &str) -> Option<(usize, usize)> {
    let line = limits
        .lines()
        .find_map(|line| line.strip_prefix("Max open files"))?;
    let mut numbers = line.split_whitespace().map(|number| match number {
        "unlimited" => Some(usize::MAX),
        number => number.parse().ok(),
    });
    Some((numbers.next()??, numbers.next()??))
}

#[cfg(test)]
mod tests {
    use super::limit;

    #[test]
    fn both_limits_are_read() {
        let limits = "Limit  Soft Limit  Hard Limit  Units\nMax processes 1 2 processes\nMax open files            1024                 524288               files\n";
        assert_eq!(limit(limits), Some((1024, 524_288)));
        assert_eq!(
            limit("Max open files 1 unlimited files"),
            Some((1, usize::MAX))
        );
        assert_eq!(limit("Max processes 1 2 processes"), None);
    }
}
