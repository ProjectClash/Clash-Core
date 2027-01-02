//! What came out, as a table.

use std::cmp::Ordering;
use std::fmt::Write;
use std::{env, fs, thread};

/// What was measured: both cores, the two relays, and the load without any of them.
const SIDES: usize = 5;
pub const NO_CORE: usize = 4;

struct Row {
    what: String,
    unit: &'static str,
    /// What each of them had in each run.
    values: [Vec<f64>; SIDES],
}

/// How sure a verdict is: this is how often two cores that are the same would be told apart, half of it for the better and
/// half for the worse.
const CHANCE: f64 = 0.01;
const EACH: f64 = CHANCE / 2.0;
/// The same for all lines together, as one of them is enough for `--strict`.
const STRICT_CHANCE: f64 = 0.05;
/// How many runs that takes with the lines that there are: with five even the clearest line is too little.
pub const STRICT: usize = 6;

/// Every value, in the order in which they first came.
#[derive(Default)]
pub struct Report(Vec<Row>);

impl Report {
    pub fn add(&mut self, side: usize, what: &str, unit: &'static str, value: f64) {
        let at = self.0.iter().position(|row| row.what == what);
        let at = at.unwrap_or_else(|| {
            self.0.push(Row {
                what: what.to_owned(),
                unit,
                values: [const { Vec::new() }; SIDES],
            });
            self.0.len() - 1
        });
        self.0[at].values[side].push(value);
    }

    /// Whether ours is worse in anything, and not only by one of the many chances that there are for it.
    pub fn is_worse(&self) -> bool {
        let lines = self.0.iter().filter(|row| !row.values[1].is_empty());
        let most = STRICT_CHANCE / lines.clone().count() as f64;
        lines.map(Row::chances).any(|(_, worse)| worse < most)
    }

    /// Whether there is anything to show.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The middle of the runs, with the least and the most, and who is better.
    pub fn table(&self, names: &[String; 2]) -> String {
        let [ours, theirs] = names;
        let mut text = format!(
            "- **ours**: {ours}\n- **theirs**: {theirs}\n\n| | ours | theirs | ours is | bare copy | bare splice | no relay |\n| --- | --- | --- | --- | --- | --- | --- |\n"
        );
        for row in &self.0 {
            let Row { what, unit, .. } = row;
            let all: [_; SIDES] = std::array::from_fn(|side| shown(&row.values[side]));
            let [ours, theirs, copy, splice, none] = all;
            let verdict = row.verdict();
            let _ = writeln!(
                text,
                "| {what}, {unit} | {ours} | {theirs} | {verdict} | {copy} | {splice} | {none} |",
            );
        }
        text
    }
}

impl Row {
    /// How likely it is by chance that ours looks that much better, and that much worse.
    fn chances(&self) -> (f64, f64) {
        let [ours, theirs, ..] = &self.values;
        let (less, more) = (chance(ours, theirs), chance(theirs, ours));
        if self.is_more_better() {
            (more, less)
        } else {
            (less, more)
        }
    }

    /// Of what there is for each second more is better. All else is a cost.
    fn is_more_better(&self) -> bool {
        matches!(self.unit, "GB/s" | "per s")
    }

    fn verdict(&self) -> String {
        let middle = |side: usize| Spread::of(&self.values[side]).map(|it| it.middle);
        let Some((ours, theirs)) = middle(0).zip(middle(1)) else {
            return "not measured".to_owned();
        };
        let (better, worse) = self.chances();
        let counts = [0, 1].map(|side| self.values[side].len());
        let word = if better < EACH {
            "better"
        } else if worse < EACH {
            "**worse**"
        } else if 1.0 / ways(counts[0], counts[1]).iter().sum::<f64>() >= EACH {
            return "unknown, too few runs".to_owned();
        } else {
            return "the same".to_owned();
        };
        // What is a difference may be below zero, where nothing is so many times as much.
        let [less, more] = [ours.min(theirs), ours.max(theirs)];
        if less > 0.0 {
            format!("{word}, {:.2} times", more / less)
        } else {
            word.to_owned()
        }
    }
}

/// How likely it is that the first ones are as much less than the others, or more so, if all of them come from the same core:
/// the test of Mann and Whitney, which asks for nothing but the order. More runs see a smaller difference, and one that is
/// far off counts for no more than any other.
fn chance(first: &[f64], others: &[f64]) -> f64 {
    let mut above = 0.0_f64;
    for one in first {
        for other in others {
            above += match one.total_cmp(other) {
                Ordering::Greater => 1.0,
                Ordering::Equal => 0.5,
                Ordering::Less => 0.0,
            };
        }
    }
    let ways = ways(first.len(), others.len());
    let as_low = above.ceil() as usize;
    ways[..=as_low].iter().sum::<f64>() / ways.iter().sum::<f64>()
}

/// In how many ways two groups can be in one order, by how many pairs are the wrong way round.
fn ways(first: usize, others: usize) -> Vec<f64> {
    // For no one of the first group yet, and so many of the others.
    let mut all = vec![vec![1.0]; others + 1];
    for count in 1..=first {
        for other in 1..=others {
            // The last one is of the first group, above all of the others, or it is not.
            let mut next = vec![0.0; count * other + 1];
            for (at, ways) in all[other].iter().enumerate() {
                next[at + other] += ways;
            }
            for (at, ways) in all[other - 1].iter().enumerate() {
                next[at] += ways;
            }
            all[other] = next;
        }
    }
    all.pop().unwrap_or_default()
}

struct Spread {
    least: f64,
    middle: f64,
    most: f64,
}

impl Spread {
    fn of(values: &[f64]) -> Option<Self> {
        let mut values = values.to_vec();
        values.sort_by(f64::total_cmp);
        let half = values.len() / 2;
        let middle = match values.len() % 2 {
            _ if values.is_empty() => return None,
            0 => f64::midpoint(values[half - 1], values[half]),
            _ => values[half],
        };
        Some(Self {
            least: values[0],
            middle,
            most: *values.last()?,
        })
    }
}

fn shown(values: &[f64]) -> String {
    let Some(Spread {
        least,
        middle,
        most,
    }) = Spread::of(values)
    else {
        return String::new();
    };
    let [least, middle, most] = [least, middle, most].map(number);
    format!("{middle} ({least}–{most})")
}

/// Three digits that say something.
fn number(value: f64) -> String {
    match value.abs() {
        size if size >= 100.0 => format!("{value:.0}"),
        size if size >= 10.0 => format!("{value:.1}"),
        size if size >= 1.0 => format!("{value:.2}"),
        _ => format!("{value:.3}"),
    }
}

/// What the numbers come from, without which they say nothing. The machine is not named, as it may belong to somebody.
pub fn machine() -> String {
    let cpus = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let cpu = (cpus.lines())
        .find_map(|line| line.strip_prefix("model name")?.split_once(':'))
        .map_or("unknown CPU", |(_, name)| name.trim());
    let count = thread::available_parallelism().map_or(0, usize::from);
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let (system, machine) = (env::consts::OS, env::consts::ARCH);
    format!("{count} × {cpu}, {system} {} {machine}\n", kernel.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verdict(unit: &'static str, ours: &[f64], theirs: &[f64]) -> String {
        let mut report = Report::default();
        ours.iter()
            .for_each(|value| report.add(0, "", unit, *value));
        theirs
            .iter()
            .for_each(|value| report.add(1, "", unit, *value));
        report.0[0].verdict()
    }

    #[test]
    fn a_verdict_is_no_chance() {
        const LESS: &str = "s/GB";
        const MORE: &str = "GB/s";
        const OFTEN: &str = "per s";
        let low = [1.0, 2.0, 2.0, 2.0, 3.0];
        let high = [4.0, 5.0, 5.0, 5.0, 6.0];
        for (unit, ours, theirs, expected) in [
            (LESS, &low[..], &high[..], "better, 2.50 times"),
            (MORE, &low, &high, "**worse**, 2.50 times"),
            (LESS, &high, &low, "**worse**, 2.50 times"),
            (MORE, &high, &low, "better, 2.50 times"),
            (OFTEN, &low, &high, "**worse**, 2.50 times"),
            (OFTEN, &high, &low, "better, 2.50 times"),
            (LESS, &low, &low, "the same"),
            (MORE, &low, &[2.0, 2.0, 2.0, 5.0, 6.0], "the same"),
            (LESS, &[0.0; 5], &low, "better"),
            (LESS, &[-1.0; 5], &low, "better"),
            (LESS, &low[1..], &high[1..], "unknown, too few runs"),
            (LESS, &[], &high, "not measured"),
        ] {
            assert_eq!(verdict(unit, ours, theirs), expected, "{ours:?} {theirs:?}");
        }
        // One that is far off hides nothing if there are more runs.
        let (mut ours, mut theirs) = (low.repeat(3), high.repeat(3));
        (ours[0], theirs[0]) = (9.0, 0.0);
        assert_eq!(verdict(LESS, &ours, &theirs), "better, 2.50 times");
    }

    /// From the tables for this test.
    #[test]
    fn chances_are_those_of_the_tables() {
        assert_eq!(ways(2, 2), [1.0, 1.0, 2.0, 1.0, 1.0]);
        assert_eq!(ways(5, 5).iter().sum::<f64>(), 252.0);
        assert_eq!(ways(5, 5)[..5], [1.0, 1.0, 2.0, 3.0, 5.0]);
        assert_eq!(ways(0, 3), [1.0]);
        assert_eq!(chance(&[1.0, 2.0], &[3.0, 4.0]), 1.0 / 6.0);
        assert_eq!(chance(&[3.0, 4.0], &[1.0, 2.0]), 1.0);
        assert_eq!(chance(&[1.0, 3.0], &[2.0, 4.0]), 2.0 / 6.0);
        // Two that are equal are half of one each.
        assert_eq!(chance(&[1.0, 2.0], &[2.0, 3.0]), 2.0 / 6.0);
    }

    /// Every order that two cores which are the same can come in is as likely as any other.
    #[test]
    fn few_orders_get_a_verdict() {
        for (count, orders) in [(5_u32, 252_u32), (6, 924), (7, 3_432)] {
            let all = (0..1_u32 << (2 * count)).filter(|order| order.count_ones() == count);
            let told_apart = all.filter(|order| {
                let of = |side: bool| -> Vec<_> {
                    (0..2 * count)
                        .filter(|at| (order >> at & 1 == 1) == side)
                        .map(f64::from)
                        .collect()
                };
                verdict("ms", &of(true), &of(false)) != "the same"
            });
            let told_apart = told_apart.count() as f64 / f64::from(orders);
            assert!(told_apart > 0.0 && told_apart < CHANCE, "{told_apart}");
        }
    }

    #[test]
    fn one_line_that_is_worse_is_enough() {
        let mut report = Report::default();
        for _ in 0..STRICT {
            report.add(0, "a", "ms", 1.0);
            report.add(1, "a", "ms", 2.0);
        }
        assert!(!report.is_worse());
        // As many lines as there are in the table. Those without a core do not count.
        for line in 0..24 {
            for side in [0, 1].repeat(STRICT) {
                report.add(side, &line.to_string(), "ms", 1.0);
            }
        }
        report.add(NO_CORE, "none", "ms", 1.0);
        assert!(!report.is_worse());
        for run in 1..=STRICT {
            assert!(!report.is_worse());
            report.add(0, "b", "GB/s", 1.0);
            report.add(1, "b", "GB/s", 2.0);
            assert_eq!(report.is_worse(), run == STRICT);
        }
    }

    #[test]
    fn the_middle_stands_between_the_least_and_the_most() {
        assert_eq!(shown(&[3.0, 1.0, 200.0]), "3.00 (1.00–200)");
        assert_eq!(shown(&[0.25, 12.0]), "6.12 (0.250–12.0)");
        assert_eq!(shown(&[]), "");
    }

    #[test]
    fn a_value_goes_to_its_core_and_its_line() {
        let mut report = Report::default();
        for (side, value) in [(1, 8.0), (0, 2.0)].repeat(5) {
            report.add(side, "a", "ms", value);
            report.add(side, "b", "MB", value);
        }
        let table = report.table(&["x".to_owned(), "y".to_owned()]);
        assert!(table.contains(
            "| a, ms | 2.00 (2.00–2.00) | 8.00 (8.00–8.00) | better, 4.00 times |  |  |  |\n| b, MB |"
        ));
    }
}
