//! What came out, as a table.

use std::fmt::Write;
use std::{env, fs, thread};

/// Which way is better.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Better {
    Less,
    More,
}

struct Row {
    what: String,
    unit: &'static str,
    better: Better,
    /// What each core had in each run, and what there was without one.
    values: [Vec<f64>; 3],
}

/// Every value, in the order in which they first came.
#[derive(Default)]
pub struct Report(Vec<Row>);

impl Report {
    pub fn add(&mut self, side: usize, what: &str, unit: &'static str, better: Better, value: f64) {
        let at = self.0.iter().position(|row| row.what == what);
        let at = at.unwrap_or_else(|| {
            self.0.push(Row {
                what: what.to_owned(),
                unit,
                better,
                values: [vec![], vec![], vec![]],
            });
            self.0.len() - 1
        });
        self.0[at].values[side].push(value);
    }

    /// The middle of the runs, with the least and the most, and who is better.
    pub fn table(&self, names: &[String; 2]) -> String {
        let [ours, theirs] = names;
        let mut text = format!(
            "- **ours**: {ours}\n- **theirs**: {theirs}\n\n| | ours | theirs | no core | ours is |\n| --- | --- | --- | --- | --- |\n"
        );
        for row in &self.0 {
            let Row { what, unit, .. } = row;
            let [ours, theirs, none] = [0, 1, 2].map(|side| shown(&row.values[side]));
            let _ = writeln!(
                text,
                "| {what}, {unit} | {ours} | {theirs} | {none} | {} |",
                row.verdict()
            );
        }
        text
    }
}

impl Row {
    /// Only what is beyond every run of the other one counts: whatever is less than that may be chance.
    fn verdict(&self) -> String {
        let [Some(ours), Some(theirs)] = [0, 1].map(|side| Spread::of(&self.values[side])) else {
            return "not measured".to_owned();
        };
        let word = if ours.most < theirs.least {
            self.better == Better::Less
        } else if ours.least > theirs.most {
            self.better == Better::More
        } else {
            return "the same".to_owned();
        };
        let word = if word { "better" } else { "**worse**" };
        let [less, more] = [
            ours.middle.min(theirs.middle),
            ours.middle.max(theirs.middle),
        ];
        if less > 0.0 {
            format!("{word}, {:.2} times", more / less)
        } else {
            word.to_owned()
        }
    }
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

    fn verdict(better: Better, ours: &[f64], theirs: &[f64]) -> String {
        let row = Row {
            what: String::new(),
            unit: "",
            better,
            values: [ours.to_vec(), theirs.to_vec(), vec![]],
        };
        row.verdict()
    }

    #[test]
    fn only_what_is_beyond_every_run_of_the_other_one_counts() {
        use Better::{Less, More};
        assert_eq!(
            verdict(Less, &[1.0, 3.0, 2.0], &[3.0, 5.0, 4.0]),
            "the same"
        );
        assert_eq!(
            verdict(Less, &[1.0, 3.0, 2.0], &[4.0, 6.0, 5.0]),
            "better, 2.50 times"
        );
        assert_eq!(
            verdict(More, &[1.0, 3.0, 2.0], &[4.0, 6.0, 5.0]),
            "**worse**, 2.50 times"
        );
        assert_eq!(verdict(Less, &[4.0], &[2.0]), "**worse**, 2.00 times");
        assert_eq!(verdict(More, &[4.0], &[2.0]), "better, 2.00 times");
        assert_eq!(verdict(Less, &[0.0], &[2.0]), "better");
        assert_eq!(verdict(Less, &[], &[2.0]), "not measured");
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
        for (side, value) in [(1, 8.0), (0, 2.0), (1, 8.0), (0, 2.0)] {
            report.add(side, "a", "ms", Better::Less, value);
            report.add(side, "b", "MB", Better::More, value);
        }
        let table = report.table(&["x".to_owned(), "y".to_owned()]);
        assert!(table.contains(
            "| a, ms | 2.00 (2.00–2.00) | 8.00 (8.00–8.00) |  | better, 4.00 times |\n| b, MB |"
        ));
    }
}
