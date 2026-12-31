//! `override-expr`: a small language that changes proxies, after the model of `yq`.
//!
//! `.name = "[a] " + .name`, `.alpn[] |= upcase` or `del(.sni)`: each expression is a row of statements that change the
//! fields of a proxy. A value within one may be no value at all, or several, as with `.servers[]`.

mod eval;
mod parse;
mod words;
mod yaml;

use super::fields::{Field, Names, fill_from_text, no_address};
use super::{Map, Value};
use words::{Function, Operator};

/// One of `override-expr`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Expression {
    /// How it is written.
    pub source: String,
    statements: Vec<Statement>,
}

impl Expression {
    fn read(source: &str) -> Result<Self, String> {
        Ok(Self {
            source: source.to_owned(),
            statements: parse::statements(source)?,
        })
    }

    /// Changes the fields of a proxy.
    pub(super) fn apply(&self, fields: &mut Map<Value>) -> Result<(), String> {
        (self.statements.iter()).try_for_each(|statement| statement.apply(fields))
    }
}

impl Field for Expression {
    fn type_name() -> String {
        "provider.OverrideExpr".to_owned()
    }

    fn fill(&mut self, name: &str, value: &Value, _: Names) -> Result<(), String> {
        fill_from_text(
            self,
            (name, "provider.OverrideExpr"),
            value,
            Self::read,
            || no_address(name, value, ["source", "statements"]),
        )
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Statement {
    Delete(Vec<Vec<Step>>),
    Assign(Target, Assign, Expr),
    /// Puts a value in the place of all fields.
    Filter(Expr),
}

/// What an assignment changes.
#[derive(Clone, Debug, PartialEq)]
enum Target {
    Path(Vec<Step>),
    Stages(Vec<Stage>),
}

#[derive(Clone, Debug, PartialEq)]
enum Stage {
    Path(Vec<Step>),
    /// Goes on only with what meets a condition.
    Select(Expr),
}

/// One step of a path such as `.a[0].b[]`.
#[derive(Clone, Debug, PartialEq)]
enum Step {
    Field(String),
    /// Counted from the end if it is negative.
    Index(i64),
    Each,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Assign {
    /// `=`, whose value is made of all fields.
    Set,
    /// `|=`, whose value is made of the old one.
    Update,
    /// `+=` and its like.
    Change(Operator),
}

#[derive(Clone, Debug, PartialEq)]
enum Expr {
    Literal(Value),
    /// Values that are written one behind the other.
    Text(Vec<Expr>),
    Path(Vec<Step>),
    List(Vec<Expr>),
    Map(Vec<(String, Expr)>),
    Pipe(Vec<Expr>),
    Union(Vec<Expr>),
    Binary(Operator, Box<(Expr, Expr)>),
    Update(Vec<Step>, Assign, Box<Expr>),
    Call(Function, Vec<Expr>),
}

impl Expr {
    fn binary(operator: Operator, left: Self, right: Self) -> Self {
        Self::Binary(operator, Box::new((left, right)))
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Map, Value};
    use super::Expression;

    fn run(sources: &[String]) -> Result<Map<Value>, String> {
        let mut fields = Map::default();
        for source in sources {
            Expression::read(source)?.apply(&mut fields)?;
        }
        Ok(fields)
    }

    /// A subscription may hold any of these, and the threads of an app have small stacks.
    #[test]
    fn hostile_expressions_end_soon() {
        let refused = [
            vec![format!("{}1{}", "(".repeat(5000), ")".repeat(5000))],
            vec![format!(".x = 1{}", " + 1".repeat(5000))],
            vec![". = {\"a\": .}".to_owned(); 5000],
            vec![". = {\"a\": ., \"b\": .}".to_owned(); 60],
            vec![".x = [1]".to_owned(), vec![".x += .x"; 60].join(" | ")],
            vec![".x[90000000000] = 1".to_owned()],
            vec![".x = \"ab\" * 9000000 * 9000000".to_owned()],
            vec![
                ".x = \"a\" * 100000".to_owned(),
                ".x |= split(\"\")".to_owned(),
                ".x |= map(. * 1000000)".to_owned(),
            ],
            vec![
                ".x = (\"a\" * 1000000)".to_owned(),
                ".x |= sub(\"\", \"xxxx\")".to_owned(),
            ],
            vec![format!(
                ".x = {}1{}",
                "\"\\(".repeat(300),
                ")\"".repeat(300)
            )],
        ];
        let fine = [
            vec![format!(".x = 1{}", " + 1".repeat(990))],
            vec![format!(".x = 1{}", " | .x = 1".repeat(390))],
            vec![format!(".x = {}1{}", "(".repeat(90), ")".repeat(90))],
            vec![format!(".x = {}1{}", "[".repeat(90), "]".repeat(90))],
            vec![format!(". = ({{}}{})", " | {\"a\": .}".repeat(190))],
        ];
        let test = std::thread::Builder::new().stack_size(if cfg!(debug_assertions) {
            4 << 20
        } else {
            512 << 10
        });
        let test = test.spawn(move || {
            for sources in &refused {
                let start = std::time::Instant::now();
                assert!(run(sources).is_err(), "{:.80}", sources[0]);
                assert!(start.elapsed().as_secs() < 5, "{:.80}", sources[0]);
            }
            for sources in &fine {
                run(sources).unwrap_or_else(|why| panic!("{:.80}: {why}", sources[0]));
            }
        });
        test.expect("a thread").join().expect("no crash");
    }
}
