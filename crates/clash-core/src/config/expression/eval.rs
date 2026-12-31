//! Works expressions out. A value gives a stream of values, of which most have one.

use std::cell::Cell;
use std::cmp::Ordering;
use std::collections::HashSet;

use super::super::fields::float;
use super::{Assign, Expr, Function, Operator, Stage, Statement, Step, Target, yaml};
use crate::config::{Map, Value};
use crate::geo::Named;
use crate::rules::text::{lower, quote, upper};

/// How long a list may get by naming a place behind its end, and how long a text by being repeated.
const MAX_INDEX: usize = 100_000;
const MAX_TEXT: usize = 1_000_000;
/// How often mihomo repeats a text at most.
const MAX_TIMES: usize = 10_000_000;

/// How much one statement may copy and compare. A short one could keep us busy for years.
const MAX_WORK: usize = 1 << 18;
const TOO_MUCH: &str = "the expression takes too much work";

/// How deep values may nest after a statement. The next one may take them deeper.
const MAX_DEPTH: usize = 200;

fn is_shallow(value: &Value, depth: usize) -> bool {
    match value {
        Value::List(items) => depth > 0 && items.iter().all(|item| is_shallow(item, depth - 1)),
        Value::Map(map) => depth > 0 && map.iter().all(|(_, item)| is_shallow(item, depth - 1)),
        _ => true,
    }
}

/// What is left of the work.
struct Budget(Cell<usize>);

impl Budget {
    fn spend(&self, work: usize) -> Result<(), String> {
        let left = self.0.get().checked_sub(work).ok_or(TOO_MUCH)?;
        self.0.set(left);
        Ok(())
    }
}

/// How much it takes to copy a value.
fn weight(value: &Value) -> usize {
    1 + match value {
        Value::Text(text) => text.len() / 16,
        Value::List(items) => items.iter().map(weight).sum(),
        Value::Map(map) => map
            .iter()
            .map(|(key, value)| key.len() / 16 + weight(value))
            .sum(),
        _ => 0,
    }
}

type Fields = Map<Value>;
type Stream = Result<Vec<Value>, String>;

impl Statement {
    pub fn apply(&self, fields: &mut Fields) -> Result<(), String> {
        let budget = &Budget(Cell::new(MAX_WORK));
        let root = Value::Map(std::mem::take(fields));
        let changed = match self {
            Self::Delete(paths) => {
                let paths: Vec<_> = paths.iter().map(Vec::as_slice).collect();
                delete(root, &paths)
            }
            Self::Filter(value) => match one(value, &root, budget)? {
                Some(value @ Value::Map(_)) => value,
                Some(value) => {
                    let kind = kind(&value);
                    return Err(format!(
                        "filter expression must produce a mapping, got {kind}"
                    ));
                }
                None => {
                    let why = "filter expression produced no result; a mapping is required";
                    return Err(why.to_owned());
                }
            },
            Self::Assign(target, assign, value) => {
                let Some(change) = Change::new(*assign, value, &root, budget)? else {
                    if let Value::Map(root) = root {
                        *fields = root;
                    }
                    return Ok(());
                };
                match target {
                    Target::Path(path) => update(root, path, &change, budget)
                        .map_err(|why| format!("update {}: {why}", show(path)))?,
                    Target::Stages(stages) => {
                        let mut root = root;
                        for path in resolve(stages, &root, budget)? {
                            root = update(root, &path, &change, budget)
                                .map_err(|why| format!("update selected path: {why}"))?;
                        }
                        root
                    }
                }
            }
        };
        if !is_shallow(&changed, MAX_DEPTH) {
            return Err("the values nest too deep".to_owned());
        }
        match changed {
            Value::Map(changed) => *fields = changed,
            other => {
                let kind = kind(&other);
                return Err(format!(
                    "root expression must produce a mapping, got {kind}"
                ));
            }
        }
        Ok(())
    }
}

/// What an assignment does to each place.
enum Change<'a> {
    Set(Value),
    Update(&'a Expr),
    Apply(Operator, Value),
    /// An operator that has nothing to work with.
    Missing(Operator),
}

impl<'a> Change<'a> {
    /// Gives nothing if there is no value, which leaves all as it is.
    fn new(
        assign: Assign,
        value: &'a Expr,
        root: &Value,
        budget: &Budget,
    ) -> Result<Option<Self>, String> {
        Ok(match assign {
            Assign::Update => Some(Self::Update(value)),
            Assign::Set => one(value, root, budget)?.map(Self::Set),
            Assign::Change(operator) => {
                one(value, root, budget)?.map(|value| Self::Apply(operator, value))
            }
        })
    }

    fn apply(&self, old: Value, budget: &Budget) -> Result<Value, String> {
        match self {
            Self::Set(value) => {
                budget.spend(weight(value))?;
                Ok(value.clone())
            }
            Self::Update(value) => Ok(one(value, &old, budget)?.unwrap_or(old)),
            Self::Missing(operator) => Err(format!(
                "operator {} has no value to work with",
                operator.name()
            )),
            Self::Apply(operator, value) => {
                budget.spend(work(*operator, &old, value))?;
                binary(*operator, &old, value)
            }
        }
    }
}

fn show(path: &[Step]) -> String {
    let mut out = String::from(".");
    for (at, step) in path.iter().enumerate() {
        match step {
            Step::Field(name) if at > 0 => out.extend([".", name]),
            Step::Field(name) => out.push_str(name),
            Step::Index(index) => out.push_str(&format!("[{index}]")),
            Step::Each => out.push_str("[]"),
        }
    }
    out
}

/// The place in a list that an index means. It may lie behind the end, but not before the start.
fn place(index: i64, length: usize) -> Option<usize> {
    let from_end = if index < 0 { length as i64 } else { 0 };
    usize::try_from(index.saturating_add(from_end)).ok()
}

/// The keys of a map in the order that streams have.
fn sorted(map: &Fields) -> Vec<&str> {
    let mut keys: Vec<_> = map.iter().map(|(key, _)| key).collect();
    keys.sort_unstable();
    keys
}

/// Finds the places that the left side of an assignment picks.
fn resolve(stages: &[Stage], root: &Value, budget: &Budget) -> Result<Vec<Vec<Step>>, String> {
    let mut places = vec![(root, Vec::new())];
    for stage in stages {
        places = match stage {
            Stage::Path(path) => {
                let mut next = Vec::new();
                for place in places {
                    expand(place, path, &mut next);
                }
                next
            }
            Stage::Select(condition) => {
                let mut next = Vec::new();
                for place in places {
                    if all(condition, place.0, budget)?.iter().any(is_true) {
                        next.push(place);
                    }
                }
                next
            }
        };
    }
    Ok(places.into_iter().map(|(_, path)| path).collect())
}

type Place<'a> = (&'a Value, Vec<Step>);

/// Follows a path and notes which way it took. What is not there yet counts as null.
fn expand<'a>((value, way): Place<'a>, path: &[Step], out: &mut Vec<Place<'a>>) {
    let Some((step, rest)) = path.split_first() else {
        out.push((value, way));
        return;
    };
    let mut go = |value: Option<&'a Value>, step: Step| {
        let mut way = way.clone();
        way.push(step);
        expand((value.unwrap_or(&Value::Null), way), rest, out);
    };
    match (step, value) {
        (Step::Field(_) | Step::Index(_), Value::Null) => go(None, step.clone()),
        (Step::Field(name), Value::Map(map)) => go(map.get(name), step.clone()),
        (Step::Index(index), Value::List(list)) => {
            if let Some(at) = place(*index, list.len()) {
                go(list.get(at), Step::Index(at as i64));
            }
        }
        (Step::Each, Value::List(list)) => {
            for (at, item) in list.iter().enumerate() {
                go(Some(item), Step::Index(at as i64));
            }
        }
        (Step::Each, Value::Map(map)) => {
            for key in sorted(map) {
                go(map.get(key), Step::Field(key.to_owned()));
            }
        }
        _ => {}
    }
}

fn update(
    value: Value,
    path: &[Step],
    change: &Change<'_>,
    budget: &Budget,
) -> Result<Value, String> {
    let Some((step, rest)) = path.split_first() else {
        return change.apply(value, budget);
    };
    Ok(match (step, value) {
        (Step::Field(name), value @ (Value::Null | Value::Map(_))) => {
            let mut map = match value {
                Value::Map(map) => map,
                _ => Fields::default(),
            };
            let old = map.get(name).cloned().unwrap_or_default();
            map.insert(name, update(old, rest, change, budget)?);
            Value::Map(map)
        }
        (Step::Index(index), value @ (Value::Null | Value::List(_))) => {
            let mut list = match value {
                Value::List(list) => list,
                _ => Vec::new(),
            };
            let Some(at) = place(*index, list.len()).filter(|at| *at <= MAX_INDEX.max(list.len()))
            else {
                return Err(format!("array index {index} is out of range"));
            };
            if list.len() <= at {
                budget.spend(at)?;
                list.resize(at + 1, Value::Null);
            }
            list[at] = update(std::mem::take(&mut list[at]), rest, change, budget)?;
            Value::List(list)
        }
        (Step::Each, Value::List(list)) => {
            let items = list
                .into_iter()
                .map(|item| update(item, rest, change, budget));
            Value::List(items.collect::<Result<_, _>>()?)
        }
        (Step::Each, Value::Map(map)) => {
            let mut changed = Fields::default();
            for (key, item) in map.iter() {
                changed.insert(key, update(item.clone(), rest, change, budget)?);
            }
            Value::Map(changed)
        }
        (_, value) => value,
    })
}

fn delete(value: Value, paths: &[&[Step]]) -> Value {
    // What the paths say of one child: `None` if it goes, or how they go on there.
    let below = |meets: &dyn Fn(&Step) -> bool| {
        let mut tails = Vec::new();
        for path in paths {
            if let Some((step, rest)) = path.split_first()
                && meets(step)
            {
                if rest.is_empty() {
                    return None;
                }
                tails.push(rest);
            }
        }
        Some(tails)
    };
    let keep = |child: Value, tails: Vec<&[Step]>| {
        if tails.is_empty() {
            child
        } else {
            delete(child, &tails)
        }
    };
    match value {
        Value::Map(map) => {
            let mut kept = Fields::default();
            for (key, child) in map.iter() {
                let meets = |step: &Step| match step {
                    Step::Field(name) => name == key,
                    Step::Each => true,
                    Step::Index(_) => false,
                };
                if let Some(tails) = below(&meets) {
                    kept.insert(key, keep(child.clone(), tails));
                }
            }
            Value::Map(kept)
        }
        Value::List(list) => {
            let length = list.len();
            let kept = list.into_iter().enumerate().filter_map(|(at, child)| {
                let meets = |step: &Step| match step {
                    Step::Index(index) => place(*index, length) == Some(at),
                    Step::Each => true,
                    Step::Field(_) => false,
                };
                below(&meets).map(|tails| keep(child, tails))
            });
            Value::List(kept.collect())
        }
        other => other,
    }
}

/// The only value of a stream, or none.
fn one(expr: &Expr, input: &Value, budget: &Budget) -> Result<Option<Value>, String> {
    let mut values = all(expr, input, budget)?;
    if values.len() > 1 {
        let count = values.len();
        return Err(format!(
            "expression produced {count} results; collect them with [...]"
        ));
    }
    Ok(values.pop())
}

/// All values that an expression gives for each of several.
fn all_of(expr: &Expr, inputs: &[Value], budget: &Budget) -> Stream {
    if let Expr::Union(parts) = expr {
        return chain(parts, |part| all_of(part, inputs, budget));
    }
    chain(inputs, |input| all(expr, input, budget))
}

fn chain<T>(items: &[T], each: impl FnMut(&T) -> Stream) -> Stream {
    let streams: Result<Vec<_>, _> = items.iter().map(each).collect();
    Ok(streams?.into_iter().flatten().collect())
}

/// All values of an expression.
fn all(expr: &Expr, input: &Value, budget: &Budget) -> Stream {
    let values = work_out(expr, input, budget)?;
    budget.spend(1 + values.iter().map(weight).sum::<usize>())?;
    Ok(values)
}

fn work_out(expr: &Expr, input: &Value, budget: &Budget) -> Stream {
    Ok(match expr {
        Expr::Literal(value) => vec![value.clone()],
        Expr::Text(parts) => {
            let mut text = String::new();
            for part in parts {
                match all(part, input, budget)?.into_iter().next() {
                    None => {}
                    Some(Value::Null) => text.push_str("null"),
                    Some(value) if is_scalar(&value) => text.push_str(&value.show('v')),
                    Some(value) => text.push_str(&yaml::write(&value)),
                }
            }
            vec![Value::Text(text.into())]
        }
        Expr::Path(path) => {
            let mut values = Vec::new();
            look_up(input, path, &mut values);
            values
        }
        Expr::List(parts) => vec![Value::List(chain(parts, |part| all(part, input, budget))?)],
        Expr::Map(entries) => {
            let mut map = Fields::default();
            for (key, value) in entries {
                if let Some(value) = all(value, input, budget)?.pop() {
                    map.insert(key, value);
                }
            }
            vec![Value::Map(map)]
        }
        Expr::Pipe(stages) => {
            let mut values = vec![input.clone()];
            for stage in stages {
                values = all_of(stage, &values, budget)?;
            }
            values
        }
        Expr::Union(_) => all_of(expr, std::slice::from_ref(input), budget)?,
        Expr::Update(path, assign, value) => {
            let change = match (Change::new(*assign, value, input, budget)?, assign) {
                (Some(change), _) => change,
                (None, Assign::Change(operator)) => Change::Missing(*operator),
                (None, _) => return Ok(vec![input.clone()]),
            };
            let changed = update(input.clone(), path, &change, budget);
            vec![changed.map_err(|why| format!("update {}: {why}", show(path)))?]
        }
        Expr::Binary(operator, sides) => {
            // A long sum nests to the left, deeper than the stack may reach.
            let mut chain = vec![(*operator, &sides.1)];
            let mut first = &sides.0;
            while let Expr::Binary(operator, sides) = first {
                chain.push((*operator, &sides.1));
                first = &sides.0;
            }
            let mut values = all(first, input, budget)?;
            for (operator, right) in chain.into_iter().rev() {
                values = operate(operator, values, right, input, budget)?;
                budget.spend(1 + values.iter().map(weight).sum::<usize>())?;
            }
            values
        }
        Expr::Call(function, arguments) => return call(*function, arguments, input, budget),
    })
}

fn look_up(value: &Value, path: &[Step], out: &mut Vec<Value>) {
    let Some((step, rest)) = path.split_first() else {
        out.push(value.clone());
        return;
    };
    match (step, value) {
        (Step::Field(name), Value::Map(map)) => {
            look_up(map.get(name).unwrap_or(&Value::Null), rest, out);
        }
        (Step::Index(index), Value::List(list)) => {
            match place(*index, list.len()).and_then(|at| list.get(at)) {
                Some(item) => look_up(item, rest, out),
                None => out.push(Value::Null),
            }
        }
        (Step::Each, Value::List(list)) => list.iter().for_each(|item| look_up(item, rest, out)),
        (Step::Each, Value::Map(map)) => {
            for key in sorted(map) {
                look_up(map.get(key).unwrap_or(&Value::Null), rest, out);
            }
        }
        (Step::Each, _) => {}
        _ => out.push(Value::Null),
    }
}

/// Works out the right side, only if it matters, and takes each value with each.
fn operate(
    operator: Operator,
    left: Vec<Value>,
    right: &Expr,
    input: &Value,
    budget: &Budget,
) -> Stream {
    let decided = |value: &Value| match operator {
        Operator::And => !is_true(value),
        Operator::Or | Operator::Alternative => is_true(value),
        _ => false,
    };
    if left.iter().all(decided) && !(left.is_empty() && operator == Operator::Alternative) {
        if operator == Operator::Alternative {
            return Ok(left);
        }
        if operator == Operator::And || operator == Operator::Or {
            let value = Value::Bool(operator == Operator::Or);
            return Ok(vec![value; left.len()]);
        }
    }
    let right = all(right, input, budget)?;
    if operator == Operator::Alternative {
        if left.is_empty() {
            return Ok(right);
        }
        let copies = left.len() * right.iter().map(weight).sum::<usize>();
        budget.spend(copies)?;
        let pick = |value: Value| {
            if is_true(&value) {
                vec![value]
            } else {
                right.clone()
            }
        };
        return Ok(left.into_iter().flat_map(pick).collect());
    }
    let mut values = Vec::new();
    for left in &left {
        if decided(left) {
            values.push(Value::Bool(operator == Operator::Or));
            continue;
        }
        for right in &right {
            budget.spend(work(operator, left, right))?;
            values.push(binary(operator, left, right)?);
        }
    }
    Ok(values)
}

/// How much an operator has to do.
fn work(operator: Operator, left: &Value, right: &Value) -> usize {
    match (operator, left, right) {
        (Operator::Subtract, Value::List(left), Value::List(right)) => left.len() * right.len(),
        (Operator::Multiply | Operator::Divide, Value::Text(_), _)
        | (Operator::Multiply, _, Value::Text(_)) => MAX_TEXT / 64,
        _ => weight(left) + weight(right),
    }
}

fn is_true(value: &Value) -> bool {
    !matches!(value, Value::Null | Value::Bool(false))
}

fn is_scalar(value: &Value) -> bool {
    matches!(
        value,
        Value::Null
            | Value::Bool(_)
            | Value::Text(_)
            | Value::Int(_)
            | Value::Uint(_)
            | Value::Float(_)
    )
}

/// The name of a type, as YAML has it.
fn kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "!!null",
        Value::Bool(_) => "!!bool",
        Value::Text(_) => "!!str",
        Value::List(_) => "!!seq",
        Value::Map(_) => "!!map",
        Value::Float(_) => "!!float",
        Value::Int(_) | Value::Uint(_) => "!!int",
        Value::Time(_) | Value::Mixed(_) => value.type_name(),
    }
}

/// A number, and whether it is whole by its type.
fn number(value: &Value) -> Option<(f64, bool)> {
    match value {
        Value::Int(number) => Some((*number as f64, true)),
        Value::Uint(number) => Some((*number as f64, true)),
        Value::Float(number) => Some((*number, false)),
        _ => None,
    }
}

/// Whether two values are the same, down to their types. The order of maps does not matter.
fn same(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Map(left), Value::Map(right)) => {
            left.len() == right.len()
                && (left.iter())
                    .all(|(key, value)| right.get(key).is_some_and(|other| same(value, other)))
        }
        (Value::List(left), Value::List(right)) => {
            left.len() == right.len() && left.iter().zip(right).all(|(a, b)| same(a, b))
        }
        _ => left == right,
    }
}

/// The same, but for a number at the top whose type is only looked at for being whole.
fn alike(left: &Value, right: &Value) -> bool {
    match (number(left), number(right)) {
        (Some(left), Some(right)) => left == right,
        _ => same(left, right),
    }
}

/// `==`: scalars are the same if they are written the same. A list or a map is never the same as anything.
fn equal(left: &Value, right: &Value) -> bool {
    if !is_scalar(left) || !is_scalar(right) {
        return false;
    }
    if *left == Value::Null || *right == Value::Null {
        return left == right;
    }
    match (number(left), number(right)) {
        (Some(left), Some(right)) => left == right,
        _ => left.show('v') == right.show('v'),
    }
}

fn contains(container: &Value, wanted: &Value) -> bool {
    match (container, wanted) {
        (Value::Text(text), Value::Text(part)) => text.contains(&**part),
        (Value::List(items), wanted) => {
            let wanted = match wanted {
                Value::List(wanted) => wanted.as_slice(),
                one => std::slice::from_ref(one),
            };
            (wanted.iter()).all(|one| {
                items
                    .iter()
                    .any(|item| alike(item, one) || contains(item, one))
            })
        }
        (Value::Map(map), Value::Map(wanted)) => wanted.iter().all(|(key, one)| {
            map.get(key)
                .is_some_and(|value| alike(value, one) || contains(value, one))
        }),
        _ => false,
    }
}

fn compare(left: &Value, right: &Value) -> Result<Ordering, String> {
    if let Some((left, _)) = number(left) {
        let Some((right, _)) = number(right) else {
            return Err(format!("cannot compare number and {}", kind(right)));
        };
        return Ok(left.partial_cmp(&right).unwrap_or(Ordering::Equal));
    }
    match (left, right) {
        (Value::Text(left), Value::Text(right)) => Ok(left.cmp(right)),
        _ => Err(format!("cannot compare {} and {}", kind(left), kind(right))),
    }
}

fn binary(operator: Operator, left: &Value, right: &Value) -> Result<Value, String> {
    use Operator as O;
    let text = |text: String| Ok(Value::Text(text.into()));
    match operator {
        O::And => Ok(Value::Bool(is_true(left) && is_true(right))),
        O::Or => Ok(Value::Bool(is_true(left) || is_true(right))),
        O::Alternative => Ok(if is_true(left) { left } else { right }.clone()),
        O::Equal => Ok(Value::Bool(equal(left, right))),
        O::NotEqual => Ok(Value::Bool(!equal(left, right))),
        O::Less | O::LessEqual | O::Greater | O::GreaterEqual => {
            if !is_scalar(left) || !is_scalar(right) {
                return Err(format!("cannot compare {} and {}", kind(left), kind(right)));
            }
            let or_equal = operator == O::LessEqual || operator == O::GreaterEqual;
            if *left == Value::Null || *right == Value::Null {
                return Ok(Value::Bool(or_equal && left == right));
            }
            let wanted = if operator == O::Less || operator == O::LessEqual {
                Ordering::Less
            } else {
                Ordering::Greater
            };
            let found = compare(left, right)?;
            let same = or_equal && found == Ordering::Equal;
            Ok(Value::Bool(found == wanted || same))
        }
        O::Add => match (left, right) {
            (Value::Null, right) => Ok(right.clone()),
            (Value::Text(_) | Value::List(_), Value::Null) => Ok(left.clone()),
            (Value::Text(first), right) if is_scalar(right) => {
                if first.len() > MAX_TEXT {
                    return Err(TOO_MUCH.to_owned());
                }
                text(format!("{first}{}", right.show('v')))
            }
            (Value::Text(_), right) => Err(format!("cannot add string and {}", kind(right))),
            (Value::List(first), right) => {
                let mut list = first.clone();
                match right {
                    Value::List(more) => list.extend(more.iter().cloned()),
                    one => list.push(one.clone()),
                }
                Ok(Value::List(list))
            }
            (Value::Map(first), Value::Map(more)) => {
                let mut map = first.clone();
                more.iter()
                    .for_each(|(key, value)| map.insert(key, value.clone()));
                Ok(Value::Map(map))
            }
            (Value::Map(_), right) => Err(format!("cannot add mapping and {}", kind(right))),
            (left, Value::Text(last)) if is_scalar(left) => {
                text(format!("{}{last}", left.show('v')))
            }
            _ => calculate(operator, left, right),
        },
        O::Subtract => match (left, right) {
            (Value::Null, right) => Ok(right.clone()),
            (Value::List(items), Value::List(gone)) => {
                let is_kept = |item: &&Value| !gone.iter().any(|one| alike(item, one));
                Ok(Value::List(items.iter().filter(is_kept).cloned().collect()))
            }
            (Value::List(_), right) => {
                Err(format!("{} cannot be subtracted from !!seq", kind(right)))
            }
            _ => calculate(operator, left, right),
        },
        O::Multiply => match (left, right) {
            (left, Value::Null) => Ok(left.clone()),
            (Value::Null | Value::List(_), Value::List(_)) | (Value::Null, Value::Map(_)) => {
                Ok(right.clone())
            }
            (Value::Map(left), Value::Map(right)) => Ok(Value::Map(merge(left, right))),
            (Value::Map(_), right) => Err(format!("cannot multiply mapping and {}", kind(right))),
            (Value::Text(one), times) | (times, Value::Text(one)) => {
                let times = match number(times) {
                    Some((times, true)) if times >= 0.0 => times as usize,
                    _ => return Err("string multiplier must be a non-negative integer".to_owned()),
                };
                if times > MAX_TIMES {
                    return Err("string multiplier cannot exceed 10 million".to_owned());
                }
                if times.saturating_mul(one.len()) > MAX_TEXT {
                    return Err(TOO_MUCH.to_owned());
                }
                text(one.repeat(times))
            }
            _ => calculate(operator, left, right),
        },
        O::Divide => match (left, right) {
            (Value::Text(whole), Value::Text(by)) => Ok(split(whole, by)),
            (Value::Text(_), right) => {
                let right = kind(right);
                Err(format!("operator / cannot be used with !!str and {right}"))
            }
            _ => calculate(operator, left, right),
        },
        O::Modulo => calculate(operator, left, right),
    }
}

/// Parts a text. An empty one has no parts.
fn split(text: &str, by: &str) -> Value {
    if text.is_empty() {
        return Value::List(Vec::new());
    }
    split_all(text, by)
}

fn split_all(text: &str, by: &str) -> Value {
    if by.is_empty() {
        return Value::List(
            text.chars()
                .map(|c| c.to_string().as_str().into())
                .collect(),
        );
    }
    text.split(by).collect::<Vec<_>>().into()
}

fn merge(left: &Fields, right: &Fields) -> Fields {
    let mut map = left.clone();
    for (key, value) in right.iter() {
        let merged = match (map.get(key), value) {
            (Some(Value::Map(old)), Value::Map(new)) => Value::Map(merge(old, new)),
            _ => value.clone(),
        };
        map.insert(key, merged);
    }
    map
}

fn calculate(operator: Operator, left: &Value, right: &Value) -> Result<Value, String> {
    let (Some((a, a_whole)), Some((b, b_whole))) = (number(left), number(right)) else {
        let (name, left, right) = (operator.name(), kind(left), kind(right));
        return Err(format!(
            "operator {name} cannot be used with {left} and {right}"
        ));
    };
    let whole = a_whole && b_whole;
    let (whole_a, whole_b) = (a as i64, b as i64);
    Ok(match operator {
        Operator::Add if whole => Value::Int(whole_a.wrapping_add(whole_b)),
        Operator::Add => Value::Float(a + b),
        Operator::Subtract if whole => Value::Int(whole_a.wrapping_sub(whole_b)),
        Operator::Subtract => Value::Float(a - b),
        Operator::Multiply if whole => Value::Int(whole_a.wrapping_mul(whole_b)),
        Operator::Multiply => Value::Float(a * b),
        Operator::Modulo if whole && whole_b == 0 => {
            return Err("cannot modulo by zero".to_owned());
        }
        Operator::Modulo if whole => Value::Int(whole_a.wrapping_rem(whole_b)),
        Operator::Modulo => Value::Float(a % b),
        _ => Value::Float(a / b),
    })
}

fn call(function: Function, arguments: &[Expr], input: &Value, budget: &Budget) -> Stream {
    use Function as F;
    let name = function.name();
    let got = kind(input);
    let one_value = |value| Ok(vec![value]);
    let each = |value: &Value| chain(arguments, |part| all(part, value, budget));
    match function {
        F::Map | F::Filter => {
            if arguments.is_empty() {
                return Err(format!("{name} expects an expression"));
            }
            let values: Vec<_> = match input {
                Value::List(items) => items.clone(),
                Value::Map(map) => {
                    let keys = sorted(map).into_iter();
                    keys.filter_map(|key| map.get(key)).cloned().collect()
                }
                _ => return Err(format!("{name}: expected array or mapping, got {got}")),
            };
            if function == F::Map {
                return one_value(Value::List(chain(arguments, |part| {
                    all_of(part, &values, budget)
                })?));
            }
            let mut kept = Vec::new();
            for value in values {
                if each(&value)?.iter().any(is_true) {
                    kept.push(value);
                }
            }
            return one_value(Value::List(kept));
        }
        F::MapValues => {
            if arguments.is_empty() {
                return Err("map_values expects an expression".to_owned());
            }
            let change = |value: &Value| {
                let first = each(value)?.into_iter().next();
                Ok(first.unwrap_or_else(|| value.clone()))
            };
            return one_value(match input {
                Value::List(items) => {
                    Value::List(items.iter().map(change).collect::<Result<_, String>>()?)
                }
                Value::Map(map) => {
                    let mut changed = Fields::default();
                    for (key, value) in map.iter() {
                        changed.insert(key, change(value)?);
                    }
                    Value::Map(changed)
                }
                _ => {
                    let why = "map_values only supports arrays and mappings";
                    return Err(format!("{why}, got {got}"));
                }
            });
        }
        F::ToEntries | F::FromEntries => {
            if !arguments.is_empty() {
                return Err(format!("{name} expects no arguments"));
            }
            return match input {
                input if function == F::FromEntries => one_value(from_entries(input)?),
                Value::Null => Ok(Vec::new()),
                input => one_value(Value::List(to_entries(input)?)),
            };
        }
        F::WithEntries => {
            if arguments.is_empty() {
                return Err("with_entries expects an expression".to_owned());
            }
            if !matches!(input, Value::Map(_)) {
                return Err(format!("with_entries only supports mappings, got {got}"));
            }
            let entries = chain(&to_entries(input)?, each)?;
            return one_value(from_entries(&Value::List(entries))?);
        }
        F::AnyMatch | F::AllMatch => {
            if arguments.is_empty() {
                return Err(format!("{name} expects a condition"));
            }
            let Value::List(items) = input else {
                return Err(format!("{name} only supports arrays, got {got}"));
            };
            let wanted = function == F::AnyMatch;
            for item in items {
                let first = each(item)?.into_iter().next();
                if first.is_some_and(|value| is_true(&value) == wanted) {
                    return one_value(Value::Bool(wanted));
                }
            }
            return one_value(Value::Bool(!wanted));
        }
        _ => {}
    }
    let arguments: Result<Vec<_>, _> = arguments
        .iter()
        .map(|part| one(part, input, budget))
        .collect();
    let arguments = arguments?;
    if let (F::Contains, [Some(wanted)]) = (function, &*arguments) {
        budget.spend(weight(input).saturating_mul(weight(wanted)))?;
    }
    Ok(plain_call(function, &arguments, input)?
        .into_iter()
        .collect())
}

fn to_entries(input: &Value) -> Result<Vec<Value>, String> {
    let entry = |key: Value, value: &Value| {
        let mut entry = Fields::default();
        entry.insert("key", key);
        entry.insert("value", value.clone());
        Value::Map(entry)
    };
    match input {
        Value::List(items) => {
            let items = items.iter().enumerate();
            Ok(items
                .map(|(at, item)| entry(Value::Int(at as i64), item))
                .collect())
        }
        Value::Map(map) => {
            let value = |key| map.get(key).unwrap_or(&Value::Null);
            Ok(sorted(map)
                .into_iter()
                .map(|key| entry(key.into(), value(key)))
                .collect())
        }
        _ => Err(format!("{} has no keys", kind(input))),
    }
}

fn from_entries(input: &Value) -> Result<Value, String> {
    let Value::List(entries) = input else {
        return Err("from_entries only supports arrays".to_owned());
    };
    let mut map = Fields::default();
    for (at, entry) in entries.iter().enumerate() {
        let Value::Map(entry) = entry else {
            return Err(format!("entry {at} must be a mapping"));
        };
        let key = entry
            .get("key")
            .ok_or_else(|| format!("entry {at} has no key"))?;
        let value = entry
            .get("value")
            .ok_or_else(|| format!("entry {at} has no value"))?;
        let Value::Text(key) = key else {
            return Err(format!("entry {at} key must be a string in override-expr"));
        };
        map.insert(key, value.clone());
    }
    Ok(Value::Map(map))
}

/// The functions whose arguments are one value each.
fn plain_call(
    function: Function,
    arguments: &[Option<Value>],
    input: &Value,
) -> Result<Option<Value>, String> {
    use Function as F;
    let name = function.name();
    let got = kind(input);
    let counts: &[usize] = match function {
        F::Select | F::Has | F::Contains | F::Split | F::Join => &[1],
        F::Sub => &[2],
        F::Test => &[1, 2],
        F::Flatten => &[0, 1],
        _ => &[0],
    };
    if !counts.contains(&arguments.len()) {
        let counts: Vec<_> = counts.iter().map(ToString::to_string).collect();
        let (counts, given) = (counts.join(" "), arguments.len());
        return Err(format!("{name} expects [{counts}] arguments, got {given}"));
    }
    let text_at = |at: usize| match &arguments[at] {
        Some(Value::Text(text)) => Ok(&**text),
        _ => Err(format!("{name} argument {} must be a string", at + 1)),
    };
    let only = |what: &str| Err(format!("{name} only supports arrays{what}, got {got}"));
    let own_text = || match input {
        Value::Text(text) => Ok(&**text),
        _ => Err(format!("{name} requires string input")),
    };
    let to_text = |text: String| Value::Text(text.into());
    // What an argument that gave no value is called.
    let kind_at = |at: usize| match &arguments[at] {
        Some(value) => kind(value),
        None => "nothing",
    };
    Ok(Some(match function {
        F::Select => match &arguments[0] {
            Some(value) if is_true(value) => input.clone(),
            _ => return Ok(None),
        },
        F::Not => Value::Bool(!is_true(input)),
        F::Reverse => match input {
            Value::List(items) => Value::List(items.iter().rev().cloned().collect()),
            _ => return only(""),
        },
        F::Sort => match input {
            Value::List(items) => Value::List(sort(items)?),
            _ => return only(" in override-expr"),
        },
        F::Unique => match input {
            Value::List(items) => {
                let mut seen = HashSet::new();
                // A number counts as the text it is written as.
                let key = |item: &Value| match item {
                    Value::Null => (true, "null".to_owned()),
                    item if is_scalar(item) => (true, item.show('v')),
                    item => (false, yaml::write(item)),
                };
                let is_new = |item: &&Value| seen.insert(key(item));
                Value::List(items.iter().filter(is_new).cloned().collect())
            }
            _ => return only(""),
        },
        F::Flatten => match input {
            Value::List(items) => {
                let depth = match arguments {
                    [] => None,
                    [depth, ..] => match depth.as_ref().and_then(number) {
                        Some((depth, true)) if depth >= 0.0 => Some(depth as u64),
                        _ => {
                            let why = "flatten depth must be a non-negative integer";
                            return Err(why.to_owned());
                        }
                    },
                };
                let mut flat = Vec::new();
                flatten(items, depth, &mut flat);
                Value::List(flat)
            }
            _ => return only(""),
        },
        F::Any | F::All => match input {
            Value::List(items) if function == F::Any => Value::Bool(items.iter().any(is_true)),
            Value::List(items) => Value::Bool(items.iter().all(is_true)),
            _ => return only(""),
        },
        F::Length => Value::Int(match input {
            Value::Null => 0,
            Value::List(items) => items.len(),
            Value::Map(map) => map.len(),
            input if is_scalar(input) => input.show('v').len(),
            _ => return Err(format!("length cannot be used with {got}")),
        } as i64),
        F::Type => got.into(),
        F::Keys => match input {
            Value::Map(map) => sorted(map).into(),
            Value::List(items) => (0..items.len() as i64).collect::<Vec<_>>().into(),
            _ => return Err(format!("keys cannot be used with {got}")),
        },
        F::Has => Value::Bool(match input {
            Value::Map(map) => map.get(text_at(0)?).is_some(),
            Value::List(items) => match arguments[0].as_ref().and_then(number) {
                Some((index, true)) => {
                    place(index as i64, items.len()).is_some_and(|at| at < items.len())
                }
                _ => false,
            },
            _ => false,
        }),
        F::Contains => {
            let wanted = arguments[0].as_ref();
            Value::Bool(match input {
                Value::Text(text) => text.contains(text_at(0)?),
                Value::List(_) | Value::Map(_) => match wanted {
                    Some(wanted) if kind(wanted) == got => contains(input, wanted),
                    _ => return Err(format!("{} cannot check contained in {got}", kind_at(0))),
                },
                _ => match wanted {
                    Some(wanted) if is_scalar(wanted) => {
                        kind(wanted) == got && alike(input, wanted)
                    }
                    _ => return Err(format!("{} cannot check contained in {got}", kind_at(0))),
                },
            })
        }
        F::Test | F::Sub => {
            if function == F::Test && arguments.len() == 2 {
                let options = text_at(1)?;
                if !options.trim_matches('g').is_empty() {
                    return Err(format!("unsupported test options {}", quote(options)));
                }
            }
            let text = own_text()?;
            let pattern = crate::geo::compile_named(text_at(0)?)
                .map_err(|why| format!("invalid regular expression: {why}"))?;
            if function == F::Test {
                Value::Bool(pattern.0.is_match(text))
            } else {
                to_text(replace(&pattern, text, text_at(1)?)?)
            }
        }
        F::Split => match input {
            Value::Null => return Ok(None),
            _ => {
                let text = own_text()?;
                split_all(text, text_at(0)?)
            }
        },
        F::Join => match input {
            Value::List(items) => {
                let by = text_at(0)?;
                let part = |item: &Value| match item {
                    Value::Null | Value::List(_) | Value::Map(_) => String::new(),
                    item => item.show('v'),
                };
                let parts: Vec<_> = items.iter().map(part).collect();
                if parts.len().saturating_mul(by.len()) > MAX_TEXT {
                    return Err(TOO_MUCH.to_owned());
                }
                to_text(parts.join(by))
            }
            _ => return Err("join requires array input".to_owned()),
        },
        F::Upcase => to_text(upper(own_text()?)),
        F::Downcase => to_text(lower(own_text()?)),
        F::Trim => own_text()?.trim().into(),
        F::ToString => match input {
            Value::Text(_) => input.clone(),
            input => to_text(yaml::write(input)),
        },
        F::ToNumber => to_number(input)?,
        // The others take streams.
        _ => return Err(format!("unsupported function {}", quote(name))),
    }))
}

fn to_number(input: &Value) -> Result<Value, String> {
    if number(input).is_some() {
        return Ok(input.clone());
    }
    let Value::Text(text) = input else {
        return Err("tonumber requires string or number input".to_owned());
    };
    let wrong = || format!("cannot convert {} to number", quote(text));
    let prefixed = |prefix: &str| text.strip_prefix(prefix);
    let whole = if let Some(digits) = prefixed("0x").or_else(|| prefixed("0X")) {
        i64::from_str_radix(digits, 16)
    } else if let Some(digits) = prefixed("0o") {
        i64::from_str_radix(digits, 8)
    } else if text.starts_with("0b") || text.starts_with("0B") {
        return Err(wrong());
    } else {
        text.parse()
    };
    match whole {
        Ok(number) => Ok(Value::Int(number)),
        Err(_) => float(text).map(Value::Float).map_err(|_| wrong()),
    }
}

/// Null, false, true, numbers, texts: in this order.
fn sort(items: &[Value]) -> Result<Vec<Value>, String> {
    let rank = |value: &Value| match value {
        Value::Null => 0,
        Value::Bool(value) => 1 + u8::from(*value),
        Value::Int(_) | Value::Uint(_) | Value::Float(_) => 3,
        Value::Text(_) => 4,
        _ => 5,
    };
    if items.iter().filter(|item| rank(item) == 5).count() > 1 {
        return Err("sort only supports scalar array values in override-expr".to_owned());
    }
    let mut items = items.to_vec();
    items.sort_by(|left, right| {
        rank(left)
            .cmp(&rank(right))
            .then_with(|| match (number(left), number(right)) {
                // What is no number has to have a place too.
                (Some((left, _)), Some((right, _))) if left.is_nan() || right.is_nan() => {
                    left.is_nan().cmp(&right.is_nan())
                }
                _ => compare(left, right).unwrap_or(Ordering::Equal),
            })
    });
    Ok(items)
}

fn flatten(items: &[Value], depth: Option<u64>, out: &mut Vec<Value>) {
    for item in items {
        match item {
            Value::List(inner) if depth != Some(0) => {
                flatten(inner, depth.map(|depth| depth - 1), out);
            }
            item => out.push(item.clone()),
        }
    }
}

/// Replaces every match. `$1`, `${1}` and `$name` stand for groups, and `$$` for a dollar.
fn replace((pattern, names): &Named, text: &str, with: &str) -> Result<String, String> {
    let mut out = String::new();
    let mut end = 0;
    for groups in pattern.captures_iter(text) {
        let Some(whole) = groups.get_match() else {
            break;
        };
        out.push_str(&text[end..whole.start()]);
        end = whole.end();
        let mut rest = with;
        while let Some((before, behind)) = rest.split_once('$') {
            out.push_str(before);
            rest = behind;
            if let Some(behind) = rest.strip_prefix('$') {
                out.push('$');
                rest = behind;
                continue;
            }
            let Some((name, behind)) = group_name(rest) else {
                out.push('$');
                continue;
            };
            rest = behind;
            let is_number = name.bytes().all(|byte| byte.is_ascii_digit())
                && (name == "0" || !name.starts_with('0'));
            let group = if is_number {
                name.parse().ok().and_then(|index| groups.get_group(index))
            } else {
                let mut same = names.iter().filter(|(known, _)| known == name);
                same.find_map(|(_, index)| groups.get_group(*index))
            };
            out.push_str(group.map_or("", |group| &text[group.range()]));
        }
        out.push_str(rest);
        if out.len() > MAX_TEXT {
            return Err(TOO_MUCH.to_owned());
        }
    }
    out.push_str(&text[end..]);
    Ok(out)
}

/// Parts the name of a group, which stands behind a `$`, from what follows.
fn group_name(text: &str) -> Option<(&str, &str)> {
    let (inner, braced) = match text.strip_prefix('{') {
        Some(inner) => (inner, true),
        None => (text, false),
    };
    let is_other = |c: char| !c.is_alphanumeric() && c != '_';
    let (name, rest) = inner.split_at(inner.find(is_other).unwrap_or(inner.len()));
    let rest = if braced {
        rest.strip_prefix('}')?
    } else {
        rest
    };
    (!name.is_empty()).then_some((name, rest))
}
