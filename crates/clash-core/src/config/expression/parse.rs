//! Reads the text of an expression. Errors and the places they name are those of mihomo.

use super::super::Value;
use super::{Assign, Expr, Function, Operator, Stage, Statement, Step, Target};
use crate::base64::to_text;
use crate::rules::text::quote;

/// How many words and signs an expression may have. mihomo knows no limit, nor does its stack.
const MAX_TOKENS: usize = 2000;
/// How deep parentheses and the like may nest.
const MAX_DEPTH: usize = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    End,
    Word,
    /// Its escapes are still in it.
    Text,
    Number,
    /// Everything else is a sign, which says itself what it is.
    Sign,
}

#[derive(Clone, Debug)]
struct Token {
    kind: Kind,
    text: String,
    at: usize,
}

impl Token {
    fn is(&self, sign: &str) -> bool {
        self.kind == Kind::Sign && self.text == sign
    }

    fn assign(&self) -> Option<Assign> {
        if self.kind != Kind::Sign {
            return None;
        }
        Some(match self.text.as_str() {
            "=" => Assign::Set,
            "|=" => Assign::Update,
            "+=" => Assign::Change(Operator::Add),
            "-=" => Assign::Change(Operator::Subtract),
            "*=" => Assign::Change(Operator::Multiply),
            _ => return None,
        })
    }

    fn wrong<T>(&self, why: impl std::fmt::Display) -> Result<T, String> {
        Err(format!("column {}: {why}", self.at + 1))
    }
}

const SIGNS: [&str; 28] = [
    "|=", "+=", "-=", "*=", "//", "==", "!=", "<=", ">=", ".", "(", ")", "[", "]", "{", "}", ",",
    ";", ":", "|", "+", "-", "*", "/", "%", "=", "<", ">",
];

fn tokens(source: &str) -> Result<Vec<Token>, String> {
    let bytes = source.as_bytes();
    let mut tokens = Vec::new();
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        // The reference takes each byte for a letter.
        let letter = char::from(byte);
        if letter.is_whitespace() {
            at += 1;
            continue;
        }
        if byte == b'#' {
            break;
        }
        let start = at;
        let (kind, text) = if let Some(sign) = SIGNS
            .iter()
            .find(|sign| bytes[at..].starts_with(sign.as_bytes()))
        {
            at += sign.len();
            (Kind::Sign, (*sign).to_owned())
        } else if byte == b'"' {
            let end = end_of_text(bytes, at)
                .ok_or_else(|| format!("unterminated string at column {}", at + 1))?;
            at = end + 1;
            (Kind::Text, source[start + 1..end].to_owned())
        } else if byte == b'~' {
            at += 1;
            (Kind::Word, "~".to_owned())
        } else if byte.is_ascii_digit() {
            at = end_of_number(bytes, at);
            (Kind::Number, source[start..at].to_owned())
        } else if byte == b'_' || letter.is_alphabetic() {
            let is_part = |&byte: &u8| {
                b"_-".contains(&byte) || char::from(byte).is_alphanumeric() && !is_fraction(byte)
            };
            at += bytes[at..].iter().take_while(|byte| is_part(byte)).count();
            (Kind::Word, to_text(bytes[start..at].to_vec()))
        } else {
            return Err(format!(
                "unexpected {} at column {}",
                quote_letter(letter),
                at + 1
            ));
        };
        tokens.push(Token {
            kind,
            text,
            at: start,
        });
        if tokens.len() > MAX_TOKENS {
            return Err("the expression is too long".to_owned());
        }
    }
    tokens.push(Token {
        kind: Kind::End,
        text: String::new(),
        at: source.len(),
    });
    Ok(tokens)
}

/// `²`, `³`, `¹` and `¼` to `¾` are numbers, but no digits.
fn is_fraction(byte: u8) -> bool {
    matches!(byte, 0xb2 | 0xb3 | 0xb9 | 0xbc..=0xbe)
}

/// Quotes a letter as Go's `%q`.
fn quote_letter(letter: char) -> String {
    match letter {
        '\'' => r"'\''".to_owned(),
        letter => {
            let quoted = quote(&letter.to_string());
            format!("'{}'", &quoted[1..quoted.len() - 1])
        }
    }
}

/// Finds the quote that ends the text that begins at `start`.
fn end_of_text(bytes: &[u8], start: usize) -> Option<usize> {
    let mut at = start + 1;
    while let Some(byte) = bytes.get(at) {
        match byte {
            b'\\' => at += 2,
            b'"' => return Some(at),
            _ => at += 1,
        }
    }
    None
}

fn end_of_number(bytes: &[u8], start: usize) -> usize {
    let digits = |from: usize, is_digit: fn(&u8) -> bool| {
        from + bytes[from..]
            .iter()
            .take_while(|byte| is_digit(byte))
            .count()
    };
    if bytes[start] == b'0' && matches!(bytes.get(start + 1), Some(b'x' | b'X')) {
        return digits(start + 2, u8::is_ascii_hexdigit);
    }
    let mut at = digits(start, u8::is_ascii_digit);
    if bytes.get(at) == Some(&b'.') {
        at = digits(at + 1, u8::is_ascii_digit);
    }
    if matches!(bytes.get(at), Some(b'e' | b'E')) {
        at += 1;
        at += usize::from(matches!(bytes.get(at), Some(b'+' | b'-')));
        at = digits(at, u8::is_ascii_digit);
    }
    at
}

/// Takes the backslashes out of a text. One before a letter that needs none stays.
fn unescape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw.chars();
    while let Some(c) = rest.next() {
        match c {
            '\\' => match rest.next() {
                Some('n') => out.push('\n'),
                Some(c @ ('"' | '\\')) => out.push(c),
                other => out.extend(std::iter::once('\\').chain(other)),
            },
            c => out.push(c),
        }
    }
    out
}

struct Parser {
    tokens: Vec<Token>,
    at: usize,
    depth: usize,
}

/// Reads all statements of an expression.
pub fn statements(source: &str) -> Result<Vec<Statement>, String> {
    let mut parser = Parser::new(source, 0)?;
    let mut all = Vec::new();
    loop {
        if parser.peek().kind == Kind::End {
            if all.is_empty() {
                return Err("expression is empty".to_owned());
            }
            return parser.peek().wrong("expected expression after pipe");
        }
        all.push(parser.statement()?);
        if !parser.take("|") {
            break;
        }
    }
    parser.end()?;
    Ok(all)
}

impl Parser {
    fn new(source: &str, depth: usize) -> Result<Self, String> {
        Ok(Self {
            tokens: tokens(source)?,
            at: 0,
            depth,
        })
    }

    fn peek(&self) -> &Token {
        &self.tokens[self.at]
    }

    fn next(&mut self) -> Token {
        let token = self.peek().clone();
        if token.kind != Kind::End {
            self.at += 1;
        }
        token
    }

    fn take(&mut self, sign: &str) -> bool {
        let found = self.peek().is(sign);
        self.at += usize::from(found);
        found
    }

    fn take_word(&mut self, word: &str) -> bool {
        let token = self.peek();
        let found = token.kind == Kind::Word && token.text == word;
        self.at += usize::from(found);
        found
    }

    fn expect(&mut self, sign: &str, why: &str) -> Result<(), String> {
        let token = self.next();
        if token.is(sign) {
            Ok(())
        } else {
            token.wrong(why)
        }
    }

    fn end(&self) -> Result<(), String> {
        match self.peek() {
            token if token.kind == Kind::End => Ok(()),
            token => token.wrong(format!("unexpected {}", quote(&token.text))),
        }
    }

    fn statement(&mut self) -> Result<Statement, String> {
        if self.take_word("del") {
            self.expect("(", "expected '(' after del")?;
            let mut paths = vec![self.path()?];
            while self.take(",") {
                paths.push(self.path()?);
            }
            self.expect(")", "expected ')' after del arguments")?;
            if paths.iter().any(Vec::is_empty) {
                return (self.peek()).wrong("del(.) cannot be represented by a mapping override");
            }
            return Ok(Statement::Delete(paths));
        }
        if !self.is_assignment() {
            return self.union(true).map(Statement::Filter);
        }
        let target = if self.peek().is("(") {
            Target::Stages(self.target()?)
        } else {
            Target::Path(self.path()?)
        };
        let token = self.next();
        let Some(assign) = token.assign() else {
            return token.wrong("expected assignment operator after path");
        };
        let value = self.value(false)?;
        Ok(Statement::Assign(target, assign, value))
    }

    /// Whether the next statement changes something, in place of making something new.
    fn is_assignment(&mut self) -> bool {
        let start = self.at;
        if self.peek().is(".") {
            let found = self.path().is_ok() && self.peek().assign().is_some();
            self.at = start;
            return found;
        }
        if !self.peek().is("(") {
            return false;
        }
        let mut depth = 0;
        for (at, token) in self.tokens.iter().enumerate().skip(start) {
            if token.is("(") {
                depth += 1;
            } else if token.is(")") {
                depth -= 1;
                if depth == 0 {
                    let next = self.tokens.get(at + 1);
                    return next.is_some_and(|token| token.assign().is_some());
                }
            }
        }
        false
    }

    /// The left side of an assignment that picks what it changes: `(.a | select(.b))`.
    fn target(&mut self) -> Result<Vec<Stage>, String> {
        self.expect("(", "expected '('")?;
        let mut stages = Vec::new();
        loop {
            if self.take_word("select") {
                self.expect("(", "expected '(' after select")?;
                stages.push(Stage::Select(self.value(true)?));
                self.expect(")", "expected ')' after select condition")?;
            } else {
                stages.push(Stage::Path(self.path()?));
            }
            if !self.take("|") {
                break;
            }
        }
        self.expect(")", "expected ')' after assignment path")?;
        if stages.iter().any(|stage| matches!(stage, Stage::Path(_))) {
            return Ok(stages);
        }
        (self.peek()).wrong("conditional assignment must select a path")
    }

    fn path(&mut self) -> Result<Vec<Step>, String> {
        self.expect(".", "expected path starting with '.'")?;
        let mut steps = Vec::new();
        if let Some(name) = field(self.peek()) {
            steps.push(name);
            self.at += 1;
        }
        loop {
            if self.take(".") {
                let token = self.next();
                match field(&token) {
                    Some(name) => steps.push(name),
                    None => return token.wrong("expected field name after '.'"),
                }
            } else if self.take("[") {
                if self.take("]") {
                    steps.push(Step::Each);
                    continue;
                }
                let token = self.next();
                if let Some(name) = field(&token) {
                    steps.push(name);
                } else {
                    let mut text = token.text.clone();
                    if token.is("-") {
                        let number = self.next();
                        if number.kind != Kind::Number {
                            return number.wrong("expected array index after '-'");
                        }
                        text.push_str(&number.text);
                    } else if token.kind != Kind::Number {
                        return token.wrong("expected field name or array index");
                    }
                    match text.parse() {
                        Ok(index) => steps.push(Step::Index(index)),
                        Err(_) => {
                            return token.wrong(format!("invalid array index {}", quote(&text)));
                        }
                    }
                }
                self.expect("]", "expected ']' after path index")?;
            } else {
                return Ok(steps);
            }
        }
    }

    /// One value. Only where `wide` is given may pipes, `and` and `or` stand without parentheses.
    fn value(&mut self, wide: bool) -> Result<Expr, String> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err("the expression is nested too deep".to_owned());
        }
        let first = match self.update()? {
            Some(update) => update,
            None if wide => self.or()?,
            None => self.alternative()?,
        };
        let mut stages = vec![first];
        while wide && self.take("|") {
            stages.push(match self.update()? {
                Some(update) => update,
                None => self.or()?,
            });
        }
        self.depth -= 1;
        Ok(match stages.pop() {
            Some(only) if stages.is_empty() => only,
            last => {
                stages.extend(last);
                Expr::Pipe(stages)
            }
        })
    }

    /// An assignment within a value, which gives a changed copy.
    fn update(&mut self) -> Result<Option<Expr>, String> {
        let start = self.at;
        if self.peek().is(".")
            && let Ok(path) = self.path()
            && let Some(assign) = self.peek().assign()
        {
            self.at += 1;
            let value = self.value(false)?;
            return Ok(Some(Expr::Update(path, assign, value.into())));
        }
        self.at = start;
        Ok(None)
    }

    fn union(&mut self, wide: bool) -> Result<Expr, String> {
        let first = self.value(wide)?;
        if !self.peek().is(",") {
            return Ok(first);
        }
        let mut values = vec![first];
        while self.take(",") {
            values.push(self.value(wide)?);
        }
        Ok(Expr::Union(values))
    }

    fn or(&mut self) -> Result<Expr, String> {
        let mut left = self.and()?;
        while self.take_word("or") {
            left = Expr::binary(Operator::Or, left, self.and()?);
        }
        Ok(left)
    }

    fn and(&mut self) -> Result<Expr, String> {
        let mut left = self.alternative()?;
        while self.take_word("and") {
            left = Expr::binary(Operator::And, left, self.alternative()?);
        }
        Ok(left)
    }

    fn alternative(&mut self) -> Result<Expr, String> {
        self.binary(0)
    }

    /// The operators that bind tighter than `and`, from the loosest on.
    fn binary(&mut self, level: usize) -> Result<Expr, String> {
        use Operator as O;
        const LEVELS: [&[Operator]; 4] = [
            &[O::Alternative],
            &[
                O::Equal,
                O::NotEqual,
                O::Less,
                O::LessEqual,
                O::Greater,
                O::GreaterEqual,
            ],
            &[O::Add, O::Subtract],
            &[O::Multiply, O::Divide, O::Modulo],
        ];
        let Some(operators) = LEVELS.get(level) else {
            return self.unary();
        };
        let mut left = self.binary(level + 1)?;
        while let Some(operator) = Operator::from_name(&self.peek().text)
            .filter(|one| self.peek().kind == Kind::Sign && operators.contains(one))
        {
            self.at += 1;
            left = Expr::binary(operator, left, self.binary(level + 1)?);
        }
        Ok(left)
    }

    fn unary(&mut self) -> Result<Expr, String> {
        if !self.peek().is("-") {
            return self.primary();
        }
        let minus = self.next();
        let mut number = self.next();
        if number.kind != Kind::Number {
            return minus.wrong("unary '-' is only supported for number literals");
        }
        number.text.insert(0, '-');
        literal_number(&number)
    }

    fn primary(&mut self) -> Result<Expr, String> {
        if self.peek().is(".") {
            return self.path().map(Expr::Path);
        }
        let token = self.next();
        match token.kind {
            Kind::Text => self.text(&token),
            Kind::Number => literal_number(&token),
            Kind::Word => match token.text.as_str() {
                "true" => Ok(Expr::Literal(Value::Bool(true))),
                "false" => Ok(Expr::Literal(Value::Bool(false))),
                "null" | "~" => Ok(Expr::Literal(Value::Null)),
                _ => self.call(&token),
            },
            Kind::Sign if token.text == "(" => {
                let value = self.union(true)?;
                self.expect(")", "expected ')'")?;
                Ok(value)
            }
            Kind::Sign if token.text == "[" => {
                let mut values = Vec::new();
                if !self.take("]") {
                    values.push(self.value(true)?);
                    while self.take(",") {
                        values.push(self.value(true)?);
                    }
                    self.expect("]", "expected ']' after array")?;
                }
                Ok(Expr::List(values))
            }
            Kind::Sign if token.text == "{" => self.map(),
            Kind::Sign | Kind::End => token.wrong("expected value"),
        }
    }

    fn map(&mut self) -> Result<Expr, String> {
        let mut entries = Vec::new();
        if self.take("}") {
            return Ok(Expr::Map(entries));
        }
        loop {
            let key = self.next();
            if key.kind != Kind::Text {
                return key.wrong("expected quoted map key");
            }
            self.expect(":", "expected ':' after map key")?;
            entries.push((unescape(&key.text), self.value(true)?));
            if !self.take(",") {
                break;
            }
        }
        self.expect("}", "expected '}' after map")?;
        Ok(Expr::Map(entries))
    }

    fn call(&mut self, name: &Token) -> Result<Expr, String> {
        let mut arguments = Vec::new();
        if self.take("(") && !self.take(")") {
            loop {
                arguments.push(self.value(true)?);
                if !self.take(",") && !self.take(";") {
                    break;
                }
            }
            self.expect(")", "expected ')' after function arguments")?;
        }
        match Function::from_name(&name.text) {
            Some(function) => Ok(Expr::Call(function, arguments)),
            None => name.wrong(format!("unknown function {}", quote(&name.text))),
        }
    }

    /// A text, in which `\(…)` stands for a value.
    fn text(&mut self, token: &Token) -> Result<Expr, String> {
        let raw = &token.text;
        let mut parts = Vec::new();
        let (mut start, mut at) = (0, 0);
        let add = |raw: &str, parts: &mut Vec<Expr>| {
            if !raw.is_empty() {
                parts.push(Expr::Literal(Value::Text(unescape(raw).into())));
            }
        };
        while let Some(found) = raw[at..].find('\\') {
            at += found;
            if raw.as_bytes().get(at + 1) != Some(&b'(') {
                at += 1 + raw[at + 1..].chars().next().map_or(0, char::len_utf8);
                continue;
            }
            add(&raw[start..at], &mut parts);
            let Some(end) = end_of_value(raw.as_bytes(), at + 2) else {
                return token.wrong("unterminated interpolation");
            };
            let source = raw[at + 2..end].replace("\\\"", "\"");
            let inner = Self::new(&source, self.depth).and_then(|mut parser| {
                let value = parser.union(true)?;
                parser.end()?;
                Ok(value)
            });
            match inner {
                Ok(value) => parts.push(value),
                Err(why) => return token.wrong(format!("invalid interpolation: {why}")),
            }
            at = end + 1;
            start = at;
        }
        if parts.is_empty() {
            return Ok(Expr::Literal(Value::Text(unescape(raw).into())));
        }
        add(&raw[start..], &mut parts);
        Ok(Expr::Text(parts))
    }
}

/// The name of a field, written plainly or in quotes.
fn field(token: &Token) -> Option<Step> {
    match token.kind {
        Kind::Word => Some(Step::Field(token.text.clone())),
        Kind::Text => Some(Step::Field(unescape(&token.text))),
        _ => None,
    }
}

fn literal_number(token: &Token) -> Result<Expr, String> {
    let text = token.text.as_str();
    let value = if text.contains(['.', 'e', 'E']) {
        let number: Option<f64> = text.parse().ok();
        number.filter(|number| number.is_finite()).map(Value::Float)
    } else {
        let digits = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"));
        let number = match digits {
            Some(digits) => i64::from_str_radix(digits, 16),
            None => text.parse(),
        };
        number.ok().map(Value::Int)
    };
    match value {
        Some(value) => Ok(Expr::Literal(value)),
        None => token.wrong(format!("invalid number {}", quote(text))),
    }
}

/// Finds the parenthesis that ends a value within a text.
fn end_of_value(raw: &[u8], start: usize) -> Option<usize> {
    let (mut at, mut depth) = (start, 0);
    while let Some(byte) = raw.get(at) {
        match byte {
            b'\\' => at += 1,
            b'"' => at = end_of_text(raw, at).unwrap_or(raw.len()),
            b'(' => depth += 1,
            b')' if depth == 0 => return Some(at),
            b')' => depth -= 1,
            _ => {}
        }
        at += 1;
    }
    None
}
