//! Parts a YAML text into tokens, by the method of libyaml: indentation becomes tokens too, and a key without `?` is
//! only known for one when its `:` comes, so that its token is put in afterwards.

use std::collections::{HashMap, VecDeque};

use super::MAX_DEPTH;

/// A place in the text. Lines and columns count from 0.
#[derive(Clone, Copy, Debug, Default)]
pub struct Mark {
    index: usize,
    pub line: usize,
    column: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Style {
    Plain,
    /// In quotes, or a block of text.
    Quoted,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Token {
    StreamEnd,
    Version(u8, u8),
    /// The handle and what it stands for.
    TagPrefix(String, String),
    DocumentStart,
    DocumentEnd,
    BlockListStart,
    BlockMapStart,
    BlockEnd,
    FlowListStart,
    FlowListEnd,
    FlowMapStart,
    FlowMapEnd,
    BlockEntry,
    FlowEntry,
    Key,
    Value,
    Alias(String),
    Anchor(String),
    /// The handle and what follows it.
    Tag(String, String),
    Scalar(String, Style),
}

/// Words an error as `yaml.v3` does. It names no first line, and the line only of where the broken part starts if
/// that is known.
pub fn scan_error(start: Option<Mark>, at: Mark, why: &str) -> String {
    let line = match start {
        Some(start) if start.line > 0 => start.line,
        _ => at.line,
    };
    error_at(if line > 0 { line + 1 } else { 0 }, why)
}

pub fn error_at(line: usize, why: &str) -> String {
    match line {
        0 => format!("yaml: {why}"),
        _ => format!("yaml: line {line}: {why}"),
    }
}

/// A token that turns out to be a key if a `:` follows.
#[derive(Clone, Copy, Debug)]
struct Candidate {
    token: usize,
    /// Whether nothing else may stand there.
    required: bool,
    mark: Mark,
}

/// The block around everything, or a flow collection that is open.
#[derive(Debug, Default)]
struct Level {
    candidate: Option<Candidate>,
    /// The number of its last one, or of the token the collection starts with if there was none.
    last: usize,
}

pub struct Scanner<'a> {
    text: &'a str,
    /// Where in the text the scanner is, in bytes.
    at: usize,
    mark: Mark,
    tokens: VecDeque<(Mark, Token)>,
    /// How many tokens were taken.
    taken: usize,
    /// The columns of the blocks that are open, the innermost last. -1 is none.
    indents: Vec<isize>,
    indent: isize,
    levels: Vec<Level>,
    /// The tokens that wait until it is known what they are, and the level that knows. Like the reference, this asks
    /// the level and not the token: it may have another candidate by then.
    waiting: HashMap<usize, usize>,
    may_be_key: bool,
}

type Scan<T = ()> = Result<T, String>;

impl<'a> Scanner<'a> {
    pub fn new(text: &'a str) -> Self {
        Self {
            text,
            at: 0,
            mark: Mark::default(),
            tokens: VecDeque::new(),
            taken: 0,
            indents: Vec::new(),
            indent: -1,
            levels: vec![Level::default()],
            waiting: HashMap::new(),
            may_be_key: true,
        }
    }

    /// Looks at the next token.
    pub fn peek(&mut self) -> Scan<&(Mark, Token)> {
        // The reference looks two tokens ahead to put comments where they belong, and so finds some errors sooner.
        while self.tokens.len() <= 2 || self.head_may_be_key()? {
            self.fetch()?;
        }
        Ok(&self.tokens[0])
    }

    /// Takes the token that was looked at.
    pub fn skip(&mut self) -> Option<(Mark, Token)> {
        self.waiting.remove(&self.taken);
        self.taken += 1;
        self.tokens.pop_front()
    }

    fn head_may_be_key(&mut self) -> Scan<bool> {
        match self.waiting.get(&self.taken) {
            Some(&level) if level < self.levels.len() => self.is_still_candidate(level),
            _ => Ok(false),
        }
    }

    /// A key has to end on the line it starts, and within 1024 letters.
    fn is_still_candidate(&mut self, level: usize) -> Scan<bool> {
        let Some(candidate) = self.levels[level].candidate else {
            return Ok(false);
        };
        let start = candidate.mark;
        if start.line == self.mark.line && start.index + 1024 >= self.mark.index {
            return Ok(true);
        }
        if candidate.required {
            return self.fail(Some(start), "could not find expected ':'");
        }
        self.levels[level].candidate = None;
        Ok(false)
    }

    fn fail<T>(&self, start: Option<Mark>, why: &str) -> Scan<T> {
        Err(scan_error(start, self.mark, why))
    }

    /// The byte some way ahead, or 0 behind the end.
    fn byte(&self, ahead: usize) -> u8 {
        *self.text.as_bytes().get(self.at + ahead).unwrap_or(&0)
    }

    fn is_end(&self) -> bool {
        self.at >= self.text.len()
    }

    fn is_blank(&self) -> bool {
        matches!(self.byte(0), b' ' | b'\t')
    }

    fn is_break_ahead(&self, ahead: usize) -> bool {
        let rest = self.text.as_bytes().get(self.at + ahead..);
        matches!(
            rest.unwrap_or_default(),
            [b'\r' | b'\n', ..] | [0xc2, 0x85, ..] | [0xe2, 0x80, 0xa8 | 0xa9, ..]
        )
    }

    fn is_break(&self) -> bool {
        self.is_break_ahead(0)
    }

    /// Whether a word ends some way ahead: at a space, a line break or the end.
    fn ends_ahead(&self, ahead: usize) -> bool {
        matches!(self.byte(ahead), b' ' | b'\t' | 0) || self.is_break_ahead(ahead)
    }

    fn ends(&self) -> bool {
        self.ends_ahead(0)
    }

    /// Goes past one letter.
    fn step(&mut self) {
        self.at += match self.byte(0) {
            0..0x80 => 1,
            0x80..0xe0 => 2,
            0xe0..0xf0 => 3,
            _ => 4,
        };
        self.mark.index += 1;
        self.mark.column += 1;
    }

    fn steps(&mut self, count: usize) {
        (0..count).for_each(|_| self.step());
    }

    fn read(&mut self, into: &mut String) {
        let start = self.at;
        self.step();
        into.push_str(self.text.get(start..self.at).unwrap_or_default());
    }

    /// Goes past a line break, and gives the letter it stands for.
    fn line_break(&mut self) -> Option<char> {
        let (length, letter) = match self.text.as_bytes()[self.at..] {
            [b'\r', b'\n', ..] => (2, '\n'),
            [b'\r' | b'\n', ..] => (1, '\n'),
            [0xc2, 0x85, ..] => (2, '\n'),
            [0xe2, 0x80, 0xa8, ..] => (3, '\u{2028}'),
            [0xe2, 0x80, 0xa9, ..] => (3, '\u{2029}'),
            _ => return None,
        };
        self.at += length;
        self.mark.index +=
            if length == 2 && letter == '\n' && self.text.as_bytes()[self.at - 1] == b'\n' {
                2
            } else {
                1
            };
        self.mark.line += 1;
        self.mark.column = 0;
        Some(letter)
    }

    fn column(&self) -> isize {
        self.mark.column as isize
    }

    fn put(&mut self, mark: Mark, token: Token) {
        self.tokens.push_back((mark, token));
    }

    /// Puts a token before the one with this number, or at the end if that was taken already.
    fn put_before(&mut self, number: usize, mark: Mark, token: Token) {
        match number.checked_sub(self.taken) {
            Some(at) => self.tokens.insert(at, (mark, token)),
            None => self.put(mark, token),
        }
    }

    fn fetch(&mut self) -> Scan {
        self.skip_to_token();
        let before = self.mark;
        self.close_blocks(self.column(), before);
        if self.is_end() {
            return self.stream_end();
        }
        let (first, start) = (self.byte(0), self.mark);
        if start.column == 0 {
            if first == b'%' {
                return self.directive();
            }
            if let Some(token) = self.document_mark() {
                self.close_blocks(-1, start);
                self.drop_candidate()?;
                self.may_be_key = false;
                self.steps(3);
                self.put(start, token);
                return Ok(());
            }
        }
        let in_flow = self.levels.len() > 1;
        let alone = self.ends_ahead(1);
        match first {
            b'[' | b'{' => {
                self.save_candidate()?;
                if self.levels.len() > MAX_DEPTH {
                    return self.fail(None, &format!("exceeded max depth of {MAX_DEPTH}"));
                }
                self.levels.push(Level {
                    candidate: None,
                    last: self.taken + self.tokens.len(),
                });
                self.may_be_key = true;
                self.step();
                let token = if first == b'[' {
                    Token::FlowListStart
                } else {
                    Token::FlowMapStart
                };
                self.put(start, token);
            }
            b']' | b'}' => {
                self.drop_candidate()?;
                if in_flow {
                    // If nothing in the collection might have been a key, this is the token it starts with. That is
                    // then taken before its `:` is seen, and what comes of it is what profiles get.
                    if let Some(level) = self.levels.pop() {
                        self.waiting.remove(&level.last);
                    }
                }
                self.may_be_key = false;
                self.step();
                let token = if first == b']' {
                    Token::FlowListEnd
                } else {
                    Token::FlowMapEnd
                };
                self.put(start, token);
            }
            b',' => {
                self.drop_candidate()?;
                self.may_be_key = true;
                self.step();
                self.put(start, Token::FlowEntry);
            }
            b'-' if alone => {
                if !in_flow {
                    if !self.may_be_key {
                        let why = "block sequence entries are not allowed in this context";
                        return self.fail(None, why);
                    }
                    self.open_block(self.column(), None, Token::BlockListStart, start)?;
                }
                self.drop_candidate()?;
                self.may_be_key = true;
                self.step();
                self.put(start, Token::BlockEntry);
            }
            b'?' if in_flow || alone => {
                if !in_flow {
                    if !self.may_be_key {
                        return self.fail(None, "mapping keys are not allowed in this context");
                    }
                    self.open_block(self.column(), None, Token::BlockMapStart, start)?;
                }
                self.drop_candidate()?;
                self.may_be_key = !in_flow;
                self.step();
                self.put(start, Token::Key);
            }
            b':' if in_flow || alone => self.value(in_flow)?,
            b'*' | b'&' => {
                self.save_candidate()?;
                self.may_be_key = false;
                self.step();
                let mut name = String::new();
                while is_name(self.byte(0)) {
                    self.read(&mut name);
                }
                let ends = self.ends() || b"?:,]}%@`".contains(&self.byte(0));
                if name.is_empty() || !ends {
                    let why = "did not find expected alphabetic or numeric character";
                    return self.fail(Some(start), why);
                }
                let token = if first == b'*' {
                    Token::Alias(name)
                } else {
                    Token::Anchor(name)
                };
                self.put(start, token);
            }
            b'!' => {
                self.save_candidate()?;
                self.may_be_key = false;
                let (handle, suffix) = self.tag()?;
                self.put(start, Token::Tag(handle, suffix));
            }
            b'|' | b'>' if !in_flow => {
                self.drop_candidate()?;
                self.may_be_key = true;
                let text = self.block_scalar(first == b'|')?;
                self.put(start, Token::Scalar(text, Style::Quoted));
            }
            b'\'' | b'"' => {
                self.save_candidate()?;
                self.may_be_key = false;
                let text = self.quoted_scalar(first)?;
                self.put(start, Token::Scalar(text, Style::Quoted));
            }
            _ => {
                let may_start = !b"-?:,[]{}#&*!|>'\"%@`\0\t ".contains(&first)
                    || first == b'-' && !matches!(self.byte(1), b' ' | b'\t')
                    || !in_flow && matches!(first, b'?' | b':') && !alone;
                if !may_start {
                    return self.fail(None, "found character that cannot start any token");
                }
                self.save_candidate()?;
                self.may_be_key = false;
                let text = self.plain_scalar()?;
                self.put(start, Token::Scalar(text, Style::Plain));
            }
        }
        Ok(())
    }

    fn skip_to_token(&mut self) {
        loop {
            let tabs = self.levels.len() > 1 || !self.may_be_key;
            while self.byte(0) == b' ' || tabs && self.byte(0) == b'\t' {
                self.step();
            }
            if self.byte(0) == b'#' {
                while !self.is_break() && !self.is_end() {
                    self.step();
                }
            }
            if self.line_break().is_none() {
                return;
            }
            if self.levels.len() == 1 {
                self.may_be_key = true;
            }
        }
    }

    /// `---` or `...` on their own.
    fn document_mark(&self) -> Option<Token> {
        let token = match self.text.as_bytes().get(self.at..self.at + 3)? {
            b"---" => Token::DocumentStart,
            b"..." => Token::DocumentEnd,
            _ => return None,
        };
        self.ends_ahead(3).then_some(token)
    }

    fn stream_end(&mut self) -> Scan {
        if self.mark.column != 0 {
            self.mark.column = 0;
            self.mark.line += 1;
        }
        self.close_blocks(-1, self.mark);
        self.drop_candidate()?;
        self.may_be_key = false;
        self.put(self.mark, Token::StreamEnd);
        Ok(())
    }

    fn save_candidate(&mut self) -> Scan {
        if !self.may_be_key {
            return Ok(());
        }
        self.drop_candidate()?;
        let required = self.levels.len() == 1 && self.indent == self.column();
        let candidate = Candidate {
            token: self.taken + self.tokens.len(),
            required,
            mark: self.mark,
        };
        if let Some(level) = self.levels.last_mut() {
            level.candidate = Some(candidate);
            level.last = candidate.token;
        }
        self.waiting.insert(candidate.token, self.levels.len() - 1);
        Ok(())
    }

    fn drop_candidate(&mut self) -> Scan {
        let level = self.levels.last_mut();
        let Some(candidate) = level.and_then(|level| level.candidate.take()) else {
            return Ok(());
        };
        if candidate.required {
            return self.fail(Some(candidate.mark), "could not find expected ':'");
        }
        self.waiting.remove(&candidate.token);
        Ok(())
    }

    /// Opens a block if the column is further in than the last. Its token goes before the one with that number.
    fn open_block(
        &mut self,
        column: isize,
        before: Option<usize>,
        token: Token,
        mark: Mark,
    ) -> Scan {
        if self.levels.len() > 1 || self.indent >= column {
            return Ok(());
        }
        self.indents.push(self.indent);
        self.indent = column;
        if self.indents.len() > MAX_DEPTH {
            return self.fail(None, &format!("exceeded max depth of {MAX_DEPTH}"));
        }
        match before {
            Some(number) => self.put_before(number, mark, token),
            None => self.put(mark, token),
        }
        Ok(())
    }

    fn close_blocks(&mut self, column: isize, mark: Mark) {
        if self.levels.len() > 1 {
            return;
        }
        while self.indent > column {
            self.put(mark, Token::BlockEnd);
            self.indent = self.indents.pop().unwrap_or(-1);
        }
    }

    fn value(&mut self, in_flow: bool) -> Scan {
        let level = self.levels.len() - 1;
        if self.is_still_candidate(level)?
            && let Some(key) = self.levels[level].candidate.take()
        {
            self.waiting.remove(&key.token);
            self.put_before(key.token, key.mark, Token::Key);
            let column = key.mark.column as isize;
            self.open_block(column, Some(key.token), Token::BlockMapStart, key.mark)?;
            self.may_be_key = false;
        } else {
            if !in_flow {
                if !self.may_be_key {
                    return self.fail(None, "mapping values are not allowed in this context");
                }
                self.open_block(self.column(), None, Token::BlockMapStart, self.mark)?;
            }
            self.may_be_key = !in_flow;
        }
        let start = self.mark;
        self.step();
        self.put(start, Token::Value);
        Ok(())
    }

    fn directive(&mut self) -> Scan {
        let start = self.mark;
        self.close_blocks(-1, start);
        self.drop_candidate()?;
        self.may_be_key = false;
        self.step();
        let mut name = String::new();
        while is_name(self.byte(0)) {
            self.read(&mut name);
        }
        if name.is_empty() {
            return self.fail(Some(start), "could not find expected directive name");
        }
        if !self.ends() {
            let why = "found unexpected non-alphabetical character";
            return self.fail(Some(start), why);
        }
        let blanks = |scanner: &mut Self| {
            while scanner.is_blank() {
                scanner.step();
            }
        };
        let token = match name.as_str() {
            "YAML" => {
                blanks(self);
                let major = self.version_number(start)?;
                if self.byte(0) != b'.' {
                    let why = "did not find expected digit or '.' character";
                    return self.fail(Some(start), why);
                }
                self.step();
                Token::Version(major, self.version_number(start)?)
            }
            "TAG" => {
                blanks(self);
                let handle = self.tag_handle(true, start)?;
                if !self.is_blank() {
                    return self.fail(Some(start), "did not find expected whitespace");
                }
                blanks(self);
                let prefix = self.tag_uri(None, start)?;
                if !self.ends() {
                    let why = "did not find expected whitespace or line break";
                    return self.fail(Some(start), why);
                }
                Token::TagPrefix(handle, prefix)
            }
            _ => return self.fail(Some(start), "found unknown directive name"),
        };
        self.rest_of_line(start)?;
        self.put(start, token);
        Ok(())
    }

    /// Goes past what may stand behind a directive or the head of a block of text: spaces and a comment.
    fn rest_of_line(&mut self, start: Mark) -> Scan {
        while self.is_blank() {
            self.step();
        }
        if self.byte(0) == b'#' {
            while !self.is_break() && !self.is_end() {
                self.step();
            }
        }
        if !self.is_end() && self.line_break().is_none() {
            return self.fail(Some(start), "did not find expected comment or line break");
        }
        Ok(())
    }

    fn version_number(&mut self, start: Mark) -> Scan<u8> {
        let (mut value, mut length) = (0_u8, 0);
        while let digit @ b'0'..=b'9' = self.byte(0) {
            length += 1;
            if length > 2 {
                return self.fail(Some(start), "found extremely long version number");
            }
            value = value * 10 + (digit - b'0');
            self.step();
        }
        if length == 0 {
            return self.fail(Some(start), "did not find expected version number");
        }
        Ok(value)
    }

    fn tag(&mut self) -> Scan<(String, String)> {
        let start = self.mark;
        let (handle, suffix);
        if self.byte(1) == b'<' {
            self.steps(2);
            (handle, suffix) = (String::new(), self.tag_uri(None, start)?);
            if self.byte(0) != b'>' {
                return self.fail(Some(start), "did not find the expected '>'");
            }
            self.step();
        } else {
            let first = self.tag_handle(false, start)?;
            if first.len() > 1 && first.ends_with('!') {
                suffix = self.tag_uri(None, start)?;
                handle = first;
            } else {
                // `!name`: what looked like a handle belongs to the name.
                let name = self.tag_uri(Some(&first[1..]), start)?;
                (handle, suffix) = if name.is_empty() {
                    (String::new(), "!".to_owned())
                } else {
                    ("!".to_owned(), name)
                };
            }
        }
        if !self.ends() {
            let why = "did not find expected whitespace or line break";
            return self.fail(Some(start), why);
        }
        Ok((handle, suffix))
    }

    fn tag_handle(&mut self, in_directive: bool, start: Mark) -> Scan<String> {
        let mut handle = String::new();
        if self.byte(0) != b'!' {
            return self.fail(Some(start), "did not find expected '!'");
        }
        self.read(&mut handle);
        while is_name(self.byte(0)) {
            self.read(&mut handle);
        }
        if self.byte(0) == b'!' {
            self.read(&mut handle);
        } else if in_directive && handle != "!" {
            return self.fail(Some(start), "did not find expected '!'");
        }
        Ok(handle)
    }

    /// Reads a tag from its handle on. `head` is what of it was read already.
    fn tag_uri(&mut self, head: Option<&str>, start: Mark) -> Scan<String> {
        let mut uri = head.unwrap_or_default().as_bytes().to_vec();
        let mut any = head.is_some();
        loop {
            match self.byte(0) {
                b'%' => {
                    let mut left = None;
                    while left != Some(0) {
                        let hex = |byte: u8| (byte as char).to_digit(16);
                        let (b'%', Some(high), Some(low)) =
                            (self.byte(0), hex(self.byte(1)), hex(self.byte(2)))
                        else {
                            return self.fail(Some(start), "did not find URI escaped octet");
                        };
                        let octet = (high << 4 | low) as u8;
                        left = Some(match left {
                            None => match octet {
                                0..0x80 => 0,
                                0xc0..0xe0 => 1,
                                0xe0..0xf0 => 2,
                                0xf0..0xf8 => 3,
                                _ => {
                                    let why = "found an incorrect leading UTF-8 octet";
                                    return self.fail(Some(start), why);
                                }
                            },
                            Some(_) if octet & 0xc0 != 0x80 => {
                                let why = "found an incorrect trailing UTF-8 octet";
                                return self.fail(Some(start), why);
                            }
                            Some(left) => left - 1,
                        });
                        uri.push(octet);
                        self.steps(3);
                    }
                }
                byte if is_name(byte) || b";/?:@&=+$,.!~*'()[]".contains(&byte) && byte != 0 => {
                    uri.push(byte);
                    self.step();
                }
                _ => break,
            }
            any = true;
        }
        if !any {
            return self.fail(Some(start), "did not find expected tag URI");
        }
        Ok(String::from_utf8_lossy(&uri).into_owned())
    }

    fn block_scalar(&mut self, literal: bool) -> Scan<String> {
        let start = self.mark;
        self.step();
        // Whether the line breaks at the end are kept, all of them or none.
        let mut keep = None;
        let mut extra = 0;
        for _ in 0..2 {
            match self.byte(0) {
                sign @ (b'+' | b'-') if keep.is_none() => keep = Some(sign == b'+'),
                b'0' if extra == 0 => {
                    return self.fail(Some(start), "found an indentation indicator equal to 0");
                }
                digit @ b'1'..=b'9' if extra == 0 => extra = isize::from(digit - b'0'),
                _ => break,
            }
            self.step();
        }
        self.rest_of_line(start)?;

        let mut indent = match extra {
            0 => 0,
            _ => self.indent.max(0) + extra,
        };
        let (mut text, mut last_break, mut breaks) = (String::new(), None, String::new());
        self.block_breaks(&mut indent, &mut breaks, start)?;
        let mut was_blank = false;
        while self.column() == indent && !self.is_end() {
            let is_blank = self.is_blank();
            if !literal && !was_blank && !is_blank && last_break == Some('\n') {
                if breaks.is_empty() {
                    text.push(' ');
                }
            } else {
                text.extend(last_break);
            }
            text.push_str(&breaks);
            breaks.clear();
            was_blank = is_blank;
            while !self.is_break() && !self.is_end() {
                self.read(&mut text);
            }
            last_break = self.line_break();
            self.block_breaks(&mut indent, &mut breaks, start)?;
        }
        if keep != Some(false) {
            text.extend(last_break);
        }
        if keep == Some(true) {
            text.push_str(&breaks);
        }
        Ok(text)
    }

    /// Goes past empty lines and the indentation of the next one. The first one that is not empty sets it.
    fn block_breaks(&mut self, indent: &mut isize, breaks: &mut String, start: Mark) -> Scan {
        let mut deepest = 0;
        loop {
            while (*indent == 0 || self.column() < *indent) && self.byte(0) == b' ' {
                self.step();
            }
            deepest = deepest.max(self.column());
            if (*indent == 0 || self.column() < *indent) && self.byte(0) == b'\t' {
                let why = "found a tab character where an indentation space is expected";
                return self.fail(Some(start), why);
            }
            match self.line_break() {
                Some(letter) => breaks.push(letter),
                None => break,
            }
        }
        if *indent == 0 {
            *indent = deepest.max(self.indent + 1).max(1);
        }
        Ok(())
    }

    fn quoted_scalar(&mut self, quote: u8) -> Scan<String> {
        let start = self.mark;
        self.step();
        let mut text = String::new();
        loop {
            if self.mark.column == 0 && self.document_mark().is_some() {
                return self.fail(Some(start), "found unexpected document indicator");
            }
            if self.is_end() {
                return self.fail(Some(start), "found unexpected end of stream");
            }
            let mut spaces = String::new();
            // The first line break in a row, and those after it. One behind a backslash counts for nothing.
            let mut first_break = None;
            let mut breaks = String::new();
            while !self.ends() {
                match self.byte(0) {
                    b'\'' if quote == b'\'' && self.byte(1) == b'\'' => {
                        text.push('\'');
                        self.steps(2);
                    }
                    byte if byte == quote => break,
                    b'\\' if quote == b'"' && self.is_break_ahead(1) => {
                        self.step();
                        self.line_break();
                        first_break = Some(None);
                        break;
                    }
                    b'\\' if quote == b'"' => text.push(self.escape(start)?),
                    _ => self.read(&mut text),
                }
            }
            if self.byte(0) == quote {
                self.step();
                return Ok(text);
            }
            loop {
                if self.is_blank() {
                    if first_break.is_none() {
                        self.read(&mut spaces);
                    } else {
                        self.step();
                    }
                } else if let Some(letter) = self.line_break() {
                    if first_break.is_none() {
                        first_break = Some(Some(letter));
                    } else {
                        breaks.push(letter);
                    }
                } else {
                    break;
                }
            }
            join(&mut text, first_break, &breaks, &spaces);
        }
    }

    fn escape(&mut self, start: Mark) -> Scan<char> {
        let digits = match self.byte(1) {
            b'x' => 2,
            b'u' => 4,
            b'U' => 8,
            _ => 0,
        };
        let letter = match self.byte(1) {
            b'0' => '\0',
            b'a' => '\x07',
            b'b' => '\x08',
            b't' | b'\t' => '\t',
            b'n' => '\n',
            b'v' => '\x0b',
            b'f' => '\x0c',
            b'r' => '\r',
            b'e' => '\x1b',
            byte @ (b' ' | b'"' | b'\'' | b'\\') => byte.into(),
            b'N' => '\u{85}',
            b'_' => '\u{a0}',
            b'L' => '\u{2028}',
            b'P' => '\u{2029}',
            _ if digits > 0 => {
                self.steps(2);
                let mut code = 0_u32;
                for ahead in 0..digits {
                    let Some(digit) = (self.byte(ahead) as char).to_digit(16) else {
                        return self.fail(Some(start), "did not find expected hexdecimal number");
                    };
                    code = code << 4 | digit;
                }
                let Some(letter) = char::from_u32(code) else {
                    let why = "found invalid Unicode character escape code";
                    return self.fail(Some(start), why);
                };
                self.steps(digits);
                return Ok(letter);
            }
            _ => return self.fail(Some(start), "found unknown escape character"),
        };
        self.steps(2);
        Ok(letter)
    }

    fn plain_scalar(&mut self) -> Scan<String> {
        let start = self.mark;
        let indent = self.indent + 1;
        let in_flow = self.levels.len() > 1;
        let (mut text, mut spaces) = (String::new(), String::new());
        let (mut first_break, mut breaks) = (None, String::new());
        loop {
            if self.mark.column == 0 && self.document_mark().is_some() || self.byte(0) == b'#' {
                break;
            }
            while !self.ends() {
                let byte = self.byte(0);
                if byte == b':' && self.ends_ahead(1) || in_flow && b",?[]{}".contains(&byte) {
                    break;
                }
                if first_break.is_some() || !spaces.is_empty() {
                    join(&mut text, first_break.take(), &breaks, &spaces);
                    breaks.clear();
                    spaces.clear();
                }
                self.read(&mut text);
            }
            if !self.is_blank() && !self.is_break() {
                break;
            }
            loop {
                if self.is_blank() {
                    if first_break.is_none() {
                        self.read(&mut spaces);
                        continue;
                    }
                    if self.column() < indent && self.byte(0) == b'\t' {
                        let why = "found a tab character that violates indentation";
                        return self.fail(Some(start), why);
                    }
                    self.step();
                } else if let Some(letter) = self.line_break() {
                    if first_break.is_none() {
                        spaces.clear();
                        first_break = Some(Some(letter));
                    } else {
                        breaks.push(letter);
                    }
                } else {
                    break;
                }
            }
            if !in_flow && self.column() < indent {
                break;
            }
        }
        if first_break.is_some() {
            self.may_be_key = true;
        }
        Ok(text)
    }
}

/// Folds what stood between two words: one line break becomes a space, and of more the first is dropped.
fn join(text: &mut String, first_break: Option<Option<char>>, breaks: &str, spaces: &str) {
    match first_break {
        None => text.push_str(spaces),
        Some(Some('\n')) if breaks.is_empty() => text.push(' '),
        Some(Some('\n')) => text.push_str(breaks),
        Some(first) => {
            text.extend(first);
            text.push_str(breaks);
        }
    }
}

fn is_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}
