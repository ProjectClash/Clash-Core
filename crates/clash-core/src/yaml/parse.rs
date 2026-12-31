//! Turns the tokens of a YAML text into events: scalars, aliases, and where lists and maps start and end.
//!
//! What comes next depends on where in the document one is. That is kept as a list of states and not on the stack, so
//! that no text can use the stack up.

use super::scan::{Scanner, Style, Token, error_at};

#[derive(Debug, PartialEq)]
pub enum Event {
    DocumentStart,
    /// The document, or the whole text, is over.
    End,
    Alias(String),
    Scalar(Properties, String, Style),
    ListStart(Properties),
    MapStart(Properties),
    /// The innermost list or map is over.
    Close,
}

/// What may stand before a value.
#[derive(Debug, Default, PartialEq)]
pub struct Properties {
    pub anchor: Option<String>,
    pub tag: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum State {
    Start,
    /// Behind `---`, where nothing need follow.
    Document,
    /// A document that starts without `---`.
    Bare,
    End,
    BlockListEntry {
        first: bool,
    },
    /// A list that stands no further in than the map around it.
    FlatListEntry,
    BlockMapKey {
        first: bool,
    },
    BlockMapValue,
    FlowListEntry {
        first: bool,
    },
    /// A map of one pair, `[a: b]`.
    PairKey,
    PairValue,
    PairEnd,
    FlowMapKey {
        first: bool,
    },
    FlowMapValue {
        empty: bool,
    },
}

pub struct Parser<'a> {
    scanner: Scanner<'a>,
    state: State,
    /// Where to go on when a value is over.
    states: Vec<State>,
    /// The lines the open lists and maps start on, counted from 0.
    starts: Vec<usize>,
    prefixes: Vec<(String, String)>,
}

type Parse = Result<(usize, Event), String>;

impl<'a> Parser<'a> {
    pub fn new(text: &'a str) -> Self {
        Self {
            scanner: Scanner::new(text),
            state: State::Start,
            states: Vec::new(),
            starts: Vec::new(),
            prefixes: Vec::new(),
        }
    }

    /// Gives the next event and the line it starts on, counted from 0.
    pub fn next(&mut self) -> Parse {
        match self.state {
            State::Start => self.document_start(),
            State::Document => {
                let (line, token) = self.peek()?;
                let is_empty = matches!(
                    token,
                    Token::Version(..)
                        | Token::TagPrefix(..)
                        | Token::DocumentStart
                        | Token::DocumentEnd
                        | Token::StreamEnd
                );
                self.states.push(State::End);
                if is_empty {
                    self.leave();
                    return Ok((line, nothing()));
                }
                self.value(true, false)
            }
            State::Bare => {
                self.states.push(State::End);
                self.value(true, false)
            }
            State::End => self.peek().map(|(line, _)| (line, Event::End)),
            State::BlockListEntry { first } => self.block_list_entry(first),
            State::FlatListEntry => self.flat_list_entry(),
            State::BlockMapKey { first } => self.block_map_key(first),
            State::BlockMapValue => {
                let next = State::BlockMapKey { first: false };
                self.after_value_mark(next, true, &[Token::Key, Token::Value, Token::BlockEnd])
            }
            State::FlowListEntry { first } => self.flow_list_entry(first),
            State::PairKey => {
                let (line, token) = self.peek()?;
                if matches!(token, Token::Value | Token::FlowEntry | Token::FlowListEnd) {
                    self.scanner.skip();
                    self.state = State::PairValue;
                    return Ok((line, nothing()));
                }
                self.states.push(State::PairValue);
                self.value(false, false)
            }
            State::PairValue => self.after_value_mark(
                State::PairEnd,
                false,
                &[Token::FlowEntry, Token::FlowListEnd],
            ),
            State::PairEnd => {
                self.state = State::FlowListEntry { first: false };
                self.peek().map(|(line, _)| (line, Event::Close))
            }
            State::FlowMapKey { first } => self.flow_map_key(first),
            State::FlowMapValue { empty: true } => {
                self.state = State::FlowMapKey { first: false };
                self.peek().map(|(line, _)| (line, nothing()))
            }
            State::FlowMapValue { empty: false } => self.after_value_mark(
                State::FlowMapKey { first: false },
                false,
                &[Token::FlowEntry, Token::FlowMapEnd],
            ),
        }
    }

    fn peek(&mut self) -> Result<(usize, &Token), String> {
        self.scanner.peek().map(|(mark, token)| (mark.line, token))
    }

    /// An error names the line before that on which the broken list or map starts, or else that of the token.
    fn fail(&self, start: usize, at: usize, why: &str) -> Parse {
        Err(error_at(if start > 0 { start } else { at }, why))
    }

    fn document_start(&mut self) -> Parse {
        let (line, token) = self.peek()?;
        match token {
            Token::StreamEnd => {
                self.state = State::End;
                return Ok((line, Event::End));
            }
            Token::Version(..) | Token::TagPrefix(..) | Token::DocumentStart => {}
            _ => {
                self.state = State::Bare;
                return Ok((line, Event::DocumentStart));
            }
        }
        let mut has_version = false;
        loop {
            let (line, token) = self.peek()?;
            match token {
                Token::Version(..) if has_version => {
                    return self.fail(0, line, "found duplicate %YAML directive");
                }
                Token::Version(1, 1) => has_version = true,
                Token::Version(..) => {
                    return self.fail(0, line, "found incompatible YAML document");
                }
                Token::TagPrefix(handle, prefix) => {
                    let (handle, prefix) = (handle.clone(), prefix.clone());
                    if self.prefixes.iter().any(|(known, _)| *known == handle) {
                        return self.fail(0, line, "found duplicate %TAG directive");
                    }
                    self.prefixes.push((handle, prefix));
                }
                Token::DocumentStart => {
                    self.scanner.skip();
                    self.state = State::Document;
                    return Ok((line, Event::DocumentStart));
                }
                _ => return self.fail(0, line, "did not find expected <document start>"),
            }
            self.scanner.skip();
        }
    }

    /// Goes on after a value that is over.
    fn leave(&mut self) {
        self.state = self.states.pop().unwrap_or(State::End);
    }

    /// Goes past a `:` and reads the value behind it, unless one of `ends` stands there.
    fn after_value_mark(&mut self, next: State, block: bool, ends: &[Token]) -> Parse {
        let (line, token) = self.peek()?;
        let has_mark = *token == Token::Value;
        self.state = next;
        if !has_mark {
            return Ok((line, nothing()));
        }
        self.scanner.skip();
        let (after, token) = self.peek()?;
        if ends.contains(token) {
            return Ok((if block { line } else { after }, nothing()));
        }
        self.states.push(next);
        self.value(block, block)
    }

    fn value(&mut self, block: bool, may_be_flat: bool) -> Parse {
        let (start, _) = self.peek()?;
        let mut properties = Properties::default();
        let mut tag = None;
        loop {
            match self.scanner.peek()? {
                (_, Token::Anchor(name)) if properties.anchor.is_none() => {
                    properties.anchor = Some(name.clone());
                }
                (mark, Token::Tag(handle, suffix)) if tag.is_none() => {
                    tag = Some((*mark, handle.clone(), suffix.clone()));
                }
                _ => break,
            }
            self.scanner.skip();
        }
        let has_any = properties.anchor.is_some() || tag.is_some();
        if let Some((mark, handle, suffix)) = tag {
            let usual = [("!", "!"), ("!!", "tag:yaml.org,2002:")];
            let prefix = match handle.as_str() {
                "" => Some(""),
                _ => (self.prefixes.iter().map(|(a, b)| (a.as_str(), b.as_str())))
                    .chain(usual)
                    .find_map(|(known, prefix)| (known == handle).then_some(prefix)),
            };
            let Some(prefix) = prefix else {
                return self.fail(start, mark.line, "found undefined tag handle");
            };
            properties.tag = Some(format!("{prefix}{suffix}"));
        }

        let (line, token) = self.peek()?;
        match token {
            Token::Alias(name) if !has_any => {
                let name = name.clone();
                self.scanner.skip();
                self.leave();
                Ok((start, Event::Alias(name)))
            }
            Token::BlockEntry if may_be_flat => {
                self.state = State::FlatListEntry;
                Ok((start, Event::ListStart(properties)))
            }
            Token::Scalar(text, style) => {
                let (text, style) = (text.clone(), *style);
                self.scanner.skip();
                self.leave();
                Ok((start, Event::Scalar(properties, text, style)))
            }
            Token::FlowListStart => {
                self.state = State::FlowListEntry { first: true };
                Ok((start, Event::ListStart(properties)))
            }
            Token::FlowMapStart => {
                self.state = State::FlowMapKey { first: true };
                Ok((start, Event::MapStart(properties)))
            }
            Token::BlockListStart if block => {
                self.state = State::BlockListEntry { first: true };
                Ok((start, Event::ListStart(properties)))
            }
            Token::BlockMapStart if block => {
                self.state = State::BlockMapKey { first: true };
                Ok((start, Event::MapStart(properties)))
            }
            _ if has_any => {
                self.leave();
                Ok((
                    start,
                    Event::Scalar(properties, String::new(), Style::Plain),
                ))
            }
            _ => self.fail(start, line, "did not find expected node content"),
        }
    }

    /// Goes past the token a list or map starts with, and notes its line.
    fn enter(&mut self) -> Result<(), String> {
        let (line, _) = self.peek()?;
        self.starts.push(line);
        self.scanner.skip();
        Ok(())
    }

    /// Goes past the token a list or map ends with.
    fn close(&mut self, line: usize) -> Parse {
        self.scanner.skip();
        self.starts.pop();
        self.leave();
        Ok((line, Event::Close))
    }

    fn broken(&mut self, line: usize, why: &str) -> Parse {
        let start = self.starts.pop().unwrap_or_default();
        self.fail(start, line, why)
    }

    fn block_list_entry(&mut self, first: bool) -> Parse {
        if first {
            self.enter()?;
        }
        let (line, token) = self.peek()?;
        match token {
            Token::BlockEntry => {
                self.scanner.skip();
                let next = State::BlockListEntry { first: false };
                if matches!(self.peek()?.1, Token::BlockEntry | Token::BlockEnd) {
                    self.state = next;
                    return Ok((line, nothing()));
                }
                self.states.push(next);
                self.value(true, false)
            }
            Token::BlockEnd => self.close(line),
            _ => self.broken(line, "did not find expected '-' indicator"),
        }
    }

    fn flat_list_entry(&mut self) -> Parse {
        let (line, token) = self.peek()?;
        if *token != Token::BlockEntry {
            self.leave();
            return Ok((line, Event::Close));
        }
        self.scanner.skip();
        let ends = [Token::BlockEntry, Token::Key, Token::Value, Token::BlockEnd];
        if ends.contains(self.peek()?.1) {
            return Ok((line, nothing()));
        }
        self.states.push(State::FlatListEntry);
        self.value(true, false)
    }

    fn block_map_key(&mut self, first: bool) -> Parse {
        if first {
            self.enter()?;
        }
        let (line, token) = self.peek()?;
        match token {
            Token::Key => {
                self.scanner.skip();
                if matches!(self.peek()?.1, Token::Key | Token::Value | Token::BlockEnd) {
                    self.state = State::BlockMapValue;
                    return Ok((line, nothing()));
                }
                self.states.push(State::BlockMapValue);
                self.value(true, true)
            }
            Token::BlockEnd => self.close(line),
            _ => self.broken(line, "did not find expected key"),
        }
    }

    fn flow_list_entry(&mut self, first: bool) -> Parse {
        if first {
            self.enter()?;
        }
        let (mut line, mut token) = self.peek()?;
        if *token == Token::FlowListEnd {
            return self.close(line);
        }
        if !first {
            if *token != Token::FlowEntry {
                return self.broken(line, "did not find expected ',' or ']'");
            }
            self.scanner.skip();
            (line, token) = self.peek()?;
        }
        match token {
            Token::Key => {
                self.scanner.skip();
                self.state = State::PairKey;
                Ok((line, Event::MapStart(Properties::default())))
            }
            Token::FlowListEnd => self.close(line),
            _ => {
                self.states.push(State::FlowListEntry { first: false });
                self.value(false, false)
            }
        }
    }

    fn flow_map_key(&mut self, first: bool) -> Parse {
        if first {
            self.enter()?;
        }
        let (mut line, mut token) = self.peek()?;
        if *token == Token::FlowMapEnd {
            return self.close(line);
        }
        if !first {
            if *token != Token::FlowEntry {
                return self.broken(line, "did not find expected ',' or '}'");
            }
            self.scanner.skip();
            (line, token) = self.peek()?;
        }
        match token {
            Token::Key => {
                self.scanner.skip();
                let (line, token) = self.peek()?;
                if matches!(token, Token::Value | Token::FlowEntry | Token::FlowMapEnd) {
                    self.state = State::FlowMapValue { empty: false };
                    return Ok((line, nothing()));
                }
                self.states.push(State::FlowMapValue { empty: false });
                self.value(false, false)
            }
            Token::FlowMapEnd => self.close(line),
            _ => {
                self.states.push(State::FlowMapValue { empty: true });
                self.value(false, false)
            }
        }
    }
}

fn nothing() -> Event {
    Event::Scalar(Properties::default(), String::new(), Style::Plain)
}

/// Makes text of the bytes of a file, if they are what YAML allows.
pub fn decode(bytes: &[u8]) -> Result<String, String> {
    let refuse = |why: &str| Err(format!("yaml: {why}"));
    let text = match bytes {
        [0xff, 0xfe, rest @ ..] => utf16(rest, u16::from_le_bytes)?,
        [0xfe, 0xff, rest @ ..] => utf16(rest, u16::from_be_bytes)?,
        _ => match std::str::from_utf8(bytes) {
            Ok(text) => text.strip_prefix('\u{feff}').unwrap_or(text).to_owned(),
            Err(why) => {
                let rest = &bytes[why.valid_up_to()..];
                let is_start = matches!(rest[0], 0xc0..0xf8);
                return refuse(match why.error_len() {
                    _ if !is_start => "invalid leading UTF-8 octet",
                    None => "incomplete UTF-8 octet sequence",
                    Some(_) if rest.get(1).is_some_and(|next| next & 0xc0 != 0x80) => {
                        "invalid trailing UTF-8 octet"
                    }
                    Some(_) => "invalid length of a UTF-8 sequence",
                });
            }
        },
    };
    let is_control = |c| !matches!(c, '\t' | '\n' | '\r' | ' '..='~' | '\u{85}' | '\u{a0}'..='\u{fffd}' | '\u{10000}'..);
    if text.contains(is_control) {
        return refuse("control characters are not allowed");
    }
    Ok(text)
}

fn utf16(bytes: &[u8], unit: fn([u8; 2]) -> u16) -> Result<String, String> {
    let (units, rest) = bytes.as_chunks::<2>();
    if !rest.is_empty() {
        return Err("yaml: incomplete UTF-16 character".to_owned());
    }
    let units = units.iter().map(|&bytes| unit(bytes));
    (char::decode_utf16(units).collect::<Result<_, _>>())
        .map_err(|_| "yaml: expected low surrogate area".to_owned())
}
