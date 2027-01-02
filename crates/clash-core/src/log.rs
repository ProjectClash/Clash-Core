//! What the core tells about its work.

use std::sync::atomic::{AtomicU8, Ordering};
use std::time::SystemTime;

use tokio::sync::broadcast;

use crate::config::raw::LogLevel;
use crate::rules::text::quote;
use crate::time;

/// One line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    /// How much it matters.
    pub level: LogLevel,
    /// What it says.
    pub text: String,
}

/// Writes a line as mihomo does. A text that is more than one plain word is put in quotes.
#[must_use]
pub fn written(moment: SystemTime, level: LogLevel, text: &str) -> String {
    let is_plain = |byte: u8| byte.is_ascii_alphanumeric() || b"-._/@^+".contains(&byte);
    let text = if !text.is_empty() && text.bytes().all(is_plain) {
        text.to_owned()
    } else {
        quote(text)
    };
    let (moment, level) = (time::written(moment), level.name());
    format!("time=\"{moment}\" level={level} msg={text}")
}

/// Passes lines on to everyone who listens.
#[derive(Debug)]
pub struct Log {
    level: AtomicU8,
    lines: broadcast::Sender<Line>,
}

impl Log {
    pub(crate) fn new(level: LogLevel) -> Self {
        Self {
            level: AtomicU8::new(level as u8),
            lines: broadcast::Sender::new(256),
        }
    }

    /// Listens to all lines from now on. The profile's `log-level` is for those that the core writes out by itself.
    #[must_use]
    pub fn listen(&self) -> broadcast::Receiver<Line> {
        self.lines.subscribe()
    }

    /// How many listen.
    #[must_use]
    pub fn listeners(&self) -> usize {
        self.lines.receiver_count()
    }

    /// Whether the profile wants lines of a level to be shown.
    #[must_use]
    pub fn shows(&self, level: LogLevel) -> bool {
        level as u8 >= self.level.load(Ordering::Relaxed)
    }

    /// From which level on the profile wants lines to be shown.
    #[must_use]
    pub fn level(&self) -> LogLevel {
        let level = self.level.load(Ordering::Relaxed);
        [
            LogLevel::Debug,
            LogLevel::Info,
            LogLevel::Warning,
            LogLevel::Error,
        ]
        .get(usize::from(level))
        .copied()
        .unwrap_or(LogLevel::Silent)
    }

    pub(crate) fn set_level(&self, level: LogLevel) {
        self.level.store(level as u8, Ordering::Relaxed);
    }

    fn say(&self, level: LogLevel, text: impl FnOnce() -> String) {
        if self.lines.receiver_count() > 0 {
            // It fails only if the last listener just left.
            let _ = self.lines.send(Line {
                level,
                text: text(),
            });
        }
    }

    pub(crate) fn debug(&self, text: impl FnOnce() -> String) {
        self.say(LogLevel::Debug, text);
    }

    pub(crate) fn info(&self, text: impl FnOnce() -> String) {
        self.say(LogLevel::Info, text);
    }

    pub(crate) fn warn(&self, text: impl FnOnce() -> String) {
        self.say(LogLevel::Warning, text);
    }

    pub(crate) fn error(&self, text: impl FnOnce() -> String) {
        self.say(LogLevel::Error, text);
    }
}

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;

    use super::{LogLevel, written};

    #[test]
    fn lines_are_written_like_those_of_the_reference() {
        for (text, shown) in [
            ("plain-word", "plain-word"),
            ("", r#""""#),
            ("two \"words\"", r#""two \"words\"""#),
        ] {
            let line = written(UNIX_EPOCH, LogLevel::Warning, text);
            let want =
                format!(r#"time="1970-01-01T00:00:00.000000000Z" level=warning msg={shown}"#);
            assert_eq!(line, want);
        }
    }
}
