use std::fmt;

/// Why something was refused: a profile, a rule, a rule set or a data file.
///
/// Apps show the text as it is. It starts with the name of this core; what follows is worded as mihomo words it, so
/// that what is known about such an error still helps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error(pub(crate) String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Clash Core: {}", self.0)
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(why: std::io::Error) -> Self {
        Self(why.to_string())
    }
}

/// Refuses with a message, written without the name of the core.
pub(crate) fn error<T>(message: impl Into<String>) -> Result<T, Error> {
    Err(Error(message.into()))
}
