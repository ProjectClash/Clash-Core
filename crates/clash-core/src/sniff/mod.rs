//! Reads the name of the target out of the first bytes that a client sends.
//!
//! Nothing here keeps the bytes or changes them, or waits for more. Whoever asks holds them, and asks again once there are
//! as many as an answer wants.

mod http;
mod tls;

#[cfg(test)]
mod tests;

pub use http::http;
pub use tls::tls;

/// What the first bytes of a connection say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Found {
    /// The name of the target.
    Name(String),
    /// That there is no name, or that it is another protocol. More bytes do not change that.
    Nothing,
    /// Nothing yet. So many bytes are needed at least, those that are there included.
    More(usize),
}

impl Found {
    /// Takes a text for the name of a target if it can be one. An address is none.
    fn name(text: &str) -> Self {
        if text != "." && is_name(text) {
            Self::Name(text.to_owned())
        } else {
            Self::Nothing
        }
    }
}

/// Whether Go takes a text for the name of a host.
fn is_name(text: &str) -> bool {
    let longest = if text.ends_with('.') { 254 } else { 253 };
    if text.is_empty() || text.len() > longest {
        return false;
    }
    let labels = text.strip_suffix('.').unwrap_or(text);
    let is_label = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
    };
    labels.split('.').all(is_label) && labels.bytes().any(|b| !b.is_ascii_digit() && b != b'.')
}
