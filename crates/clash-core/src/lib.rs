//! Clash core, written in Rust.

#[macro_use]
mod names;

mod addresses;
pub mod age;
mod base64;
#[macro_use]
pub mod config;
mod domains;
mod error;
pub mod geo;
mod net;
pub mod rules;
pub mod sniff;
mod url;
mod yaml;

pub use error::Error;

/// The version of this core, as published.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::VERSION;

    #[test]
    fn version_has_three_numeric_parts() {
        let parts: Vec<_> = VERSION.split('.').map(str::parse::<u32>).collect();
        assert_eq!(parts.len(), 3);
        assert!(parts.iter().all(Result::is_ok));
    }
}
