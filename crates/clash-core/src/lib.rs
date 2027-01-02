//! Clash core, written in Rust.

#[macro_use]
mod names;

mod addresses;
pub mod age;
pub mod api;
mod base64;
#[macro_use]
pub mod config;
mod core;
mod dns;
mod domains;
mod error;
pub mod geo;
mod gzip;
mod http1;
mod inbound;
pub mod log;
mod lru;
mod missing;
mod net;
mod outbound;
mod packets;
mod ports;
mod process;
pub mod providers;
#[allow(
    dead_code,
    reason = "`outbound` leads here with the first protocol that is spoken"
)]
mod proxies;
mod renewal;
pub mod rules;
mod socket;
pub mod stations;
mod store;
pub mod stream;
pub mod time;
mod tls;
pub mod tunnel;
mod udp;
mod url;
pub mod uuid;
mod web;
mod yaml;

pub use core::{Core, Profiles};
pub use error::Error;
pub use ports::Speaks;
pub use web::DirectWeb;

/// Reads base64 as it is usually written, with `=` at its end.
///
/// # Errors
/// Returns what is wrong with it.
pub fn from_base64(text: &str) -> Result<Vec<u8>, String> {
    base64::decode_strictly(text.as_bytes(), true)
}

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
