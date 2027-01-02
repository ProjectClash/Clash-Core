//! Clash core, written in Rust.

#[macro_use]
mod names;

mod addresses;
pub mod age;
mod base64;
#[macro_use]
pub mod config;
mod core;
mod dns;
mod domains;
mod error;
mod failure;
pub mod geo;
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
mod providers;
#[allow(
    dead_code,
    reason = "#92 and #52 need the rest: the address of a server, ways for packets to it, and a look at our certificate"
)]
mod proxies;
pub mod rules;
mod sites;
pub mod sniff;
mod socket;
mod stations;
pub mod stream;
pub mod time;
mod tls;
pub mod tun;
pub mod tunnel;
mod udp;
mod url;
mod web;
mod yaml;

pub use core::Core;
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
