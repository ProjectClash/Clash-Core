//! What proxies speak to their servers.
//!
//! Each protocol gets a stream or a way for packets that leads to its server, and gives one that leads to the target.
//! None of them opens a connection by itself, looks up a name or knows of a tunnel: that is for `outbound`.

pub mod address;
pub mod shadowsocks;
mod wire;

use crate::Error;
use crate::config::ProxyOptions;

/// Whether the protocol of these options is spoken here.
pub fn is_spoken(options: &ProxyOptions) -> bool {
    matches!(options, ProxyOptions::Shadowsocks(_))
}

/// Whether a proxy takes packets.
pub fn takes_udp(options: &ProxyOptions) -> bool {
    match options {
        ProxyOptions::Shadowsocks(options) => options.udp,
        _ => false,
    }
}

/// Refuses options that mihomo refuses when it reads a profile.
///
/// # Errors
/// Returns what is wrong with them.
pub fn check(options: &ProxyOptions) -> Result<(), Error> {
    match options {
        ProxyOptions::Shadowsocks(options) => shadowsocks::Server::check(options),
        _ => Ok(()),
    }
}
