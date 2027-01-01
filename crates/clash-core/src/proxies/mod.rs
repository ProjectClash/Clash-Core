//! What proxies speak to their servers.
//!
//! Each protocol gets a stream or a way for packets that leads to its server, and gives one that leads to the target.
//! None of them opens a connection by itself, looks up a name or knows of a tunnel: that is for `outbound`.

pub mod address;
pub mod http;
pub mod shadowsocks;
pub mod socks5;
pub mod tls;
mod wire;

use crate::Error;
use crate::config::ProxyOptions;

/// Whether the protocol of these options is spoken here.
pub fn is_spoken(options: &ProxyOptions) -> bool {
    matches!(
        options,
        ProxyOptions::Http(_) | ProxyOptions::Shadowsocks(_) | ProxyOptions::Socks5(_)
    )
}

/// Whether a proxy takes packets.
pub fn takes_udp(options: &ProxyOptions) -> bool {
    match options {
        ProxyOptions::Shadowsocks(options) => options.udp,
        ProxyOptions::Socks5(options) => options.udp,
        _ => false,
    }
}

/// Refuses options that mihomo refuses when it reads a profile.
///
/// # Errors
/// Returns what is wrong with them.
pub fn check(options: &ProxyOptions) -> Result<(), Error> {
    match options {
        ProxyOptions::Http(options) => http::tls(options).map_or(Ok(()), |tls| tls.check()),
        ProxyOptions::Shadowsocks(options) => shadowsocks::Server::check(options),
        ProxyOptions::Socks5(options) => {
            socks5::tls(options).map_or(Ok(()), |tls| tls.check())?;
            socks5::check(options)
        }
        _ => Ok(()),
    }
}
