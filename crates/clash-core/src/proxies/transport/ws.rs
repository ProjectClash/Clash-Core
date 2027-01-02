//! Web sockets, and the upgrade of HTTP that v2ray made of them. Not spoken yet.

use std::io;

use crate::config::proxy_options::Ws;
use crate::proxies::unspoken;
use crate::stream::BoxStream;

/// Wraps a stream. `host` is the server as the profile has it, or the name that TLS asked for.
///
/// # Errors
/// Returns what the server said instead of yes.
pub async fn open(stream: BoxStream, host: &str, options: &Ws) -> io::Result<BoxStream> {
    let _ = (stream, host, options);
    Err(unspoken())
}
