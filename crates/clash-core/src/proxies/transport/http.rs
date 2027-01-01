//! HTTP/1.1 in front of the first bytes. Not spoken yet.

use std::io;

use crate::config::proxy_options::HttpTransport;
use crate::proxies::unspoken;
use crate::stream::BoxStream;

/// Wraps a stream. `host` is the server as the profile has it, or the name that TLS asked for.
///
/// # Errors
/// Returns what the server said instead of yes.
pub async fn open(stream: BoxStream, host: &str, options: &HttpTransport) -> io::Result<BoxStream> {
    let _ = (stream, host, options);
    Err(unspoken())
}
