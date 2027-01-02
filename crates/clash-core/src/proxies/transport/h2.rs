//! HTTP/2. Not spoken yet.

use std::io;

use crate::config::proxy_options::H2;
use crate::proxies::unspoken;
use crate::stream::BoxStream;

/// Wraps a stream.
///
/// # Errors
/// Returns what the server said instead of yes.
pub async fn open(stream: BoxStream, options: &H2) -> io::Result<BoxStream> {
    let _ = (stream, options);
    Err(unspoken())
}
