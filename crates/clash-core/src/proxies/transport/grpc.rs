//! gRPC, which the reference also calls gun. Not spoken yet.

use std::io;

use crate::config::proxy_options::Grpc;
use crate::proxies::unspoken;
use crate::stream::BoxStream;

/// Wraps a stream. `host` is the server as the profile has it, or the name that TLS asked for.
///
/// # Errors
/// Returns what the server said instead of yes.
pub async fn open(stream: BoxStream, host: &str, options: &Grpc) -> io::Result<BoxStream> {
    let _ = (stream, host, options);
    Err(unspoken())
}
