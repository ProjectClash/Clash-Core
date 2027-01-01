//! What some protocols are wrapped in, so that it looks like something else on the way: the `network` of a proxy.
//!
//! Each wraps a stream that leads to the server already, and that was greeted with TLS if the profile asks for it.

pub mod grpc;
pub mod h2;
pub mod http;
pub mod ws;
