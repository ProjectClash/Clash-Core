//! What some protocols are wrapped in, so that it looks like something else on the way: the `network` of a proxy.
//!
//! Each wraps a stream that leads to the server already, and that was greeted with TLS if the profile asks for it.

pub mod grpc;
pub mod h2;
pub mod http;
pub mod ws;

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio::time::timeout;

    use super::{grpc, h2, http, ws};
    use crate::stream::BoxStream;

    /// A protocol says who the user is at once. Without what it should be wrapped in nobody is to hear that.
    #[tokio::test(start_paused = true)]
    async fn nothing_goes_out_bare() {
        for which in ["grpc", "h2", "http", "ws"] {
            let (near, mut far) = duplex(1 << 16);
            let near: BoxStream = Box::new(near);
            let said = async {
                let mut stream = match which {
                    "grpc" => grpc::open(near, "a.test", &Default::default()).await,
                    "h2" => h2::open(near, &Default::default()).await,
                    "http" => http::open(near, "a.test", &Default::default()).await,
                    _ => ws::open(near, "a.test", &Default::default()).await,
                }?;
                stream.write_all(b"login").await?;
                stream.flush().await
            };
            // Some wait for an answer first, which never comes.
            let said = timeout(Duration::from_secs(1), said).await;
            let mut heard = [0; 5];
            let heard = match timeout(Duration::from_secs(1), far.read(&mut heard)).await {
                Ok(count) => &heard[..count.unwrap()],
                Err(_) => &[],
            };
            assert!(!heard.starts_with(b"l"), "{which}: {heard:?}");
            if let Ok(Err(why)) = said {
                assert!(heard.is_empty(), "{which}: {why}, but {heard:?}");
            }
        }
    }
}
