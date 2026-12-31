//! The core as a whole.

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::sync::Mutex;
use tokio::task::JoinSet;

use crate::config::Config;
use crate::inbound::{self, Speaks};
use crate::tunnel::Tunnel;

/// A core that runs. It ends when it is dropped.
#[derive(Debug)]
pub struct Core {
    /// What goes on in it.
    pub tunnel: Arc<Tunnel>,
    ports: Vec<(Speaks, SocketAddr)>,
    tasks: Mutex<JoinSet<()>>,
}

impl Core {
    /// Makes a core of a profile. It takes no connections until [`open`](Self::open) is called, so that someone can listen
    /// to its log first.
    #[must_use]
    pub fn new(config: Config) -> Self {
        Self {
            tunnel: Arc::new(Tunnel::new(config)),
            ports: Vec::new(),
            tasks: Mutex::default(),
        }
    }

    /// Opens the ports of the profile. Needs a runtime of tokio with its network and its clock.
    pub async fn open(&mut self) {
        self.ports = inbound::open(&self.tunnel, self.tasks.get_mut()).await;
    }

    /// The ports that are open.
    #[must_use]
    pub fn ports(&self) -> &[(Speaks, SocketAddr)] {
        &self.ports
    }
}
