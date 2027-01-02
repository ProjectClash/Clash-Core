//! The core as a whole.

use std::sync::Arc;

use tokio::sync::Mutex;

use crate::Error;
use crate::config::Config;
use crate::tunnel::Hub;

/// A core that runs. It ends when it is dropped.
#[derive(Debug)]
pub struct Core {
    /// What goes on in it.
    pub hub: Arc<Hub>,
    /// Held while the profile changes.
    changing: Mutex<()>,
}

impl Core {
    /// Makes a core of a profile. It takes no connections until [`open`](Self::open) is called, so that someone can listen
    /// to its log first.
    ///
    /// # Errors
    /// Returns what the profile asks for and cannot be done.
    pub fn new(config: Config) -> Result<Self, Error> {
        Ok(Self {
            hub: Arc::new(Hub::new(config).map_err(Error)?),
            changing: Mutex::default(),
        })
    }

    /// Opens the ports of the profile, and begins to test the members of its groups. Needs a runtime of tokio with its network
    /// and its clock.
    pub async fn open(&self) {
        let _changing = self.changing.lock().await;
        self.hub.tell_missing();
        self.hub.open_ports().await;
        let tunnel = self.hub.now();
        tunnel.stations.keep_testing(&tunnel);
    }

    /// Goes on with another profile. Connections that are open stay as they are, unless their port is closed.
    ///
    /// # Errors
    /// Returns what the profile asks for and cannot be done. Then the old one stays.
    pub async fn change(&self, config: Config) -> Result<(), Error> {
        let _changing = self.changing.lock().await;
        self.hub.change(config).map_err(Error)?;
        self.hub.tell_missing();
        self.hub.open_ports().await;
        Ok(())
    }

    /// Ends the core, and waits until its ports are free.
    pub async fn close(self) {
        self.hub.close_ports().await;
        self.hub.now().stop();
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        // Whoever serves a port holds on to the hub, so that neither would go by itself.
        drop(self.hub.take_ports());
        self.hub.now().stop();
    }
}
