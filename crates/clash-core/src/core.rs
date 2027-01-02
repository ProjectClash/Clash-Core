//! The core as a whole.

use std::fmt::Debug;
use std::path::Path;
use std::sync::Arc;

use crate::Error;
use crate::config::Config;
use crate::config::raw::Profile;
use crate::tunnel::{Hub, Keeps};

/// Where profiles come from. An API that is told to use another one asks here.
pub trait Profiles: Debug + Send + Sync {
    /// Reads the profile in a file, or the usual one.
    ///
    /// # Errors
    /// Returns why it is of no use. A file that the core may not look at is refused.
    fn in_file(&self, path: Option<&Path>) -> Result<Config, Error>;

    /// Reads a profile from its text.
    ///
    /// # Errors
    /// Returns why it is of no use.
    fn in_text(&self, text: &[u8]) -> Result<Config, Error>;

    /// Reads a profile once more, as files that it needs have changed.
    ///
    /// # Errors
    /// Returns why it is of no use.
    fn again(&self, profile: Profile) -> Result<Config, Error>;
}

/// A core that runs. It ends when it is dropped.
#[derive(Debug)]
pub struct Core {
    /// What goes on in it.
    pub hub: Arc<Hub>,
}

impl Core {
    /// Makes a core of a profile. It takes no connections until [`open`](Self::open) is called, so that someone can listen
    /// to its log first.
    ///
    /// Its API changes neither the profile nor its rules. For that it has to know where profiles come from: see
    /// [`with_profiles`](Self::with_profiles).
    ///
    /// # Errors
    /// Returns what the profile asks for and cannot be done.
    pub fn new(config: Config) -> Result<Self, Error> {
        let hub = Hub::new(config, None).map_err(Error)?;
        Ok(Self { hub: Arc::new(hub) })
    }

    /// Makes a core whose API can do everything.
    ///
    /// # Errors
    /// Returns what the profile asks for and cannot be done.
    pub fn with_profiles(config: Config, profiles: Arc<dyn Profiles>) -> Result<Self, Error> {
        let hub = Hub::new(config, Some(profiles)).map_err(Error)?;
        Ok(Self { hub: Arc::new(hub) })
    }

    /// Opens the ports of the profile and its API, and loads the files of its providers. Clients are turned away until
    /// these are there. Needs a runtime of tokio with its network and its clock.
    pub async fn open(&self) {
        let _changing = self.hub.changing.lock().await;
        let told = self.hub.tell_missing(Vec::new());
        self.hub.open_api().await;
        self.hub.open_ports().await;
        let tunnel = self.hub.now();
        tunnel.load().await;
        self.hub.tell_missing(told);
        self.hub.keep_geo_new(&tunnel);
    }

    /// Goes on with another profile. Connections that are open stay as they are, unless their port is closed.
    ///
    /// # Errors
    /// Returns what the profile asks for and cannot be done. Then the old one stays.
    pub async fn change(&self, config: Config) -> Result<(), Error> {
        self.hub
            .change(config, Keeps::Nothing)
            .await
            .map_err(Error)?;
        self.hub.open_api().await;
        Ok(())
    }

    /// Waits until the API is told to start the core anew. Whoever holds the core has to do that.
    pub async fn asked_to_restart(&self) {
        self.hub.restart.notified().await;
    }

    /// Ends the core, and waits until its ports are free.
    pub async fn close(self) {
        self.hub.close_api().await;
        self.hub.close_ports().await;
        self.hub.now().stop();
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        // Whoever serves a port holds on to the hub, so that neither would go by itself.
        drop(self.hub.take_api());
        drop(self.hub.take_ports());
        self.hub.now().stop();
    }
}
