//! The core as a whole.

use std::path::Path;
use std::sync::Arc;

use tokio::sync::Mutex;

use crate::Error;
use crate::config::Config;
use crate::providers::renewal::{Files, Kind, Renewal};
use crate::tunnel::Hub;

/// A core that runs. It ends when it is dropped.
#[derive(Debug)]
pub struct Core {
    /// What goes on in it.
    pub hub: Arc<Hub>,
    /// Held while the profile changes. Holds the files of its providers until the core is open.
    changing: Mutex<Option<Arc<Files>>>,
    renewal: Arc<Renewal>,
}

impl Core {
    /// Makes a core of a profile. It takes no connections until [`open`](Self::open) is called, so that someone can listen
    /// to its log first. The files of providers that lie on the disk are read; others come once the core is open.
    ///
    /// # Errors
    /// Returns what the profile asks for and cannot be done.
    pub fn new(config: Config) -> Result<Self, Error> {
        Self::make(config, Arc::default())
    }

    /// The same for a core that keeps its files in a folder: the one that the profile was read with. Without it, rule providers
    /// on the web that name no path have no place on the disk, and are fetched anew each time.
    ///
    /// # Errors
    /// Returns what the profile asks for and cannot be done.
    pub fn new_in(config: Config, home: &Path) -> Result<Self, Error> {
        let renewal = Renewal::default();
        renewal.set_home(home);
        Self::make(config, Arc::new(renewal))
    }

    fn make(mut config: Config, renewal: Arc<Renewal>) -> Result<Self, Error> {
        let files = renewal.load(&mut config);
        Ok(Self {
            hub: Arc::new(Hub::new(config).map_err(Error)?),
            changing: Mutex::new(Some(files)),
            renewal,
        })
    }

    /// Opens the ports of the profile, and begins to test the members of its groups and to fetch the files of its providers.
    /// Needs a runtime of tokio with its network and its clock.
    pub async fn open(&self) {
        let mut files = self.changing.lock().await;
        self.hub.tell_missing();
        self.hub.open_ports().await;
        let tunnel = self.hub.now();
        tunnel.stations.keep_testing(&tunnel);
        if let Some(files) = files.take() {
            self.renewal.start(&tunnel, files);
        }
    }

    /// Goes on with another profile. Connections that are open stay as they are, unless their port is closed.
    ///
    /// # Errors
    /// Returns what the profile asks for and cannot be done. Then the old one stays.
    pub async fn change(&self, mut config: Config) -> Result<(), Error> {
        let mut changing = self.changing.lock().await;
        let renewal = Arc::clone(&self.renewal);
        // Large files take a while, and those who have connections are not to wait for that.
        let loaded = tokio::task::spawn_blocking(move || {
            let files = renewal.load(&mut config);
            (config, files)
        });
        let (config, files) = loaded.await.map_err(|why| Error(why.to_string()))?;
        self.hub.change(config).map_err(Error)?;
        self.renewal.start(&self.hub.now(), files);
        *changing = None;
        self.hub.tell_missing();
        self.hub.open_ports().await;
        Ok(())
    }

    /// Looks for a newer file of one of `proxy-providers` now. Gives whether there was one.
    ///
    /// Its proxies are checked and kept on the disk. Groups have them from the next profile or start on, as their members do not
    /// change while a profile is at work yet.
    ///
    /// # Errors
    /// Returns why there is none. What was there before stays in use.
    pub async fn renew_proxies(&self, name: &str) -> Result<bool, Error> {
        (self.renewal.renew_one(Kind::Proxies, name).await).map_err(Error)
    }

    /// The same for one of `rule-providers`.
    ///
    /// # Errors
    /// Returns why there is none. What was there before stays in use.
    pub async fn renew_rules(&self, name: &str) -> Result<bool, Error> {
        (self.renewal.renew_one(Kind::Rules, name).await).map_err(Error)
    }

    /// Gives one of `proxy-providers` a file that an app has fetched. It is copied, and checked as one from the web is.
    /// Gives whether it was another one than before.
    ///
    /// # Errors
    /// Returns why it cannot be used. What was there before stays in use.
    pub async fn hand_over_proxies(&self, name: &str, file: &Path) -> Result<bool, Error> {
        (self.renewal.hand_over(Kind::Proxies, name, file).await).map_err(Error)
    }

    /// The same for one of `rule-providers`.
    ///
    /// # Errors
    /// Returns why it cannot be used. What was there before stays in use.
    pub async fn hand_over_rules(&self, name: &str, file: &Path) -> Result<bool, Error> {
        (self.renewal.hand_over(Kind::Rules, name, file).await).map_err(Error)
    }

    /// Says whether the files of providers of type `file` are looked at every second, and read again once they changed. It counts
    /// from the next profile on, or from [`open`](Self::open). Without a word that is so, but not on iOS and its like.
    pub fn watch_files(&self, watches: bool) {
        self.renewal.set_watching(watches);
    }

    /// Has to be called when the network changed. Servers of DNS are then asked over new connections, and files that could not
    /// be fetched are fetched again.
    pub fn network_changed(&self) {
        self.hub.network_changed();
        self.renewal.network_changed();
    }

    /// Ends the core, and waits until its ports are free.
    pub async fn close(self) {
        self.hub.close_ports().await;
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        // Whoever serves a port holds on to the hub, so that neither would go by itself.
        drop(self.hub.take_ports());
        self.hub.now().stop();
    }
}
