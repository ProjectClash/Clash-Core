//! The API that apps and web pages steer the core with. It speaks as that of mihomo does, so that those made for mihomo
//! work with this core too.

mod archive;
mod configs;
mod feed;
mod files;
mod http;
mod routes;
mod show;
mod socket;

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::task::JoinSet;

use crate::config::Config;
use crate::config::raw::Cors;
use crate::ports::bind;
use crate::stream::Stream;
use crate::tls;
use crate::tunnel::Hub;

/// What the profile says about the API.
#[derive(Clone, Debug, Default, PartialEq)]
struct Wanted {
    address: String,
    tls_address: String,
    /// The path of a socket of Unix. Empty for none.
    unix: PathBuf,
    secret: String,
    cors: Cors,
    /// The folder of a web page.
    pages: Option<PathBuf>,
    /// The path that answers questions of DNS.
    names: String,
    certificate: tls::Files,
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "only Linux has marks")
    )]
    mark: u32,
}

impl Wanted {
    fn of(config: &Config) -> Self {
        let profile = &config.profile;
        let place = |path: &str| {
            if path.is_empty() {
                PathBuf::new()
            } else {
                config.home.join(path)
            }
        };
        let pages = Some(&*profile.external_ui).filter(|folder| !folder.is_empty());
        Self {
            address: profile.external_controller.clone(),
            tls_address: profile.external_controller_tls.clone(),
            unix: place(&profile.external_controller_unix),
            secret: profile.secret.clone(),
            cors: profile.external_controller_cors.clone(),
            pages: pages.map(place),
            names: profile.external_doh_server.clone(),
            certificate: tls::Files {
                certificate: profile.tls.certificate.clone(),
                private_key: profile.tls.private_key.clone(),
                clients: profile.tls.client_auth_type.clone(),
                clients_by: profile.tls.client_auth_cert.clone(),
                ech_key: profile.tls.ech_key.clone(),
            },
            mark: u32::try_from(profile.external_controller_routing_mark).unwrap_or(0),
        }
    }
}

/// One way to the API.
struct Door {
    hub: Arc<Hub>,
    wanted: Arc<Wanted>,
    /// Whether whoever comes in has to know the secret. The system guards a socket of Unix.
    is_guarded: bool,
}

/// The doors that are open.
#[derive(Debug)]
pub struct Doors {
    wanted: Arc<Wanted>,
    /// Where they are.
    local: Vec<SocketAddr>,
    /// Those that serve them, and with them whoever came in. They end with them.
    tasks: JoinSet<()>,
}

impl Hub {
    /// Opens the API where the profile wants it. Nothing changes if it wants the same as before.
    pub(crate) async fn open_api(self: &Arc<Self>) {
        let tunnel = self.now();
        let wanted = Arc::new(Wanted::of(tunnel.config()));
        {
            let api = self.api.lock().unwrap_or_else(PoisonError::into_inner);
            if api.as_ref().is_some_and(|open| open.wanted == wanted) {
                return;
            }
        }
        self.close_api().await;
        let mut doors = Doors {
            wanted: Arc::clone(&wanted),
            local: Vec::new(),
            tasks: JoinSet::new(),
        };
        let log = &tunnel.log;
        if !wanted.address.is_empty() {
            match self.open_plain(&mut doors).await {
                Ok(local) => log.info(|| format!("RESTful API listening at: {local}")),
                Err(why) => log.error(|| format!("External controller listen error: {why}")),
            }
        }
        if !wanted.tls_address.is_empty() {
            match self.open_tls(&mut doors, tunnel.config()).await {
                Ok(local) => log.info(|| format!("RESTful API tls listening at: {local}")),
                Err(why) => log.error(|| format!("External controller tls listen error: {why}")),
            }
        }
        if !wanted.unix.as_os_str().is_empty() {
            let place = wanted.unix.display();
            match self.open_unix(&mut doors) {
                Ok(()) => log.info(|| format!("RESTful API unix listening at: {place}")),
                Err(why) => log.error(|| format!("External controller unix listen error: {why}")),
            }
        }
        if let Some(folder) = &wanted.pages {
            self.fetch_pages(&mut doors.tasks, folder.clone());
        }
        *self.api.lock().unwrap_or_else(PoisonError::into_inner) = Some(doors);
    }

    async fn listen(address: &str, mark: u32) -> io::Result<(TcpListener, SocketAddr)> {
        let listener = bind(address, |address| async {
            TcpListener::bind(address).await
        })
        .await?;
        #[cfg(target_os = "linux")]
        if mark != 0 {
            socket2::SockRef::from(&listener).set_mark(mark)?;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = mark;
        let local = listener.local_addr()?;
        Ok((listener, local))
    }

    fn door(self: &Arc<Self>, doors: &Doors, is_guarded: bool) -> Arc<Door> {
        Arc::new(Door {
            hub: Arc::clone(self),
            wanted: Arc::clone(&doors.wanted),
            is_guarded,
        })
    }

    async fn open_plain(self: &Arc<Self>, doors: &mut Doors) -> io::Result<SocketAddr> {
        let (listener, local) = Self::listen(&doors.wanted.address, doors.wanted.mark).await?;
        let door = self.door(doors, true);
        doors.local.push(local);
        doors.tasks.spawn(welcome(door, async move || {
            let (stream, _) = listener.accept().await?;
            Ok(async { Ok(stream) })
        }));
        Ok(local)
    }

    async fn open_tls(
        self: &Arc<Self>,
        doors: &mut Doors,
        config: &Config,
    ) -> Result<SocketAddr, String> {
        let server = tls::Server::new(&doors.wanted.certificate, |path| config.safe_path(path))?;
        let opened = Self::listen(&doors.wanted.tls_address, doors.wanted.mark).await;
        let (listener, local) = opened.map_err(|why| why.to_string())?;
        let door = self.door(doors, true);
        doors.local.push(local);
        doors.tasks.spawn(welcome(door, async move || {
            let (stream, _) = listener.accept().await?;
            let server = server.clone();
            Ok(async move { server.accept(stream).await })
        }));
        Ok(local)
    }

    #[cfg(unix)]
    fn open_unix(self: &Arc<Self>, doors: &mut Doors) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let path = doors.wanted.unix.clone();
        if let Some(folder) = path.parent() {
            std::fs::create_dir_all(folder)?;
        }
        // One that an earlier core left behind would be in the way.
        let _ = std::fs::remove_file(&path);
        let listener = tokio::net::UnixListener::bind(&path)?;
        // Whoever may enter the folder may use it.
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666));
        let door = self.door(doors, false);
        doors.tasks.spawn(welcome(door, async move || {
            let (stream, _) = listener.accept().await?;
            Ok(async { Ok(stream) })
        }));
        Ok(())
    }

    #[cfg(not(unix))]
    fn open_unix(self: &Arc<Self>, _: &mut Doors) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Where the API is, over TCP: plain first, and then with TLS.
    #[must_use]
    pub fn api_ports(&self) -> Vec<SocketAddr> {
        let api = self.api.lock().unwrap_or_else(PoisonError::into_inner);
        api.as_ref()
            .map_or_else(Vec::new, |doors| doors.local.clone())
    }

    /// Closes the API, and waits until nobody is served any more.
    pub(crate) async fn close_api(&self) {
        if let Some(mut doors) = self.take_api() {
            doors.tasks.shutdown().await;
        }
    }

    /// Takes the API away. It closes soon after it is dropped.
    pub(crate) fn take_api(&self) -> Option<Doors> {
        self.api
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }
}

/// Serves everyone who comes in through a door. What `next` gives is what is left to do until a client can be heard.
async fn welcome<S, F>(door: Arc<Door>, next: impl AsyncFn() -> io::Result<F>)
where
    S: Stream + 'static,
    F: Future<Output = io::Result<S>> + Send + 'static,
{
    let mut clients = JoinSet::new();
    loop {
        let came = tokio::select! {
            came = next() => came,
            Some(_) = clients.join_next() => continue,
        };
        match came {
            Ok(coming) => {
                let door = Arc::clone(&door);
                clients.spawn(async move {
                    if let Ok(stream) = coming.await {
                        // What goes wrong here is between the client and us. Its connection ends.
                        let _ = http::serve(&door, stream).await;
                    }
                });
            }
            // No more files, for one. It passes, but not at once.
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
}
