//! Newer files of geodata, while the core runs.

use std::sync::{Arc, Weak};
use std::time::Duration;

use tokio::time::{sleep, timeout};

use crate::stations::join_all;
use crate::tunnel::{Hub, Keeps, Tunnel};

/// How long a file may take.
const PATIENCE: Duration = Duration::from_secs(90);
/// How long one may be.
const LARGEST: usize = 1 << 30;

/// Fetches the files that rules use, through the core itself. Gives whether there is a newer one.
async fn renew(tunnel: &Arc<Tunnel>) -> Result<bool, String> {
    let geo = &tunnel.config().geo;
    let fetched = geo.in_use().into_iter().map(|(which, url)| async move {
        let failed = |why: String| {
            let name = which.name();
            format!("can't download {name} database file: {why}")
        };
        let answer = timeout(PATIENCE, tunnel.get(&url, "", Vec::new(), LARGEST)).await;
        let answer = answer.unwrap_or_else(|_| Err("context deadline exceeded".to_owned()));
        let answer = answer.map_err(failed)?;
        if !(200..300).contains(&answer.status) {
            return Err(failed(answer.shown_status()));
        }
        let geo = geo.clone();
        let put = tokio::task::spawn_blocking(move || geo.put(which, answer.body)).await;
        put.map_err(|why| why.to_string())?
    });
    let all = join_all(fetched).await;
    let mut is_new = false;
    let mut failed = None;
    for one in all {
        match one {
            Ok(one) => is_new |= one,
            Err(why) => failed = Some(why),
        }
    }
    failed.map_or(Ok(is_new), Err)
}

impl Hub {
    /// Fetches newer files of geodata, and reads the profile anew if there are any, as its rules keep what they read.
    pub(crate) async fn update_geo(self: &Arc<Self>) -> Result<(), String> {
        let Some(profiles) = self.profiles.clone() else {
            return Err("nobody knows where the profile comes from".to_owned());
        };
        let tunnel = self.now();
        tunnel
            .log
            .info(|| "[GEO] Start updating GEO database".to_owned());
        let Ok(_updating) = self.updating_geo.try_lock() else {
            return Err("GEO database is updating, skip".to_owned());
        };
        let renewed = renew(&tunnel).await;
        let result = match renewed {
            Ok(false) => return Ok(()),
            Err(why) => Err(why),
            Ok(true) => {
                let profile = tunnel.config().profile.as_ref().clone();
                let read = tokio::task::spawn_blocking(move || profiles.again(profile)).await;
                match read {
                    Ok(Ok(config)) => self.change(config, Keeps::Everything).await,
                    Ok(Err(why)) => Err(why.0),
                    Err(why) => Err(why.to_string()),
                }
            }
        };
        result.inspect_err(|why| {
            tunnel
                .log
                .error(|| format!("[GEO] update GEO database error: {why}"));
        })
    }

    /// Fetches newer files again and again, if the profile wants that. It goes on until another profile is at work.
    pub(crate) fn keep_geo_new(self: &Arc<Self>, tunnel: &Tunnel) {
        let profile = &tunnel.config().profile;
        if !profile.geo_auto_update || self.profiles.is_none() {
            return;
        }
        let Ok(hours @ 1..) = u64::try_from(profile.geo_update_interval) else {
            let interval = profile.geo_update_interval;
            return tunnel
                .log
                .error(|| format!("[GEO] Invalid update interval: {interval}"));
        };
        let every = Duration::from_secs(hours.saturating_mul(3600));
        let age = tunnel.config().geo.age().unwrap_or_default();
        let hub: Weak<Self> = Arc::downgrade(self);
        tunnel.spawn(async move {
            let mut pause = every.saturating_sub(age);
            loop {
                sleep(pause).await;
                let Some(hub) = hub.upgrade() else { return };
                // A newer profile ends this task, but not the update that led to it. What goes wrong is in the log.
                let _ = tokio::spawn(async move { hub.update_geo().await }).await;
                pause = every;
            }
        });
    }
}
