//! What goes on for as long as a client listens.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime};

use serde_json::json;
use tokio::sync::broadcast::Receiver;
use tokio::sync::broadcast::error::RecvError;
use tokio::time::{Instant, Interval, interval_at};

use super::show;
use crate::config::raw::LogLevel;
use crate::log::Line;
use crate::time;
use crate::tunnel::Connections;

/// One line of JSON after the other.
pub enum Feed {
    /// How much went through in the last second, and in all.
    Traffic(Arc<Connections>, Interval, (u64, u64)),
    /// How much memory the core takes.
    Memory(Interval, bool),
    /// The log, from a level on. The last part says whether each line has its parts apart.
    Log(Receiver<Line>, LogLevel, bool),
    /// All connections, again and again.
    Connections(Arc<Connections>, Interval),
}

/// Turns that come every so often, the first after a pause of the same length.
fn turns(every: Duration) -> Interval {
    let mut turns = interval_at(Instant::now() + every, every);
    turns.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    turns
}

/// How much went through all connections.
fn total(connections: &Connections) -> (u64, u64) {
    let total = &connections.total;
    (
        total.up.load(Ordering::Relaxed),
        total.down.load(Ordering::Relaxed),
    )
}

impl Feed {
    pub fn traffic(connections: &Arc<Connections>) -> Self {
        let turns = turns(Duration::from_secs(1));
        Self::Traffic(Arc::clone(connections), turns, total(connections))
    }

    pub fn memory() -> Self {
        Self::Memory(turns(Duration::from_secs(1)), true)
    }

    pub fn connections(connections: &Arc<Connections>, every: Duration) -> Self {
        let turns = interval_at(Instant::now(), every);
        Self::Connections(Arc::clone(connections), turns)
    }

    /// The next line, or nothing if there will be none.
    pub async fn next(&mut self) -> Option<String> {
        let line = match self {
            Self::Traffic(connections, turns, last) => {
                turns.tick().await;
                let (up, down) = total(connections);
                let (before_up, before_down) = std::mem::replace(last, (up, down));
                json!({
                    "up": up - before_up,
                    "down": down - before_down,
                    "upTotal": up,
                    "downTotal": down,
                })
            }
            Self::Memory(turns, is_first) => {
                turns.tick().await;
                // Pages that draw it want it to begin with nothing.
                let used = if std::mem::take(is_first) {
                    0
                } else {
                    show::memory()
                };
                json!({"inuse": used, "oslimit": 0})
            }
            Self::Log(lines, least, has_parts) => loop {
                let line = match lines.recv().await {
                    Ok(line) => line,
                    // This client is slow. It gets what comes from now on.
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => return None,
                };
                if (line.level as u8) < *least as u8 {
                    continue;
                }
                if !*has_parts {
                    break json!({"type": line.level.name(), "payload": line.text});
                }
                let level = match line.level {
                    LogLevel::Warning => "warn",
                    level => level.name(),
                };
                let now = time::written(SystemTime::now());
                break json!({
                    "time": now[11..19],
                    "level": level,
                    "message": line.text,
                    "fields": [],
                });
            },
            Self::Connections(connections, turns) => {
                turns.tick().await;
                show::connections(connections)
            }
        };
        Some(format!("{line}\n"))
    }
}
