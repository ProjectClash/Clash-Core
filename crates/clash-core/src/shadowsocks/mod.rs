//! Shadowsocks as mihomo v1.19.36 speaks it, on a stream or a socket that someone else opened.
//!
//! [`Server::new`] reads the options of a proxy. Then [`connect`] makes a stream to the server one to a target, and
//! [`packets`] does the same for a way out for packets. Neither opens anything by itself or looks up a name.

mod address;
mod cipher;
mod header;
mod keys;
mod method;
mod replay;
mod tcp;
#[cfg(test)]
mod tests;
mod udp;

use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

pub use self::{address::Address, tcp::connect, udp::packets};
use cipher::{Sealing, Turning};
use keys::Key;
use method::{Asked, Method, Secret};

use crate::Error;
use crate::config::proxy_options::Shadowsocks;

/// What is known about a server, apart from where it is.
#[derive(Clone)]
pub struct Server {
    method: &'static Method,
    /// None if nothing is encrypted, and one if a password stands for it. In the edition of 2022 the last is the user's.
    keys: Vec<Key>,
}

/// Says in the name of this core why something is not taken.
fn broken(why: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, Error(why.to_string()))
}

fn cut_short() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        Error("unexpected EOF".to_owned()),
    )
}

/// The seconds since 1970.
fn now() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |since| since.as_secs())
}

/// Refuses options that mihomo refuses in a profile.
pub fn check(options: &Shadowsocks) -> Result<(), Error> {
    Asked::from(options).check().map(drop)
}

impl Server {
    /// Reads the options of a proxy.
    ///
    /// # Errors
    /// Returns what is wrong with them, or which of them cannot be done yet.
    pub fn new(options: &Shadowsocks) -> Result<Self, Error> {
        Asked::from(options).read()
    }

    /// Makes one, or gives nothing if its cipher is not there.
    fn with(method: &'static Method, secret: Secret) -> Option<Self> {
        let keys = match secret {
            Secret::None => Vec::new(),
            Secret::Password(password) => vec![Key::of_password(&password, method.key)],
            Secret::Keys(keys) => keys
                .iter()
                .map(|key| Key::new(key))
                .collect::<Option<_>>()?,
        };
        let server = Self { method, keys };
        let is_there = match method.kind {
            method::Kind::Plain => true,
            method::Kind::Unchecked => server.turning(&[0; 32][..method.salt], true).is_ok(),
            // No key is too long for this but that of a cipher that is not there.
            _ => method.key <= 32 && server.behind_salt(&[]).is_ok(),
        };
        is_there.then_some(server)
    }

    fn key(&self) -> io::Result<&Key> {
        self.keys.last().ok_or_else(|| broken("missing password"))
    }

    fn sealing(&self, key: &Key) -> io::Result<Sealing> {
        Sealing::new(self.method.name, key).ok_or_else(|| broken("no such cipher"))
    }

    fn behind_salt(&self, salt: &[u8]) -> io::Result<Sealing> {
        self.sealing(&self.key()?.behind_salt(salt))
    }

    fn of_session(&self, salt: &[u8]) -> io::Result<Sealing> {
        self.sealing(&self.key()?.of_session(salt))
    }

    fn turning(&self, salt: &[u8], encrypts: bool) -> io::Result<Turning> {
        let turning = Turning::new(self.method.name, self.key()?, salt, encrypts);
        turning.ok_or_else(|| broken("no such cipher"))
    }
}
