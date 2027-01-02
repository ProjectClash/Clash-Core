//! `dns-hijack`: questions to any server of DNS that this core answers itself.

use std::net::{IpAddr, SocketAddr};

use crate::Error;

/// The targets whose questions are answered here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hijack(Vec<SocketAddr>);

impl Hijack {
    /// Reads the list of a profile, such as `any:53` or `tcp://192.0.2.1:53`. What stands in front makes no difference.
    /// The address behind each of the `own` ones of the tunnel is added, as that is what systems are told to ask.
    ///
    /// # Errors
    /// Returns what is no address with a port.
    pub fn new(list: &[String], own: &[IpAddr]) -> Result<Self, Error> {
        let mut all = Vec::with_capacity(list.len() + own.len());
        for text in list {
            let address = text
                .split_once("://")
                .map_or(text.as_str(), |(_, rest)| rest);
            let address = address.replacen("any", "0.0.0.0", 1);
            let read = address.parse().map_err(|_| {
                Error(format!(
                    "parse dns-hijack url error: no address with a port: {text}"
                ))
            })?;
            all.push(read);
        }
        let next = own.iter().filter_map(|ip| match ip {
            IpAddr::V4(ip) => Some(IpAddr::from(ip.to_bits().checked_add(1)?.to_be_bytes())),
            IpAddr::V6(ip) => Some(IpAddr::from(ip.to_bits().checked_add(1)?.to_be_bytes())),
        });
        all.extend(next.map(|ip| SocketAddr::new(ip, 53)));
        Ok(Self(all))
    }

    /// Whether a question to a target is answered here. An address that stands for all of them is about port 53, whatever
    /// port is written behind it.
    #[must_use]
    pub fn takes(&self, target: SocketAddr) -> bool {
        (self.0.iter())
            .any(|one| *one == target || one.ip().is_unspecified() && target.port() == 53)
    }
}
