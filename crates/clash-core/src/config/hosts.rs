//! `hosts`: names with a fixed answer.

use std::net::{IpAddr, Ipv4Addr};

use super::{Map, Surroundings, Value};
use crate::Error;
use crate::domains::Tree;
use crate::error::error;
use crate::net;

/// What a name stands for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostValue {
    /// These addresses. There is at least one.
    Addresses(Vec<IpAddr>),
    /// What another name stands for.
    Name(String),
}

/// The names of `hosts`, and `localhost`.
#[derive(Clone, Debug, Default)]
pub struct Hosts(Tree<HostValue>);

impl Hosts {
    /// What a name stands for, if it is one of them.
    #[must_use]
    pub fn find(&self, name: &str) -> Option<&HostValue> {
        self.0.find(name)
    }

    /// What a name stands for, and what that stands for, to the last. A pattern may hold for the name it leads to, which
    /// would never end.
    pub(crate) fn follow(&self, name: &str) -> impl Iterator<Item = &HostValue> {
        const LONGEST: usize = 64;
        let mut next = self.find(name);
        let values = std::iter::from_fn(move || {
            let value = next?;
            next = match value {
                HostValue::Name(name) => self.find(name),
                HostValue::Addresses(_) => None,
            };
            Some(value)
        });
        values.take(LONGEST)
    }

    fn insert(&mut self, pattern: &str, value: HostValue) -> Result<(), String> {
        self.0.insert(pattern, value)
    }

    /// Reads `hosts`. `warn` gets a message for each name that is left out.
    pub(super) fn read(
        hosts: &Map<Value>,
        surroundings: &Surroundings,
        warn: &mut dyn FnMut(String),
    ) -> Result<Self, Error> {
        let mut all = Self::default();
        let localhost = HostValue::Addresses(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        all.insert("localhost", localhost).map_err(Error)?;
        for (name, value) in hosts.iter() {
            let texts = value.texts().map_err(Error)?;
            let own = || surroundings.addresses.iter().flatten();
            let read = match texts.as_slice() {
                [one] if one == "lan" => Some(HostValue::Addresses(
                    own().copied().filter(|ip| !is_local(*ip)).collect(),
                )),
                texts => host_value(texts),
            };
            let value = match read {
                Some(HostValue::Addresses(all)) if all.is_empty() => None,
                read => read,
            }
            .ok_or_else(|| Error(format!("{} is not a valid value", value.show('s'))))?;
            if all.leads_to(name, &value, hosts.len()) {
                return error(format!("{name}, there is a cycle in domain name mapping"));
            }
            if let Err(why) = all.insert(name, value) {
                warn(format!("skip invalid hosts entry: {why}"));
            }
        }
        Ok(all)
    }

    /// Whether what a name stands for leads back to it. So does a way that is longer than there are names: mihomo would
    /// never get to its end.
    fn leads_to<'a>(&'a self, name: &str, mut value: &'a HostValue, mut left: usize) -> bool {
        while let HostValue::Name(next) = value {
            let Some(found) = self.find(next) else { break };
            if left == 0 || matches!(found, HostValue::Name(next) if next == name) {
                return true;
            }
            left -= 1;
            value = found;
        }
        false
    }
}

/// Whether an address of this machine is of no use to others.
fn is_local(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_loopback() || ip.is_unicast_link_local(),
    }
}

/// One name, or any number of addresses.
fn host_value(texts: &[String]) -> Option<HostValue> {
    let address = |text: &String| Some(net::address(text).ok()?.ip.to_canonical());
    if let Some(all) = texts.iter().map(address).collect() {
        return Some(HostValue::Addresses(all));
    }
    let [name] = texts else { return None };
    let name = name.trim_matches('.');
    name.contains('.').then(|| HostValue::Name(name.to_owned()))
}
