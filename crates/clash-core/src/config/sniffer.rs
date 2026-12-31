//! `sniffer`: finding the name of a connection in its first bytes.

use super::filters::{self, AddressFilter, NameFilter};
use super::{Prepared, raw};
use crate::Error;
use crate::domains::Builder;
use crate::error::error;
use crate::rules::{Ranges, ranges_of, text};

names! {
    /// What a name is looked for in.
    #[allow(missing_docs, reason = "the names say it")]
    Protocol {
        Tls = "TLS",
        Http = "HTTP",
        Quic = "QUIC",
    }
}

/// How one protocol is sniffed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sniff {
    /// The protocol.
    pub protocol: Protocol,
    /// The ports it is looked for on.
    pub ports: Ranges<u16>,
    /// Whether the connection then goes to the name that was found.
    pub override_destination: bool,
}

/// What `sniffer` says.
#[derive(Debug, Default)]
pub struct Sniffer {
    /// The protocols, each once.
    pub protocols: Vec<Sniff>,
    /// The names that are looked for again, though one is known.
    pub force_names: Vec<NameFilter>,
    /// The names that count as none when they are found.
    pub skip_names: Vec<NameFilter>,
    /// The sources that are left alone.
    pub skip_sources: Vec<AddressFilter>,
    /// The destinations that are left alone.
    pub skip_destinations: Vec<AddressFilter>,
}

impl Sniffer {
    pub(super) fn read(sniffer: &raw::Sniffer, prepared: &Prepared<'_>) -> Result<Self, Error> {
        let mut read = Self::default();
        if sniffer.sniff.is_empty() {
            let ports = ports(&sniffer.port_whitelist)?;
            for name in &sniffer.sniffing {
                read.add(name, ports.clone(), sniffer.override_destination)?;
            }
        }
        for (name, own) in sniffer.sniff.iter() {
            let to = own.override_destination;
            read.add(
                name,
                ports(&own.ports)?,
                to.unwrap_or(sniffer.override_destination),
            )?;
        }
        let names = |entries, place| filters::names(entries, Builder::default(), place, prepared);
        let addresses = |entries, field| {
            filters::addresses(entries, prepared)
                .map_err(|why| Error(format!("error in {field}, error:{}", why.0)))
        };
        read.force_names = names(&sniffer.force_domain, "sniffer.force-domain")?;
        read.skip_sources = addresses(&sniffer.skip_src_address, "skip-src-address")?;
        read.skip_destinations = addresses(&sniffer.skip_dst_address, "skip-dst-address")?;
        read.skip_names = names(&sniffer.skip_domain, "sniffer.skip-domain")?;
        Ok(read)
    }

    fn add(
        &mut self,
        name: &str,
        ports: Ranges<u16>,
        override_destination: bool,
    ) -> Result<(), Error> {
        let Some(protocol) = Protocol::from_name(&text::upper(name)) else {
            return error(format!("not find the sniffer[{name}]"));
        };
        self.protocols.retain(|other| other.protocol != protocol);
        self.protocols.push(Sniff {
            protocol,
            ports,
            override_destination,
        });
        Ok(())
    }
}

fn ports(list: &[String]) -> Result<Ranges<u16>, Error> {
    ranges_of(list.iter().map(String::as_str))
}
