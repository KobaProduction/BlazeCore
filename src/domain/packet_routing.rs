//! IP route ownership and forwarding decisions, independent of packet codecs and I/O.

use core::net::IpAddr;

pub const MAX_PORTS: usize = 256;
pub const MAX_PREFIXES: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Port(pub usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Host,
    Tunnel,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prefix {
    network: IpAddr,
    bits: u8,
}

impl Prefix {
    pub fn new(address: IpAddr, bits: u8) -> Option<Self> {
        let network = match address {
            IpAddr::V4(ip) if bits <= 32 => IpAddr::V4(
                (u32::from(ip) & u32::MAX.checked_shl(u32::from(32 - bits)).unwrap_or(0)).into(),
            ),
            IpAddr::V6(ip) if bits <= 128 => IpAddr::V6(
                (u128::from(ip) & u128::MAX.checked_shl(u32::from(128 - bits)).unwrap_or(0)).into(),
            ),
            _ => return None,
        };
        Some(Self { network, bits })
    }

    pub fn contains(self, address: IpAddr) -> bool {
        Self::new(address, self.bits).is_some_and(|other| other == self)
    }

    pub fn overlaps(self, other: Self) -> bool {
        self.contains(other.network) || other.contains(self.network)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InvalidTable {
    Capacity,
    AmbiguousOwnership,
}

/// Disjoint ownership with an optional fallback for each address family.
/// A more specific prefix can repeat an owner without changing lookup.
#[derive(Clone, Debug)]
pub struct PrefixIndex<T> {
    sites: Vec<(Prefix, T)>,
    defaults: [Option<T>; 2],
}

impl<T: Copy + Eq> PrefixIndex<T> {
    pub fn new(mut entries: Vec<(Prefix, T)>) -> Result<Self, InvalidTable> {
        entries.sort_unstable_by_key(|(prefix, _)| (prefix.network, prefix.bits));
        let mut index = Self {
            sites: Vec::with_capacity(entries.len()),
            defaults: [None; 2],
        };
        for (prefix, owner) in entries {
            index.insert(prefix, owner)?;
        }
        Ok(index)
    }

    fn insert(&mut self, prefix: Prefix, owner: T) -> Result<(), InvalidTable> {
        if prefix.bits == 0 {
            let slot = &mut self.defaults[usize::from(prefix.network.is_ipv6())];
            if slot.replace(owner).is_some_and(|old| old != owner) {
                return Err(InvalidTable::AmbiguousOwnership);
            }
        } else if let Some((prev, other)) = self.sites.last()
            && prev.overlaps(prefix)
        {
            if *other != owner {
                return Err(InvalidTable::AmbiguousOwnership);
            }
        } else {
            self.sites.push((prefix, owner));
        }
        Ok(())
    }

    pub fn route(&self, address: IpAddr) -> Option<T> {
        let end = self
            .sites
            .partition_point(|(prefix, _)| prefix.network <= address);
        self.sites[..end]
            .last()
            .filter(|(prefix, _)| prefix.contains(address))
            .map(|(_, owner)| *owner)
            .or(self.defaults[usize::from(address.is_ipv6())])
    }
}

#[derive(Clone, Debug, Default)]
pub struct Table {
    index: Option<PrefixIndex<Port>>,
}

impl Table {
    pub fn new(entries: Vec<(Prefix, Port)>) -> Result<Self, InvalidTable> {
        if entries.len() > MAX_PREFIXES || entries.iter().any(|(_, port)| port.0 >= MAX_PORTS) {
            return Err(InvalidTable::Capacity);
        }
        Ok(Self {
            index: Some(PrefixIndex::new(entries)?),
        })
    }

    pub fn route(&self, destination: IpAddr) -> Option<Port> {
        self.index.as_ref()?.route(destination)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Forward {
    pub port: Port,
    pub decrement_hop: bool,
}

impl Forward {
    pub fn between(port: Port, ingress: Kind, egress: Kind) -> Self {
        Self {
            port,
            decrement_hop: ingress == Kind::Tunnel && egress == Kind::Tunnel,
        }
    }
}

#[cfg(test)]
mod tests;
