use super::*;

impl Snapshot {
    // The configuration resolver checks static endpoints against this generation's
    // DNS pools. Only live literals are carried verbatim between generations.
    pub(crate) fn endpoints(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.entries
            .values()
            .filter(|item| !item.from_file)
            .flat_map(|entry| {
                entry
                    .prepared
                    .endpoints
                    .iter()
                    .map(|addr| addr.ip().to_canonical())
            })
    }

    pub(in crate::wireguard) fn restored(
        &self,
        resolved: &[PreparedPeer],
    ) -> std::io::Result<Vec<PreparedPeer>> {
        let mut peers = self.prepared()?;
        let current: std::collections::HashMap<_, _> = resolved
            .iter()
            .map(|p| (p.config.public_key.0, &p.endpoints))
            .collect();
        for (entry, peer) in self.entries.values().zip(&mut peers) {
            if entry.from_file {
                let addresses = current
                    .get(&peer.config.public_key.0)
                    .ok_or_else(|| std::io::Error::other("missing configured WireGuard peer"))?;
                peer.endpoints.clone_from(addresses);
            }
        }
        Ok(peers)
    }
}

impl Server {
    pub(crate) fn checked_snapshot(&self) -> Result<Arc<Snapshot>, Error> {
        let snapshot = self.current();
        check_ranges(&snapshot.entries, &self.local)?;
        Ok(snapshot)
    }
}

pub(super) fn validate_batch(upsert: &[Upsert], revoke: &[WireguardKey]) -> Result<(), Error> {
    let count = upsert.len() + revoke.len();
    let touched: HashSet<_> = upsert
        .iter()
        .map(|item| item.peer.public_key.0)
        .chain(revoke.iter().map(|key| key.0))
        .collect();
    if count == 0 || count > 8192 || touched.len() != count {
        return Err(Error::Invalid);
    }
    Ok(())
}

pub(super) fn peer_networks(peer: &WireguardPeer) -> Result<Vec<IpNetwork>, Error> {
    if peer.allowed_ips.is_empty() || peer.allowed_ips.len() > 256 {
        return Err(Error::Invalid);
    }
    peer.allowed_ips
        .iter()
        .map(|prefix| {
            let net: IpNetwork = prefix.parse().map_err(|_| Error::Invalid)?;
            if net.ip() != net.network() || net.ip().to_canonical() != net.ip() {
                return Err(Error::Invalid);
            }
            Ok(net)
        })
        .collect()
}

pub(super) fn peer_endpoint(
    peer: &WireguardPeer,
    listen: SocketAddr,
) -> Result<Option<SocketAddr>, Error> {
    let endpoint = peer
        .endpoint
        .as_deref()
        .map(str::parse::<SocketAddr>)
        .transpose()
        .map_err(|_| Error::Invalid)?
        .map(super::super::canonical_socket_addr);
    if endpoint.is_some_and(|addr| {
        addr.port() == 0
            || !crate::address::is_unicast_ip(addr.ip())
            || !crate::config::wireguard::can_reach_endpoint(Some(listen), addr)
    }) {
        return Err(Error::Invalid);
    }
    Ok(endpoint)
}

pub(super) fn check_ranges(entries: &Entries, local: &[IpAddr]) -> Result<(), Error> {
    let mut ranges = Vec::new();
    for (owner, entry) in entries.values().enumerate() {
        for net in &entry.prepared.config.allowed_ips {
            if local.iter().any(|ip| net.contains(*ip)) {
                return Err(Error::Conflict);
            }
            ranges.push((net.network(), std::cmp::Reverse(net.broadcast()), owner));
        }
    }
    if ranges.len() > 65536 {
        return Err(Error::Invalid);
    }
    ranges.sort_unstable();
    check_owners(ranges)
}

type OwnedRange = (IpAddr, std::cmp::Reverse<IpAddr>, usize);

fn check_owners(ranges: Vec<OwnedRange>) -> Result<(), Error> {
    // At a shared start address the broader prefix comes first. Keep it
    // across redundant subnets so the next peer cannot claim its tail.
    let mut covering = None;
    for (start, std::cmp::Reverse(end), owner) in ranges {
        if let Some((last, other)) = covering
            && start <= last
        {
            if owner != other {
                return Err(Error::Conflict);
            }
        } else {
            covering = Some((end, owner));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn configured_peer(key: u8, from_file: bool) -> WireguardPeer {
        let endpoint = if from_file {
            "host.example:1234"
        } else {
            "192.0.2.1:1234"
        };
        WireguardPeer {
            public_key: WireguardKey([key; 32]),
            pre_shared_key: None,
            endpoint: Some(endpoint.into()),
            allowed_ips: vec!["10.1.1.2/32".into()],
            persistent_keepalive: 25,
        }
    }

    fn entry(key: u8, from_file: bool) -> Arc<Entry> {
        let peer = configured_peer(key, from_file);
        let config = PeerSettings {
            meter: None,
            public_key: peer.public_key.clone(),
            preshared_key: None,
            endpoint: None,
            allowed_ips: peer_networks(&peer).unwrap(),
            keepalive: Some(25),
        };
        let prepared = PreparedPeer {
            config,
            endpoints: vec!["192.0.2.1:1234".parse().unwrap()],
        };
        Arc::new(Entry {
            peer,
            prepared,
            from_file,
        })
    }

    #[test]
    fn refresh_only_file_endpoints_and_leave_rollback_snapshot_intact() {
        let mut entries = Entries::new();
        entries.insert([1; 32], entry(1, true));
        entries.insert([2; 32], entry(2, false));
        let snapshot = Snapshot {
            revision: 42,
            entries,
        };
        let mut resolved = snapshot.prepared().unwrap();
        let original = resolved[0].endpoints.clone();
        let fresh: SocketAddr = "192.0.2.2:1234".parse().unwrap();
        for peer in &mut resolved {
            peer.endpoints = vec![fresh];
        }
        resolved.reverse();
        let active = snapshot.restored(&resolved).unwrap();
        assert_eq!(active[0].endpoints, [fresh]);
        assert_eq!(active[1].endpoints, original);
        assert_eq!(snapshot.prepared().unwrap()[0].endpoints, original);
    }
}
