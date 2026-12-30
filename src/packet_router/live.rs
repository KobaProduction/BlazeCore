//! All managed ports of one router publish into the same ownership table.
//! Readers borrow a single generation for the entire forwarding decision.
use super::{Plan, config::add_owned};
use crate::ip_stack::packet::{PeerBinding, PeerLease};
use blazecore_domain::packet_routing::{MAX_PREFIXES, Port, Prefix, PrefixIndex, Table};
use ipnetwork::IpNetwork;
use parking_lot::RwLock;
use std::{io, net::IpAddr, sync::Arc};

struct Bindings {
    networks: Vec<IpNetwork>,
    owners: PrefixIndex<usize>,
    leases: Vec<Arc<PeerLease>>,
}

impl Bindings {
    fn new(peers: impl Iterator<Item = (IpNetwork, Arc<PeerLease>)>) -> io::Result<Self> {
        let mut networks = Vec::new();
        let mut entries = Vec::new();
        let mut leases = Vec::new();
        for (net, lease) in peers {
            let prefix = Prefix::new(net.ip(), net.prefix()).ok_or_else(conflict)?;
            if leases.last().is_none_or(|old| !Arc::ptr_eq(old, &lease)) {
                leases.push(lease);
            }
            networks.push(net);
            entries.push((prefix, leases.len() - 1));
        }
        let owners = PrefixIndex::new(entries).map_err(|_| conflict())?;
        Ok(Self {
            networks,
            owners,
            leases,
        })
    }
}

fn conflict() -> io::Error {
    super::invalid("invalid or conflicting raw IP routes")
}

struct Policy {
    local: std::collections::BTreeSet<IpAddr>,
    forbidden: Vec<IpNetwork>,
}

#[derive(Clone)]
pub(super) struct View {
    policy: Arc<Policy>,
    fixed: Arc<Vec<(Prefix, Port)>>,
    fixed_count: usize,
    ports: Vec<Option<Arc<Bindings>>>,
    pub table: Table,
}

impl View {
    pub fn lookup(&self, port: Port, address: IpAddr) -> Option<PeerBinding> {
        let peers = self.ports[port.0].as_ref()?;
        Some(PeerBinding(
            peers
                .owners
                .route(address)
                .map(|id| peers.leases[id].clone()),
        ))
    }

    fn rebuild(&mut self) -> io::Result<()> {
        let mut entries = self.fixed.as_ref().clone();
        let mut count = self.fixed_count;
        for (id, peers) in self.ports.iter().enumerate() {
            if let Some(peers) = peers {
                count += peers.networks.len();
                if count > MAX_PREFIXES {
                    return Err(conflict());
                }
                add_owned(&mut entries, Port(id), &peers.networks)?;
            }
        }
        self.table = Table::new(entries).map_err(|_| conflict())?;
        Ok(())
    }
}

pub(crate) struct Routes {
    current: RwLock<Arc<View>>,
    writer: Arc<tokio::sync::Mutex<()>>,
}

impl Routes {
    pub(super) fn read(&self) -> Arc<View> {
        self.current.read().clone()
    }
}

#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
use crate::wireguard::{
    live::{Error, Snapshot},
    packet_provider::Prepared,
};

#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
impl Policy {
    fn new(plan: &Plan) -> Self {
        let local = plan
            .ports
            .iter()
            .flat_map(|p| p.local.iter().copied())
            .filter(|ip| !super::packet::link_local(*ip))
            .collect();
        Self {
            local,
            forbidden: plan.forbidden.clone(),
        }
    }

    fn bindings(&self, snapshot: &Snapshot) -> Result<Arc<Bindings>, Error> {
        if snapshot
            .endpoints()
            .any(|ip| self.forbidden.iter().any(|net| net.contains(ip)))
        {
            return Err(Error::Invalid);
        }
        let bindings = Bindings::new(snapshot.routes()).map_err(|_| Error::Conflict)?;
        for net in &bindings.networks {
            if self
                .local
                .range(net.network()..=net.broadcast())
                .next()
                .is_some()
            {
                return Err(Error::Conflict);
            }
        }
        Ok(Arc::new(bindings))
    }
}

#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
impl Routes {
    pub(super) fn initial(
        plan: &Plan,
        providers: &[(Port, Prepared)],
    ) -> io::Result<Option<Arc<Self>>> {
        if providers
            .iter()
            .all(|(_, provider)| provider.server.is_none())
        {
            return Ok(None);
        }
        let mut view = Self::collect(plan, providers)?;
        view.rebuild()?;
        Ok(Some(Arc::new(Self {
            current: RwLock::new(Arc::new(view)),
            writer: Arc::default(),
        })))
    }

    fn collect(plan: &Plan, providers: &[(Port, Prepared)]) -> io::Result<View> {
        let policy = Arc::new(Policy::new(plan));
        let (mut fixed, mut fixed_count) = (Vec::new(), 0);
        let mut ports = vec![None; plan.ports.len()];
        for (index, config) in plan.ports.iter().enumerate() {
            let port = Port(index);
            let device = providers.iter().find(|(p, _)| *p == port).map(|(_, p)| p);
            if let Some(server) = device.and_then(|p| p.server.as_ref()) {
                let snapshot = server.checked_snapshot().map_err(|_| conflict())?;
                ports[index] = Some(policy.bindings(&snapshot).map_err(|_| conflict())?);
                continue;
            }
            fixed_count += config.sources.len();
            if device.is_none_or(Prepared::inbound) {
                add_owned(&mut fixed, port, &config.sources)?;
            }
        }
        Ok(Self::view(policy, fixed, fixed_count, ports))
    }

    fn view(
        policy: Arc<Policy>,
        fixed: Vec<(Prefix, Port)>,
        fixed_count: usize,
        ports: Vec<Option<Arc<Bindings>>>,
    ) -> View {
        View {
            policy,
            fixed: Arc::new(fixed),
            fixed_count,
            ports,
            table: Table::default(),
        }
    }

    pub(crate) async fn stage(
        self: Arc<Self>,
        port: Port,
        next: Arc<Snapshot>,
    ) -> Result<Box<dyn FnOnce() + Send>, Error> {
        let guard = self.writer.clone().lock_owned().await;
        let current = self.read();
        let view = tokio::task::spawn_blocking(move || {
            let mut view = current.as_ref().clone();
            view.ports[port.0] = Some(view.policy.bindings(&next)?);
            view.rebuild().map_err(|_| Error::Conflict)?;
            Ok::<_, Error>(Arc::new(view))
        })
        .await
        .map_err(|_| Error::Offline)??;
        Ok(Box::new(move || {
            *self.current.write() = view;
            drop(guard);
        }))
    }
}
