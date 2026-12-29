//! Control for a direct flow server. The connector survives route-only reloads.
//! Validation builds an immutable candidate off the packet path. Only the
//! endpoint task may install it, including if the HTTP caller disconnects.
use std::{
    collections::{BTreeMap, HashSet},
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use ipnetwork::IpNetwork;
use parking_lot::{Mutex, RwLock};
use tokio::sync::{mpsc, oneshot};
use x25519_dalek::{PublicKey, StaticSecret};

use super::{
    PeerSettings,
    backend::{Backend, Delta},
    peer::PreparedPeer,
};
use crate::config::wireguard::{
    WireguardDeviceConfig, WireguardKey, WireguardPeer, validate_peer_key,
};

pub(crate) type Directory = BTreeMap<String, Arc<Server>>;
type Key = [u8; 32];
type Entries = BTreeMap<Key, Arc<Entry>>;

use super::traffic::PeerMeter;
use crate::traffic::{Registry, query::Dimensions};

#[derive(serde::Deserialize)]
pub(crate) struct Upsert {
    pub subject_id: Option<String>,
    pub device_id: Option<String>,
    pub peer_id: Option<String>,
    #[serde(flatten)]
    pub peer: WireguardPeer,
}

fn default_peer_id(server: &str, key: &Key) -> String {
    let mut hash = blake3::Hasher::new();
    hash.update(b"blazecore:peer:v1:");
    hash.update(server.as_bytes());
    hash.update(key);
    format!("key-{}", hash.finalize().to_hex())
}

impl Upsert {
    fn validate(&self) -> Result<(), Error> {
        let ids = [&self.subject_id, &self.device_id, &self.peer_id];
        if ids
            .into_iter()
            .flatten()
            .any(|id| !crate::traffic::valid_id(id))
            || self.device_id.is_some() && self.subject_id.is_none()
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    fn dimensions(&self, server: &Server) -> Result<Dimensions, Error> {
        self.validate()?;
        let peer_id = self
            .peer_id
            .clone()
            .unwrap_or_else(|| default_peer_id(&server.id, &self.peer.public_key.0));
        Ok(Dimensions {
            subject_id: self.subject_id.clone(),
            device_id: self.device_id.clone(),
            peer_id: Some(peer_id),
            inbound_tag: server.tag.clone(),
            protocol: Some(server.protocol.into()),
            server_id: Some(server.id.clone()),
        })
    }
}

pub(crate) struct Server {
    id: String,
    registry: Arc<Registry>,
    pub tag: Option<String>,
    pub protocol: &'static str,
    private: WireguardKey,
    local: Vec<IpAddr>,
    listen: SocketAddr,
    state: RwLock<Arc<Snapshot>>,
    commands: Mutex<Option<mpsc::Sender<Command>>>,
}

pub(crate) struct Snapshot {
    pub revision: u64,
    entries: Entries,
}

struct Entry {
    peer: WireguardPeer,
    prepared: PreparedPeer,
}

impl Entry {
    fn identity(&self) -> &Dimensions {
        &self.lease().dimensions
    }

    fn lease(&self) -> &Arc<crate::ip_stack::packet::PeerLease> {
        &self
            .prepared
            .config
            .meter
            .as_ref()
            .expect("managed peer")
            .key
    }
}

fn protocol(config: &WireguardDeviceConfig) -> &'static str {
    if config.amnezia.is_some() {
        "amneziawg"
    } else {
        "wireguard"
    }
}

fn initial_peer(
    config: &WireguardDeviceConfig,
    prepared: &PreparedPeer,
    registry: &Arc<Registry>,
) -> PreparedPeer {
    let mut prepared = prepared.clone();
    let key = Dimensions {
        peer_id: Some(default_peer_id(&config.id, &prepared.config.public_key.0)),
        server_id: Some(config.id.clone()),
        inbound_tag: config
            .inbound
            .as_ref()
            .and_then(|inbound| inbound.name.clone()),
        protocol: Some(protocol(config).into()),
        ..Default::default()
    };
    prepared.config.meter = Some(PeerMeter::new(registry.clone(), key));
    prepared
}

impl Snapshot {
    fn initial(
        config: &WireguardDeviceConfig,
        peers: &[PreparedPeer],
        registry: &Arc<Registry>,
    ) -> Arc<Self> {
        let entries = config
            .peers
            .iter()
            .zip(peers)
            .map(|(peer, prepared)| {
                (
                    peer.public_key.0,
                    Arc::new(Entry {
                        peer: peer.clone(),
                        prepared: initial_peer(config, prepared, registry),
                    }),
                )
            })
            .collect();
        Arc::new(Self {
            revision: 0,
            entries,
        })
    }

    pub fn peers(&self) -> impl Iterator<Item = (&WireguardPeer, &Dimensions)> {
        self.entries
            .values()
            .map(|item| (&item.peer, item.identity()))
    }

    pub(super) fn prepared(&self) -> Vec<PreparedPeer> {
        self.entries
            .values()
            .map(|item| item.prepared.clone())
            .collect()
    }
}

#[derive(Debug)]
pub(crate) enum Error {
    Invalid,
    Conflict,
    Stale,
    Offline,
}

pub(super) struct Command {
    next: Arc<Snapshot>,
    delta: Delta,
    reply: oneshot::Sender<Result<Arc<Snapshot>, Error>>,
}

impl Delta {
    fn retire_on_commit(&mut self, base: &Snapshot) {
        let retired: Vec<_> = self
            .remove
            .iter()
            .map(|key| base.entries[key].lease().retired.clone())
            .collect();
        let valid = std::mem::replace(&mut self.valid, Box::new(|| false));
        // Both providers invoke this callback inside their exclusive update, after staging.
        self.valid = Box::new(move || {
            if !valid() {
                return false;
            }
            for token in retired {
                token.cancel();
            }
            true
        });
    }
}

impl Server {
    pub(super) fn new(
        config: &WireguardDeviceConfig,
        peers: &[PreparedPeer],
        local: &[IpAddr],
        registry: Arc<Registry>,
    ) -> Option<Arc<Self>> {
        let inbound = config.inbound.as_ref()?;
        let listen = config.listen?;
        Some(Arc::new(Self {
            tag: inbound.name.clone(),
            protocol: protocol(config),
            id: config.id.clone(),
            private: config.private_key.clone(),
            local: local.to_vec(),
            listen,
            state: RwLock::new(Snapshot::initial(config, peers, &registry)),
            registry,
            commands: Mutex::new(None),
        }))
    }

    pub(super) fn bind(&self) -> mpsc::Receiver<Command> {
        let (tx, rx) = mpsc::channel(2);
        *self.commands.lock() = Some(tx);
        rx
    }

    pub(super) fn current(&self) -> Arc<Snapshot> {
        self.state.read().clone()
    }

    fn sender(&self) -> Result<mpsc::Sender<Command>, Error> {
        self.commands
            .lock()
            .as_ref()
            .filter(|tx| !tx.is_closed())
            .cloned()
            .ok_or(Error::Offline)
    }

    pub fn snapshot(&self) -> Result<Arc<Snapshot>, Error> {
        self.sender()?;
        Ok(self.current())
    }

    pub async fn apply(
        self: Arc<Self>,
        revision: u64,
        upsert: Vec<Upsert>,
        revoke: Vec<WireguardKey>,
        valid: Box<dyn FnOnce() -> bool + Send>,
    ) -> Result<Arc<Snapshot>, Error> {
        let sender = self.sender()?;
        let (reply, result) = oneshot::channel();
        let command = tokio::task::spawn_blocking(move || {
            self.prepare(revision, upsert, revoke, valid, reply)
        })
        .await
        .map_err(|_| Error::Offline)??;
        sender.send(command).await.map_err(|_| Error::Offline)?;
        result.await.map_err(|_| Error::Offline)?
    }

    fn prepare(
        &self,
        revision: u64,
        upsert: Vec<Upsert>,
        revoke: Vec<WireguardKey>,
        valid: Box<dyn FnOnce() -> bool + Send>,
        reply: oneshot::Sender<Result<Arc<Snapshot>, Error>>,
    ) -> Result<Command, Error> {
        let base = self.current();
        if base.revision != revision {
            return Err(Error::Stale);
        }
        validate_batch(&upsert, &revoke)?;
        let mut delta = Delta {
            remove: HashSet::new(),
            add: Vec::new(),
            valid,
        };
        let entries = self.stage_entries(&base, upsert, revoke, &mut delta)?;
        delta.retire_on_commit(&base);
        let revision = revision.checked_add(1).ok_or(Error::Conflict)?;
        let next = Arc::new(Snapshot { revision, entries });
        Ok(Command { next, delta, reply })
    }

    fn stage_entries(
        &self,
        base: &Snapshot,
        upsert: Vec<Upsert>,
        revoke: Vec<WireguardKey>,
        delta: &mut Delta,
    ) -> Result<Entries, Error> {
        let mut entries = base.entries.clone();
        for key in revoke {
            entries.remove(&key.0).ok_or(Error::Conflict)?;
            delta.remove.insert(key.0);
        }
        for peer in upsert {
            self.upsert(&mut entries, peer, delta)?;
        }
        check_ranges(&entries, &self.local)?;
        let mut ids = HashSet::new();
        if entries
            .values()
            .any(|entry| !ids.insert(&entry.identity().peer_id))
        {
            return Err(Error::Conflict);
        }
        Ok(entries)
    }

    fn upsert(&self, entries: &mut Entries, item: Upsert, delta: &mut Delta) -> Result<(), Error> {
        let identity = item.dimensions(self)?;
        let peer = item.peer;
        let key = peer.public_key.0;
        if entries
            .get(&key)
            .is_some_and(|old| old.peer == peer && old.identity() == &identity)
        {
            return Ok(());
        }
        let prepared = self.prepare_peer(&peer, identity)?;
        let settings = prepared.for_socket(Some(self.listen));
        delta.add.push(settings.map_err(|_| Error::Invalid)?);
        if entries
            .insert(key, Arc::new(Entry { peer, prepared }))
            .is_some()
        {
            delta.remove.insert(key);
        }
        Ok(())
    }

    fn prepare_peer(
        &self,
        peer: &WireguardPeer,
        identity: Dimensions,
    ) -> Result<PreparedPeer, Error> {
        let secret = StaticSecret::from(self.private.0);
        validate_peer_key(&secret, &PublicKey::from(&secret), &peer.public_key)
            .map_err(|_| Error::Invalid)?;
        let allowed_ips = peer_networks(peer)?;
        let endpoint = peer_endpoint(peer)?;
        Ok(PreparedPeer {
            config: PeerSettings {
                meter: Some(PeerMeter::new(self.registry.clone(), identity)),
                public_key: peer.public_key.clone(),
                preshared_key: peer.pre_shared_key.clone(),
                allowed_ips,
                endpoint: None,
                keepalive: (peer.persistent_keepalive != 0).then_some(peer.persistent_keepalive),
            },
            endpoints: endpoint.into_iter().collect(),
        })
    }

    // One consumer per socket. Do the CAS again after queueing, immediately
    // before the provider's exclusive section. Publish only after its ACK.
    pub(super) async fn execute(&self, device: &mut Backend, command: Command) {
        let Command { next, delta, reply } = command;
        let result = if self.current().revision.checked_add(1) != Some(next.revision) {
            Err(Error::Stale)
        } else {
            device.change_peers(delta).await.map(|()| {
                *self.state.write() = next.clone();
                next
            })
        };
        let _ = reply.send(result);
    }
}

fn validate_batch(upsert: &[Upsert], revoke: &[WireguardKey]) -> Result<(), Error> {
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

fn peer_networks(peer: &WireguardPeer) -> Result<Vec<IpNetwork>, Error> {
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

fn peer_endpoint(peer: &WireguardPeer) -> Result<Option<SocketAddr>, Error> {
    let endpoint = peer
        .endpoint
        .as_deref()
        .map(str::parse::<SocketAddr>)
        .transpose()
        .map_err(|_| Error::Invalid)?;
    if endpoint.is_some_and(|addr| addr.port() == 0 || !crate::address::is_unicast_ip(addr.ip())) {
        return Err(Error::Invalid);
    }
    Ok(endpoint)
}

fn check_ranges(entries: &Entries, local: &[IpAddr]) -> Result<(), Error> {
    let mut ranges = Vec::new();
    for entry in entries.values() {
        for net in &entry.prepared.config.allowed_ips {
            if local.iter().any(|ip| net.contains(*ip)) {
                return Err(Error::Conflict);
            }
            ranges.push((net.network(), net.broadcast()));
        }
    }
    if ranges.len() > 65536 {
        return Err(Error::Invalid);
    }
    ranges.sort_unstable();
    if ranges.windows(2).any(|pair| pair[0].1 >= pair[1].0) {
        return Err(Error::Conflict);
    }
    Ok(())
}

pub(super) async fn receive(receiver: &mut Option<mpsc::Receiver<Command>>) -> Option<Command> {
    match receiver {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}
