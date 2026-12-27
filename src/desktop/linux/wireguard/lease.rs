//! Exclusive lifecycle for an existing, operator-owned Linux WireGuard link.

use std::io;

use aws_lc_rs::digest::{Context, SHA256, digest};
use blazecore_domain::data_plane::{
    self, Candidate, Candidates, Capabilities, Carrier, Plane, Policy, Requirements, Role, Traffic,
    Unavailable,
};
use rtnetlink::Handle;
use serde::{Deserialize, Serialize};

use crate::config::{
    linux_wireguard::{
        LinuxWireguardInitialState as InitialState, LinuxWireguardInterfacePlan, Protocol,
    },
    wireguard::WireguardBackendPolicy,
};

use super::super::{NetworkEvents, spec::invalid};
use super::journal::Journal;
use super::{
    netlink::{
        DeviceChanges, DeviceExpectation, DeviceSnapshot, GenericNetlink, PeerConfig,
        WireguardFamily,
    },
    scope::{self, Identity, Interface},
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u8,
    boot: String,
    namespace: String,
    interface: Identity,
    local_fingerprint: [u8; 32],
    peer_fingerprint: [u8; 32],
    listen_port: u16,
    mark: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    up_preset_fingerprint: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    socket_probe: Option<super::probe::PortProbe>,
}

pub(super) struct Lease {
    plan: LinuxWireguardInterfacePlan,
    handle: Handle,
    journal: Journal,
    boot: String,
    identity: Identity,
    active: bool,
}

impl Lease {
    pub(crate) async fn prepare(
        plan: LinuxWireguardInterfacePlan,
        events: &NetworkEvents,
        journal: Journal,
    ) -> io::Result<Self> {
        let handle = events.handle().clone();
        let boot = boot_id()?;
        if let Some(record) = journal.load_record::<Record>()? {
            recover(&handle, &journal, &boot, &record, &plan).await?;
        }
        let identity = prepare_interface(&handle, &plan).await?;
        let lease = Self {
            plan,
            handle,
            journal,
            boot,
            identity,
            active: false,
        };
        lease.prove_namespace().await?;
        lease.resolve_role()?;
        Ok(lease)
    }
    fn resolve_role(&self) -> io::Result<()> {
        resolve_native_for_role(
            self.plan.scope.protocol,
            self.plan.scope.backend,
            match self.plan.scope.role {
                crate::config::linux_wireguard::LinuxWireguardRole::Client => Role::Client,
                crate::config::linux_wireguard::LinuxWireguardRole::Server => Role::Server,
            },
            Ok(()),
        )
    }
    async fn prove_namespace(&self) -> io::Result<()> {
        let probe = super::probe::choose(&self.plan)?;
        let mut record = self.record()?;
        record.version = 3;
        record.socket_probe = Some(probe);
        self.journal.save_record(&record)?;
        let probe = record.socket_probe.as_ref().unwrap();
        let result = super::probe::prove(&self.handle, &self.plan, &self.identity, probe).await;
        let cleanup = super::probe::restore(&self.handle, &self.plan, &self.identity, probe)
            .await
            .and_then(|_| self.journal.clear());
        match (result, cleanup) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(error), Ok(())) => Err(error),
            (_, Err(cleanup)) => Err(io::Error::other(format!(
                "native socket namespace probe could not restore its journaled preset: {cleanup}"
            ))),
        }
    }

    pub(crate) async fn activate(&mut self) -> io::Result<()> {
        let interface = observe_interface(&self.handle, &self.identity).await?;
        scope::validate(&self.handle, &self.plan, &interface).await?;
        let (mut socket, family, snapshot) =
            observe_device(&self.identity, expectation(&self.plan)).await?;
        if !matches_initial_state(&self.plan, interface.up, &snapshot) {
            return Err(invalid(
                "operator WireGuard interface changed before activation",
            ));
        }
        let record = self.record()?;
        // Retain cleanup authority across cancellation before issuing SET or changing IFF_UP.
        self.journal.save_record(&record)?;
        let result = self.apply(&mut socket, family, interface.up).await;
        drop(socket);
        self.finish_activation(result, &record).await
    }
    async fn finish_activation(
        &mut self,
        result: io::Result<()>,
        record: &Record,
    ) -> io::Result<()> {
        match result {
            Ok(()) => {
                self.report_activation();
                Ok(())
            }
            Err(error) => {
                match recover(&self.handle, &self.journal, &self.boot, record, &self.plan).await {
                    Ok(()) => Err(error),
                    Err(cleanup) => Err(io::Error::other(format!(
                        "{error}. Native WireGuard cleanup failed ({cleanup})"
                    ))),
                }
            }
        }
    }

    fn report_activation(&mut self) {
        self.active = true;
        log::info!(
            "Native Linux {} selected, state=up, policy={:?}, portable_equivalent=false (operator-owned IP interface)",
            self.plan.scope.protocol.label(),
            self.plan.scope.backend,
        );
    }

    fn record(&self) -> io::Result<Record> {
        let up_preset_fingerprint = (self.plan.scope.initial_state == InitialState::UpKeyless)
            .then(|| preset_fingerprint(&self.plan))
            .transpose()?;
        Ok(Record {
            version: if up_preset_fingerprint.is_some() {
                2
            } else {
                1
            },
            boot: self.boot.clone(),
            namespace: self.journal.namespace.clone(),
            interface: self.identity.clone(),
            local_fingerprint: fingerprint(&self.plan.public_key.0),
            peer_fingerprint: peer_set_fingerprint(&self.plan)?,
            listen_port: self.plan.scope.listen_port,
            mark: self.plan.scope.underlay_mark,
            up_preset_fingerprint,
            socket_probe: None,
        })
    }

    async fn apply(
        &self,
        socket: &mut GenericNetlink,
        family: WireguardFamily,
        already_up: bool,
    ) -> io::Result<()> {
        let configs = self.peer_configs();
        let changes = self.device_changes(&configs, already_up);
        socket
            .set_device(family, self.identity.index, changes)
            .await?;
        if !already_up {
            self.verify(false).await?;
            scope::set_link_up(&self.handle, self.identity.index, true).await?;
        }
        self.verify(true).await
    }
    fn peer_configs(&self) -> Vec<PeerConfig<'_>> {
        self.plan
            .peers
            .iter()
            .map(|peer| PeerConfig {
                public_key: &peer.public_key.0,
                preshared_key: peer.preshared_key.as_ref().map(|key| &key.0),
                endpoint: peer.endpoint,
                keepalive: peer.keepalive,
                allowed_ips: &peer.allowed_ips,
            })
            .collect()
    }
    fn device_changes<'a>(
        &'a self,
        configs: &'a [PeerConfig<'a>],
        already_up: bool,
    ) -> DeviceChanges<'a> {
        let private_key = &self.plan.private_key.0;
        if already_up {
            DeviceChanges::ConfigureIdentity {
                private_key,
                peers: configs,
            }
        } else {
            DeviceChanges::Configure(super::netlink::DeviceConfig {
                private_key,
                listen_port: self.plan.scope.listen_port,
                fwmark: self.plan.scope.underlay_mark,
                peers: configs,
            })
        }
    }

    pub(crate) async fn verify_active(&self) -> io::Result<()> {
        if !self.active {
            return Err(invalid("operator WireGuard lease is not active"));
        }
        self.verify(true).await
    }

    async fn verify(&self, up: bool) -> io::Result<()> {
        let interface = observe_interface(&self.handle, &self.identity).await?;
        if interface.up != up {
            return Err(invalid(
                "operator WireGuard administrative state does not match",
            ));
        }
        scope::validate(&self.handle, &self.plan, &interface).await?;
        scope::socket_namespace(self.plan.scope.listen_port, up)?;
        let (_, _, snapshot) = observe_device(&self.identity, expectation(&self.plan)).await?;
        verify_device(&self.plan, &snapshot, up)
    }

    pub(crate) async fn deactivate(&mut self) -> io::Result<()> {
        self.active = false;
        if let Some(record) = self.journal.load_record::<Record>()? {
            recover(&self.handle, &self.journal, &self.boot, &record, &self.plan).await?;
        } else {
            let interface = observe_interface(&self.handle, &self.identity).await?;
            let (_, _, snapshot) = observe_device(&self.identity, expectation(&self.plan)).await?;
            if !matches_initial_state(&self.plan, interface.up, &snapshot) {
                return Err(invalid(
                    "native cleanup without a journal refuses changed operator preset",
                ));
            }
            scope::validate(&self.handle, &self.plan, &interface).await?;
            if interface.up {
                scope::socket_pair(self.plan.scope.listen_port)?;
            }
        }
        Ok(())
    }
}
async fn prepare_interface(
    handle: &Handle,
    plan: &LinuxWireguardInterfacePlan,
) -> io::Result<Identity> {
    let mut netlink = GenericNetlink::open()?;
    let family = family(&mut netlink, plan.scope.protocol, plan.scope.backend).await?;
    let interface = scope::interface(
        handle,
        &plan.scope.device_name,
        &plan.scope.device_alias,
        plan.scope.protocol,
    )
    .await?;
    scope::validate(handle, plan, &interface).await?;
    let state = readback(&mut netlink, family, &interface.identity, expectation(plan))
        .await
        .map_err(|error| map_probe_error(plan.scope.protocol, plan.scope.backend, error))?;
    validate_initial_state(plan, interface.up, &state)?;
    Ok(interface.identity)
}
fn validate_initial_state(
    plan: &LinuxWireguardInterfacePlan,
    up: bool,
    state: &DeviceSnapshot,
) -> io::Result<()> {
    if !matches_initial_state(plan, up, state) {
        let message = match plan.scope.initial_state {
            InitialState::DownEmpty => {
                "operator WireGuard interface must start down with an empty configuration"
            }
            InitialState::UpKeyless => {
                "operator WireGuard interface must start up with its configured port and mark, without a key or peers"
            }
        };
        return Err(invalid(message));
    }
    Ok(())
}

pub(super) async fn observe_interface(
    handle: &Handle,
    identity: &Identity,
) -> io::Result<Interface> {
    let interface =
        scope::interface(handle, &identity.name, &identity.alias, identity.protocol).await?;
    if &interface.identity != identity {
        return Err(invalid("operator WireGuard interface index changed"));
    }
    Ok(interface)
}

pub(super) fn expectation(plan: &LinuxWireguardInterfacePlan) -> DeviceExpectation<'_> {
    DeviceExpectation {
        psk: None,
        peers: &plan.peers,
        #[cfg(feature = "amneziawg")]
        amnezia: plan.amnezia.as_ref(),
    }
}

pub(super) async fn observe_device(
    identity: &Identity,
    expected: DeviceExpectation<'_>,
) -> io::Result<(GenericNetlink, WireguardFamily, DeviceSnapshot)> {
    let mut socket = GenericNetlink::open()?;
    let family = socket
        .tunnel_family(identity.protocol)
        .await?
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "Linux {} family is not registered",
                    identity.protocol.label()
                ),
            )
        })?;
    let state = readback(&mut socket, family, identity, expected).await?;
    Ok((socket, family, state))
}

async fn readback(
    socket: &mut GenericNetlink,
    family: WireguardFamily,
    identity: &Identity,
    expected: DeviceExpectation<'_>,
) -> io::Result<DeviceSnapshot> {
    let snapshot = socket.read_device(family, identity.index, expected).await?;
    if snapshot.index != identity.index || snapshot.name != identity.name.as_bytes() {
        return Err(invalid(
            "WireGuard readback interface identity does not match",
        ));
    }
    Ok(snapshot)
}

fn matches_initial_state(
    plan: &LinuxWireguardInterfacePlan,
    up: bool,
    state: &DeviceSnapshot,
) -> bool {
    match plan.scope.initial_state {
        InitialState::DownEmpty => !up && clean(state),
        InitialState::UpKeyless => {
            up && keyless(state)
                && state.listen_port == plan.scope.listen_port
                && state.fwmark == plan.scope.underlay_mark
        }
    }
}

pub(super) fn keyless(state: &DeviceSnapshot) -> bool {
    !state.has_private_key && state.public_key.is_none() && state.peers.is_empty()
}

fn clean(state: &DeviceSnapshot) -> bool {
    keyless(state) && state.listen_port == 0 && state.fwmark == 0
}

mod readback;
use readback::{verify_device, verify_peer};

fn peer_set_fingerprint(plan: &LinuxWireguardInterfacePlan) -> io::Result<[u8; 32]> {
    let mut hash = Context::new(&SHA256);
    for peer in &plan.peers {
        hash.update(&peer.public_key.0);
        hash.update(
            &peer
                .preshared_key
                .as_ref()
                .map(|key| fingerprint(&key.0))
                .unwrap_or([0; 32]),
        );
        hash.update(
            &serde_json::to_vec(&(peer.endpoint, peer.keepalive, &peer.allowed_ips))
                .map_err(io::Error::other)?,
        );
    }
    Ok(hash.finish().as_ref().try_into().unwrap())
}

fn preset_fingerprint(plan: &LinuxWireguardInterfacePlan) -> io::Result<[u8; 32]> {
    let mut hash = Context::new(&SHA256);
    hash.update(&serde_json::to_vec(&plan.scope).map_err(io::Error::other)?);
    #[cfg(feature = "amneziawg")]
    if let Some(profile) = &plan.amnezia {
        let shape = &profile.settings;
        let shaping = (
            shape.junk,
            shape.padding,
            shape.headers,
            shape.ranges,
            shape.keepalive,
            shape.random_trailers,
            shape.disable_cookies,
            profile.protection.as_deref().map(fingerprint),
        );
        hash.update(&serde_json::to_vec(&shaping).map_err(io::Error::other)?);
    }
    Ok(hash.finish().as_ref().try_into().unwrap())
}

pub(super) fn generation_fingerprint(plan: &LinuxWireguardInterfacePlan) -> io::Result<[u8; 32]> {
    let mut hash = Context::new(&SHA256);
    hash.update(&preset_fingerprint(plan)?);
    hash.update(&plan.public_key.0);
    hash.update(&peer_set_fingerprint(plan)?);
    Ok(hash.finish().as_ref().try_into().unwrap())
}

fn fingerprint(key: &[u8; 32]) -> [u8; 32] {
    digest(&SHA256, key).as_ref().try_into().unwrap()
}

fn boot_id() -> io::Result<String> {
    Ok(std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned())
}

mod backend;
mod recovery;
use backend::{family, map_probe_error, resolve_native_for_role};
use recovery::recover;
#[cfg(test)]
use recovery::recoverable_up;
#[cfg(test)]
mod tests;
