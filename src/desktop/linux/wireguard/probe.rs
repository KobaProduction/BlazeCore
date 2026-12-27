//! Journaled keyless socket transitions establish a bounded namespace acquisition proof.
use super::{
    lease,
    netlink::{DeviceChanges, GenericNetlink, WireguardFamily},
    scope::{self, Identity, SocketPair},
};
use crate::config::linux_wireguard::{
    LinuxWireguardInitialState as InitialState, LinuxWireguardInterfacePlan,
};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use rtnetlink::Handle;
use serde::{Deserialize, Serialize};
use std::io;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PortProbe {
    port: u16,
    original: Option<SocketPair>,
}
pub(super) fn choose(plan: &LinuxWireguardInterfacePlan) -> io::Result<PortProbe> {
    let original_port = plan.scope.listen_port;
    let original = if plan.scope.initial_state == InitialState::UpKeyless {
        Some(scope::socket_pair(original_port)?)
    } else {
        scope::socket_namespace(original_port, false)?;
        None
    };
    for _ in 0..8 {
        let port = probe_port()?;
        if port != original_port && scope::socket_evidence(port)?.is_empty() {
            return Ok(PortProbe { port, original });
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        "no unused native socket probe port",
    ))
}

fn probe_port() -> io::Result<u16> {
    let mut bytes = [0; 2];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| invalid("could not generate native probe port"))?;
    let port = 49152 + (u16::from_ne_bytes(bytes) & 0x3fff);
    Ok(port)
}
impl PortProbe {
    fn validate(&self, plan: &LinuxWireguardInterfacePlan) -> io::Result<()> {
        if self.port < 49152 || self.port == plan.scope.listen_port {
            return Err(invalid("invalid journaled native probe port"));
        }
        let expected_up = plan.scope.initial_state == InitialState::UpKeyless;
        if self.original.is_some() != expected_up {
            return Err(invalid("invalid journaled native probe preset"));
        }
        if let Some(pair) = &self.original {
            for (index, socket) in pair.iter().enumerate() {
                if socket.ipv6 != (index == 1)
                    || !scope::expected_socket(socket)
                    || !socket
                        .local
                        .ends_with(&format!(":{:04X}", plan.scope.listen_port))
                {
                    return Err(invalid("invalid journaled native socket evidence"));
                }
            }
        }
        Ok(())
    }
}
pub(super) async fn prove(
    handle: &Handle,
    plan: &LinuxWireguardInterfacePlan,
    identity: &Identity,
    probe: &PortProbe,
) -> io::Result<()> {
    probe.validate(plan)?;
    let transition = Transition {
        handle,
        plan,
        identity,
    };
    if let Some(original) = &probe.original {
        transition.rebind(probe.port, original).await?;
    } else {
        transition.bring_up(probe.port).await?;
    }
    Ok(())
}
pub(super) async fn restore(
    handle: &Handle,
    plan: &LinuxWireguardInterfacePlan,
    identity: &Identity,
    probe: &PortProbe,
) -> io::Result<()> {
    probe.validate(plan)?;
    let transition = Transition {
        handle,
        plan,
        identity,
    };
    if let Some(original) = &probe.original {
        transition.restore_up(probe.port, original).await?;
    } else {
        transition.restore_down(probe.port).await?;
    }
    let interface = lease::observe_interface(handle, identity).await?;
    scope::validate(handle, plan, &interface).await
}
struct Transition<'a> {
    handle: &'a Handle,
    plan: &'a LinuxWireguardInterfacePlan,
    identity: &'a Identity,
}
impl Transition<'_> {
    async fn rebind(&self, port: u16, original: &SocketPair) -> io::Result<()> {
        let old = self.plan.scope.listen_port;
        let (mut socket, family) = self.configured(true, &[old]).await?;
        if scope::socket_pair(old)? != *original {
            return Err(invalid(
                "native UDP sockets changed before causal namespace probe",
            ));
        }
        scope::socket_namespace(port, false)?;
        let change = DeviceChanges::SocketPort { listen_port: port };
        socket
            .set_device(family, self.identity.index, change)
            .await?;
        self.configured(true, &[port]).await?;
        scope::socket_namespace(old, false)?;
        verify_rebound(original, &scope::socket_pair(port)?)
    }
    async fn bring_up(&self, port: u16) -> io::Result<()> {
        let (mut socket, family) = self.verified(false, &[0], 0).await?;
        scope::socket_namespace(port, false)?;
        let preset = DeviceChanges::SocketPreset {
            listen_port: port,
            fwmark: self.plan.scope.underlay_mark,
        };
        socket
            .set_device(family, self.identity.index, preset)
            .await?;
        self.configured(false, &[port]).await?;
        scope::set_link_up(self.handle, self.identity.index, true).await?;
        self.configured(true, &[port]).await?;
        scope::socket_pair(port)?;
        Ok(())
    }
    async fn restore_up(&self, port: u16, original: &SocketPair) -> io::Result<()> {
        let listen_port = self.plan.scope.listen_port;
        let (mut socket, family) = self.configured(true, &[listen_port, port]).await?;
        let change = DeviceChanges::SocketPort { listen_port };
        socket
            .set_device(family, self.identity.index, change)
            .await?;
        self.configured(true, &[listen_port]).await?;
        scope::socket_namespace(port, false)?;
        if !same_uids(original, &scope::socket_pair(listen_port)?) {
            return Err(invalid("restored native UDP socket ownership changed"));
        }
        Ok(())
    }
    async fn restore_down(&self, port: u16) -> io::Result<()> {
        let interface = lease::observe_interface(self.handle, self.identity).await?;
        let (_, _, snapshot) =
            lease::observe_device(self.identity, lease::expectation(self.plan)).await?;
        let allowed = [(0, 0), (port, self.plan.scope.underlay_mark)];
        let current = (snapshot.listen_port, snapshot.fwmark);
        if !lease::keyless(&snapshot) || !allowed.contains(&current) {
            return Err(invalid(
                "native down-preset probe refuses foreign socket state",
            ));
        }
        if interface.up {
            self.configured(true, &[port]).await?;
            scope::set_link_up(self.handle, self.identity.index, false).await?;
        }
        self.reset_preset(snapshot.listen_port, snapshot.fwmark)
            .await?;
        scope::socket_namespace(port, false)?;
        scope::socket_namespace(self.plan.scope.listen_port, false)
    }
    async fn reset_preset(&self, port: u16, mark: u32) -> io::Result<()> {
        let (mut socket, family) = self.verified(false, &[port], mark).await?;
        let change = DeviceChanges::SocketPreset {
            listen_port: 0,
            fwmark: 0,
        };
        socket
            .set_device(family, self.identity.index, change)
            .await?;
        self.verified(false, &[0], 0).await?;
        Ok(())
    }
    async fn configured(
        &self,
        up: bool,
        ports: &[u16],
    ) -> io::Result<(GenericNetlink, WireguardFamily)> {
        self.verified(up, ports, self.plan.scope.underlay_mark)
            .await
    }
    async fn verified(
        &self,
        up: bool,
        ports: &[u16],
        mark: u32,
    ) -> io::Result<(GenericNetlink, WireguardFamily)> {
        let interface = lease::observe_interface(self.handle, self.identity).await?;
        let (socket, family, snapshot) =
            lease::observe_device(self.identity, lease::expectation(self.plan)).await?;
        if interface.up != up
            || !lease::keyless(&snapshot)
            || snapshot.fwmark != mark
            || !ports.contains(&snapshot.listen_port)
        {
            return Err(invalid(
                "native socket probe refuses changed interface identity, key, peer, mark or port",
            ));
        }
        Ok((socket, family))
    }
}
fn same_uids(a: &SocketPair, b: &SocketPair) -> bool {
    a.iter()
        .zip(b)
        .all(|(a, b)| a.ipv6 == b.ipv6 && a.uid == b.uid)
}
fn verify_rebound(original: &SocketPair, current: &SocketPair) -> io::Result<()> {
    if !rebound(original, current) {
        return Err(invalid(
            "native UDP socket transition did not prove this network namespace",
        ));
    }
    Ok(())
}
fn rebound(a: &SocketPair, b: &SocketPair) -> bool {
    same_uids(a, b) && a.iter().zip(b).all(|(a, b)| a.inode != b.inode)
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn matching_socket_tuple_without_a_real_transition_is_not_proof() {
        let pair = socket_pair();
        assert!(!rebound(&pair, &pair));
        let mut changed = pair.clone();
        changed[0].inode = 3;
        changed[1].inode = 4;
        assert!(rebound(&pair, &changed));
        changed[0].uid = 1000;
        assert!(!rebound(&pair, &changed));
    }

    fn socket_pair() -> SocketPair {
        [
            scope::SocketEvidence {
                ipv6: false,
                local: "00000000:CA6C".into(),
                remote: "00000000:0000".into(),
                state: "07".into(),
                uid: 0,
                inode: 1,
            },
            scope::SocketEvidence {
                ipv6: true,
                local: "00000000000000000000000000000000:CA6C".into(),
                remote: "00000000000000000000000000000000:0000".into(),
                state: "07".into(),
                uid: 0,
                inode: 2,
            },
        ]
    }
}
