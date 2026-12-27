use super::*;
pub(super) fn verify_device(
    plan: &LinuxWireguardInterfacePlan,
    snapshot: &DeviceSnapshot,
    active: bool,
) -> io::Result<()> {
    if !snapshot.has_private_key
        || snapshot.public_key != Some(plan.public_key.0)
        || snapshot.listen_port != plan.scope.listen_port
        || snapshot.fwmark != plan.scope.underlay_mark
        || snapshot.peers.len() != plan.peers.len()
    {
        return Err(invalid(
            "native WireGuard device readback differs from requested configuration",
        ));
    }
    for peer in &snapshot.peers {
        verify_peer(plan, peer, active)?;
        log::debug!(
            "Native WireGuard readback handshake_seen={} rx_bytes={} tx_bytes={}",
            peer.last_handshake.is_some(),
            peer.rx_bytes,
            peer.tx_bytes
        );
    }
    Ok(())
}

pub(super) fn verify_peer(
    plan: &LinuxWireguardInterfacePlan,
    actual: &super::super::netlink::PeerSnapshot,
    active: bool,
) -> io::Result<()> {
    let peer = plan
        .peers
        .iter()
        .find(|peer| peer.public_key.0 == actual.public_key)
        .ok_or_else(|| invalid("foreign peer on native WireGuard interface"))?;
    let mut ips = actual.allowed_ips.clone();
    ips.sort();
    let endpoint_ok = matches_endpoint(plan, peer, actual, active);
    if actual.has_preshared_key != peer.preshared_key.is_some()
        || !actual.preshared_key_matches
        || !endpoint_ok
        || actual.keepalive != peer.keepalive
        || ips != peer.allowed_ips
    {
        return Err(invalid(
            "native WireGuard peer readback differs from requested configuration",
        ));
    }
    Ok(())
}

fn matches_endpoint(
    plan: &LinuxWireguardInterfacePlan,
    peer: &crate::config::linux_wireguard::Peer,
    actual: &super::super::netlink::PeerSnapshot,
    active: bool,
) -> bool {
    if active {
        actual.endpoint.map_or(peer.endpoint.is_none(), |e| {
            crate::config::linux_wireguard::valid_endpoint(e, &plan.scope.underlay_routes)
        })
    } else {
        actual.endpoint == peer.endpoint
    }
}
