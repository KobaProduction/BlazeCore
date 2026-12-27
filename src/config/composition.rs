use std::io;

#[cfg(test)]
use super::resolved::ResolvedClientChain as ClientChain;
use super::resolved::{ResolvedClientConfig as ClientConfig, ResolvedClientHop as ClientChainHop};
use crate::option_util::OneOrSome;

pub(crate) const MAX_NODES: usize = blazecore_domain::source_plan::MAX_NODES;
pub(crate) const MAX_DEPTH: usize = blazecore_domain::source_plan::MAX_DEPTH;

pub(crate) fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

pub(crate) fn clients(hop: &ClientChainHop) -> Box<dyn Iterator<Item = &ClientConfig> + '_> {
    super::plan_ops::clients(hop)
}

#[cfg(test)]
pub(crate) fn pool_choice(members: Vec<ClientChain>) -> ClientChainHop {
    super::plan_ops::pool_choice(members)
}

#[cfg(test)]
pub(crate) fn measure(hop: &ClientChainHop, depth: usize) -> io::Result<(usize, usize)> {
    blazecore_domain::source_plan::measure_node(hop, depth).map_err(super::compiler::plan_error)
}
pub(crate) fn client_nodes(client: &ClientConfig, depth: usize) -> io::Result<usize> {
    blazecore_domain::source_plan::measure_leaf(client, depth).map_err(super::compiler::plan_error)
}
pub(crate) fn validate(hops: &OneOrSome<ClientChainHop>) -> io::Result<()> {
    blazecore_domain::source_plan::measure_nodes(hops.iter(), 0)
        .map_err(super::compiler::plan_error)?;
    blazecore_domain::source_plan::visit_node_positions(hops.iter(), 0, &mut validate_position)
        .map(|_| ())
}

pub(super) fn validate_position(client: &ClientConfig, offset: usize) -> io::Result<()> {
    client.validate_quic_key_exchange(offset == 0)?;
    crate::quic_client::validate_resolved(client, offset == 0)?;
    validate_position_restrictions(offset, client_position_restrictions(client))
}

pub(super) fn validate_browser_chain(chain: &super::ResolvedClientChain) -> io::Result<()> {
    blazecore_domain::source_plan::visit_positions(chain, 0, &mut validate_browser_client)
        .map(|_| ())
}

pub(super) fn validate_browser_client(client: &ClientConfig, offset: usize) -> io::Result<()> {
    use blazecore_domain::source_plan::PlanLeaf;
    crate::xhttp::connector::validate_browser_route(client, offset == 0)?;
    if let Some(carrier) = client.carrier() {
        validate_browser_chain(carrier)?;
    }
    Ok(())
}

pub(crate) fn position_restrictions(
    client: &ClientConfig,
) -> blazecore_domain::graph::LeafRestrictions {
    blazecore_domain::graph::LeafRestrictions {
        direct: client.protocol.is_direct(),
        initial_only: client_position_restrictions(client)
            .into_iter()
            .any(|(restricted, _)| restricted),
    }
}

pub(crate) fn position_error(client: &ClientConfig, offset: usize) -> io::Error {
    validate_position_restrictions(offset, client_position_restrictions(client))
        .expect_err("graph found a first-hop restriction violation")
}

enum PositionReason {
    Direct,
    Wireguard,
    XhttpH3,
    XhttpNativeDownload,
}

fn client_position_restrictions(client: &ClientConfig) -> [(bool, PositionReason); 4] {
    let h3 = client.transport == super::Transport::Quic
        && crate::xhttp::connector::contains(&client.protocol);
    let native = crate::xhttp::connector::download_needs_native_socket(client);
    [
        (client.protocol.is_direct(), PositionReason::Direct),
        (client.protocol.is_wireguard(), PositionReason::Wireguard),
        (h3, PositionReason::XhttpH3),
        (native, PositionReason::XhttpNativeDownload),
    ]
}

pub(super) fn validate_source_position(
    source: &super::ClientConfig,
    offset: usize,
) -> io::Result<()> {
    source.validate_quic_key_exchange(offset == 0)?;
    crate::quic_client::validate(source, offset == 0)?;
    let xhttp = super::validate::source_xhttp(&source.protocol);
    let h3 = source.transport == super::Transport::Quic && xhttp.is_some();
    let native = xhttp.is_some_and(|xhttp| {
        crate::xhttp::connector::download_needs_native_socket_for(&source.transport, xhttp)
    });
    let restrictions = [
        (source.protocol.is_direct(), PositionReason::Direct),
        (source.protocol.is_wireguard(), PositionReason::Wireguard),
        (h3, PositionReason::XhttpH3),
        (native, PositionReason::XhttpNativeDownload),
    ];
    validate_position_restrictions(offset, restrictions)
}

fn validate_position_restrictions(
    offset: usize,
    restrictions: [(bool, PositionReason); 4],
) -> io::Result<()> {
    let Some(reason) = blazecore_domain::source_plan::first_hop_violation(offset, restrictions)
    else {
        return Ok(());
    };
    let message = match reason {
        PositionReason::Direct => {
            format!("Direct connectors can only be used at hop 0, not hop {offset}")
        }
        PositionReason::Wireguard =>
            "WireGuard is only supported at hop 0; configure peer_client_chain in the protocol for preceding proxies".into(),
        PositionReason::XhttpH3 => "XHTTP H3 is only supported at hop 0".into(),
        PositionReason::XhttpNativeDownload =>
            "XHTTP download transport or socket overrides are only supported at hop 0".into(),
    };
    Err(invalid(message))
}

pub(crate) fn direct_only(hops: &OneOrSome<ClientChainHop>) -> bool {
    blazecore_domain::source_plan::direct_only(hops.iter(), &|client| client.protocol.is_direct())
}
/// Check the existence of a UDP-capable path before binding runtime connectors.
pub(crate) fn supports_udp(hops: &OneOrSome<ClientChainHop>) -> io::Result<bool> {
    validate(hops)?;
    Ok(path_supports_udp(hops, true))
}

fn path_supports_udp(hops: &OneOrSome<ClientChainHop>, prefix_udp: bool) -> bool {
    hops.iter().fold(prefix_udp, |available, hop| match hop {
        ClientChainHop::Single(client) => client.protocol.datagram_support().available(available),
        ClientChainHop::Choice(choice) => choice
            .members
            .iter()
            .any(|member| path_supports_udp(&member.hops, available)),
    })
}

#[cfg(test)]
mod tests;
