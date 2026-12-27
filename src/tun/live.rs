//! TUN-specific policy construction stays separate from device attachment.
use crate::{
    config::ResolvedTunConfig, dns::DnsRegistry, routing::live::Snapshot,
    tcp::chain_builder::ClientTransportFactory,
};
use std::io;

pub(crate) fn prepare(
    tun: &ResolvedTunConfig,
    dns: &mut DnsRegistry,
    factory: &ClientTransportFactory<'_>,
) -> io::Result<Snapshot> {
    if tun.stack != crate::config::tun::TunStack::Flow {
        return Err(io::Error::other("packet stack requires a new capture"));
    }
    let resolver = dns.get_for_server(tun.dns.as_ref());
    let selector = super::proxy_selector_for_workers(tun, resolver.clone(), factory)?;
    Ok(Snapshot { selector, resolver })
}
