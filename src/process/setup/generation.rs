//! Stage managed inbound access and build the candidate control generation.
use super::{Components, PendingGeneration, PreparationServices};
use crate::config::{ConfigCandidate, ValidatedConfigs, ValidatedInboundTag};
use crate::control::catalog::Catalog;
use crate::control::probes::ProbeState;
use crate::control::runtime::Generation;
use crate::dns::DnsRegistry;
use crate::inbound_access::ScopedInboundAccess;
use crate::tcp::chain_builder::ClientTransportFactory;
use std::io;
use std::sync::Arc;

type Access = Option<Arc<ScopedInboundAccess>>;

pub(super) fn stage_access(
    services: &PreparationServices<'_>,
    candidate: &ConfigCandidate,
) -> io::Result<Access> {
    let tags = candidate.managed_access_tags()?;
    let previous = services.previous_servers;
    let old = previous.and_then(|servers| servers.generation.as_ref()?.managed_inbounds.as_deref());
    if previous.is_some() && old.is_some() != tags.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "changing managed access mode requires restart",
        ));
    }
    Ok(tags.map(|tags| {
        Arc::new(ScopedInboundAccess::stage(
            services.resources.inbound_access(),
            old,
            tags.iter().map(ValidatedInboundTag::as_str),
        ))
    }))
}

pub(super) fn generation_for(
    pending: PendingGeneration,
    validated: &mut ValidatedConfigs,
    parts: &mut Components<'_, '_>,
    factory: &ClientTransportFactory<'_>,
    access: Access,
) -> io::Result<Option<Arc<Generation>>> {
    let (Some(control), Some(catalog)) = (pending, validated.catalog.take()) else {
        if access.is_some() {
            return Err(io::Error::other(
                "tagged managed inbounds require a controller generation",
            ));
        }
        return Ok(None);
    };
    let shared = shared_inbounds(validated);
    let generation = assemble(control, catalog, parts, factory, access, shared);
    crate::clash_api::json_bytes(&crate::clash_api::dto::proxies(&generation))?;
    Ok(Some(generation))
}

fn shared_inbounds(validated: &ValidatedConfigs) -> std::collections::HashSet<String> {
    use crate::config::{ResolvedConfig, ResolvedServerProxyConfig};
    validated
        .configs
        .iter()
        .filter_map(|config| {
            let ResolvedConfig::Server(server) = config else {
                return None;
            };
            if matches!(
                server.protocol,
                ResolvedServerProxyConfig::Shadowsocks { .. }
            ) {
                server.name.clone()
            } else {
                None
            }
        })
        .collect()
}

fn assemble(
    (id, rules): (u64, Vec<serde_json::Value>),
    catalog: Catalog,
    parts: &mut Components<'_, '_>,
    factory: &ClientTransportFactory<'_>,
    managed_inbounds: Access,
    shared_inbounds: std::collections::HashSet<String>,
) -> Arc<Generation> {
    let leaf_udp_support = crate::clash_api::dto::leaf_udp_support(&catalog);
    Arc::new(Generation {
        id,
        managed_inbounds,
        shared_inbounds,
        #[cfg(all(
            any(unix, windows),
            any(feature = "flow-stack", not(target_os = "linux")),
            any(feature = "wireguard", feature = "amneziawg")
        ))]
        wireguard_servers: parts.wireguard.server_directory(),
        catalog,
        rules,
        leaf_udp_support,
        probes: probes(&mut parts.dns, factory),
    })
}

fn probes(dns: &mut DnsRegistry, factory: &ClientTransportFactory<'_>) -> ProbeState {
    ProbeState::for_workers(
        dns.get_for_probes(),
        dns.forbidden_ranges().to_vec(),
        factory,
    )
}
