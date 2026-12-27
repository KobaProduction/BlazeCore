use super::*;
use crate::dns::hickory_resolver::Route;
use hickory_resolver::config::{ConnectionConfig, ProtocolConfig};
use std::net::IpAddr;
type Server = (IpAddr, ConnectionConfig);
/// Cloneable build plan that can reconstruct a fresh hickory resolver.
/// Used as the factory for RefreshingResolver so that refresh discards
/// the old hickory connection pool entirely.
#[derive(Clone)]
pub(super) struct HickoryResolverPlan {
    pub(super) runtime: Arc<RuntimeDns>,
    pub(super) parsed_url: ParsedDnsUrl,
    pub(super) chain_group: Arc<crate::client_proxy_chain::ClientChainGroup>,
    pub(super) bootstrap_resolver: Arc<dyn Resolver>,
    pub(super) chain_key: String,
    pub(super) bootstrap_key: Option<String>,
    pub(super) options: HickoryResolverOptions,
    pub(super) description: String,
}
impl HickoryResolverPlan {
    pub(super) fn is_pool_compatible_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.runtime, &other.runtime)
            && self.chain_key == other.chain_key
            && self.bootstrap_key == other.bootstrap_key
            && self.options == other.options
    }

    async fn resolved_name_server_pairs(&self) -> std::io::Result<Vec<Server>> {
        let Some(hostname) = self.parsed_url.hostname() else {
            return self.pair(None).map(|pair| vec![pair]);
        };
        let addrs = resolve(&self.bootstrap_resolver, hostname).await?;
        if addrs.is_empty() {
            return Err(std::io::Error::other(format!(
                "bootstrap lookup returned no addresses for '{}'",
                hostname
            )));
        }

        let ips = Self::unique(addrs);

        log::debug!(
            "HickoryResolverPlan ({}): resolved {} to {:?}",
            self.description,
            hostname,
            ips
        );
        ips.into_iter().map(|ip| self.pair(Some(ip))).collect()
    }
    fn unique(addrs: Vec<std::net::SocketAddr>) -> Vec<IpAddr> {
        let mut ips = Vec::with_capacity(addrs.len());
        for ip in addrs.into_iter().map(|addr| addr.ip()) {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        ips
    }
    fn pair(&self, ip: Option<IpAddr>) -> std::io::Result<Server> {
        let server = self
            .parsed_url
            .to_parsed_server(ip)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        server_to_ns_config(&server).ok_or_else(|| {
            std::io::Error::other(format!(
                "resolver plan '{}' did not produce a nameserver config",
                self.description
            ))
        })
    }
    fn pooled(
        &self,
        pairs: Vec<Server>,
        description: String,
    ) -> std::io::Result<Arc<dyn Resolver>> {
        let route = Route::new(self.chain_group.clone(), self.bootstrap_resolver.clone());
        let resolver = HickoryResolver::build_pooled_at(
            pairs,
            route,
            self.options,
            description,
            &self.runtime,
        )?;
        Ok(Arc::new(resolver))
    }

    /// Build a fresh resolver, re-resolving hostname upstreams if needed.
    /// When a hostname resolves to multiple IPs, all are expanded into
    /// nameserver configs inside a single pooled hickory resolver.
    async fn build(&self) -> std::io::Result<Arc<dyn Resolver>> {
        let ns_pairs = self.resolved_name_server_pairs().await?;

        if ns_pairs.len() > 1 {
            return self.pooled(ns_pairs, self.description.clone());
        }
        // Single IP or IP-literal upstream: build normally.
        let resolved_ip = ns_pairs.first().map(|(ip, _)| *ip);
        let server = self
            .parsed_url
            .to_parsed_server(resolved_ip)
            .map_err(|e| std::io::Error::other(e.to_string()))?;

        build_hickory_from_server(
            server,
            self.chain_group.clone(),
            self.bootstrap_resolver.clone(),
            self.options,
            &self.runtime,
        )
    }
}
pub(super) async fn resolve(
    bootstrap_resolver: &Arc<dyn Resolver>,
    hostname: &str,
) -> std::io::Result<Vec<std::net::SocketAddr>> {
    let location = crate::address::NetLocation::new(
        crate::address::Address::Hostname(hostname.to_string()),
        0,
    );
    bootstrap_resolver
        .resolve_location(&location)
        .await
        .map_err(|e| {
            std::io::Error::other(format!(
                "failed to resolve DNS server hostname '{}': {}",
                hostname, e
            ))
        })
}
pub(super) async fn try_build_hickory_pool_from_plans(
    plans: &[HickoryResolverPlan],
) -> std::io::Result<Option<Arc<dyn Resolver>>> {
    let Some(first) = compatible(plans) else {
        return Ok(None);
    };
    let mut ns_pairs = Vec::new();
    for plan in plans {
        ns_pairs.extend(plan.resolved_name_server_pairs().await?);
    }

    if ns_pairs.len() < 2 {
        return Ok(None);
    }

    let descriptions: Vec<String> = plans.iter().map(|plan| plan.description.clone()).collect();
    let description = format!("pool[{}]", descriptions.join(", "));
    first.pooled(ns_pairs, description).map(Some)
}
fn compatible(plans: &[HickoryResolverPlan]) -> Option<&HickoryResolverPlan> {
    let first = plans.first()?;
    (plans.len() > 1
        && plans
            .iter()
            .skip(1)
            .all(|p| p.is_pool_compatible_with(first)))
    .then_some(first)
}
pub(super) async fn build_hickory_resolver_group(
    plans: &[HickoryResolverPlan],
) -> std::io::Result<Arc<dyn Resolver>> {
    if plans.is_empty() {
        return Err(std::io::Error::other(
            "no hickory resolver plans configured",
        ));
    }

    if let Some(pooled) = try_build_hickory_pool_from_plans(plans).await? {
        return Ok(pooled);
    }

    let mut resolvers = Vec::with_capacity(plans.len());
    for plan in plans {
        resolvers.push(plan.build().await?);
    }

    if resolvers.len() == 1 {
        Ok(resolvers.pop().unwrap())
    } else {
        Ok(Arc::new(CompositeResolver::new(resolvers)))
    }
}
/// Construct a single HickoryResolver from a ParsedDnsServer.
pub(super) fn build_hickory_from_server(
    server: ParsedDnsServer,
    chain: Arc<crate::client_proxy_chain::ClientChainGroup>,
    bootstrap: Arc<dyn Resolver>,
    options: HickoryResolverOptions,
    runtime: &RuntimeDns,
) -> std::io::Result<Arc<dyn Resolver>> {
    let description = match &server {
        ParsedDnsServer::System => {
            unreachable!("system resolver should not use hickory build path")
        }
        ParsedDnsServer::Udp { addr } => format!("udp://{addr}"),
        ParsedDnsServer::Tcp { addr } => format!("tcp://{addr}"),
        ParsedDnsServer::Tls { addr, server_name } => format!("tls://{addr}#{server_name}"),
        ParsedDnsServer::Https { server_name, .. } => format!("https://{server_name}"),
        ParsedDnsServer::H3 { server_name, .. } => format!("h3://{server_name}"),
    };
    let server = server_to_ns_config(&server).expect("non-system nameserver config");
    Ok(Arc::new(HickoryResolver::build_single_at(
        server,
        Route::new(chain, bootstrap),
        options,
        description,
        runtime,
    )?))
}

/// Convert a ParsedDnsServer to (IpAddr, ConnectionConfig) for pooling.
/// Returns None for System resolvers (cannot be pooled).
pub(super) fn server_to_ns_config(server: &ParsedDnsServer) -> Option<Server> {
    let (addr, mut config) = connection(server)?;
    config.port = addr.port();
    Some((addr.ip(), config))
}
fn connection(server: &ParsedDnsServer) -> Option<(&std::net::SocketAddr, ConnectionConfig)> {
    Some(match server {
        ParsedDnsServer::System => return None,
        ParsedDnsServer::Udp { addr } => (addr, ConnectionConfig::udp()),
        ParsedDnsServer::Tcp { addr } => (addr, ConnectionConfig::tcp()),
        ParsedDnsServer::Tls { addr, server_name } => {
            (addr, ConnectionConfig::tls(server_name.clone()))
        }
        ParsedDnsServer::Https {
            addr,
            server_name,
            path,
        } => (addr, https(server_name.clone(), path.clone())),
        ParsedDnsServer::H3 {
            addr,
            server_name,
            path,
        } => (addr, h3(server_name.clone(), path.clone())),
    })
}
fn https(server: Arc<str>, path: Arc<str>) -> ConnectionConfig {
    ConnectionConfig::https(server, Some(path))
}
fn h3(server_name: Arc<str>, path: Arc<str>) -> ConnectionConfig {
    ConnectionConfig::new(ProtocolConfig::H3 {
        server_name,
        path,
        disable_grease: true,
    })
}
