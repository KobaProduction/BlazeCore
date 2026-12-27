//! Resolver implementation using hickory-dns.
//!
//! Uses ProxyRuntimeProvider for all connections, which handles both direct
//! and proxied connections through ClientChainGroup.

use std::fmt::Debug;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::Resolver;
use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};

use super::runtime::RuntimeDns;
use crate::address::NetLocation;
use crate::client_proxy_chain::ClientChainGroup;
use crate::dns::parsed::IpStrategy;
use crate::dns::proxy_runtime::ProxyRuntimeProvider;
use crate::resolver::Resolver as BlazeCoreResolver;
#[cfg(test)]
use crate::resources::ResourceScope;
use crate::resources::{NetworkCheckpoint, NetworkRevision};

/// Tuning options for hickory-backed resolvers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HickoryResolverOptions {
    pub quic_memory_bytes: usize,
    pub quic_socket_buffer: usize,
    pub ip_strategy: IpStrategy,
    /// Per-request timeout passed to hickory's ResolverOpts.timeout.
    /// None means use hickory's default.
    pub request_timeout: Option<Duration>,
    /// Timeout for establishing TCP/TLS connections to DNS upstreams.
    pub connect_timeout: Duration,
    /// Number of retry attempts for failed queries.
    pub attempts: usize,
}

impl Default for HickoryResolverOptions {
    fn default() -> Self {
        Self::with_limits(crate::config::GlobalLimits::default())
    }
}

impl HickoryResolverOptions {
    pub fn with_limits(limits: crate::config::GlobalLimits) -> Self {
        Self {
            quic_memory_bytes: limits.quic_dns_memory_bytes,
            quic_socket_buffer: limits.quic_socket_buffer,
            ip_strategy: IpStrategy::default(),
            request_timeout: Some(Duration::from_secs(5)),
            connect_timeout: Duration::from_secs(5),
            attempts: 2,
        }
    }
}

/// Resolver implementation using hickory-dns.
/// Uses ProxyRuntimeProvider for all connections (both direct and proxied).
pub struct HickoryResolver {
    plan: ResolverPlan,
    network: NetworkRevision,
    transports: parking_lot::Mutex<(NetworkCheckpoint, Arc<DnsTransports>)>,
    description: String,
}

struct ResolverPlan {
    servers: Vec<NameServerConfig>,
    options: HickoryResolverOptions,
    provider: ProxyRuntimeProvider,
    tls: rustls::ClientConfig,
}

struct DnsTransports {
    inner: Resolver<ProxyRuntimeProvider>,
    exchange: super::exchange::RawDnsExchange,
}

impl ResolverPlan {
    fn build(&self) -> std::io::Result<DnsTransports> {
        let config = ResolverConfig::from_parts(None, vec![], self.servers.clone());
        let mut builder = Resolver::builder_with_config(config, self.provider.clone());
        let resolver_opts = builder.options_mut();
        resolver_opts.ip_strategy = self.options.ip_strategy.to_hickory();
        if let Some(timeout) = self.options.request_timeout {
            resolver_opts.timeout = timeout;
        }
        resolver_opts.attempts = self.options.attempts;
        let exchange = super::exchange::RawDnsExchange::with_tls(
            self.servers.clone(),
            self.provider.clone(),
            resolver_opts.clone(),
            self.tls.clone(),
        );
        let inner = builder
            .with_tls_config(self.tls.clone())
            .build()
            .map_err(|error| std::io::Error::other(format!("failed to build resolver: {error}")))?;
        Ok(DnsTransports { inner, exchange })
    }
}

impl Debug for HickoryResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HickoryResolver")
            .field("description", &self.description)
            .finish()
    }
}

pub(super) struct Route {
    chain: Arc<ClientChainGroup>,
    bootstrap: Arc<dyn BlazeCoreResolver>,
}
impl Route {
    pub(super) fn new(chain: Arc<ClientChainGroup>, bootstrap: Arc<dyn BlazeCoreResolver>) -> Self {
        Self { chain, bootstrap }
    }
    fn provider(
        self,
        servers: &[NameServerConfig],
        options: HickoryResolverOptions,
        runtime: &RuntimeDns,
    ) -> std::io::Result<ProxyRuntimeProvider> {
        let Self {
            chain: chain_group,
            bootstrap,
        } = self;
        if chain_group.may_connect_directly() {
            for server in servers {
                runtime.egress.check_dns_endpoint(server.ip)?;
            }
        }
        let provider = ProxyRuntimeProvider::with_egress(
            chain_group,
            bootstrap,
            options.connect_timeout,
            &runtime.resources,
            &runtime.egress,
        )
        .with_quic_memory(options.quic_memory_bytes)
        .with_quic_socket_buffer(options.quic_socket_buffer);
        Ok(provider)
    }
}
impl HickoryResolver {
    /// Create a TCP DNS resolver.
    #[cfg(test)]
    pub fn tcp(
        addr: SocketAddr,
        chain_group: Arc<ClientChainGroup>,
        bootstrap: Arc<dyn BlazeCoreResolver>,
        options: HickoryResolverOptions,
        resources: &Arc<ResourceScope>,
    ) -> std::io::Result<Self> {
        let mut conn_config = ConnectionConfig::tcp();
        conn_config.port = addr.port();
        Self::build_single_at(
            (addr.ip(), conn_config),
            Route::new(chain_group, bootstrap),
            options,
            format!("tcp://{}", addr),
            &RuntimeDns::standalone(resources),
        )
    }

    /// Create a DNS-over-TLS resolver.
    #[cfg(test)]
    pub fn tls(
        addr: SocketAddr,
        server_name: Arc<str>,
        route: Route,
        options: HickoryResolverOptions,
        resources: &Arc<ResourceScope>,
    ) -> std::io::Result<Self> {
        let mut conn_config = ConnectionConfig::tls(server_name.clone());
        conn_config.port = addr.port();
        Self::build_single_at(
            (addr.ip(), conn_config),
            route,
            options,
            format!("tls://{}#{}", addr, server_name),
            &RuntimeDns::standalone(resources),
        )
    }

    /// Create a resolver with multiple nameservers in a single hickory pool.
    /// Hickory's NameServerPool handles ordering and parallelism internally,
    /// avoiding the sequential fallback behavior of CompositeResolver.
    #[cfg(test)]
    pub fn build_pooled(
        servers: Vec<(std::net::IpAddr, ConnectionConfig)>,
        route: Route,
        options: HickoryResolverOptions,
        description: String,
        resources: &Arc<ResourceScope>,
    ) -> std::io::Result<Self> {
        Self::build_pooled_at(
            servers,
            route,
            options,
            description,
            &RuntimeDns::standalone(resources),
        )
    }

    pub(super) fn build_pooled_at(
        servers: Vec<(std::net::IpAddr, ConnectionConfig)>,
        route: Route,
        options: HickoryResolverOptions,
        description: String,
        runtime: &RuntimeDns,
    ) -> std::io::Result<Self> {
        let ns_configs: Vec<NameServerConfig> = servers
            .into_iter()
            .map(|(ip, conn_config)| NameServerConfig::new(ip, true, vec![conn_config]))
            .collect();

        Self::build_with_ns_configs(ns_configs, route, options, description, runtime)
    }

    pub(super) fn build_single_at(
        (ip, conn_config): (std::net::IpAddr, ConnectionConfig),
        route: Route,
        options: HickoryResolverOptions,
        description: String,
        runtime: &RuntimeDns,
    ) -> std::io::Result<Self> {
        let ns_config = NameServerConfig::new(ip, true, vec![conn_config]);
        Self::build_with_ns_configs(vec![ns_config], route, options, description, runtime)
    }

    pub(super) fn build_with_ns_configs(
        ns_configs: Vec<NameServerConfig>,
        route: Route,
        options: HickoryResolverOptions,
        description: String,
        runtime: &RuntimeDns,
    ) -> std::io::Result<Self> {
        let provider = route.provider(&ns_configs, options, runtime)?;

        let plan = ResolverPlan {
            servers: ns_configs,
            options,
            provider,
            tls: crate::rustls_config_util::create_dns_client_config_at(
                runtime.clock.time_provider(),
            ),
        };
        let network = runtime.resources.network_revision().clone();
        let checkpoint = network.checkpoint();
        let transports = Arc::new(plan.build()?);
        Ok(Self {
            plan,
            network,
            transports: parking_lot::Mutex::new((checkpoint, transports)),
            description,
        })
    }

    fn current_transports(&self) -> std::io::Result<Arc<DnsTransports>> {
        let mut current = self.transports.lock();
        let checkpoint = self.network.checkpoint();
        if current.0 != checkpoint {
            *current = (checkpoint, Arc::new(self.plan.build()?));
        }
        Ok(current.1.clone())
    }
}

impl BlazeCoreResolver for HickoryResolver {
    fn exchange(&self, request: Vec<u8>) -> crate::resolver::DnsExchangeFuture {
        let current = self.current_transports();
        Box::pin(async move { current?.exchange.exchange(request).await })
    }

    fn exchange_with_deadline(
        &self,
        request: Vec<u8>,
        deadline: tokio::time::Instant,
    ) -> crate::resolver::DnsExchangeFuture {
        let current = self.current_transports();
        Box::pin(async move {
            current?
                .exchange
                .exchange_with_deadline(request, deadline)
                .await
        })
    }

    fn resolve_location(&self, location: &NetLocation) -> crate::resolver::ResolveFuture {
        // Fast path: if already an IP address, return immediately without DNS lookup
        if let Some(socket_addr) = location.to_socket_addr_nonblocking() {
            return Box::pin(std::future::ready(Ok(vec![socket_addr])));
        }

        let name = location.address().to_string();
        let port = location.port();
        let description = self.description.clone();
        let current = self.current_transports();

        Box::pin(async move { current?.lookup(name, port, description).await })
    }
}
impl DnsTransports {
    async fn lookup(
        &self,
        name: String,
        port: u16,
        description: String,
    ) -> std::io::Result<Vec<SocketAddr>> {
        let started = std::time::Instant::now();
        let response = self.inner.lookup_ip(&name).await.map_err(|e| {
            log::warn!(
                "DNS lookup failed via {description}: {name}:{port} in {:?}: {e}",
                started.elapsed()
            );
            super::exchange::net_error(e)
        })?;

        let addrs: Vec<SocketAddr> = response
            .iter()
            .filter(|ip| !ip.is_unspecified())
            .map(|ip| SocketAddr::new(ip, port))
            .collect();

        validate_addresses(&name, &addrs)?;

        report(&description, &name, port, &addrs, started.elapsed());
        Ok(addrs)
    }
}
fn validate_addresses(name: &str, addrs: &[SocketAddr]) -> std::io::Result<()> {
    if addrs.is_empty() {
        return Err(std::io::Error::other(format!(
            "DNS lookup returned no addresses for {name}"
        )));
    }
    Ok(())
}
fn report(description: &str, name: &str, port: u16, addrs: &[SocketAddr], elapsed: Duration) {
    if elapsed > Duration::from_millis(500) {
        log::info!(
            "slow DNS lookup via {}: {}:{} -> {:?} in {:?}",
            description,
            name,
            port,
            addrs,
            elapsed
        );
    } else {
        log::debug!(
            "DNS lookup via {}: {}:{} -> {:?} in {:?}",
            description,
            name,
            port,
            addrs,
            elapsed
        );
    }
}
#[cfg(test)]
mod tests;
