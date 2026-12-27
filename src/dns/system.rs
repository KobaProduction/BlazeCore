use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use ipnetwork::IpNetwork;
use tokio::sync::Mutex;

use crate::address::NetLocation;
use crate::resolver::{DnsExchangeFuture, ResolveFuture, Resolver};

use super::exchange::RawDnsExchange;
use super::proxy_runtime::ProxyRuntimeProvider;

#[derive(Debug)]
struct Snapshot {
    checkpoint: crate::resources::NetworkCheckpoint,
    loaded: Instant,
    exchange: Arc<RawDnsExchange>,
}

#[derive(Debug)]
struct ExchangeState {
    cached: Mutex<Option<Snapshot>>,
    runtime: Arc<super::runtime::RuntimeDns>,
}

#[derive(Debug, Clone)]
pub(super) struct SystemResolver {
    lookup: Arc<dyn Resolver>,
    snapshot: Arc<ExchangeState>,
    forbidden: Arc<[IpNetwork]>,
    timeout: Duration,
}

impl SystemResolver {
    #[cfg(any(unix, test))]
    pub(super) async fn check_native_configuration(
        forbidden: Arc<[IpNetwork]>,
        egress: &crate::socket_util::EgressSockets,
    ) -> io::Result<()> {
        if forbidden.is_empty() {
            return Ok(());
        }
        if let Some(endpoints) = egress.bootstrap_endpoints() {
            let addresses = endpoints.iter().map(|endpoint| endpoint.ip());
            return check_native_endpoints(addresses, &forbidden);
        }
        tokio::task::spawn_blocking(move || {
            let (mut config, _) = discover()?;
            // Native lookup uses the OS configuration, not our filtered copy.
            check_native_endpoints(
                config.name_servers.iter().map(|server| server.ip),
                &forbidden,
            )?;
            filter_endpoints(&mut config, &forbidden)
        })
        .await
        .map_err(io::Error::other)?
    }

    pub(super) async fn check_configuration(
        forbidden: Arc<[IpNetwork]>,
        egress: &crate::socket_util::EgressSockets,
    ) -> io::Result<()> {
        if egress.managed_bootstrap()?.is_some() {
            return Ok(());
        }
        tokio::task::spawn_blocking(move || {
            let (mut config, _) = discover()?;
            filter_endpoints(&mut config, &forbidden)
        })
        .await
        .map_err(io::Error::other)?
    }

    pub fn new(
        lookup: Arc<dyn Resolver>,
        forbidden: Arc<[IpNetwork]>,
        timeout: Duration,
        runtime: &Arc<super::runtime::RuntimeDns>,
    ) -> Self {
        Self {
            lookup,
            snapshot: Arc::new(ExchangeState {
                cached: Mutex::new(None),
                runtime: runtime.clone(),
            }),
            forbidden,
            timeout,
        }
    }
    fn exchange_inner(
        &self,
        request: Vec<u8>,
        deadline: Option<tokio::time::Instant>,
    ) -> DnsExchangeFuture {
        match self.snapshot.runtime.managed_bootstrap() {
            Ok(Some(bootstrap)) => {
                return match deadline {
                    Some(deadline) => bootstrap.exchange_with_deadline(request, deadline),
                    None => bootstrap.exchange(request),
                };
            }
            Err(error) => return Box::pin(async move { Err(error) }),
            Ok(None) => {}
        }
        let system = self.clone();
        Box::pin(async move { system.exchange_cached(request, deadline).await })
    }
    async fn exchange_cached(&self, request: Vec<u8>, deadline: Deadline) -> io::Result<Vec<u8>> {
        let exchange = self.prepare(deadline).await?;
        let result = match deadline {
            Some(deadline) => exchange.exchange_with_deadline(request, deadline).await,
            None => exchange.exchange(request).await,
        };
        if result
            .as_ref()
            .is_err_and(|error| !crate::resolver::dns_setup_pending(error))
        {
            self.invalidate(&exchange, deadline).await;
        }
        result
    }
    async fn invalidate(&self, exchange: &Arc<RawDnsExchange>, deadline: Deadline) {
        let mut current = match deadline {
            Some(deadline) => {
                match tokio::time::timeout_at(deadline, self.snapshot.cached.lock()).await {
                    Ok(current) => current,
                    Err(_) => return,
                }
            }
            None => self.snapshot.cached.lock().await,
        };
        if current
            .as_ref()
            .is_some_and(|value| Arc::ptr_eq(&value.exchange, exchange))
        {
            *current = None;
        }
    }
    async fn prepare(&self, deadline: Deadline) -> io::Result<Arc<RawDnsExchange>> {
        let prepare = self.cached();
        match deadline {
            Some(deadline) => tokio::time::timeout_at(deadline, prepare)
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "system DNS preparation timed out")
                })?,
            None => prepare.await,
        }
    }
    async fn cached(&self) -> io::Result<Arc<RawDnsExchange>> {
        let snapshot = &self.snapshot;
        let mut current = snapshot.cached.lock().await;
        let checkpoint = snapshot.runtime.resources.network_revision().checkpoint();
        if current.as_ref().is_none_or(|value| {
            value.checkpoint != checkpoint || value.loaded.elapsed() >= Duration::from_secs(30)
        }) {
            *current = Some(self.refresh(checkpoint).await?);
        }
        Ok::<_, io::Error>(current.as_ref().unwrap().exchange.clone())
    }
    async fn refresh(
        &self,
        checkpoint: crate::resources::NetworkCheckpoint,
    ) -> io::Result<Snapshot> {
        let (mut config, mut options) = tokio::task::spawn_blocking(discover)
            .await
            .map_err(io::Error::other)??;
        filter_endpoints(&mut config, &self.forbidden)?;
        options.timeout = options.timeout.min(self.timeout);
        let provider = self.provider();
        Ok(Snapshot {
            checkpoint,
            loaded: Instant::now(),
            exchange: Arc::new(RawDnsExchange::with_tls(
                config.name_servers,
                provider,
                options,
                crate::rustls_config_util::create_dns_client_config_at(
                    self.snapshot.runtime.clock.time_provider(),
                ),
            )),
        })
    }
    fn provider(&self) -> ProxyRuntimeProvider {
        let snapshot = &self.snapshot;
        let lookup = self.lookup.clone();
        let timeout = self.timeout;
        let factory = snapshot
            .runtime
            .factory(crate::thread_util::WorkerCount::STANDALONE);
        let chain = Arc::new(factory.build_direct_group(lookup.clone()));
        ProxyRuntimeProvider::with_egress(
            chain,
            lookup,
            timeout,
            &snapshot.runtime.resources,
            &snapshot.runtime.egress,
        )
    }
}
type Deadline = Option<tokio::time::Instant>;

impl Resolver for SystemResolver {
    fn resolve_location(&self, location: &NetLocation) -> ResolveFuture {
        self.lookup.resolve_location(location)
    }

    fn exchange(&self, request: Vec<u8>) -> DnsExchangeFuture {
        self.exchange_inner(request, None)
    }

    fn exchange_with_deadline(
        &self,
        request: Vec<u8>,
        deadline: tokio::time::Instant,
    ) -> DnsExchangeFuture {
        self.exchange_inner(request, Some(deadline))
    }
}

#[cfg(any(unix, test))]
fn check_native_endpoints(
    endpoints: impl Iterator<Item = std::net::IpAddr>,
    forbidden: &[IpNetwork],
) -> io::Result<()> {
    for endpoint in endpoints {
        if forbidden
            .iter()
            .any(|range| range.contains(endpoint.to_canonical()))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "system DNS endpoint overlaps a synthetic endpoint",
            ));
        }
    }
    Ok(())
}

fn filter_endpoints(config: &mut ResolverConfig, forbidden: &[IpNetwork]) -> io::Result<()> {
    config.name_servers.retain(|server| {
        !server.ip.is_unspecified()
            && !forbidden
                .iter()
                .any(|range| range.contains(server.ip.to_canonical()))
    });
    if config.name_servers.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "system DNS has no usable underlying endpoints; configure dns.servers",
        ));
    }
    Ok(())
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn discover() -> io::Result<(hickory_resolver::config::ResolverConfig, ResolverOpts)> {
    hickory_resolver::system_conf::read_system_conf()
        .map_err(|error| io::Error::other(error.to_string()))
}

#[cfg(any(target_os = "android", target_os = "ios"))]
fn discover() -> io::Result<(hickory_resolver::config::ResolverConfig, ResolverOpts)> {
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "mobile host must supply underlying DNS via dns.servers; VPN system discovery is unsafe",
    ))
}

#[cfg(test)]
mod tests;
