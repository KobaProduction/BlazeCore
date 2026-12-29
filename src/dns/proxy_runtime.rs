//! Custom RuntimeProvider that routes TCP connections through proxy chains.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::net::runtime::iocompat::AsyncIoTokioAsStd;
use hickory_resolver::net::runtime::{QuicSocketBinder, RuntimeProvider, Spawn, TokioTime};

use crate::address::NetLocation;
use crate::async_stream::AsyncStream;
use crate::client_proxy_chain::ClientChainGroup;
use crate::resolver::Resolver;
use crate::resources::ResourceScope;
use crate::socket_util::EgressSockets;

#[cfg(test)]
const TEST_CONNECT_TIMEOUT: Duration = Duration::from_millis(100);

/// RuntimeProvider that routes TCP connections through a proxy chain.
/// For direct-only chains, UDP and QUIC use the configured bind_interface.
#[derive(Clone)]
pub struct ProxyRuntimeProvider {
    chain_group: Arc<ClientChainGroup>,
    /// Resolver for proxy server hostnames (not the DNS queries themselves).
    /// Uses the explicit bootstrap route, or native DNS when none was configured.
    bootstrap_resolver: Arc<dyn Resolver>,
    /// QUIC socket binder that selects from the same direct-only chain.
    quic_binder: ProxyQuicBinder,
    /// Timeout for establishing connections to DNS upstreams.
    connect_timeout: Duration,
}

impl ProxyRuntimeProvider {
    /// Create with the given chain group, bootstrap resolver, and connect timeout.
    #[cfg(test)]
    pub fn with_bootstrap(
        chain_group: Arc<ClientChainGroup>,
        bootstrap_resolver: Arc<dyn Resolver>,
        connect_timeout: Duration,
        resources: &Arc<ResourceScope>,
    ) -> Self {
        Self::with_egress(
            chain_group,
            bootstrap_resolver,
            connect_timeout,
            resources,
            &EgressSockets::Standalone,
        )
    }

    pub(super) fn with_egress(
        chain_group: Arc<ClientChainGroup>,
        bootstrap_resolver: Arc<dyn Resolver>,
        connect_timeout: Duration,
        resources: &Arc<ResourceScope>,
        egress: &EgressSockets,
    ) -> Self {
        let quic_binder = ProxyQuicBinder {
            chain_group: chain_group.clone(),
            memory_bytes: resources.limits().quic_dns_memory_bytes,
            socket_buffer: resources.limits().quic_socket_buffer,
            resources: resources.clone(),
            egress: egress.clone(),
        };
        Self {
            chain_group,
            bootstrap_resolver,
            quic_binder,
            connect_timeout,
        }
    }

    pub fn with_quic_memory(mut self, bytes: usize) -> Self {
        self.quic_binder.memory_bytes = bytes;
        self
    }

    pub fn with_quic_socket_buffer(mut self, bytes: usize) -> Self {
        self.quic_binder.socket_buffer = bytes;
        self
    }
}

/// Spawn handle for tokio runtime.
#[derive(Clone, Default)]
pub struct TokioSpawnHandle;

impl Spawn for TokioSpawnHandle {
    fn spawn_bg(&mut self, future: impl Future<Output = ()> + Send + 'static) {
        tokio::spawn(future);
    }
}

/// Type alias for our wrapped TCP stream.
type ProxiedTcp = AsyncIoTokioAsStd<Box<dyn AsyncStream>>;

async fn connect(
    chain_group: Arc<ClientChainGroup>,
    resolver: Arc<dyn Resolver>,
    server_addr: SocketAddr,
    timeout: Duration,
) -> io::Result<ProxiedTcp> {
    let target = NetLocation::from_ip_addr(server_addr.ip(), server_addr.port());

    let started = std::time::Instant::now();
    // DNS can dial a second proxy chain while the original request is being routed.
    // Keep that nested dial out of the timeout's stack frame.
    let connect_future = Box::pin(chain_group.connect_tcp(target.into(), &resolver));
    let result = tokio::time::timeout(timeout, connect_future)
        .await
        .map_err(|_| connection_timeout(server_addr, timeout, started))?
        .inspect_err(|e| connect_failed(server_addr, started, e))?;
    log::debug!(
        "DNS upstream connect to {server_addr} succeeded in {:?}",
        started.elapsed()
    );
    let stream: Box<dyn AsyncStream> = Box::new(crate::prepend_stream::PrependStream::new(
        result.client_stream,
        result.early_data.map(Vec::into_boxed_slice),
    ));
    Ok(AsyncIoTokioAsStd(stream))
}
fn connect_failed(server_addr: SocketAddr, started: std::time::Instant, e: &io::Error) {
    log::warn!(
        "DNS upstream connect to {server_addr} failed in {:?}: {e}",
        started.elapsed()
    )
}
fn connection_timeout(
    server_addr: SocketAddr,
    timeout: Duration,
    started: std::time::Instant,
) -> io::Error {
    log::warn!(
        "DNS upstream connect to {} timed out in {:?}",
        server_addr,
        started.elapsed()
    );
    io::Error::new(
        io::ErrorKind::TimedOut,
        format!("DNS server connection to {server_addr} timed out after {timeout:?}"),
    )
}
impl RuntimeProvider for ProxyRuntimeProvider {
    type Handle = TokioSpawnHandle;
    type Timer = TokioTime;
    type Udp = tokio::net::UdpSocket;
    type Tcp = ProxiedTcp;

    fn create_handle(&self) -> Self::Handle {
        TokioSpawnHandle
    }

    fn connect_tcp(
        &self,
        server_addr: SocketAddr,
        _bind_addr: Option<SocketAddr>,
        timeout: Option<Duration>,
    ) -> Pin<Box<dyn Send + Future<Output = Result<Self::Tcp, io::Error>>>> {
        let chain_group = self.chain_group.clone();
        let resolver = self.bootstrap_resolver.clone();
        let timeout = timeout
            .map(|timeout| timeout.min(self.connect_timeout))
            .unwrap_or(self.connect_timeout);

        Box::pin(connect(chain_group, resolver, server_addr, timeout))
    }

    fn bind_udp(
        &self,
        local_addr: SocketAddr,
        server_addr: SocketAddr,
    ) -> Pin<Box<dyn Send + Future<Output = Result<Self::Udp, io::Error>>>> {
        let chain_group = self.chain_group.clone();
        let egress = self.quic_binder.egress.clone();

        Box::pin(async move {
            let bind_interface = chain_group.select_bind_interface()?;
            let socket = egress.udp_bound(
                local_addr.is_ipv6(),
                bind_interface,
                Some(local_addr),
                Some(server_addr),
            )?;
            tokio::net::UdpSocket::from_std(socket.into())
        })
    }

    fn quic_binder(&self) -> Option<&dyn QuicSocketBinder> {
        self.chain_group
            .is_direct_only()
            .then_some(&self.quic_binder as &dyn QuicSocketBinder)
    }
}

/// QUIC socket binder that supports bind_interface.
#[derive(Clone)]
struct ProxyQuicBinder {
    chain_group: Arc<ClientChainGroup>,
    resources: Arc<ResourceScope>,
    egress: EgressSockets,
    memory_bytes: usize,
    socket_buffer: usize,
}

impl QuicSocketBinder for ProxyQuicBinder {
    fn bind_quic(
        &self,
        local_addr: SocketAddr,
        server_addr: SocketAddr,
    ) -> Result<Arc<dyn quinn::AsyncUdpSocket>, io::Error> {
        let memory = self
            .resources
            .try_quic_memory(self.memory_bytes)
            .ok_or_else(|| self.resources.quic_memory_exhausted(self.memory_bytes))?;
        let socket = self.egress.udp_bound(
            local_addr.is_ipv6(),
            self.chain_group.select_bind_interface()?,
            Some(local_addr),
            Some(server_addr),
        )?;
        crate::socket_util::set_udp_socket_buffers(
            socket2::SockRef::from(&socket),
            self.socket_buffer,
        );
        crate::quic_endpoint::socket_with_memory(socket.into(), memory)
    }
}

#[cfg(test)]
mod tests;
