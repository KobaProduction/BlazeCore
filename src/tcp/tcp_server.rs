use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Weak};
use std::time::Duration;

use log::{debug, error};
#[cfg(test)]
use tokio::io::AsyncWriteExt;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::tcp_client_handler_factory::create_tcp_client_proxy_selector_for_workers;

use crate::async_stream::{AsyncMessageStream, AsyncStream};
use crate::config::transport::ServerTcpConfig;
use crate::config::{BindLocation, ResolvedConfig, ResolvedServerConfig, Transport};
use crate::copy_bidirectional::copy_bidirectional;
use crate::copy_bidirectional_message::copy_bidirectional_message;
use crate::quic_server::start_quic_servers_for_workers;
use crate::resolver::Resolver;
use crate::routing::ingress::PeekMessageStream;
use crate::routing::ingress::fixed::{
    DeadlineProfile, EarlyAction, FixedError, FixedRequest, FixedSetup, FixedUdpStream,
    into_io_error,
};
use crate::socket_util::set_tcp_keepalive;
use crate::tcp::chain_builder::ClientTransportFactory;
use crate::tcp::tcp_handler::{TcpServerHandler, TcpServerSetupResult};
#[cfg(test)]
use crate::thread_util::WorkerCount;
#[cfg(all(
    any(unix, windows),
    any(not(target_os = "linux"), feature = "flow-stack")
))]
use crate::tun::start_tun_server_for_workers;

mod accept;
mod internal;
mod listeners;
pub(crate) use internal::InternalInbounds;
mod relay;
mod startup;
use crate::config::ResolvedTunConfig;
use crate::resources::ResourceScope;
pub(crate) use relay::{StreamAdmission, process_stream_with_permit};
pub use relay::{process_stream, run_udp_copy};
use startup::start_tcp_servers;
#[cfg(test)]
pub async fn start_servers(
    config: ResolvedConfig,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    start_servers_with_internal(
        config,
        resolver,
        resources,
        &mut InternalInbounds::default(),
        &mut TcpListeners::default(),
    )
    .await
}

#[cfg(test)]
pub(crate) async fn start_servers_with_internal(
    config: ResolvedConfig,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
    internal: &mut InternalInbounds,
    listeners: &mut TcpListeners,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    let security = crate::tcp::tcp_server_handler_factory::ServerSecurity::new(Arc::default());
    let factory = ClientTransportFactory::new(
        resources,
        WorkerCount::STANDALONE,
        security.clock(),
        &crate::socket_util::EgressSockets::Standalone,
    );
    start_servers_with_listeners(config, resolver, listeners, &factory, &security, internal).await
}

#[cfg(test)]
impl TcpListeners {
    pub(crate) fn loopback() -> std::io::Result<(Self, u16)> {
        let mut listeners = Self::default();
        let listener = listeners.bind((std::net::Ipv4Addr::LOCALHOST, 0).into())?;
        let address = listener.local_addr()?;
        listeners.sockets.insert(address, listener);
        Ok((listeners, address.port()))
    }
}

/// Socket ownership is independent of handlers and routing generations.
#[derive(Default)]
pub(crate) struct TcpListeners {
    sockets: HashMap<SocketAddr, Arc<tokio::net::TcpListener>>,
    // Automatic ports participate in overlap checks without extending socket ownership.
    automatic_sockets: Vec<Weak<tokio::net::TcpListener>>,
    admission: Option<tokio_util::sync::CancellationToken>,
}

pub(crate) async fn start_servers_with_listeners(
    config: ResolvedConfig,
    resolver: Arc<dyn Resolver>,
    listeners: &mut TcpListeners,
    factory: &ClientTransportFactory<'_>,
    security: &crate::tcp::tcp_server_handler_factory::ServerSecurity,
    internal: &mut InternalInbounds,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    match config {
        ResolvedConfig::TunServer(tun) => start_tun(tun, resolver, factory).await,
        ResolvedConfig::Server(server) => {
            start_tcp_or_quic_servers(server, resolver, listeners, factory, security, internal)
                .await
        }
    }
}

#[cfg(all(
    any(unix, windows),
    any(not(target_os = "linux"), feature = "flow-stack")
))]
async fn start_tun(
    tun_config: ResolvedTunConfig,
    resolver: Arc<dyn Resolver>,
    factory: &ClientTransportFactory<'_>,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    let task = start_tun_server_for_workers(tun_config, resolver, factory).await?;
    Ok(vec![tokio::spawn(async move {
        if let Err(error) = task
            .wait()
            .await
            .unwrap_or_else(|error| Err(std::io::Error::other(error)))
        {
            error!("TUN server error: {error}");
        }
    })])
}
#[cfg(all(target_os = "linux", not(feature = "flow-stack")))]
async fn start_tun(
    tun: ResolvedTunConfig,
    _resolver: Arc<dyn Resolver>,
    _factory: &ClientTransportFactory<'_>,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    tun.stack.validate_compiled_support()?;
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "stack: raw_ip requires a prepared standalone Linux TUN",
    ))
}
#[cfg(not(any(unix, windows)))]
async fn start_tun(
    _tun: ResolvedTunConfig,
    _resolver: Arc<dyn Resolver>,
    _factory: &ClientTransportFactory<'_>,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "TUN server is not supported on this platform",
    ))
}
async fn start_tcp_or_quic_servers(
    config: ResolvedServerConfig,
    resolver: Arc<dyn Resolver>,
    listeners: &mut TcpListeners,
    factory: &ClientTransportFactory<'_>,
    security: &crate::tcp::tcp_server_handler_factory::ServerSecurity,
    internal: &mut InternalInbounds,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    let bind_location = config.bind_location.to_string();
    let join_handles = match config.transport {
        Transport::Tcp => {
            start_tcp_servers(config, resolver, listeners, factory, security, internal).await?
        }
        Transport::Quic => {
            start_quic_servers_for_workers(config, resolver, factory, security).await?
        }
        Transport::Udp => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "UDP listener transport is not supported",
            ));
        }
    };
    require_handles(join_handles, &bind_location)
}
fn require_handles(
    join_handles: Vec<JoinHandle<()>>,
    bind_location: &str,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    if join_handles.is_empty() {
        return Err(std::io::Error::other(format!(
            "failed to start servers at {}",
            bind_location
        )));
    }

    Ok(join_handles)
}

#[cfg(test)]
mod lifetime_tests;
