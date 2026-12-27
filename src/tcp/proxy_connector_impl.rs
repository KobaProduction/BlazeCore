//! ProxyConnectorImpl - Implementation of ProxyConnector trait.
//!
//! Handles protocol setup for proxy connections on existing streams.
//! Created from the protocol-related fields of a ResolvedClientConfig.

use std::sync::Arc;

use async_trait::async_trait;
use log::debug;

use super::carrier_dialer::CarrierDialer;
use super::proxy_connector::ProxyConnector;
use super::tcp_client_handler_factory::create_tcp_client_handler_at;
use crate::address::{NetLocation, ResolvedLocation};
use crate::async_stream::{AsyncMessageStream, AsyncStream};
use crate::config::ResolvedClientConfig;
use crate::resolver::Resolver;
#[cfg(test)]
use crate::resources::ResourceScope;
use crate::tcp::chain_builder::ClientTransportFactory;
use crate::tcp::tcp_handler::{ClientTransport, TcpClientHandler, TcpClientSetupResult};
#[cfg(test)]
use crate::thread_util::WorkerCount;

#[cfg(test)]
pub(crate) fn create_proxy_connector(
    config: ResolvedClientConfig,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> std::io::Result<Option<Box<dyn ProxyConnector>>> {
    create_proxy_connector_for_workers(
        config,
        resolver,
        &ClientTransportFactory::new(
            resources,
            WorkerCount::STANDALONE,
            &Arc::default(),
            &crate::socket_util::EgressSockets::Standalone,
        ),
    )
}

pub(crate) fn create_proxy_connector_for_workers(
    config: ResolvedClientConfig,
    resolver: Arc<dyn Resolver>,
    factory: &ClientTransportFactory<'_>,
) -> std::io::Result<Option<Box<dyn ProxyConnector>>> {
    if config.protocol.is_native_quic() {
        return Ok(Some(Box::new(crate::quic_client::Client::new(config)?)));
    }
    Ok(
        ProxyConnectorImpl::from_config_for_workers(config, resolver, factory)?
            .map(|connector| Box::new(connector) as Box<dyn ProxyConnector>),
    )
}

/// Implementation of ProxyConnector for proxy protocol setup.
///
/// Created from the protocol-related fields of a ResolvedClientConfig:
/// - `protocol`
/// - `address`
///
/// This connector only wraps protocols on existing streams - it does not
/// create socket connections. Socket creation is handled by SocketConnector.
#[derive(Debug)]
pub struct ProxyConnectorImpl {
    target_strategy: crate::config::client::TargetStrategy,
    location: NetLocation,
    client_handler: Box<dyn TcpClientHandler>,
    xhttp: Option<Arc<crate::xhttp::client::Client>>,
    requires_udp_carrier: bool,
}

impl ProxyConnectorImpl {
    fn client_transport(&self, dialer: Arc<dyn CarrierDialer>) -> ClientTransport<'_> {
        ClientTransport {
            route: dialer.clone(),
            open: Box::pin(async move {
                match &self.xhttp {
                    Some(client) => {
                        Ok(Box::new(client.open(dialer).await?) as Box<dyn AsyncStream>)
                    }
                    None => dialer.open_stream().await,
                }
            }),
        }
    }

    /// Create a ProxyConnector from a ResolvedClientConfig's protocol-related fields.
    ///
    /// Returns None for direct protocol (direct has no ProxyConnector).
    #[cfg(test)]
    pub fn from_config(
        config: ResolvedClientConfig,
        resolver: Arc<dyn Resolver>,
        resources: &Arc<ResourceScope>,
    ) -> std::io::Result<Option<Self>> {
        Self::from_config_for_workers(
            config,
            resolver,
            &ClientTransportFactory::new(
                resources,
                WorkerCount::STANDALONE,
                &Arc::default(),
                &crate::socket_util::EgressSockets::Standalone,
            ),
        )
    }

    pub(crate) fn from_config_for_workers(
        config: ResolvedClientConfig,
        resolver: Arc<dyn Resolver>,
        factory: &ClientTransportFactory<'_>,
    ) -> std::io::Result<Option<Self>> {
        crate::sudoku_mask::validate_resolved_client(&config.protocol, &config.transport)?;
        if config.protocol.is_direct() {
            return Ok(None);
        }
        Self::proxy(config, resolver, factory).map(Some)
    }
    fn proxy(
        config: ResolvedClientConfig,
        resolver: Arc<dyn Resolver>,
        factory: &ClientTransportFactory<'_>,
    ) -> std::io::Result<Self> {
        let requires_udp_carrier = config.protocol.requires_udp_carrier();
        let carrier =
            crate::xhttp::connector::build_for_workers(&config, resolver.clone(), factory)?;
        let location = config.address;
        let tls = factory.client_tls();
        let (xhttp, client_handler) = match carrier {
            Some((client, handler)) => (Some(client), handler),
            None => {
                let handler =
                    create_tcp_client_handler_at(config.protocol, &location, resolver, tls)?;
                (None, handler)
            }
        };
        Ok(Self {
            location,
            target_strategy: config.target_strategy,
            client_handler,
            xhttp,
            requires_udp_carrier,
        })
    }
}

#[async_trait]
impl ProxyConnector for ProxyConnectorImpl {
    fn greeting(&self) -> Option<&dyn super::proxy_connector::Greeting> {
        if self.xhttp.is_some() {
            return None;
        }
        self.client_handler.greeting()
    }

    fn target_strategy(&self) -> crate::config::client::TargetStrategy {
        self.target_strategy
    }

    async fn prepare_target(
        &self,
        target: ResolvedLocation,
        resolver: &Arc<dyn Resolver>,
    ) -> std::io::Result<ResolvedLocation> {
        self.client_handler.prepare_target(target, resolver).await
    }

    fn needs_carrier_dialer(&self) -> bool {
        self.xhttp.is_some() || self.requires_udp_carrier || self.client_handler.has_session_pool()
    }

    async fn connect_tcp_with_dialer(
        &self,
        dialer: Arc<dyn CarrierDialer>,
        target: &ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        self.client_handler
            .connect_client_tcp(self.client_transport(dialer), target.clone())
            .await
    }

    async fn connect_udp_with_dialer(
        &self,
        dialer: Arc<dyn CarrierDialer>,
        target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        self.client_handler
            .connect_client_udp(self.client_transport(dialer), target)
            .await
    }

    fn proxy_location(&self) -> &NetLocation {
        &self.location
    }

    fn supports_udp(&self) -> bool {
        self.client_handler.supports_udp_over_tcp()
    }

    async fn try_reuse_tcp_stream(
        &self,
        target: &ResolvedLocation,
    ) -> std::io::Result<Option<TcpClientSetupResult>> {
        if self.xhttp.is_some() {
            return Ok(None);
        }
        self.client_handler.try_reuse_tcp_stream(target).await
    }

    async fn setup_tcp_stream(
        &self,
        stream: Box<dyn AsyncStream>,
        target: &ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        if self.xhttp.is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "XHTTP requires a carrier dialer",
            ));
        }
        debug!(
            "[ProxyConnector] setup_tcp_stream: {} -> {}",
            self.location, target
        );
        self.client_handler
            .setup_client_tcp_stream(stream, target.clone())
            .await
    }

    async fn setup_udp_bidirectional(
        &self,
        stream: Box<dyn AsyncStream>,
        target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        if self.xhttp.is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "XHTTP requires a carrier dialer",
            ));
        }
        debug!(
            "[ProxyConnector] setup_udp_bidirectional: {} -> {}",
            self.location, target
        );
        self.client_handler
            .setup_client_udp_bidirectional(stream, target)
            .await
    }
}

#[cfg(test)]
mod tests;
