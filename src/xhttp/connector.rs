use std::{io, sync::Arc};

use super::browser::{Dialer, Route};
use super::client::{Client, PreparedClient};
use crate::rustls_config_util::{ClientTls, PreparedClientTls};
use crate::socket_util::EgressSockets;
use crate::tcp::chain_builder::ClientTransportFactory;
use crate::thread_util::WorkerCount;
use crate::{
    address::NetLocation,
    async_stream::AsyncStream,
    config::xhttp::{
        ResolvedXhttpClientConfig, XhttpClientRecord, XhttpDownloadSettings, XhttpMode,
        XhttpVersion, invalid,
    },
    config::{
        GlobalLimits, ResolvedClientConfig, ResolvedClientProxyConfig, ResolvedTlsClientConfig,
        TlsFingerprint, Transport,
    },
    crypto::{CryptoTlsStream, TlsConnection, TlsReadMode},
    resolver::Resolver,
    resources::ResourceScope,
    tcp::{socket_connector_impl::SocketConnectorImpl, tcp_handler::TcpClientHandler},
};

#[derive(Debug)]
pub enum Security {
    Plain,
    Tls {
        config: Arc<rustls::ClientConfig>,
        name: rustls::pki_types::ServerName<'static>,
        buffer_size: Option<usize>,
    },
    Reality(Box<dyn TcpClientHandler>),
}

impl Security {
    pub async fn wrap(
        &self,
        stream: Box<dyn AsyncStream>,
        endpoint: &NetLocation,
        version: XhttpVersion,
    ) -> io::Result<Box<dyn AsyncStream>> {
        match self {
            Self::Plain => Ok(stream),
            Self::Reality(handler) => Ok(handler
                .setup_client_tcp_stream(stream, endpoint.into())
                .await?
                .client_stream),
            Self::Tls {
                config,
                name,
                buffer_size,
            } => wrap_tls(config, name, *buffer_size, stream, version).await,
        }
    }
}
async fn wrap_tls(
    config: &Arc<rustls::ClientConfig>,
    name: &rustls::pki_types::ServerName<'static>,
    buffer_size: Option<usize>,
    stream: Box<dyn AsyncStream>,
    version: XhttpVersion,
) -> io::Result<Box<dyn AsyncStream>> {
    let mut connection =
        rustls::ClientConnection::new(config.clone(), name.clone()).map_err(io::Error::other)?;
    if let Some(size) = buffer_size {
        connection.set_buffer_limit(Some(size));
    }
    let stream = CryptoTlsStream::handshake(
        stream,
        TlsConnection::new(connection),
        TlsReadMode::Stream,
        &[],
    )
    .await?;
    validate_alpn(stream.alpn_protocol(), version)?;
    Ok(Box::new(stream))
}
fn validate_alpn(alpn: Option<&[u8]>, version: XhttpVersion) -> io::Result<()> {
    let expected: &[u8] = if version == XhttpVersion::H1 {
        b"http/1.1"
    } else {
        b"h2"
    };
    if alpn.is_some_and(|alpn| alpn != expected) || (version == XhttpVersion::H2 && alpn.is_none())
    {
        return Err(invalid(
            "XHTTP TLS ALPN does not match selected HTTP version",
        ));
    }
    Ok(())
}

pub fn contains(config: &ResolvedClientProxyConfig) -> bool {
    xhttp_config(config).is_some()
}

pub(crate) fn download_endpoint(config: &ResolvedClientProxyConfig) -> Option<&NetLocation> {
    xhttp_config(config)?
        .download_settings
        .as_ref()
        .map(|settings| &settings.address)
}

pub(crate) fn keep_alive(
    config: &ResolvedClientProxyConfig,
) -> Option<Option<std::time::Duration>> {
    let profile = xhttp_config(config)?;
    if let Some(period) = profile
        .quic_params
        .as_ref()
        .and_then(|params| params.keep_alive())
    {
        return Some(Some(period));
    }
    Some(crate::config::xhttp::XhttpXmux::keep_alive(
        profile.xmux.as_ref(),
        10,
    ))
}

pub(crate) fn quic_params(
    config: &ResolvedClientProxyConfig,
) -> Option<&crate::config::xhttp::XhttpQuicParams> {
    xhttp_config(config)?.quic_params.as_ref()
}

mod profile;
use profile::{xhttp_config, xhttp_config_mut};
pub(crate) fn validate_browser_route(config: &ResolvedClientConfig, first: bool) -> io::Result<()> {
    if let Some(xhttp) = xhttp_config(&config.protocol) {
        xhttp.browser.validate(first)?;
    }
    Ok(())
}

type ClientTransport = (Arc<Client>, Box<dyn TcpClientHandler>);

struct CarrierSettings {
    xhttp: Box<ResolvedXhttpClientConfig>,
    authority: String,
    version: XhttpVersion,
    security: Security,
    reality: bool,
    suppresses_h2_alpn: bool,
    masks: Vec<Arc<crate::sudoku_mask::Prepared>>,
}

pub(super) struct DownloadCarrier {
    pub authority: String,
    pub version: XhttpVersion,
    pub security: Security,
    pub masks: Vec<Arc<crate::sudoku_mask::Prepared>>,
    pub socket: Option<DownloadSocket>,
}

struct PreparedTransport {
    client: PreparedClient,
    inner: Box<dyn TcpClientHandler>,
    masks: Vec<Arc<crate::sudoku_mask::Prepared>>,
    download: Option<PreparedDownloadCarrier>,
    browser_route: Option<Route>,
    suppresses_h2_alpn: bool,
}

impl PreparedTransport {
    fn bind(self, limits: GlobalLimits, factory: &ClientTransportFactory<'_>) -> ClientTransport {
        let download = self.download.map(|download| download.bind(limits, factory));
        let client = self.client.bind(factory.resources(), self.masks, download);
        (Arc::new(client), self.inner)
    }
}

struct PreparedDownloadCarrier {
    authority: String,
    version: XhttpVersion,
    security: Security,
    suppresses_h2_alpn: bool,
    masks: Vec<Arc<crate::sudoku_mask::Prepared>>,
    socket_config: Option<ResolvedClientConfig>,
}

impl PreparedDownloadCarrier {
    fn bind(self, limits: GlobalLimits, factory: &ClientTransportFactory<'_>) -> DownloadCarrier {
        DownloadCarrier {
            authority: self.authority,
            version: self.version,
            security: self.security,
            masks: self.masks,
            socket: self.socket_config.map(|config| DownloadSocket {
                config,
                limits,
                resources: factory.resources().clone(),
                workers: factory.workers(),
                clock: factory.clock().clone(),
                egress: factory.egress().clone(),
                socket: tokio::sync::OnceCell::new(),
            }),
        }
    }
}

pub(super) struct DownloadSocket {
    config: ResolvedClientConfig,
    limits: GlobalLimits,
    resources: Arc<ResourceScope>,
    workers: WorkerCount,
    clock: Arc<crate::clock::RuntimeClock>,
    egress: EgressSockets,
    socket: tokio::sync::OnceCell<SocketConnectorImpl>,
}

impl DownloadSocket {
    pub(super) async fn get(&self) -> io::Result<&SocketConnectorImpl> {
        self.socket
            .get_or_try_init(|| async {
                SocketConnectorImpl::from_config_with_limits(
                    &self.config,
                    Some(&self.config.address),
                    self.limits,
                    &ClientTransportFactory::new(
                        &self.resources,
                        self.workers,
                        &self.clock,
                        &self.egress,
                    ),
                )
            })
            .await
    }
}

#[cfg(test)]
pub fn build(
    config: &ResolvedClientConfig,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> io::Result<Option<ClientTransport>> {
    build_for_workers(
        config,
        resolver,
        &ClientTransportFactory::new(
            resources,
            WorkerCount::STANDALONE,
            &Arc::default(),
            &EgressSockets::Standalone,
        ),
    )
}

pub(crate) fn build_for_workers(
    config: &ResolvedClientConfig,
    resolver: Arc<dyn Resolver>,
    factory: &ClientTransportFactory<'_>,
) -> io::Result<Option<ClientTransport>> {
    // DNS preparation can build connectors before candidate limits replace the live policy.
    // Candidate capacity is checked separately during full-config validation.
    build_with_limits(config, resolver, GlobalLimits::default(), factory)
}

pub(crate) fn build_with_limits(
    config: &ResolvedClientConfig,
    resolver: Arc<dyn Resolver>,
    global_limits: GlobalLimits,
    factory: &ClientTransportFactory<'_>,
) -> io::Result<Option<ClientTransport>> {
    validate_browser_route(config, true)?;
    Ok(
        prepare(config, resolver, global_limits, factory.client_tls(), None)?
            .map(|prepared| prepared.bind(global_limits, factory)),
    )
}

pub(crate) fn preflight(
    config: &mut ResolvedClientConfig,
    resolver: Arc<dyn Resolver>,
    limits: GlobalLimits,
    browser: &Dialer,
) -> io::Result<()> {
    let prepared = prepare(
        config,
        resolver,
        limits,
        ClientTls::new(&Arc::new(crate::clock::RuntimeClock::default()), None),
        browser.enabled().then_some(browser),
    )?;
    if let Some(route) = prepared.and_then(|prepared| prepared.browser_route) {
        xhttp_config_mut(&mut config.protocol).unwrap().browser = route;
    }
    Ok(())
}

fn prepare(
    config: &ResolvedClientConfig,
    resolver: Arc<dyn Resolver>,
    global_limits: GlobalLimits,
    client_tls: ClientTls<'_>,
    browser: Option<&Dialer>,
) -> io::Result<Option<PreparedTransport>> {
    let Some(profile) = xhttp_config(&config.protocol) else {
        return Ok(None);
    };
    let carrier_tls = if matches!(&profile.browser, Route::PacketUp(_)) {
        // These outer TLS settings are prepared for validation; the browser dials.
        client_tls.with_default_roots()
    } else {
        client_tls
    };
    let settings = carrier_settings(config, resolver.clone(), carrier_tls)?;
    let download = settings.download(config, resolver.clone(), carrier_tls)?;
    let mode = settings.mode(download.as_ref(), global_limits)?;
    let inner = settings.inner(config, resolver, client_tls)?;
    let prepared = settings.prepare(config, mode, inner, download)?;
    prepared.route(browser, profile).map(Some)
}
impl CarrierSettings {
    fn inner(
        &self,
        config: &ResolvedClientConfig,
        resolver: Arc<dyn Resolver>,
        client_tls: ClientTls<'_>,
    ) -> io::Result<Box<dyn TcpClientHandler>> {
        crate::tcp::tcp_client_handler_factory::create_with_hop_context(
            *self.xhttp.protocol.clone(),
            &config.address,
            None,
            resolver,
            client_tls,
        )
    }

    fn download(
        &self,
        config: &ResolvedClientConfig,
        resolver: Arc<dyn Resolver>,
        carrier_tls: ClientTls<'_>,
    ) -> io::Result<Option<PreparedDownloadCarrier>> {
        let xhttp = &self.xhttp;
        xhttp.validate()?;
        if contains(&xhttp.protocol) {
            return Err(invalid("nested XHTTP is not supported"));
        }
        prepare_download(config, xhttp, self.version, resolver, carrier_tls)
    }
    fn mode(
        &self,
        download: Option<&PreparedDownloadCarrier>,
        global_limits: GlobalLimits,
    ) -> io::Result<XhttpMode> {
        let xhttp = &self.xhttp;
        let reality = self.reality;
        let version = self.version;
        let mode = match xhttp.mode {
            XhttpMode::Auto if reality && xhttp.download_settings.is_some() => XhttpMode::StreamUp,
            XhttpMode::Auto if reality => XhttpMode::StreamOne,
            XhttpMode::Auto => XhttpMode::PacketUp,
            mode => mode,
        };
        let download_version = download.map_or(version, |d| d.version);
        validate_split_capacity(xhttp, version, download_version, mode, global_limits)?;
        Ok(mode)
    }
    fn prepare(
        self,
        config: &ResolvedClientConfig,
        mode: XhttpMode,
        inner: Box<dyn TcpClientHandler>,
        download: Option<PreparedDownloadCarrier>,
    ) -> io::Result<PreparedTransport> {
        let endpoint = super::client::Endpoint {
            address: config.address.clone(),
            authority: self.authority,
            security: self.security,
            version: self.version,
        };
        let client = PreparedClient::new(*self.xhttp, endpoint, mode)?;
        Ok(PreparedTransport {
            client,
            inner,
            masks: self.masks,
            download,
            browser_route: None,
            suppresses_h2_alpn: self.suppresses_h2_alpn,
        })
    }
}
impl PreparedTransport {
    fn route(
        mut self,
        browser: Option<&Dialer>,
        profile: &ResolvedXhttpClientConfig,
    ) -> io::Result<Self> {
        let download = &self.download;
        let client = &self.client;
        let browser_route = browser.map(|browser| {
            client.browser_route(browser, download.as_ref().map(|carrier| &carrier.security))
        });
        self.validate_alpn(browser_route.as_ref().unwrap_or(&profile.browser))?;
        self.browser_route = browser_route;
        Ok(self)
    }
    fn validate_alpn(&self, route: &Route) -> io::Result<()> {
        let download = &self.download;
        let suppresses_h2_alpn = self.suppresses_h2_alpn;
        // Packet-up delegates TLS legs to the browser. Unsupported browser routes
        // keep their existing mode and position diagnostics.
        if matches!(route, Route::Native)
            && (suppresses_h2_alpn
                || download
                    .as_ref()
                    .is_some_and(|carrier| carrier.suppresses_h2_alpn))
        {
            return Err(invalid(
                "XHTTP H2 over TLS requires ALPN, but the TLS fingerprint suppresses it",
            ));
        }
        Ok(())
    }
}

mod settings;
use settings::{carrier_settings, prepare_download};

fn validate_split_capacity(
    xhttp: &ResolvedXhttpClientConfig,
    upload: XhttpVersion,
    download: XhttpVersion,
    mode: XhttpMode,
    global_limits: GlobalLimits,
) -> io::Result<()> {
    if mode == XhttpMode::StreamOne
        || (upload == XhttpVersion::H1) != (download == XhttpVersion::H1)
    {
        return Ok(());
    }
    let max_connections = xhttp.pool.max_connections.unwrap_or(usize::MAX);
    let capacity = if upload == XhttpVersion::H1 {
        xhttp.pool.max_h1_connections
    } else if xhttp.download_settings.is_some() {
        max_connections
    } else {
        max_connections.saturating_mul(xhttp.limits.request_limit_with(global_limits))
    };
    if capacity < 2 {
        return Err(invalid(
            "XHTTP split modes require at least two request lanes",
        ));
    }
    Ok(())
}

fn download_transport<P>(upload: &Transport, settings: &XhttpDownloadSettings<P>) -> Transport {
    settings
        .transport
        .clone()
        .unwrap_or_else(|| match settings.http_version {
            Some(XhttpVersion::H3) => Transport::Quic,
            Some(XhttpVersion::H1 | XhttpVersion::H2) => Transport::Tcp,
            _ => upload.clone(),
        })
}

pub(crate) fn download_needs_native_socket(hop: &ResolvedClientConfig) -> bool {
    xhttp_config(&hop.protocol)
        .is_some_and(|xhttp| download_needs_native_socket_for(&hop.transport, &xhttp.settings))
}

pub(crate) fn download_needs_native_socket_for<P>(
    upload: &Transport,
    xhttp: &XhttpClientRecord<P>,
) -> bool {
    xhttp
        .download_settings
        .as_ref()
        .is_some_and(|settings| needs_socket(upload, xhttp, settings))
}

fn needs_socket<P>(
    upload: &Transport,
    xhttp: &XhttpClientRecord<P>,
    settings: &XhttpDownloadSettings<P>,
) -> bool {
    use crate::config::xhttp::XhttpXmux;
    let transport = download_transport(upload, settings);
    &transport != upload
        || settings.quic_settings.is_some()
        || settings.quic_params.is_some()
        || settings.tcp_settings.is_some()
        || (transport == Transport::Quic
            && (xhttp.quic_params.is_some()
                || XhttpXmux::keep_alive(xhttp.xmux.as_ref(), 10)
                    != XhttpXmux::keep_alive(settings.xmux.as_ref(), 10)))
}

#[cfg(test)]
mod tests;
