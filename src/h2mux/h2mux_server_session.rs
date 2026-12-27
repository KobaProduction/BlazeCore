//! H2MUX Server Session
//!
//! Accepts incoming HTTP/2 streams and demultiplexes them into individual proxy streams.
//! Includes idle timeout support matching sing-mux behavior.

use crate::resources::ResourceScope;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use http::Response;
use log::{debug, info};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::{Duration, interval, timeout};

use crate::client_proxy_selector::ClientProxySelector;
use crate::copy_bidirectional::copy_bidirectional;
use crate::resolver::Resolver;
use crate::routing::ingress::fixed::FixedUdpIngress;
use crate::routing::ingress::targeted::TargetedUdpIngress;
use crate::tcp::ingress::{IngressCapability, implicit};
use crate::tcp::tcp_server::run_udp_copy;
use crate::uot::SocksPacketAddrStream;
use crate::util::{SHUTDOWN_TIMEOUT, shutdown_stream, timeout_stream_setup};

use super::MuxProtocol;
use super::activity_tracked_stream::ActivityTrackedStream;
use super::activity_tracker::{ActivityTracker, IDLE_TIMEOUT, SHUTDOWN_DRAIN_TIMEOUT};
use super::h2mux_padding::H2MuxPaddingStream;
use super::h2mux_protocol::{SessionRequest, StreamRequest};
use super::h2mux_server_stream::H2MuxServerStream;
use super::h2mux_stream::H2MuxStream;
#[cfg(test)]
use crate::prepend_stream::PrependStream;

/// HTTP/2 window and frame size configuration
const STREAM_WINDOW_SIZE: u32 = 256 * 1024; // 256 KB per stream
const CONNECTION_WINDOW_SIZE: u32 = 1 << 20; // 1 MB (matches Go's http2 default)
const MAX_FRAME_SIZE: u32 = 16 * 1024;

/// Channel buffer size for inbound streams
const INBOUND_BUFFER: usize = 128;

/// An incoming stream with its destination
pub struct InboundStream {
    _permit: crate::resources::BudgetPermit,
    _local_permit: crate::resources::BudgetPermit,
    /// The multiplexed stream (wrapped with deferred status response)
    pub stream: H2MuxServerStream,
    /// Stream request with destination info
    pub request: StreamRequest,
}

/// Server session that accepts multiplexed streams.
pub struct H2MuxServerSession {
    driver: AbortHandle,
    /// Receiver for incoming streams
    inbound_rx: mpsc::Receiver<InboundStream>,
    /// Session closed flag (shared with accept loop)
    is_closed: Arc<AtomicBool>,
    /// Session protocol
    protocol: MuxProtocol,
    /// Padding enabled
    padding_enabled: bool,
}

impl Drop for H2MuxServerSession {
    fn drop(&mut self) {
        self.close();
    }
}

impl H2MuxServerSession {
    /// Create a new server session from a raw connection.
    ///
    /// This performs:
    /// 1. Read session request header on RAW stream (unpadded)
    /// 2. Apply padding layer if client requested it
    /// 3. Perform HTTP/2 server handshake over (potentially padded) stream
    /// 4. Start accepting streams with idle timeout monitoring
    pub async fn new<IO>(mut conn: IO, resources: &Arc<ResourceScope>) -> io::Result<Self>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // Read session request header on RAW stream (before padding)
        let session_req = SessionRequest::decode(&mut conn).await?;

        Self::validate_request(&session_req)?;

        // Apply padding layer and perform handshake
        if session_req.padding {
            let padded = H2MuxPaddingStream::new(conn);
            Self::handshake_and_spawn(padded, session_req, resources).await
        } else {
            Self::handshake_and_spawn(conn, session_req, resources).await
        }
    }

    fn validate_request(session_req: &SessionRequest) -> io::Result<()> {
        if session_req.protocol != MuxProtocol::H2Mux {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported mux protocol: {:?}", session_req.protocol),
            ));
        }

        debug!(
            "H2MuxServerSession: received session request (version={}, protocol={:?}, padding={})",
            session_req.version, session_req.protocol, session_req.padding
        );
        Ok(())
    }
    /// Perform HTTP/2 handshake and spawn acceptor task.
    async fn handshake_and_spawn<IO>(
        conn: IO,
        request: SessionRequest,
        resources: &Arc<ResourceScope>,
    ) -> io::Result<Self>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // Create activity tracker for idle timeout.
        // Wrap the connection with ActivityTrackedStream so that ALL HTTP/2 frames
        // (including PING, SETTINGS, WINDOW_UPDATE) count as activity,
        // matching Go's http2.Server.IdleTimeout behavior.
        let activity = ActivityTracker::new();
        let conn = ActivityTrackedStream::new(conn, activity.clone());

        let connection = Self::handshake(conn, resources).await?;
        debug!("H2MuxServerSession: H2 handshake complete");
        Ok(driver::spawn(connection, activity, resources, request))
    }
    async fn handshake<IO: AsyncRead + AsyncWrite + Unpin>(
        conn: IO,
        resources: &Arc<ResourceScope>,
    ) -> io::Result<h2::server::Connection<IO, Bytes>> {
        h2::server::Builder::new()
            .initial_window_size(STREAM_WINDOW_SIZE)
            .initial_connection_window_size(CONNECTION_WINDOW_SIZE)
            .max_frame_size(MAX_FRAME_SIZE)
            .max_concurrent_streams(
                resources
                    .limits()
                    .max_streams_per_connection
                    .unwrap_or(u32::MAX as usize) as u32,
            )
            .handshake(conn)
            .await
            .map_err(|e| io::Error::other(format!("H2 server handshake failed: {}", e)))
    }

    /// Accept the next incoming stream.
    ///
    /// Returns None when the session is closed.
    pub async fn accept(&mut self) -> Option<InboundStream> {
        self.inbound_rx.recv().await
    }

    /// Close the session.
    pub fn close(&self) {
        self.is_closed.store(true, Ordering::Relaxed);
        self.driver.abort();
    }

    /// Get the protocol being used
    pub fn protocol(&self) -> MuxProtocol {
        self.protocol
    }

    /// Check if padding is enabled
    pub fn padding_enabled(&self) -> bool {
        self.padding_enabled
    }
}

mod driver;
#[derive(Clone)]
struct H2MuxRoutes {
    selector: Arc<ClientProxySelector>,
    fixed_udp: FixedUdpIngress,
    targeted_udp: TargetedUdpIngress,
}

impl H2MuxRoutes {
    fn new(selector: Arc<ClientProxySelector>) -> Self {
        Self {
            fixed_udp: FixedUdpIngress::new(selector.clone()),
            targeted_udp: TargetedUdpIngress::new(selector.clone()),
            selector,
        }
    }
}

/// Handle an H2MUX session on a stream.
///
/// This function is called when a protocol handler detects the h2mux magic address.
/// It reads the session header, sets up HTTP/2, and handles each multiplexed stream.
pub async fn handle_h2mux_session<S>(
    stream: S,

    udp_enabled: bool,
    proxy_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> io::Result<()>
where
    S: crate::async_stream::AsyncStream + 'static,
{
    handle_h2mux_session_with_routes(
        stream,
        udp_enabled,
        H2MuxRoutes::new(proxy_selector),
        resolver,
        resources,
    )
    .await
}

async fn handle_h2mux_session_with_routes<S>(
    stream: S,

    udp_enabled: bool,
    routes: H2MuxRoutes,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> io::Result<()>
where
    S: crate::async_stream::AsyncStream + 'static,
{
    let peer = stream.peer_addr();
    info!("H2MUX: Starting server session");

    let mut session = open_session(stream, resources).await?;

    let context = RelayContext {
        routes,
        resolver,
        resources: resources.clone(),
        udp_enabled,
    };

    context.serve(&mut session, peer).await;

    debug!("H2MUX: Session ended");
    Ok(())
}

async fn open_session<S: crate::async_stream::AsyncStream + 'static>(
    stream: S,
    resources: &Arc<ResourceScope>,
) -> io::Result<H2MuxServerSession> {
    let session = timeout(
        Duration::from_secs(30),
        H2MuxServerSession::new(stream, resources),
    )
    .await??;
    info!(
        "H2MUX: Session established (protocol={:?}, padding={})",
        session.protocol(),
        session.padding_enabled()
    );
    Ok(session)
}
#[derive(Clone)]
struct RelayContext {
    routes: H2MuxRoutes,
    resolver: Arc<dyn Resolver>,
    resources: Arc<ResourceScope>,
    udp_enabled: bool,
}
impl RelayContext {
    async fn serve(&self, session: &mut H2MuxServerSession, peer: Option<std::net::SocketAddr>) {
        let mut tasks = JoinSet::new();
        loop {
            let inbound = tokio::select! {
            _inbound=session.accept()=>_inbound,
            _=tasks.join_next(),if !tasks.is_empty()=>continue,
            };
            let Some(mut inbound) = inbound else { break };
            inbound.stream.peer = peer;
            self.spawn(&mut tasks, inbound);
        }
    }
    fn spawn(&self, tasks: &mut JoinSet<()>, inbound: InboundStream) {
        let Self {
            routes,
            resolver,
            resources,
            udp_enabled,
        } = self.clone();
        tasks.spawn(crate::inbound_access::inherit_accounting(async move {
            if let Err(e) =
                handle_h2mux_stream(inbound, udp_enabled, routes, resolver, &resources).await
            {
                debug!("H2MUX stream error: {}", e);
            }
        }));
    }
}
mod relay;
use relay::handle_h2mux_stream;
#[cfg(test)]
use relay::handle_h2mux_tcp;

#[cfg(test)]
fn server_fixture<IO: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    conn: IO,
) -> impl std::future::Future<Output = io::Result<H2MuxServerSession>> + Send {
    let resources =
        crate::resources::test_support::new_scope(crate::config::GlobalLimits::default());
    async move { H2MuxServerSession::new(conn, &resources).await }
}
#[cfg(all(test, feature = "optional-peer-tests"))]
#[path = "singbox_interop_tests.rs"]
mod singbox_interop_tests;

#[cfg(test)]
fn stream_fixture(
    inbound: InboundStream,
    udp_enabled: bool,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> impl Future<Output = io::Result<()>> + Send + 'static {
    let resources = resources.clone();
    async move {
        handle_h2mux_stream(
            inbound,
            udp_enabled,
            H2MuxRoutes::new(selector),
            resolver,
            &resources,
        )
        .await
    }
}

#[cfg(test)]
#[path = "test_io.rs"]
mod test_io;

#[cfg(test)]
mod tests;
