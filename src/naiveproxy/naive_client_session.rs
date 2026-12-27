//! NaiveProxy client session for HTTP/2 multiplexing.
//!
//! This module manages a persistent H2 connection that can handle multiple
//! concurrent CONNECT streams, enabling true HTTP/2 multiplexing on the client side.
//!
//! ## Design
//!
//! `NaiveClientSession` is cheaply cloneable - it wraps h2's `SendRequest` which
//! internally uses `Arc<Mutex<...>>` for shared state. This follows the same pattern
//! as the h2 crate's own examples and benchmarks.
//!
//! The handler caches a session together with its selected route. Once obtained,
//! the session is cloned and used directly without holding cache locks.

use std::io;
use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderValue, Method, Request, Version, header::PROXY_AUTHORIZATION};
use log::debug;
use rand::RngExt;
use tokio::sync::oneshot;

use crate::address::{Address, NetLocation};
use crate::async_stream::AsyncStream;
use crate::http2::transport::TransportErrors;

use super::h2_multi_stream::H2MultiStream;
use super::naive_padding_stream::{
    NaivePaddingStream, PaddingDirection, PaddingType, generate_padding_header,
};

/// A client session managing a single H2 connection with multiplexing support.
///
/// This session maintains a persistent HTTP/2 connection to a NaiveProxy server
/// and can create multiple CONNECT streams over the same connection.
///
/// `NaiveClientSession` is cheaply cloneable - cloning shares the underlying
/// H2 connection (via h2's internal `Arc<Mutex<...>>`).
#[derive(Clone)]
pub struct NaiveClientSession {
    pub(super) errors: TransportErrors,
    /// The SendRequest handle - has internal Arc, cheap to clone
    send_request: h2::client::SendRequest<Bytes>,
    driver_handle: Arc<DriverHandle>,
}

struct DriverHandle {
    driver: tokio::task::AbortHandle,
    _drain: oneshot::Sender<()>,
}

impl NaiveClientSession {
    /// Create a new client session from an established TLS stream.
    ///
    /// Performs H2 handshake and spawns the connection driver.
    pub async fn new(stream: Box<dyn AsyncStream>) -> io::Result<Self> {
        let errors = TransportErrors::default();
        let (send_request, connection) = Self::builder()
            .handshake(errors.wrap(stream))
            .await
            .map_err(|e| errors.map_with("H2 client handshake failed", e))?;
        errors.start_driver();

        let driver_handle = Self::spawn(connection);
        debug!("NaiveClientSession: H2 handshake complete, session ready for multiplexing");
        Ok(Self {
            errors,
            send_request,
            driver_handle,
        })
    }
    fn builder() -> h2::client::Builder {
        // H2 settings tuned for reasonable throughput without excessive memory
        // Reference naiveproxy uses ~64KB default, we use 256 KB for better throughput
        const WINDOW_SIZE: u32 = 256 * 1024; // 256 KB (was 16 MB)
        const MAX_FRAME_SIZE: u32 = 16 * 1024;
        let mut builder = h2::client::Builder::new();
        builder
            .initial_window_size(WINDOW_SIZE)
            .initial_connection_window_size(WINDOW_SIZE)
            .max_frame_size(MAX_FRAME_SIZE)
            .max_concurrent_streams(1024);
        builder
    }
    fn spawn<IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static>(
        mut connection: h2::client::Connection<IO, Bytes>,
    ) -> Arc<DriverHandle> {
        let (drain_tx, drain_rx) = oneshot::channel();
        let abort_handle = tokio::spawn(async move {
            // Retired sessions must flush queued DATA and END_STREAM before teardown.
            let result = tokio::select! {
                _result = &mut connection => Some(_result),
                _ = drain_rx => tokio::time::timeout(crate::util::SHUTDOWN_TIMEOUT, connection).await.ok(),
            };
            if let Some(Err(e)) = result {
                debug!("NaiveProxy client H2 connection ended: {}", e);
            }
        })
        .abort_handle();
        Arc::new(DriverHandle {
            driver: abort_handle,
            _drain: drain_tx,
        })
    }

    /// Check if this session is still usable for new streams.
    pub fn is_ready(&self) -> bool {
        !self.driver_handle.driver.is_finished()
    }

    pub fn same_generation(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.driver_handle, &other.driver_handle)
    }

    /// Open a new CONNECT stream to the specified target.
    ///
    /// Returns a stream wrapped with padding if enabled.
    pub async fn open_stream(
        &mut self,
        target: &NetLocation,
        auth_header: &str,
        padding_enabled: bool,
    ) -> io::Result<Box<dyn AsyncStream>> {
        let request = Self::request(target, auth_header, padding_enabled)?;
        let (response, send_stream) = self.send(request).await?;
        Self::check_status(&response)?;
        let padding_type = Self::padding(&response, padding_enabled);
        let mut stream = H2MultiStream::new(send_stream, response.into_body());
        stream.set_session_owner(self.clone());
        debug!("NaiveClientSession: opened stream to {}", target);
        Ok(Self::wrap(stream, padding_type))
    }
    fn request(
        target: &NetLocation,
        auth_header: &str,
        padding_enabled: bool,
    ) -> io::Result<Request<()>> {
        let authority = format_authority(target);
        let mut auth = HeaderValue::from_str(auth_header)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        auth.set_sensitive(true);

        let mut request = Request::builder()
            .method(Method::CONNECT)
            .uri(&authority)
            .version(Version::HTTP_2)
            .header(PROXY_AUTHORIZATION, auth);

        if padding_enabled {
            let padding_len = rand::rng().random_range(16..=32);
            request = request.header("padding", generate_padding_header(padding_len));
            request = request.header("padding-type-request", "1, 0");
        }

        request
            .body(())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
    }
    async fn send(
        &mut self,
        request: Request<()>,
    ) -> io::Result<(http::Response<h2::RecvStream>, h2::SendStream<Bytes>)> {
        std::future::poll_fn(|cx| self.send_request.poll_ready(cx))
            .await
            .map_err(|e| self.errors.map_with("H2 session closed", e))?;
        let (response_future, send_stream) = self
            .send_request
            .send_request(request, false)
            .map_err(|e| self.errors.map_with("Failed to send CONNECT", e))?;

        let response = response_future
            .await
            .map_err(|e| self.errors.map_with("CONNECT response error", e))?;
        Ok((response, send_stream))
    }
    fn check_status(response: &http::Response<h2::RecvStream>) -> io::Result<()> {
        debug!(
            "NaiveClientSession: CONNECT response status={}",
            response.status()
        );

        if response.status() != http::StatusCode::OK {
            return Err(io::Error::other(format!(
                "CONNECT failed with status: {}",
                response.status()
            )));
        }
        Ok(())
    }
    fn padding(response: &http::Response<h2::RecvStream>, padding_enabled: bool) -> PaddingType {
        if !padding_enabled {
            return PaddingType::None;
        }
        if let Some(reply) = response.headers().get("padding-type-reply") {
            let reply_str = reply.to_str().unwrap_or("1");
            reply_str
                .trim()
                .parse::<u8>()
                .ok()
                .and_then(PaddingType::from_u8)
                .unwrap_or(PaddingType::Variant1)
        } else if response.headers().contains_key("padding") {
            // Backward compat: padding header without type means Variant1
            PaddingType::Variant1
        } else {
            PaddingType::None
        }
    }
    fn wrap(h2_stream: H2MultiStream, padding_type: PaddingType) -> Box<dyn AsyncStream> {
        if padding_type != PaddingType::None {
            Box::new(NaivePaddingStream::new(
                h2_stream,
                PaddingDirection::Client,
                padding_type,
            ))
        } else {
            Box::new(h2_stream)
        }
    }
}

/// Format authority for CONNECT request
fn format_authority(location: &NetLocation) -> String {
    match location.address() {
        Address::Ipv6(addr) => format!("[{}]:{}", addr, location.port()),
        Address::Ipv4(addr) => format!("{}:{}", addr, location.port()),
        Address::Hostname(host) => format!("{}:{}", host, location.port()),
    }
}

#[cfg(test)]
mod transport_tests {
    use super::*;
    use crate::http2::transport::tests::{cases, peer};
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn established_stream_preserves_transport_causes() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            for (make_error, local) in cases() {
                exercise(make_error, local).await;
            }
        })
        .await
        .unwrap();
    }
    async fn exercise(make_error: fn() -> io::Error, local: bool) {
        let (client, fault, mut sends, driver) = peer(make_error);
        let mut session = NaiveClientSession::new(Box::new(client)).await.unwrap();
        let target = NetLocation::from_str("example.com:80", None).unwrap();
        let mut stream = session
            .open_stream(&target, "Basic test", false)
            .await
            .unwrap();
        let _send = sends.recv().await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), b'x');
        fault.inject();
        let error = stream.read_u8().await.unwrap_err();
        assert!(error.to_string().starts_with("H2 recv error: "));
        assert_failure(error, local);
        drop(stream);
        drop(session);
        driver.abort();
        let _ = driver.await;
    }
    fn assert_failure(error: io::Error, local: bool) {
        assert_eq!(
            crate::clash_api::probes::local_failure(&error),
            local,
            "{error:?}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn last_owner_drain_is_bounded_when_peer_stalls() {
        let (client, _peer) = tokio::io::duplex(64);
        let mut session = NaiveClientSession::new(Box::new(client)).await.unwrap();
        let request = Request::builder()
            .method(Method::CONNECT)
            .uri("example.com:443")
            .body(())
            .unwrap();
        drop(session.send_request.send_request(request, false).unwrap());
        let driver = session.driver_handle.driver.clone();
        drop(session);
        tokio::task::yield_now().await;
        assert!(!driver.is_finished());
        tokio::time::sleep(crate::util::SHUTDOWN_TIMEOUT + std::time::Duration::from_millis(1))
            .await;
        assert!(driver.is_finished());
    }

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[tokio::test]
    async fn active_stream_keeps_driver_after_session_slot_is_dropped() {
        let (client, peer) = tokio::io::duplex(8192);
        let server = tokio::spawn(serve(peer));
        let mut session = NaiveClientSession::new(Box::new(client)).await.unwrap();
        let weak = Arc::downgrade(&session.driver_handle);
        let mut stream = open(&mut session).await;
        drop(session);
        assert!(weak.upgrade().is_some());
        exchange(&mut stream).await;
        drop(stream);
        assert!(weak.upgrade().is_none());
        server.abort();
        let _ = server.await;
    }
    async fn serve(peer: tokio::io::DuplexStream) {
        let mut conn = h2::server::handshake(peer).await.unwrap();
        let (req, mut respond) = conn.accept().await.unwrap().unwrap();
        let send = respond
            .send_response(http::Response::new(()), false)
            .unwrap();
        let mut stream = H2MultiStream::new(send, req.into_body());
        let echo = async {
            let mut data = [0; 4];
            stream.read_exact(&mut data).await.unwrap();
            stream.write_all(&data).await.unwrap();
            stream.shutdown().await.unwrap();
        };
        tokio::select! { _ = echo => {}, _ = conn.accept() => {} }
        let _ = tokio::time::timeout(std::time::Duration::from_millis(100), conn.accept()).await;
    }
    async fn open(session: &mut NaiveClientSession) -> Box<dyn AsyncStream> {
        session
            .open_stream(
                &NetLocation::from_str("example.com:443", None).unwrap(),
                "Basic dTpw",
                false,
            )
            .await
            .unwrap()
    }
    async fn exchange(stream: &mut Box<dyn AsyncStream>) {
        stream.write_all(b"test").await.unwrap();
        let mut data = [0; 4];
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            stream.read_exact(&mut data),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&data, b"test");
    }

    #[test]
    fn test_format_authority_ipv4() {
        use std::net::Ipv4Addr;
        let loc = NetLocation::new(Address::Ipv4(Ipv4Addr::new(192, 168, 1, 1)), 8080);
        assert_eq!(format_authority(&loc), "192.168.1.1:8080");
    }

    #[test]
    fn test_format_authority_ipv6() {
        use std::net::Ipv6Addr;
        let loc = NetLocation::new(Address::Ipv6(Ipv6Addr::LOCALHOST), 443);
        assert_eq!(format_authority(&loc), "[::1]:443");
    }

    #[test]
    fn test_format_authority_hostname() {
        let loc = NetLocation::new(Address::Hostname("example.com".to_string()), 443);
        assert_eq!(format_authority(&loc), "example.com:443");
    }
}
