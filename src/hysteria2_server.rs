use std::collections::hash_map::Entry;
use std::io;
use std::str;
use std::sync::Arc;
use std::time::Duration;

use blazecore_domain::inbound_access::Credential;
use bytes::BytesMut;
use log::{debug, error};
use rand::distr::Alphanumeric;
use rand::{Rng, RngExt};
use rustc_hash::FxHashMap;
use subtle::ConstantTimeEq;
use tokio::io::AsyncWriteExt;
use tokio::task::coop::consume_budget;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

/// Authentication timeout - close connection if client doesn't authenticate within this time.
/// Default is 3 seconds per sing-box reference implementation.
const AUTH_TIMEOUT: Duration = Duration::from_secs(3);

/// HTTP/3 error code for normal closure.
/// Per official hysteria reference: https://github.com/apernet/hysteria/blob/master/core/server/server.go#L20
const CLOSE_ERR_CODE_OK: u32 = 0x100; // HTTP3 ErrCodeNoError

use crate::address::{Address, NetLocation};
use crate::async_stream::AsyncStream;
#[cfg(test)]
use crate::client_proxy_selector::ClientProxySelector;
use crate::copy_bidirectional::copy_bidirectional_with_sizes;
use crate::inbound_access::{AccessSession, InboundAccess, hysteria2_key, inherit_accounting};
use crate::quic_stream::QuicStream;
#[cfg(test)]
use crate::resolver::Resolver;
use crate::resources::ResourceScope;
#[cfg(test)]
use crate::routing::udp_relay::routed_association_opener;
use crate::routing::udp_relay::{OpenUdpAssociation, UdpAssociation};
use crate::stream_reader::StreamReader;
#[cfg(test)]
use crate::tcp::ingress::IngressCapability;
use crate::tcp::ingress::{
    IngressService,
    native_quic::{self, Established, Reply},
};
#[cfg(test)]
use crate::tcp::tcp_handler::TcpClientSetupResult;
use crate::udp_fragments::UdpFragments;
use crate::util::{timeout_stream_setup, write_all};

#[derive(Clone, Copy)]
pub(crate) enum Authentication {
    Static(Credential),
    Managed,
}

impl Authentication {
    pub(crate) fn from_config(password: Option<&str>, managed: bool) -> io::Result<Self> {
        match (password, managed) {
            (Some(password), false) => Ok(Self::Static(hysteria2_key(password.as_bytes()))),
            (None, true) => Ok(Self::Managed),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Hysteria2 requires exactly one of password or managed_users",
            )),
        }
    }

    fn authenticate(
        self,
        password: &[u8],
        access: &InboundAccess,
    ) -> io::Result<Option<AccessSession>> {
        let key = hysteria2_key(password);
        match self {
            Self::Static(expected) if bool::from(key.0.ct_eq(&expected.0)) => Ok(None),
            Self::Static(_) => Err(invalid_password()),
            Self::Managed => access.login(key).map(Some).ok_or_else(invalid_password),
        }
    }
}

fn invalid_password() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "incorrect auth password")
}

mod tcp;
mod udp;
use tcp::run_tcp_loop;
use udp::run_udp_local_to_remote_loop;
#[cfg(test)]
mod auth_tests;

type Http3 = h3::server::Connection<h3_quinn::Connection, bytes::Bytes>;
type Admission = io::Result<Option<AccessSession>>;

async fn process_connection(
    native_quic::Routes {
        tcp_ingress,
        open_udp,
    }: native_quic::Routes,
    authentication: Authentication,
    conn: quinn::Connecting,
    udp_enabled: bool,
    resources: &Arc<ResourceScope>,
) -> std::io::Result<()> {
    let connection = conn.await?;
    // Keep HTTP/3 alive until both relays finish. Its destructor closes the underlying QUIC connection.
    let mut h3 = create_h3(&connection).await?;
    let auth = auth_connection(
        &mut h3,
        authentication,
        udp_enabled,
        resources.inbound_access(),
    );
    let access = admit(&connection, auth).await?;
    let relay =
        run_authenticated_connection(&connection, tcp_ingress, open_udp, udp_enabled, resources);
    finish(&connection, access, relay).await
}
async fn finish(
    connection: &quinn::Connection,
    access: Option<AccessSession>,
    relay: impl std::future::Future<Output = io::Result<()>>,
) -> io::Result<()> {
    let result = match access {
        Some(access) => access.run(relay).await,
        None => relay.await,
    };
    if let Err(ref error) = result {
        error!("Connection failed: {error}");
        connection.close(CLOSE_ERR_CODE_OK.into(), b"");
    }
    result
}

async fn create_h3(connection: &quinn::Connection) -> io::Result<Http3> {
    let transport = h3_quinn::Connection::new(connection.clone());
    Http3::new(transport)
        .await
        .map_err(|e| io::Error::other(format!("H3 connection setup failed: {e}")))
}
async fn admit(
    connection: &quinn::Connection,
    auth: impl std::future::Future<Output = Admission>,
) -> Admission {
    match timeout(AUTH_TIMEOUT, auth).await {
        Ok(Ok(access)) => Ok(access),
        Ok(Err(e)) => {
            connection.close(CLOSE_ERR_CODE_OK.into(), b"auth failed");
            Err(e)
        }
        Err(_elapsed) => {
            error!("Authentication timeout");
            connection.close(CLOSE_ERR_CODE_OK.into(), b"auth timeout");
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "authentication timeout",
            ))
        }
    }
}
async fn run_authenticated_connection(
    connection: &quinn::Connection,
    tcp_ingress: IngressService,
    open_udp: OpenUdpAssociation,
    udp_enabled: bool,
    resources: &Arc<ResourceScope>,
) -> io::Result<()> {
    let cancel_token = CancellationToken::new();
    let _cancel_on_drop = cancel_token.clone().drop_guard();
    let udp_connection = connection.clone();
    let uni_connection = connection.clone();

    // Use try_join! to run all loops concurrently within the same task, like Quinn's perf example.
    // This reduces task count and avoids spawning separate tasks for the main loops.
    let udp_loop = async {
        if udp_enabled {
            run_udp_local_to_remote_loop(udp_connection, open_udp, cancel_token, resources).await
        } else {
            Ok(())
        }
    };
    let uni_loop = discard_unidirectional(uni_connection);
    let tcp_connection = connection.clone();
    let tcp_loop = run_tcp_loop(tcp_connection, tcp_ingress, resources);

    tokio::try_join!(udp_loop, uni_loop, tcp_loop).map(|_| ())
}

async fn discard_unidirectional(uni_connection: quinn::Connection) -> io::Result<()> {
    // Depending on the client, unidirectional streams could still be sent, accept and drop.
    loop {
        consume_budget().await;
        match uni_connection.accept_uni().await {
            Ok(mut recv_stream) => {
                let _ = recv_stream.stop(0u32.into());
            }
            Err(quinn::ConnectionError::ApplicationClosed(_)) => break,
            Err(quinn::ConnectionError::ConnectionClosed(_)) => break,
            Err(e) => {
                return Err(std::io::Error::other(format!(
                    "unidirectional loop error: {e}"
                )));
            }
        }
    }
    Ok(())
}
fn auth_password<T>(req: &http::Request<T>) -> io::Result<&[u8]> {
    if req.uri() != "https://hysteria/auth" {
        return Err(io::Error::other("unexpected Hysteria2 auth URI"));
    }
    if req.method() != "POST" {
        return Err(io::Error::other("unexpected Hysteria2 auth method"));
    }
    let headers = req.headers();
    headers
        .get("hysteria-auth")
        .ok_or_else(|| io::Error::other("missing auth header"))?
        .to_str()
        .map(str::as_bytes)
        .map_err(|_| io::Error::other("invalid auth header value"))
}

fn generate_ascii_string() -> String {
    let mut rng = rand::rng();
    let length = rng.random_range(1..80);
    rng.sample_iter(Alphanumeric)
        .take(length)
        .map(char::from)
        .collect()
}

async fn auth_connection(
    h3_conn: &mut Http3,
    authentication: Authentication,
    udp_enabled: bool,
    access: &InboundAccess,
) -> Admission {
    while let Some(resolver) = h3_conn.accept().await.map_err(accept_error)? {
        consume_budget().await;
        let (req, stream) = resolver
            .resolve_request()
            .await
            .map_err(|err| io::Error::other(format!("Failed to resolve request: {err}")))?;
        let admitted =
            auth_password(&req).and_then(|password| authentication.authenticate(password, access));
        let response = auth_response(&admitted, udp_enabled);
        guard_response(&admitted, send_response(stream, response)).await?;
        if admitted.is_ok() {
            return admitted;
        }
    }
    Err(io::Error::new(io::ErrorKind::UnexpectedEof, "no streams"))
}
async fn guard_response(
    admitted: &Admission,
    send: impl std::future::Future<Output = io::Result<()>>,
) -> io::Result<()> {
    match admitted {
        Ok(Some(session)) => session.guard(send).await,
        _ => send.await,
    }
}
fn auth_response(admitted: &Admission, udp_enabled: bool) -> http::Response<()> {
    match admitted {
        Ok(_) => http::Response::builder()
            .status(http::status::StatusCode::from_u16(233).unwrap())
            .header("Hysteria-UDP", if udp_enabled { "true" } else { "false" })
            .header("Hysteria-CC-RX", "auto")
            .header("Hysteria-Padding", generate_ascii_string()),
        Err(error) => {
            error!("Received non-hysteria2 auth http3 request: {error}");
            http::Response::builder().status(http::status::StatusCode::NOT_FOUND)
        }
    }
    .body(())
    .unwrap()
}
fn wire_address(location: &NetLocation) -> String {
    match location.address() {
        Address::Ipv6(ip) => format!("[{ip}]:{}", location.port()),
        _ => location.to_string(),
    }
}
#[inline]
fn encode_varint(value: u64) -> std::io::Result<Box<[u8]>> {
    if value <= 0b00111111 {
        Ok(Box::new([value as u8]))
    } else if value < (1 << 14) {
        let mut bytes = (value as u16).to_be_bytes();
        bytes[0] |= 0b01000000;
        Ok(Box::new(bytes))
    } else if value < (1 << 30) {
        let mut bytes = (value as u32).to_be_bytes();
        bytes[0] |= 0b10000000;
        Ok(Box::new(bytes))
    } else if value < (1 << 62) {
        let mut bytes = value.to_be_bytes();
        bytes[0] |= 0b11000000;
        Ok(Box::new(bytes))
    } else {
        Err(std::io::Error::other("value too large to encode as varint"))
    }
}
#[derive(Clone, Copy)]
pub struct Hysteria2SessionConfig {
    pub(crate) authentication: Authentication,
    pub udp_enabled: bool,
}
pub(crate) fn start_hysteria2_server(
    mut binding: crate::listener_tasks::QuicBinding,
    settings: Hysteria2SessionConfig,
    routes: native_quic::Routes,
    factory: &crate::tcp::chain_builder::ClientTransportFactory<'_>,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    let resources = factory.resources();
    let memory = crate::resources::configure_quic_with_limits(
        &mut binding.config,
        4096,
        1024,
        resources.limits(),
    );
    configure(&mut binding.config);
    let listeners = binding.bind(memory, resources, factory.egress())?;
    let Hysteria2SessionConfig {
        authentication,
        udp_enabled,
    } = settings;
    Ok(crate::listener_tasks::QuicListener::spawn(
        listeners,
        resources,
        move |conn, resources| async move {
            process_connection(routes, authentication, conn, udp_enabled, &resources).await
        },
    ))
}
fn configure(server_config: &mut quinn::ServerConfig) {
    Arc::get_mut(&mut server_config.transport)
        .unwrap()
        // HTTP/3 control and QPACK streams are independent of application stream limits.
        .max_concurrent_uni_streams(1024u32.into())
        .max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()))
        .keep_alive_interval(Some(Duration::from_secs(10)))
        // MTU settings per official TUIC reference
        .initial_mtu(1200)
        .min_mtu(1200)
        // Enable MTU discovery for larger packets on capable networks
        .mtu_discovery_config(Some(quinn::MtuDiscoveryConfig::default()))
        // Enable GSO (Generic Segmentation Offload) for better throughput
        .enable_segmentation_offload(true)
        // Lower initial RTT estimate for faster initial window growth
        .initial_rtt(Duration::from_millis(100));
}

type AuthStream = h3::server::RequestStream<h3_quinn::BidiStream<bytes::Bytes>, bytes::Bytes>;
async fn send_response(mut stream: AuthStream, response: http::Response<()>) -> io::Result<()> {
    stream
        .send_response(response)
        .await
        .map_err(io::Error::other)?;
    stream.finish().await.map_err(io::Error::other)
}

fn accept_error(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("H3 accept failed: {error}"))
}
