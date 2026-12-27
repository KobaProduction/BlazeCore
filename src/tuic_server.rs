use futures::FutureExt;
#[cfg(test)]
use std::net::SocketAddr;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str;
use std::sync::Arc;
use std::time::Duration;
#[cfg(test)]
use tokio::io::AsyncWriteExt;

use dashmap::DashMap;
use log::{debug, error};
use std::io;
use subtle::ConstantTimeEq;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::address::{Address, NetLocation};
use crate::async_stream::AsyncStream;
#[cfg(test)]
use crate::client_proxy_selector::ClientProxySelector;
use crate::copy_bidirectional::copy_bidirectional_with_sizes;
use crate::inbound_access::{AccessSession, inherit_accounting};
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
use crate::udp_fragments::UdpFragments;
use crate::util::write_all;

mod packet;
mod pre_auth;
mod tcp;
mod udp;

use packet::{UdpPacket, parse_udp_packet, serialize_address};
use udp::UdpState;

const COMMAND_TYPE_AUTHENTICATE: u8 = 0x00;
const COMMAND_TYPE_CONNECT: u8 = 0x01;
use crate::tuic_packet::COMMAND_TYPE_PACKET;
const COMMAND_TYPE_DISSOCIATE: u8 = 0x03;
const COMMAND_TYPE_HEARTBEAT: u8 = 0x04;

// hostname case: type (1) + hostname length (1) + hostname bytes (255) + port (2)
const MAX_ADDRESS_BYTES_LEN: usize = 1 + 1 + 255 + 2;
const MAX_HEADER_LEN: usize = 2 + 2 + 2 + 1 + 1 + 2 + MAX_ADDRESS_BYTES_LEN;

const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Authentication timeout - close connection if client doesn't authenticate within this time.
/// Default is 3 seconds per sing-box reference implementation.
const AUTH_TIMEOUT: Duration = Duration::from_secs(3);
const UNI_STREAM_WINDOW: u32 = 4096;

/// Heartbeat interval - server sends heartbeat datagrams to client at this interval.
/// Default is 10 seconds per sing-box reference implementation.
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);

async fn process_connection(
    native_quic::Routes {
        tcp_ingress,
        open_udp,
    }: native_quic::Routes,
    authentication: TuicAuthentication,
    conn: quinn::Connecting,
    pre_auth_settings: pre_auth::Settings,
    resources: &Arc<ResourceScope>,
) -> std::io::Result<()> {
    let connection = handshake(conn, authentication.zero_rtt_handshake).await?;
    let (pending, session) =
        authenticate_connection(&connection, &authentication, pre_auth_settings, resources).await?;
    let relay = relay_connection(&connection, tcp_ingress, open_udp, pending, resources);
    let result = match session {
        Some(session) => session.run(relay).await,
        None => relay.await,
    };
    if result.is_err() {
        connection.close(0u32.into(), b"");
    }
    result
}

async fn handshake(conn: quinn::Connecting, zero_rtt: bool) -> io::Result<quinn::Connection> {
    // Accept the incoming connection. When 0-RTT is enabled, use into_0rtt() to
    // allow 0.5-RTT data transmission before the handshake fully completes.
    // This reduces latency at the cost of some security (0-RTT data is vulnerable
    // to replay attacks, though for incoming server connections it's 0.5-RTT which
    // is safer but still shouldn't be used for client-authenticated data).
    if !zero_rtt {
        return Ok(conn.await?);
    }
    // For incoming connections, into_0rtt() always succeeds per quinn docs
    let (connection, _zero_rtt_accepted) = conn
        .into_0rtt()
        .map_err(|_| std::io::Error::other("failed to enable 0-RTT"))?;
    Ok(connection)
}
async fn authenticate_connection(
    connection: &quinn::Connection,
    authentication: &TuicAuthentication,
    settings: pre_auth::Settings,
    resources: &Arc<ResourceScope>,
) -> std::io::Result<(pre_auth::Pending, Option<AccessSession>)> {
    // Authentication with timeout - per sing-box reference, default 3 seconds.
    // This prevents malicious clients from holding connections open without authenticating.
    let verify = |credentials: &[u8; 48]| authentication.verify(connection, resources, credentials);
    let auth = pre_auth::authenticate(connection, verify, settings, resources);
    match timeout(AUTH_TIMEOUT, auth).await {
        Ok(Ok(pending)) => Ok(pending),
        Ok(Err(e)) => {
            connection.close(0u32.into(), b"auth failed");
            Err(e)
        }
        Err(_elapsed) => {
            error!("Authentication timeout");
            connection.close(0u32.into(), b"auth timeout");
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "authentication timeout",
            ))
        }
    }
}

async fn relay_connection(
    connection: &quinn::Connection,
    tcp_ingress: IngressService,
    open_udp: OpenUdpAssociation,
    pending: pre_auth::Pending,
    resources: &Arc<ResourceScope>,
) -> std::io::Result<()> {
    // Create a cancellation token for the entire connection lifecycle.
    // When cancelled, all spawned tasks (UDP sessions, cleanup task, heartbeat) will terminate gracefully.
    let cancel_token = CancellationToken::new();
    let _cancel_on_drop = cancel_token.clone().drop_guard();

    let sessions = Arc::new(UdpState::new(resources, open_udp));
    let heartbeat = run_heartbeat_loop(connection.clone(), cancel_token.clone());
    let tcp = tcp::run_bidirectional_loop(connection.clone(), tcp_ingress, pending.bi, resources);
    let uni = udp::run_unidirectional_loop(
        connection.clone(),
        sessions.clone(),
        cancel_token.clone(),
        pending.uni,
    );
    let datagrams = udp::run_datagram_loop(connection.clone(), sessions, cancel_token);
    tokio::try_join!(heartbeat, tcp, uni, datagrams).map(|_| ())
}
/// Sends periodic heartbeat datagrams to the client to maintain connection liveness.
/// Per sing-box reference implementation (service.go:366-380).
/// Returns an error if heartbeat fails, which will cause the connection to close.
async fn run_heartbeat_loop(
    connection: quinn::Connection,
    cancel_token: CancellationToken,
) -> std::io::Result<()> {
    let mut interval = tokio::time::interval(HEARTBEAT_INTERVAL);
    // Skip the first immediate tick
    interval.tick().await;

    loop {
        tokio::select! {
            _ = cancel_token.cancelled() => {
                return Ok(());
            }
            _ = interval.tick() => {
                // Send heartbeat datagram: [version, command_heartbeat]
                let heartbeat = bytes::Bytes::from_static(&[5, COMMAND_TYPE_HEARTBEAT]);
                if let Err(e) = connection.send_datagram(heartbeat) {
                    // Per sing-box reference, heartbeat failure should close the connection
                    return Err(std::io::Error::other(format!("heartbeat failed: {e}")));
                }
            }
        }
    }
}

async fn accept_stream<T>(
    tasks: &mut JoinSet<()>,
    accept: impl Future<Output = Result<T, quinn::ConnectionError>>,
    direction: &str,
) -> io::Result<Option<T>> {
    tokio::pin!(accept);
    loop {
        let result = tokio::select! {
            stream = &mut accept => stream,
            _ = tasks.join_next(), if !tasks.is_empty() => continue,
        };
        return match result {
            Ok(stream) => Ok(Some(stream)),
            Err(
                quinn::ConnectionError::ApplicationClosed(_)
                | quinn::ConnectionError::ConnectionClosed(_),
            ) => Ok(None),
            Err(e) => Err(io::Error::other(format!(
                "failed to accept {direction} stream: {e}"
            ))),
        };
    }
}

fn stream_capacity(resources: &ResourceScope, active: usize) -> bool {
    resources
        .limits()
        .max_streams_per_connection
        .is_none_or(|limit| active < limit)
}
fn configure_transport(
    server_config: &mut quinn::ServerConfig,
    limits: crate::config::GlobalLimits,
) -> (usize, pre_auth::Settings) {
    let settings = pre_auth::Settings::new(limits);
    let memory_bytes = crate::resources::configure_quic_with_limits(
        server_config,
        4096,
        UNI_STREAM_WINDOW,
        limits,
    );
    configure_quinn(
        Arc::get_mut(&mut server_config.transport).unwrap(),
        settings.uni_streams,
    );
    (memory_bytes, settings)
}
fn configure_quinn(transport: &mut quinn::TransportConfig, uni_streams: usize) {
    transport
        // AUTH has its own transport slot, even when application admission is one stream.
        .max_concurrent_uni_streams(((uni_streams + 1) as u32).into())
        .max_idle_timeout(Some(Duration::from_secs(60).try_into().unwrap()))
        .keep_alive_interval(Some(Duration::from_secs(15)))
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
#[derive(Clone)]
pub(crate) struct TuicAuthentication {
    credentials: TuicCredentials,
    zero_rtt_handshake: bool,
}

#[derive(Clone)]
enum TuicCredentials {
    Static { uuid: Arc<[u8]>, password: Arc<str> },
    Managed,
}

impl TuicAuthentication {
    pub(crate) fn from_config(
        protocol: crate::config::ResolvedServerProxyConfig,
    ) -> std::io::Result<Self> {
        let crate::config::ResolvedServerProxyConfig::TuicV5 {
            uuid,
            password,
            managed_users,
            zero_rtt_handshake,
        } = protocol
        else {
            unreachable!()
        };
        let credentials = Self::credentials(uuid, password, managed_users)?;
        Ok(Self {
            credentials,
            zero_rtt_handshake,
        })
    }
    fn credentials(
        uuid: Option<String>,
        password: Option<String>,
        managed_users: bool,
    ) -> std::io::Result<TuicCredentials> {
        let credentials = match (uuid, password, managed_users) {
            (Some(uuid), Some(password), false) => TuicCredentials::Static {
                uuid: crate::uuid_util::parse_uuid(&uuid)?.into(),
                password: password.into(),
            },
            (None, None, true) => TuicCredentials::Managed,
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "TUIC requires either uuid and password, or managed_users",
                ));
            }
        };
        Ok(credentials)
    }

    fn verify(
        &self,
        connection: &quinn::Connection,
        resources: &ResourceScope,
        credentials: &[u8; 48],
    ) -> std::io::Result<Option<AccessSession>> {
        match &self.credentials {
            TuicCredentials::Static { uuid, password } => {
                verify_exporter(connection, uuid, password.as_bytes(), credentials)?;
                Ok(None)
            }
            TuicCredentials::Managed => {
                let uuid = credentials
                    .first_chunk::<16>()
                    .expect("fixed TUIC credential length");
                let access = resources.inbound_access();
                let material = access
                    .tuic_credential(uuid)
                    .ok_or_else(incorrect_credentials)?;
                verify_exporter(connection, uuid, material.password(), credentials)?;
                access
                    .login(material.digest())
                    .map(Some)
                    .ok_or_else(incorrect_credentials)
            }
        }
    }
}

fn incorrect_credentials() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "incorrect credentials",
    )
}

fn verify_exporter(
    connection: &quinn::Connection,
    uuid: &[u8],
    password: &[u8],
    credentials: &[u8; 48],
) -> std::io::Result<()> {
    let mut token = [0; 32];
    connection
        .export_keying_material(&mut token, uuid, password)
        .map_err(|_| std::io::Error::other("TUIC keying material unavailable"))?;
    if bool::from(credentials[..16].ct_eq(uuid) & credentials[16..].ct_eq(&token)) {
        Ok(())
    } else {
        Err(incorrect_credentials())
    }
}

pub(crate) fn start_tuic_server(
    mut binding: crate::listener_tasks::QuicBinding,
    authentication: TuicAuthentication,
    routes: native_quic::Routes,
    factory: &crate::tcp::chain_builder::ClientTransportFactory<'_>,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    let resources = factory.resources();
    let (memory, pre_auth_settings) = configure_transport(&mut binding.config, resources.limits());
    let listeners = binding.bind(memory, resources, factory.egress())?;
    Ok(crate::listener_tasks::QuicListener::spawn(
        listeners,
        resources,
        move |conn, resources| async move {
            process_connection(routes, authentication, conn, pre_auth_settings, &resources).await
        },
    ))
}

#[cfg(test)]
mod auth_tests;
