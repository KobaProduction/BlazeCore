use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::resources::Budget;
use bytes::Bytes;
use tokio::time::timeout;

use crate::config::GlobalLimits;
use crate::resources::ResourceScope;
type Connections = (quinn::Connection, quinn::Connection);
type Endpoints = (QuicEndpoint, QuicEndpoint);
mod reservations;
mod runtime;

async fn wait_for_slot(budget: &Arc<Budget>) -> BudgetPermit {
    loop {
        if let Some(permit) = budget.acquire(1) {
            return permit;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

fn configs() -> (quinn::ClientConfig, quinn::ServerConfig) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let server_config = quinn::ServerConfig::with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
    )
    .unwrap();
    let client_config = quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
    (client_config, server_config)
}

/// Plain quinn endpoints on loopback whose client trusts the server's self-signed
/// `localhost` certificate.
pub(crate) fn test_endpoints() -> (quinn::Endpoint, quinn::Endpoint) {
    test_endpoints_with_config(|_| {})
}

pub(crate) fn test_endpoints_with_config(
    configure: impl FnOnce(&mut quinn::ServerConfig),
) -> (quinn::Endpoint, quinn::Endpoint) {
    let (client_config, mut server_config) = configs();
    configure(&mut server_config);
    let server = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(client_config);
    (server, client)
}

fn endpoints() -> (QuicEndpoint, QuicEndpoint) {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (client_config, server_config) = configs();
    endpoints_with_configs(client_config, server_config, 1, &resources)
}

fn endpoints_with_configs(
    client_config: quinn::ClientConfig,
    server_config: quinn::ServerConfig,
    memory_bytes: usize,
    resources: &Arc<crate::resources::ResourceScope>,
) -> (QuicEndpoint, QuicEndpoint) {
    let server = QuicEndpoint::new(
        Some(server_config),
        std::net::UdpSocket::bind("0.0.0.0:0").unwrap(),
        memory_bytes,
        resources.clone(),
    )
    .unwrap();
    let mut client = QuicEndpoint::new(
        None,
        std::net::UdpSocket::bind("0.0.0.0:0").unwrap(),
        memory_bytes,
        resources.clone(),
    )
    .unwrap();
    client.set_default_client_config(client_config);
    (client, server)
}

fn loopback(server: &QuicEndpoint) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], server.local_addr().unwrap().port()))
}
async fn with_reservation(
    client: &quinn::Endpoint,
    server: &QuicEndpoint,
    budget: &Arc<Budget>,
) -> Connections {
    let address = loopback(server);
    let (client_conn, server_conn) = tokio::join!(
        async { client.connect(address, "localhost").unwrap().await.unwrap() },
        async {
            server
                .accept()
                .await
                .unwrap()
                .accept_with_memory(budget.acquire(1).unwrap())
                .unwrap()
                .await
                .unwrap()
        },
    );
    (client_conn, server_conn)
}
#[tokio::test]
async fn pending_handshake_backlog_does_not_limit_active_connections() {
    let (client, server) = backlog_endpoints();
    let pending = fill_queue(&client, &server).await;
    let extra = client.connect(loopback(&server), "localhost").unwrap();
    assert!(
        timeout(Duration::from_secs(1), server.accept())
            .await
            .is_err(),
        "pending handshakes exceeded the transport backlog",
    );

    let active = accept_all(&server, pending, extra).await;
    assert_active(&active).await;
    client.close(0u32.into(), b"done");
    server.close(0u32.into(), b"done");
    drop(active);
}

fn backlog_endpoints() -> (quinn::Endpoint, QuicEndpoint) {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (client_config, mut server_config) = configs();
    let memory_bytes = crate::resources::configure_quic_with_limits(
        &mut server_config,
        100,
        0,
        resources.limits(),
    );
    let server = QuicEndpoint::new(
        Some(server_config),
        std::net::UdpSocket::bind("0.0.0.0:0").unwrap(),
        memory_bytes,
        resources.clone(),
    )
    .unwrap();
    let mut client = quinn::Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
    client.set_default_client_config(client_config);
    (client, server)
}
type Handshakes = Vec<(quinn::Connecting, Incoming)>;
async fn fill_queue(client: &quinn::Endpoint, server: &QuicEndpoint) -> Handshakes {
    let address = SocketAddr::from(([127, 0, 0, 1], server.local_addr().unwrap().port()));
    let mut pending = Vec::new();
    timeout(Duration::from_secs(5), async {
        for _ in 0..128 {
            let connecting = client.connect(address, "localhost").unwrap();
            let incoming = server.accept().await.unwrap();
            // Holding Incoming without accepting it keeps its transport backlog slot.
            pending.push((connecting, incoming));
        }
    })
    .await
    .unwrap();
    pending
}
async fn accept_all(
    server: &QuicEndpoint,
    pending: Handshakes,
    extra: quinn::Connecting,
) -> Vec<Connections> {
    let mut active = Vec::new();
    timeout(Duration::from_secs(10), async {
        for (connecting, incoming) in pending {
            let (connected, accepted) = tokio::join!(connecting, incoming.accept().unwrap());
            active.push((connected.unwrap(), accepted.unwrap()));
        }
        let incoming = server.accept().await.unwrap();
        let (connected, accepted) = tokio::join!(extra, incoming.accept().unwrap());
        active.push((connected.unwrap(), accepted.unwrap()));
    })
    .await
    .unwrap();
    active
}
async fn assert_active(active: &[Connections]) {
    assert_eq!(active.len(), 129);
    for (connected, accepted) in [&active[0], active.last().unwrap()] {
        connected
            .send_datagram(Bytes::from_static(b"active"))
            .unwrap();
        assert_eq!(
            timeout(Duration::from_secs(5), accepted.read_datagram())
                .await
                .unwrap()
                .unwrap(),
            b"active"[..],
        );
    }
}
#[tokio::test]
async fn endpoint_reservations_survive_window_reload() {
    if std::env::var_os("BLAZECORE_QUIC_RELOAD_TEST_CHILD").is_none() {
        blazecore_test_support::isolated::run_isolated(
            "quic_endpoint::tests::endpoint_reservations_survive_window_reload",
            "BLAZECORE_QUIC_RELOAD_TEST_CHILD",
            "1",
        );
        return;
    }

    let resources = crate::resources::test_support::new_scope(GlobalLimits::default());
    resources.configure(GlobalLimits::default()).unwrap();
    let large = configured(&resources);
    shrink(&resources);
    let small = configured(&resources);
    assert_refused(&large.0, &small.1);
    refuse_incoming(&small.0, &large.1).await;
    assert_eq!(resources.snapshot().quic_buffer_bytes.active, 0);
    check_reload(&resources, &small.0, &small.1).await;
}
fn configured(resources: &Arc<ResourceScope>) -> Endpoints {
    let (mut client_config, mut server_config) = configs();
    let memory_bytes = crate::resources::configure_quic_with_limits(
        &mut server_config,
        100,
        0,
        resources.limits(),
    );
    let mut transport = quinn::TransportConfig::default();
    assert_eq!(
        crate::resources::configure_quic_transport_with_limits(&mut transport, resources.limits()),
        memory_bytes,
    );
    client_config.transport_config(Arc::new(transport));
    endpoints_with_configs(client_config, server_config, memory_bytes, resources)
}
fn shrink(resources: &Arc<ResourceScope>) {
    resources
        .configure(GlobalLimits {
            quic_memory_bytes: Some(1 << 20),
            quic_receive_window: 65536,
            quic_send_window: 65536,
            quic_stream_window: 16384,
            ..Default::default()
        })
        .unwrap();
}
fn assert_refused(large_client: &QuicEndpoint, small_server: &QuicEndpoint) {
    let small_address = loopback(small_server);
    assert_eq!(
        large_client
            .connect(small_address, "localhost")
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::ConnectionRefused,
    );
}
async fn refuse_incoming(small_client: &QuicEndpoint, large_server: &QuicEndpoint) {
    let large_address = loopback(large_server);
    let connecting = small_client.connect(large_address, "localhost").unwrap();
    let incoming = timeout(Duration::from_secs(5), large_server.accept())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        incoming.accept().err().unwrap().kind(),
        io::ErrorKind::ConnectionRefused,
    );
    let client_result = timeout(Duration::from_secs(5), connecting).await.unwrap();
    assert!(client_result.is_err());
    timeout(Duration::from_secs(5), small_client.wait_idle())
        .await
        .unwrap();
}
async fn check_reload(
    resources: &Arc<ResourceScope>,
    small_client: &QuicEndpoint,
    small_server: &QuicEndpoint,
) {
    let small_reservation = 2 * 65536 + (512 << 10);
    resources
        .configure(GlobalLimits {
            quic_memory_bytes: Some(2 * small_reservation),
            ..Default::default()
        })
        .unwrap();
    let (client, server) = connect_small(small_client, small_server).await;
    assert_eq!(
        resources.snapshot().quic_buffer_bytes.active,
        2 * small_reservation,
    );
    client.close(0u32.into(), b"done");
    drop((client, server));
    wait_idle(small_client, small_server).await;
    assert_eq!(resources.snapshot().quic_buffer_bytes.active, 0);
}
async fn wait_idle(small_client: &QuicEndpoint, small_server: &QuicEndpoint) {
    timeout(Duration::from_secs(5), async {
        tokio::join!(small_client.wait_idle(), small_server.wait_idle());
    })
    .await
    .unwrap();
}
async fn connect_small(small_client: &QuicEndpoint, small_server: &QuicEndpoint) -> Connections {
    let small_address = loopback(small_server);
    timeout(Duration::from_secs(5), async {
        let dial = small_client.connect(small_address, "localhost").unwrap();
        let accept = async {
            let incoming = small_server.accept().await.unwrap();
            incoming.accept().unwrap().await.unwrap()
        };
        let (client, server) = tokio::join!(dial, accept);
        (client.unwrap(), server)
    })
    .await
    .unwrap()
}
