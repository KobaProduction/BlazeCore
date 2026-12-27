use super::*;
use crate::tcp::tcp_client_handler_factory::create_test_selector;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
mod commands;
mod early;
mod pressure;

const UUID: [u8; 16] = [0x55; 16];
const PASSWORD: &str = "tuic-password";

struct Peer {
    connection: quinn::Connection,
    server: tokio::task::JoinHandle<std::io::Result<()>>,
    _endpoints: (quinn::Endpoint, quinn::Endpoint),
}

async fn connect(selector: Arc<ClientProxySelector>) -> Peer {
    connect_with_resolver(selector, Arc::new(crate::resolver::NativeResolver::new())).await
}

async fn connect_with_resolver(
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
) -> Peer {
    let resources =
        crate::resources::test_support::new_scope(crate::config::GlobalLimits::default());
    connect_with_scope(selector, resolver, resources.limits(), &resources).await
}

async fn connect_with_scope(
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    limits: crate::config::GlobalLimits,
    resources: &Arc<ResourceScope>,
) -> Peer {
    let resources = Arc::clone(resources);
    let mut settings = pre_auth::Settings::new(limits);
    let (server, client) = crate::quic_endpoint::test_endpoints_with_config(|config| {
        settings = configure_transport(config, limits).1;
    });
    let address = server.local_addr().unwrap();
    let routes = native_quic::Routes {
        open_udp: routed_association_opener(selector.clone(), resolver.clone(), &resources),
        tcp_ingress: IngressCapability::from(selector).bind(resolver),
    };
    let server_task = tokio::spawn(serve(server.clone(), routes, settings, resources));
    let connection = client.connect(address, "localhost").unwrap().await.unwrap();
    Peer {
        connection,
        server: server_task,
        _endpoints: (server, client),
    }
}
async fn serve(
    accepting: quinn::Endpoint,
    routes: native_quic::Routes,
    settings: pre_auth::Settings,
    resources: Arc<ResourceScope>,
) -> io::Result<()> {
    let incoming = accepting.accept().await.unwrap();
    process_connection(
        routes,
        TuicAuthentication {
            credentials: TuicCredentials::Static {
                uuid: Arc::from(UUID.as_slice()),
                password: PASSWORD.into(),
            },
            zero_rtt_handshake: false,
        },
        incoming.accept().unwrap(),
        settings,
        &resources,
    )
    .await
}
async fn send_uni(connection: &quinn::Connection, bytes: &[u8]) {
    let mut stream = connection.open_uni().await.unwrap();
    stream.write_all(bytes).await.unwrap();
    stream.finish().unwrap();
}

fn authenticate_command(connection: &quinn::Connection, password: &str) -> Vec<u8> {
    let mut token = [0; 32];
    connection
        .export_keying_material(&mut token, &UUID, password.as_bytes())
        .unwrap();
    let mut command = vec![5, COMMAND_TYPE_AUTHENTICATE];
    command.extend_from_slice(&UUID);
    command.extend_from_slice(&token);
    command
}

fn packet(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![5, COMMAND_TYPE_PACKET, 0, 1, 0, 1, 1, 0];
    bytes.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    bytes.extend_from_slice(&serialize_address(&NetLocation::from_ip_addr(
        target.ip(),
        target.port(),
    )));
    bytes.extend_from_slice(payload);
    bytes
}

async fn direct_peer(limits: crate::config::GlobalLimits) -> Peer {
    let resources =
        crate::resources::test_support::new_scope(crate::config::GlobalLimits::default());
    direct_peer_with_scope(limits, &resources).await
}

async fn direct_peer_with_scope(
    limits: crate::config::GlobalLimits,
    resources: &Arc<ResourceScope>,
) -> Peer {
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let selector = Arc::new(
        crate::tcp::tcp_client_handler_factory::create_test_selector(
            vec![crate::config::ResolvedRuleConfig::default()],
            resolver.clone(),
            resources,
        )
        .unwrap(),
    );
    connect_with_scope(selector, resolver, limits, resources).await
}

async fn tcp_roundtrip(peer: &Peer) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (mut send, mut recv) = peer.connection.open_bi().await.unwrap();
    let mut request = vec![5, COMMAND_TYPE_CONNECT];
    let address = listener.local_addr().unwrap();
    request.extend_from_slice(&serialize_address(&NetLocation::from_ip_addr(
        address.ip(),
        address.port(),
    )));
    request.extend_from_slice(b"hello");
    send.write_all(&request).await.unwrap();
    send.finish().unwrap();
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut data = Vec::new();
    socket.read_to_end(&mut data).await.unwrap();
    assert_eq!(data, b"hello");
    socket.write_all(&data).await.unwrap();
    socket.shutdown().await.unwrap();
    assert_eq!(recv.read_to_end(1024).await.unwrap(), b"hello");
}

async fn authenticate(peer: &Peer) {
    send_uni(
        &peer.connection,
        &authenticate_command(&peer.connection, PASSWORD),
    )
    .await;
}
async fn close(peer: Peer) {
    peer.connection.close(0u32.into(), b"done");
    let _ = peer.server.await;
}
#[test]
fn pre_auth_pressure_and_cleanup_release_stream_permits() {
    if std::env::var_os("BLAZECORE_TUIC_PRESSURE_CHILD").is_none() {
        return isolate_pressure();
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(pressure::run());
}
fn isolate_pressure() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tuic_server::auth_tests::pre_auth_pressure_and_cleanup_release_stream_permits",
            "--quiet",
        ])
        .env("BLAZECORE_TUIC_PRESSURE_CHILD", "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("test result: ok. 1 passed;"));
}
