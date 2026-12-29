use super::{Process, available_address, reserve_address};
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_util::task::AbortOnDropHandle;

const SECRET: &str = "controller-test-secret";

#[tokio::test]
async fn controller_accept_recovers_after_descriptor_exhaustion() {
    exhaustion::recover().await
}

async fn request_io<T>(
    stream: T,
    method: &str,
    path: &str,
    body: Value,
    headers: &[(&str, &str)],
) -> (u16, hyper::HeaderMap, Value)
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    timeout(Duration::from_secs(5), async {
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        let _driver = AbortOnDropHandle::new(tokio::spawn(connection));
        let request = build_request(method, path, headers, body);
        let response = sender.send_request(request).await.unwrap();
        read_response(response).await
    })
    .await
    .unwrap()
}

async fn api(address: SocketAddr, method: &str, path: &str, body: Value) -> (u16, Value) {
    let stream = TcpStream::connect(address).await.unwrap();
    let (status, _, value) = request_io(
        stream,
        method,
        path,
        body,
        &[("Authorization", &format!("Bearer {SECRET}"))],
    )
    .await;
    (status, value)
}

fn last_delay(proxy: &Value) -> &Value {
    &proxy["history"].as_array().unwrap().last().unwrap()["delay"]
}

async fn websocket(address: SocketAddr) -> hyper_tungstenite::WebSocketStream<TcpStream> {
    websocket_path(address, "/connections?interval=250").await
}

async fn websocket_path(
    address: SocketAddr,
    path: &str,
) -> hyper_tungstenite::WebSocketStream<TcpStream> {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let separator = if path.contains('?') { '&' } else { '?' };
    stream.write_all(format!("GET {path}{separator}token={SECRET} HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").as_bytes()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    assert!(
        head.starts_with(b"HTTP/1.1 101"),
        "{}",
        String::from_utf8_lossy(&head)
    );
    hyper_tungstenite::WebSocketStream::from_raw_socket(
        stream,
        hyper_tungstenite::tungstenite::protocol::Role::Client,
        None,
    )
    .await
}

async fn frame(ws: &mut hyper_tungstenite::WebSocketStream<TcpStream>) -> Value {
    let message = timeout(Duration::from_secs(3), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    serde_json::from_str(message.to_text().unwrap()).unwrap()
}

async fn egress(marker: u8) -> (SocketAddr, AbortOnDropHandle<()>) {
    let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let address = SocketAddr::from(([127, 0, 0, 1], listener.local_addr().unwrap().port()));
    let task = tokio::spawn(async move {
        let mut sessions = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _accepted = listener.accept() => {
                    let (socket, _) = _accepted.unwrap();
                    sessions.spawn(egress_connection(socket,marker));
                }
                _ = sessions.join_next(), if !sessions.is_empty() => {}
            }
        }
    });
    (address, AbortOnDropHandle::new(task))
}

async fn flow(entry: SocketAddr, marker: u8) -> TcpStream {
    let mut stream =
        blazecore_test_support::wireguard::connect(entry.port(), "192.0.2.100:80".parse().unwrap())
            .await
            .unwrap();
    check_flow(&mut stream, marker).await;
    stream
}

async fn check_flow(stream: &mut TcpStream, marker: u8) {
    stream.write_all(b"ping").await.unwrap();
    let mut bytes = [0; 4];
    timeout(Duration::from_secs(3), stream.read_exact(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bytes, [marker, b'i', b'n', b'g']);
}

struct Fixture {
    directory: tempfile::TempDir,
    config: Value,
    api: SocketAddr,
    entry: SocketAddr,
    reservations: Option<[std::net::TcpListener; 2]>,
    _egress: Vec<AbortOnDropHandle<()>>,
}

impl Fixture {
    fn outbound_mut(&mut self) -> &mut Value {
        self.config
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|entry| entry["client_group"] == "outbound")
            .unwrap()
    }

    fn tcp_controller_mut(&mut self) -> &mut Value {
        self.config
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|entry| entry.get("clash_api_address").is_some())
            .unwrap()
    }

    async fn new() -> Self {
        let (east, east_task) = egress(b'E').await;
        let (west, west_task) = egress(b'W').await;
        let directory = tempfile::tempdir().unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let (api_listener, api) = reserve_address();
        let (entry_listener, entry) = reserve_address();
        let config = controller_config(&directory, entry, api, east, west);
        Self {
            directory,
            config,
            api,
            entry,
            reservations: Some([api_listener, entry_listener]),
            _egress: vec![east_task, west_task],
        }
    }
    fn write(&self) {
        std::fs::write(
            self.directory.path().join("config.json"),
            blazecore_test_support::config::to_string(&self.config).unwrap(),
        )
        .unwrap();
    }
    async fn start(&mut self) -> Process {
        self.write();
        drop(self.reservations.take());
        let mut process =
            Process::start(&self.directory.path().join("config.json"), &["--no-reload"]);
        process.wait_for("Servers ready").await;
        process
    }
    async fn stop(&self, process: &mut Process) {
        process.signal(libc::SIGTERM);
        assert!(process.exit().await.success());
    }
    async fn selected(&self) -> Value {
        api(self.api, "GET", "/proxies/outbound", Value::Null)
            .await
            .1["now"]
            .clone()
    }
    async fn select(&self, name: &str) {
        assert_eq!(
            api(self.api, "PUT", "/proxies/outbound", json!({"name":name}))
                .await
                .0,
            204
        );
    }
}

#[tokio::test]
async fn fixture_reserves_distinct_listener_ports_until_startup() {
    let mut fixture = Fixture::new().await;
    assert_ne!(fixture.api.port(), fixture.entry.port());
    for address in [fixture.api, fixture.entry] {
        assert_eq!(
            std::net::TcpListener::bind(("0.0.0.0", address.port()))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::AddrInUse
        );
    }
    for _ in 0..2 {
        let mut process = fixture.start().await;
        assert!(fixture.reservations.is_none());
        assert_eq!(
            api(fixture.api, "GET", "/version", Value::Null).await.0,
            200
        );
        drop(flow(fixture.entry, b'E').await);
        fixture.stop(&mut process).await;
    }
}

#[tokio::test]
async fn url_test_routes_without_controller_and_can_be_removed_on_reload() {
    reload::remove_url_test().await
}

#[tokio::test]
async fn failed_activation_restores_control_generation_and_selection() {
    reload::restore_selection().await
}

#[tokio::test]
async fn managed_selector_closes_old_stream_without_restarting_listener() {
    reload::close_stream().await
}

#[tokio::test]
async fn selectors_change_real_traffic_and_restore_after_restart() {
    selectors::restore().await
}

#[tokio::test]
async fn chain_choices_route_probe_and_restore_as_whole_paths() {
    chains::restore().await
}

#[tokio::test]
async fn rule_level_chains_rotate_udp_payloads_over_only_eligible_paths() {
    udp::rotate_paths().await
}

#[tokio::test]
async fn variable_length_udp_choices_pin_associations_and_fail_closed() {
    udp::pin_paths().await
}

#[tokio::test]
async fn auth_errors_rules_providers_and_outbound_probes() {
    authorization::probe().await
}

#[tokio::test]
async fn controller_dispatch_preserves_preflight_and_error_ordering() {
    authorization::dispatch().await
}

#[tokio::test]
async fn wildcard_cors_preserves_authentication_and_preflight_restrictions() {
    authorization::cors().await
}

#[tokio::test]
async fn defaults_follow_config_without_cache_writes_and_controller_changes_reject_reload() {
    reload::reject_controller().await
}

#[tokio::test]
async fn udp_payload_totals_and_destination_cancellation_are_isolated() {
    udp::isolate_destinations().await
}

#[tokio::test]
async fn stalled_requests_release_shared_connection_budget() {
    streams::release_budget().await
}

#[tokio::test]
async fn websocket_ping_before_first_frame_preserves_snapshot() {
    streams::preserve_snapshot().await
}

#[tokio::test]
async fn shared_rates_live_connection_snapshots_and_ndjson_streams() {
    streams::shared_rates().await
}

#[tokio::test]
async fn failed_save_keeps_routing_and_streams_real_logs_in_both_formats() {
    streams::save_failure().await
}

#[tokio::test]
async fn layered_and_multiplexed_tcp_counts_payload_and_cancels_only_one_stream() {
    layers::cancel_stream().await
}
#[path = "clash_api/inbound_access.rs"]
mod inbound_access;

#[path = "clash_api/runtime_config.rs"]
pub(crate) mod runtime_config;

#[path = "clash_api/exhaustion.rs"]
mod exhaustion;

#[path = "clash_api/reload.rs"]
mod reload;

#[path = "clash_api/balancing.rs"]
mod balancing;

#[path = "clash_api/selectors.rs"]
mod selectors;

#[path = "clash_api/chains.rs"]
mod chains;

#[path = "clash_api/udp.rs"]
mod udp;

#[path = "clash_api/authorization.rs"]
mod authorization;

#[path = "clash_api/streams.rs"]
mod streams;

#[path = "clash_api/layers.rs"]
mod layers;

fn controller_config(
    directory: &tempfile::TempDir,
    entry: std::net::SocketAddr,
    api: std::net::SocketAddr,
    east: std::net::SocketAddr,
    west: std::net::SocketAddr,
) -> Value {
    json!([
        {"clash_api_address":format!("0.0.0.0:{}", api.port()), "secret":SECRET, "cors_origins":["https://dashboard.example"]},
        {"clash_api_path":directory.path().join("api.sock"), "secret":SECRET},
        {"cache_file_path":directory.path().join("cache.db")},
        {"client_group":"outbound", "type":"selector", "default":"east", "client_chains":[
            {"chain": [{"name":"east", "address":east.to_string(), "protocol":{"type":"socks"}}]},
            {"chain": [{"name":"west", "address":west.to_string(), "protocol":{"type":"socks"}}]}
        ]},
        {"name":"local-socks", "address":format!("0.0.0.0:{}", entry.port()), "protocol":{"type":"socks"}, "rules":[{"mask":"0.0.0.0/0", "action":"allow", "client_chain":"outbound"}]}
    ])
}

async fn egress_connection(mut socket: tokio::net::TcpStream, marker: u8) -> std::io::Result<()> {
    read_greeting(&mut socket).await?;
    let mut first = true;
    let mut buffer = [0; 4096];
    loop {
        let count = socket.read(&mut buffer).await?;
        if count == 0 {
            return Ok(());
        }
        if first && buffer[..count].starts_with(b"HEAD ") {
            return socket
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await;
        }
        first = false;
        buffer[0] = marker;
        socket.write_all(&buffer[..count]).await?;
    }
}

async fn read_greeting(socket: &mut tokio::net::TcpStream) -> std::io::Result<()> {
    let mut greeting = [0; 3];
    socket.read_exact(&mut greeting).await?;
    assert_eq!(greeting, [5, 1, 0]);
    socket.write_all(&[5, 0]).await?;
    let mut header = [0; 4];
    socket.read_exact(&mut header).await?;
    let length = match header[3] {
        1 => 4,
        4 => 16,
        3 => socket.read_u8().await? as usize,
        _ => panic!("invalid address"),
    };
    socket.read_exact(&mut vec![0; length + 2]).await?;
    socket.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    Ok(())
}

fn build_request(
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Value,
) -> hyper::Request<Full<Bytes>> {
    let mut request = hyper::Request::builder()
        .method(method)
        .uri(path)
        .header("Host", "localhost");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request
        .body(Full::new(Bytes::from(if body.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(&body).unwrap()
        })))
        .unwrap()
}

async fn read_response(
    response: hyper::Response<hyper::body::Incoming>,
) -> (u16, hyper::HeaderMap, Value) {
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        headers,
        if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        },
    )
}
