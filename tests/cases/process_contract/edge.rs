//! Public TCP listener -> SNI passthrough or TLS termination -> independent inbounds.
use std::{io, net::SocketAddr, path::Path, time::Duration};

use blazecore_test_support::{test_servers::start_tcp_stream_echo_server, xray::connect};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_util::task::AbortOnDropHandle;

use super::Process;
#[path = "edge/config.rs"]
mod config;
#[path = "edge/direct.rs"]
mod direct;
#[path = "edge/reload.rs"]
mod reload;
use config::Graph;

const SECRET: &str = "edge-controller-test";
const HEADER: &[u8] = b"PROXY TCP4 192.0.2.77 198.51.100.1 49512 443\r\n";

#[tokio::test]
async fn shared_port_routes_independent_reality_keys_and_terminated_xhttp_paths() {
    timeout(Duration::from_secs(60), exercise(Graph::new))
        .await
        .expect("shared TCP listener timed out");
}

#[tokio::test]
async fn internal_inbounds_preserve_reality_keys_xhttp_paths_and_proxy_identity() {
    timeout(Duration::from_secs(60), exercise(Graph::internal))
        .await
        .expect("internal inbounds timed out");
}

async fn exercise(build: fn(SocketAddr) -> Graph) {
    let echo = start_tcp_stream_echo_server("127.0.0.1", 0).await.unwrap();
    let target = echo.local_addr();
    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut graph = build(gateway.local_addr().unwrap());
    let _gateway = AbortOnDropHandle::new(tokio::spawn(proxy(gateway, graph.edge)));
    let files = tempfile::tempdir().unwrap();
    let path = files.path().join("edge.json");
    save(&path, &graph.document);
    graph.release();
    let mut core = Process::start(&path, &[]);
    core.wait_for("Servers ready").await;
    let mut red = tunnel(&graph, "red", target).await;
    check_routes(&graph, target).await;
    reject_reload(&mut core, &path, &graph).await;
    exchange(&mut red, b"still active").await;
    drop(tunnel(&graph, "blue", target).await);
}

async fn check_routes(graph: &Graph, target: SocketAddr) {
    for name in ["blue", "one", "two"] {
        drop(tunnel(graph, name, target).await);
    }
    let failure = timeout(
        Duration::from_secs(8),
        connect(graph.entry("wrong"), target),
    )
    .await;
    assert!(
        failure.expect("wrong-key handshake stalled").is_err(),
        "blue key accepted for red SNI"
    );
    http_responses(graph.edge, &graph.tls, "site.test").await;
    reject_handshake(graph, "site.test", false).await;
    reject_handshake(graph, "unmatched.test", true).await;
}

fn save(path: &Path, document: &Value) {
    let mut file = tempfile::NamedTempFile::new_in(path.parent().unwrap()).unwrap();
    serde_json::to_writer(&mut file, document).unwrap();
    file.persist(path).unwrap();
}

async fn reject_reload(core: &mut Process, path: &Path, graph: &Graph) {
    let mut bad = graph.document.clone();
    bad["inbounds"]["edge"]["protocol"]["passthrough_targets"]["blue.test"]["inbound"] =
        json!("absent");
    save(path, &bad);
    core.wait_for("Reload rejected; current servers retained")
        .await;
}

// Model an upstream load balancer. Both handoff modes must preserve its PROXY metadata.
async fn proxy(listener: TcpListener, edge: SocketAddr) {
    let mut sessions = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            result = listener.accept() => {
                let (client, _) = result.unwrap();
                sessions.spawn(relay(client, edge));
            }
            _ = sessions.join_next(), if !sessions.is_empty() => {}
        }
    }
}

async fn relay(mut client: TcpStream, edge: SocketAddr) -> io::Result<()> {
    let mut server = TcpStream::connect(edge).await?;
    server.write_all(HEADER).await?;
    tokio::io::copy_bidirectional(&mut client, &mut server).await?;
    Ok(())
}

async fn tunnel(graph: &Graph, name: &str, target: SocketAddr) -> TcpStream {
    timeout(Duration::from_secs(10), async {
        let mut client = connect(graph.entry(name), target)
            .await
            .unwrap_or_else(|error| panic!("{name} CONNECT failed: {error}"));
        exchange(&mut client, name.as_bytes()).await;
        verify_source(graph.api, name, target.port()).await;
        client
    })
    .await
    .unwrap_or_else(|_| panic!("no round trip through {name}"))
}

async fn exchange(client: &mut TcpStream, payload: &[u8]) {
    client.write_all(payload).await.unwrap();
    let mut received = vec![0; payload.len()];
    client.read_exact(&mut received).await.unwrap();
    assert_eq!(received, payload);
}

async fn verify_source(api: SocketAddr, name: &str, port: u16) {
    let stream = TcpStream::connect(api).await.unwrap();
    let request = Request::get("/connections")
        .header("Host", "localhost")
        .header("Authorization", format!("Bearer {SECRET}"))
        .body(Empty::new())
        .unwrap();
    let response = get(stream, request).await;
    assert_eq!(response.status(), 200);
    let snapshot: Value = serde_json::from_slice(response.body()).unwrap();
    let flows = snapshot["connections"].as_array().unwrap();
    let destination = port.to_string();
    let metadata = flows
        .iter()
        .map(|flow| &flow["metadata"])
        .find(|row| row["inboundName"] == name && row["destinationPort"] == destination)
        .unwrap_or_else(|| panic!("no active flow for {name}"));
    assert_eq!(metadata["sourceIP"], "192.0.2.77");
    assert_eq!(metadata["sourcePort"], "49512");
}

async fn get<S>(stream: S, request: Request<Empty<Bytes>>) -> Response<Bytes>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut client, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    let _driver = AbortOnDropHandle::new(tokio::spawn(connection));
    let response = client.send_request(request).await.unwrap();
    let (parts, body) = response.into_parts();
    Response::from_parts(parts, body.collect().await.unwrap().to_bytes())
}

async fn http_responses(edge: SocketAddr, tls: &TlsConnector, name: &'static str) {
    let redirect = request(edge, tls, name, "/site").await;
    assert_eq!(redirect.status(), 302);
    assert_eq!(
        redirect.headers()["location"],
        "https://example.net/welcome"
    );
    let missing = request(edge, tls, name, "/one-more").await;
    assert_eq!(missing.status(), 404);
    assert!(!missing.headers().contains_key("location"));
}

async fn tls_stream(
    edge: SocketAddr,
    tls: &TlsConnector,
    name: &'static str,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut socket = TcpStream::connect(edge).await.unwrap();
    socket.set_nodelay(true).unwrap();
    socket.write_all(HEADER).await.unwrap();
    tls.connect(name.try_into().unwrap(), socket).await.unwrap()
}

async fn request(
    edge: SocketAddr,
    tls: &TlsConnector,
    name: &'static str,
    path: &str,
) -> Response<Bytes> {
    let stream = tls_stream(edge, tls, name).await;
    let request = Request::get(path)
        .header("host", name)
        .body(Empty::new())
        .unwrap();
    get(stream, request).await
}

async fn reject_handshake(graph: &Graph, name: &'static str, with_proxy: bool) {
    let mut socket = TcpStream::connect(graph.edge).await.unwrap();
    if with_proxy {
        socket.write_all(HEADER).await.unwrap();
    }
    let handshake = graph.tls.connect(name.try_into().unwrap(), socket);
    assert!(
        timeout(Duration::from_secs(3), handshake)
            .await
            .unwrap()
            .is_err()
    );
}
