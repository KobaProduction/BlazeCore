use std::{net::SocketAddr, sync::Arc, time::Duration};

use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::{JoinHandle, JoinSet},
    time::timeout,
};

use super::{compiled_server, fixture_settings};
use crate::{
    quic_stream::QuicStream, resolver::NativeResolver, vless::encryption::ClientEncryption,
};

const UUID: &str = "550e8400-e29b-41d4-a716-446655440000";
const LIMIT: Duration = Duration::from_secs(10);

pub(super) struct Tasks(pub(super) Vec<JoinHandle<()>>);
impl Drop for Tasks {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}
impl Tasks {
    pub(super) async fn stop(&mut self) {
        for task in self.0.drain(..) {
            task.abort();
            let _ = task.await;
        }
    }
}

pub(super) async fn echo() -> (u16, Tasks) {
    let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                _result = listener.accept() => {
                    let (mut stream, _) = _result.unwrap();
                    tasks.spawn(async move {
                        let (mut read, mut write) = stream.split();
                        let _ = tokio::io::copy(&mut read, &mut write).await;
                    });
                }
                _ = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
    });
    (port, Tasks(vec![task]))
}

mod addresses;
mod datagrams;
mod mux;
use crate::async_stream::AsyncStream;
use crate::{
    client_proxy_selector::ClientProxySelector,
    h2mux::{MUX_DESTINATION_HOST, MUX_DESTINATION_PORT},
    tcp::tcp_handler::TcpServerHandler,
    vless::{
        encryption::ServerEncryption,
        vless_server_handler::{VlessSecurity, VlessTcpServerHandler},
    },
};
use blazecore_test_support::vless::{VlessDestination, encode_vless_udp_request, parse_uuid};
async fn port() -> u16 {
    TcpListener::bind("0.0.0.0:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}
async fn listen(config: serde_json::Value) -> Tasks {
    let config = compiled_server(config);
    Tasks(
        crate::tcp::tcp_server::start_servers(
            crate::config::ResolvedConfig::Server(config),
            Arc::new(NativeResolver::new()),
            &crate::resources::test_support::new_scope(Default::default()),
        )
        .await
        .unwrap(),
    )
}
fn server(encryption: Option<Arc<ServerEncryption>>, vision: bool) -> VlessTcpServerHandler {
    VlessTcpServerHandler::new(
        UUID,
        true,
        (
            Arc::new(ClientProxySelector::new(Vec::new())),
            Arc::new(NativeResolver::new()),
        ),
        None,
        VlessSecurity { encryption, vision },
        &crate::resources::test_support::new_scope(Default::default()),
    )
    .unwrap()
}
fn mux_request() -> Vec<u8> {
    let mut request = encode_vless_udp_request(
        parse_uuid(UUID).unwrap(),
        &VlessDestination::Domain(MUX_DESTINATION_HOST.into(), MUX_DESTINATION_PORT),
    )
    .unwrap();
    request[18] = 1;
    request[17] = 18;
    request.splice(18..18, b"\x0a\x10xtls-rprx-vision".iter().copied());
    request
}
async fn send_request(
    client: tokio::io::DuplexStream,
    encryption: Option<&str>,
    request: Vec<u8>,
) -> Box<dyn AsyncStream> {
    let mut client: Box<dyn AsyncStream> = if let Some(encryption) = encryption {
        Box::new(
            ClientEncryption::new(encryption)
                .unwrap()
                .handshake(client)
                .await
                .unwrap(),
        )
    } else {
        Box::new(client)
    };
    client.write_all(&request).await.unwrap();
    client.flush().await.unwrap();
    client
}
async fn rejected(
    handler: VlessTcpServerHandler,
    encryption: Option<&str>,
    request: Vec<u8>,
    reason: &str,
) -> std::io::Error {
    let (client, server) = tokio::io::duplex(8192);
    let (result, _client) = timeout(LIMIT, async {
        tokio::join!(
            handler.setup_server_stream(Box::new(server)),
            send_request(client, encryption, request)
        )
    })
    .await
    .unwrap();
    result.err().expect(reason)
}
#[tokio::test]
async fn native_vision_rejects_h2mux_before_opening_a_stream() {
    let (encryption, decryption) = fixture_settings("random", true, &[32]);
    let encryption_server = ServerEncryption::new(&decryption, Default::default()).unwrap();
    let handler = server(Some(Arc::new(encryption_server)), true);
    let error = rejected(
        handler,
        Some(&encryption),
        mux_request(),
        "native Vision accepted H2MUX",
    )
    .await;
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(
        error.to_string(),
        "Native VLESS Vision does not support H2MUX"
    );
}

#[tokio::test]
async fn legacy_and_native_address_forms_and_empty_udp_responses() {
    addresses::exercise().await;
}

pub(super) fn request(port: u16, command: u8, flow: bool) -> Vec<u8> {
    let mut request = vec![0];
    request.extend(crate::uuid_util::parse_uuid(UUID).unwrap());
    if flow {
        request.push(18);
        request.extend_from_slice(b"\x0a\x10xtls-rprx-vision");
    } else {
        request.push(0);
    }
    request.push(command);
    request.extend_from_slice(&port.to_be_bytes());
    request.extend_from_slice(&[1, 127, 0, 0, 1]);
    request
}

#[tokio::test]
async fn non_vision_server_rejects_flow_with_backend_specific_guidance() {
    for native in [false, true] {
        let (encryption, decryption) = fixture_settings("native", false, &[32]);
        let server_encryption = native
            .then(|| Arc::new(ServerEncryption::new(&decryption, Default::default()).unwrap()));
        let handler = server(server_encryption, false);
        let error = rejected(
            handler,
            native.then_some(encryption.as_str()),
            request(443, 1, true),
            "non-Vision server accepted a flow",
        )
        .await;
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        let guidance = if native {
            "set vision: true on this VLESS server"
        } else {
            "use TLS protocol config"
        };
        assert!(error.to_string().contains(guidance), "{error}");
    }
}

#[tokio::test]
async fn h2mux_multiplexes_concurrent_streams_over_one_encrypted_connection() {
    for mode in ["native", "xorpub", "random"] {
        mux::multiplex(mode).await;
    }
}

async fn quic(decryption: String) -> (quinn::Endpoint, Tasks, u16) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    drop(socket);
    let listeners=quic_listeners(    json!({
        "addresses": [format!("127.0.0.1:{port}"), format!("127.0.0.2:{port}")],
        "transport": "quic",
        "quic_settings": {"cert": cert.cert.pem(), "key": cert.signing_key.serialize_pem(), "num_endpoints": 1},
        "protocol": {"type": "vless", "user_id": UUID, "decryption": decryption,
            "encryption_limits": {"max_sessions": 100, "max_replays": 100, "max_replays_per_session": 1}},
    })).await;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(
        quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap(),
    );
    (endpoint, listeners, port)
}
async fn quic_listeners(config: serde_json::Value) -> Tasks {
    let config = compiled_server(config);
    Tasks(
        crate::quic_server::start_quic_servers(
            config,
            Arc::new(NativeResolver::new()),
            &crate::resources::test_support::new_scope(Default::default()),
        )
        .await
        .unwrap(),
    )
}
async fn check_response(stream: &mut impl AsyncStream, target: u16, rejected: bool) {
    stream.write_all(&request(target, 1, false)).await.unwrap();
    stream.flush().await.unwrap();
    let mut response = [0; 2];
    // Even a silent destination receives the native VLESS response immediately.
    let result = stream.read_exact(&mut response).await;
    if rejected {
        assert!(result.is_err());
    } else {
        result.unwrap();
        assert_eq!(response, [0, 0]);
        stream.write_all(b"shared ticket").await.unwrap();
        stream.flush().await.unwrap();
        let mut reply = [0; 13];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"shared ticket");
    }
}
struct QuicAttempt(u8, bool, bool);
async fn quic_attempt(
    endpoint: &quinn::Endpoint,
    client: &ClientEncryption,
    port: u16,
    target: u16,
    case: QuicAttempt,
) {
    let QuicAttempt(ip, resumed, rejected) = case;
    let connection = endpoint
        .connect(SocketAddr::from(([127, 0, 0, ip], port)), "localhost")
        .unwrap()
        .await
        .unwrap();
    let (send, recv) = connection.open_bi().await.unwrap();
    let mut stream = client
        .handshake(QuicStream::from(send, recv))
        .await
        .unwrap();
    assert_eq!(stream.is_resumed(), resumed);
    check_response(&mut stream, target, rejected).await;
    drop(stream);
    connection.close(0u32.into(), b"done");
}
#[tokio::test]
async fn raw_quic_bind_addresses_share_tickets_and_capacity() {
    let (encryption, decryption) = fixture_settings("random", true, &[32]);
    let client = ClientEncryption::new(&encryption).unwrap();
    let (endpoint, mut listeners, port) = quic(decryption).await;
    let (target, mut echo) = echo().await;
    timeout(LIMIT, async {
        for case in [
            QuicAttempt(1, false, false),
            QuicAttempt(2, true, false),
            QuicAttempt(1, true, true),
            QuicAttempt(2, false, false),
        ] {
            quic_attempt(&endpoint, &client, port, target, case).await;
        }
    })
    .await
    .unwrap();
    endpoint.close(0u32.into(), b"done");
    endpoint.wait_idle().await;
    listeners.stop().await;
    echo.stop().await;
}

#[tokio::test]
async fn encrypted_xudp_control_empty_and_multiple_sessions_and_udp_flow_rejection() {
    datagrams::exercise().await;
}
