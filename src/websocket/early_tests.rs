use super::*;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Context;
use std::time::Duration;

use futures::task::{ArcWake, waker};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use crate::async_stream::AsyncPing;
use crate::async_stream::test_streams::FlushGatedStream;
use crate::client_proxy_selector::ClientProxySelector;

const BAD_REQUEST_RESPONSE: &str =
    "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

fn handshake_options(max: usize, header: Option<&str>) -> Arc<ClientHandshake> {
    Arc::new(ClientHandshake {
        authority: "example.test:80".into(),
        matching_path: Some("/ws".into()),
        matching_headers: Some(FxHashMap::from_iter([(
            "Host".into(),
            "example.test".into(),
        )])),
        ping_type: WebsocketPingType::PingFrame,
        early_data: EarlyData::new(max, header),
    })
}

fn request(path: &str, extra: &str) -> Vec<u8> {
    format!(
        concat!(
            "GET {path} HTTP/1.1\r\n",
            "Host: example.test\r\n",
            "Connection: Upgrade\r\n",
            "Upgrade: websocket\r\n",
            "Sec-WebSocket-Version: 13\r\n",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
            "{extra}\r\n",
        ),
        path = path,
        extra = extra,
    )
    .into_bytes()
}

fn early_request(header: Option<&str>, encoded: &str) -> Vec<u8> {
    match header {
        Some(name) => request("/ws", &format!("{name}: {encoded}\r\n")),
        None => request(&format!("/ws{encoded}"), ""),
    }
}

#[tokio::test]
async fn parsed_headers_preserve_first_colon_and_case_insensitive_duplicates() {
    let (mut peer, server) = tokio::io::duplex(8192);
    peer.write_all(&request(
        "/ws",
        "X-Value: first:value\r\nx-VALUE:  final:value  \r\n",
    ))
    .await
    .unwrap();
    let mut server: Box<dyn AsyncStream> = Box::new(server);
    let parsed = ParsedHttpData::parse(&mut server).await.unwrap();
    assert_eq!(parsed.headers["x-value"], "first:value, final:value");
    assert_eq!(parsed.duplicates, HashSet::from(["x-value".into()]));

    peer.write_all(&request("/ws", "missing separator\r\n"))
        .await
        .unwrap();
    let error = ParsedHttpData::parse(&mut server).await.err().unwrap();
    assert_eq!(error.to_string(), "invalid http header line");
}

#[path = "early_tests/limits.rs"]
mod limits;
#[tokio::test]
async fn parsed_header_block_limit_is_inclusive() {
    limits::block().await;
}
#[tokio::test]
async fn parsed_line_length_and_count_limits_are_exclusive() {
    limits::lines().await;
}

async fn accept(
    mut peer: Box<dyn AsyncStream>,
    max: usize,
    header: Option<&str>,
    expected: &[u8],
) -> WebsocketStream {
    let parsed = ParsedHttpData::parse(&mut peer).await.unwrap();
    check_request(&parsed, max, header, expected);
    let response = accept_response(&parsed);
    peer.write_all(response.as_bytes()).await.unwrap();
    peer.flush().await.unwrap();
    WebsocketStream::new(
        peer,
        false,
        WebsocketPingType::Disabled,
        parsed.stream_reader.unparsed_data(),
    )
}

fn check_request(parsed: &ParsedHttpData, max: usize, header: Option<&str>, expected: &[u8]) {
    let encoded = URL_SAFE_NO_PAD.encode(&expected[..expected.len().min(max)]);
    if let Some(header) = header {
        assert_eq!(parsed.first_line, "GET /ws HTTP/1.1");
        assert_eq!(
            parsed.headers.get(&header.to_ascii_lowercase()),
            (!encoded.is_empty()).then_some(&encoded)
        );
    } else {
        assert_eq!(parsed.first_line, format!("GET /ws{encoded} HTTP/1.1"));
    }
}
fn accept_response(parsed: &ParsedHttpData) -> String {
    let key = create_websocket_key_response(parsed.headers["sec-websocket-key"].clone());
    format!(
        concat!(
            "HTTP/1.1 101 Switching Protocols\r\n",
            "Upgrade: websocket\r\n",
            "Connection: Upgrade\r\n",
            "Sec-WebSocket-Accept: {key}\r\n\r\n",
        ),
        key = key,
    )
}
#[derive(Debug)]
struct PassThrough(u16);

#[async_trait]
impl TcpServerHandler for PassThrough {
    async fn setup_server_stream(
        &self,
        stream: Box<dyn AsyncStream>,
    ) -> io::Result<TcpServerSetupResult> {
        Ok(TcpServerSetupResult::TcpForward {
            stream,
            remote_location: crate::address::NetLocation::from_ip_addr(
                "127.0.0.1".parse().unwrap(),
                self.0,
            ),
            need_initial_flush: false,
            connection_success_response: None,
            connection_failure_response: None,
            initial_remote_data: None,
            ingress: (Arc::new(ClientProxySelector::new(vec![]))).into(),
        })
    }
}

fn target(path: &str, max: usize, header: Option<&str>) -> WebsocketServerTarget {
    WebsocketServerTarget {
        matching_path: Some(path.into()),
        matching_headers: None,
        early_data: EarlyData::new(max, header),
        ping_type: WebsocketPingType::Disabled,
        handler: Box::new(PassThrough(80)),
    }
}

fn frame(payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x82, 126];
    bytes.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

#[path = "early_tests/carriers.rs"]
mod carriers;
#[tokio::test]
async fn early_prefix_is_owned_and_split_exactly_once_for_all_carriers() {
    carriers::split().await;
}
#[tokio::test]
async fn largest_validated_carriers_round_trip_above_the_automatic_cap() {
    carriers::largest().await;
}
#[tokio::test]
async fn server_prefix_precedes_coalesced_frames_and_echoes_only_protocol_header() {
    carriers::coalesced().await;
}

#[path = "early_tests/rejection.rs"]
mod rejection;
#[tokio::test]
async fn malformed_early_data_is_rejected_before_upgrade_without_fallback() {
    rejection::malformed().await;
}

#[tokio::test]
async fn early_data_does_not_bypass_upgrade_validation() {
    rejection::invalid_upgrade().await;
}

#[path = "early_tests/routing.rs"]
mod routing;
#[tokio::test]
async fn overlapping_targets_reject_explicit_early_data_but_plain_routing_stays_first_match() {
    routing::overlap().await;
}
#[tokio::test]
async fn structural_matching_precedes_decoding_and_only_candidates_are_ambiguous() {
    routing::candidates().await;
}
#[tokio::test]
async fn server_factory_preserves_mixed_case_selectors_and_explicit_carrier_limits() {
    routing::factory().await;
}

#[tokio::test]
async fn duplicate_matching_header_is_rejected_before_upgrade() {
    rejection::duplicate().await;
}

#[tokio::test]
async fn automatic_early_data_rejects_invalid_oversized_and_duplicate_headers_before_upgrade() {
    rejection::automatic().await;
}

#[path = "early_tests/automatic.rs"]
mod automatic;
#[tokio::test]
async fn automatic_routing_preserves_static_selectors_and_rejects_ambiguous_data() {
    automatic::selection().await;
}

#[path = "early_tests/operations.rs"]
mod operations;
#[tokio::test]
async fn empty_operations_preserve_early_data_and_first_operations_can_upgrade_without_it() {
    operations::empty().await;
}

#[tokio::test]
async fn cancelled_write_never_sends_unacknowledged_bytes() {
    let (client, peer) = tokio::io::duplex(17);
    let mut stream = EarlyWebsocketStream::new(Box::new(client), handshake_options(32, None));
    assert_eq!(stream.write(b"accepted").await.unwrap(), 8);
    assert!(futures::poll!(Box::pin(stream.write(b"cancelled"))).is_pending());
    let task = tokio::spawn(async move {
        let mut ws = accept(Box::new(peer), 32, None, b"accepted").await;
        let mut received = Vec::new();
        ws.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"replacement");
    });
    stream.write_all(b"replacement").await.unwrap();
    stream.shutdown().await.unwrap();
    task.await.unwrap();
}

#[derive(Default)]
struct WakeCount(AtomicUsize);
impl ArcWake for WakeCount {
    fn wake_by_ref(this: &Arc<Self>) {
        this.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn cancelled_reader_does_not_steal_handshake_writer_wakeup() {
    operations::cancelled().await;
}

#[path = "early_tests/split.rs"]
mod split;
#[tokio::test(start_paused = true)]
async fn independently_scheduled_split_halves_finish_upgrades_and_failures() {
    split::run().await;
}

#[tokio::test(start_paused = true)]
async fn idle_time_and_noop_operations_do_not_start_the_upgrade_deadline() {
    operations::idle().await;
}

#[tokio::test(start_paused = true)]
async fn upgrade_deadline_and_failures_are_sticky() {
    let (client, _peer) = tokio::io::duplex(8192);
    let mut stream = EarlyWebsocketStream::new(Box::new(client), handshake_options(32, None));
    stream.write_all(b"early").await.unwrap();
    tokio::time::advance(crate::util::STREAM_SETUP_TIMEOUT + Duration::from_secs(1)).await;
    assert!(matches!(
        futures::poll!(Box::pin(stream.flush())),
        std::task::Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::TimedOut
    ));
    assert_eq!(
        stream.write(b"later").await.unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(
        stream.read(&mut [0]).await.unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(
        stream.shutdown().await.unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
}

#[path = "early_tests/responses.rs"]
mod responses;
#[tokio::test]
async fn client_rejects_bad_status_accept_and_subprotocol_but_accepts_absent_or_exact_echo() {
    responses::validation().await;
}
#[tokio::test]
async fn eager_client_rejects_bad_status_and_duplicate_response_headers() {
    responses::eager().await;
}
#[tokio::test]
async fn eager_and_early_clients_validate_upgrade_tokens_and_preserve_read_ahead() {
    responses::tokens().await;
}

#[test]
fn early_stream_is_send_and_sync() {
    fn check<T: Send + Sync>() {}
    check::<EarlyWebsocketStream>();
}

#[derive(Debug)]
struct ReadFirstClient;

#[async_trait]
impl TcpClientHandler for ReadFirstClient {
    async fn setup_client_tcp_stream(
        &self,
        mut stream: Box<dyn AsyncStream>,
        _target: ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        let mut banner = vec![0; 6];
        stream.read_exact(&mut banner).await?;
        Ok(TcpClientSetupResult {
            client_stream: stream,
            early_data: Some(banner),
        })
    }
}

#[path = "early_tests/integration.rs"]
mod integration;
#[tokio::test]
async fn read_first_inner_setup_and_destination_early_data_are_preserved() {
    integration::banner().await;
}
#[tokio::test]
async fn automatic_and_explicit_servers_prepend_data_only_after_valid_upgrade() {
    integration::prefix().await;
}
#[tokio::test]
async fn automatic_reception_prevents_standard_header_loss_but_not_other_carrier_mismatches() {
    integration::mismatches().await;
}

#[tokio::test]
async fn vectored_first_write_and_empty_slices_follow_partial_write_contract() {
    let (client, peer) = tokio::io::duplex(1024);
    let mut stream = EarlyWebsocketStream::new(Box::new(client), handshake_options(3, None));
    let n = stream
        .write_vectored(&[
            io::IoSlice::new(b""),
            io::IoSlice::new(b"abcdef"),
            io::IoSlice::new(b"later"),
        ])
        .await
        .unwrap();
    assert_eq!(n, 3);
    let task = tokio::spawn(async move { accept(Box::new(peer), 3, None, b"abc").await });
    stream.flush().await.unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn dropping_pending_upgrade_closes_transport() {
    let (client, mut peer) = tokio::io::duplex(1);
    let mut stream = EarlyWebsocketStream::new(Box::new(client), handshake_options(32, None));
    stream.write_all(b"early").await.unwrap();
    assert!(futures::poll!(Box::pin(stream.flush())).is_pending());
    drop(stream);
    let mut data = Vec::new();
    peer.read_to_end(&mut data).await.unwrap();
    assert_eq!(&data, b"G");
}

struct TaggedStream {
    inner: tokio::io::DuplexStream,
    flow: Arc<crate::control::flows::FlowEntry>,
}

impl AsyncRead for TaggedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl AsyncWrite for TaggedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
impl AsyncPing for TaggedStream {
    fn supports_ping(&self) -> bool {
        false
    }
    fn poll_write_ping(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> std::task::Poll<io::Result<bool>> {
        std::task::Poll::Ready(Ok(false))
    }
}
impl AsyncStream for TaggedStream {
    fn local_addr(&self) -> Option<std::net::SocketAddr> {
        Some("127.0.0.1:4321".parse().unwrap())
    }

    fn flow(&self) -> Option<&Arc<crate::control::flows::FlowEntry>> {
        Some(&self.flow)
    }
    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        Some("127.0.0.1:1234".parse().unwrap())
    }
}

#[path = "early_tests/metadata.rs"]
mod metadata;
#[tokio::test]
async fn transport_metadata_survives_upgrade_and_prefix_wrapping() {
    metadata::verify().await;
}
