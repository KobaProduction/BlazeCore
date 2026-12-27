use super::*;
use crate::vless::VlessMessageStream;

fn syn_session_with_scope(
    resources: &Arc<ResourceScope>,
) -> (Arc<AnyTlsSession>, tokio::io::DuplexStream) {
    let (transport, peer) = duplex(8192);
    let session =
        AnyTlsSession::new_server_test(transport, PaddingFactory::default_factory(), resources);
    session
        .received_client_settings
        .store(true, Ordering::Relaxed);
    (session, peer)
}

mod admission;
#[tokio::test]
async fn runtime_scopes_isolate_syn_admission_and_live_reload() {
    admission::scopes().await;
}

fn framing_session<IO: crate::async_stream::AsyncStream + 'static>(
    conn: IO,
    padding: Arc<PaddingFactory>,
) -> Arc<AnyTlsSession> {
    let resources =
        crate::resources::test_support::new_scope(crate::config::GlobalLimits::default());
    AnyTlsSession::new_server_test(conn, padding, &resources)
}
fn forwarding_session<IO: crate::async_stream::AsyncStream + 'static>(
    conn: IO,
    resolver: Arc<dyn Resolver>,
    selector: Arc<ClientProxySelector>,
    udp_enabled: bool,
    resources: &Arc<ResourceScope>,
) -> Arc<AnyTlsSession> {
    let options = ServerSessionOptions {
        routes: ServerRoutes::new(resolver, selector, udp_enabled),
        user_name: "test".into(),
    };
    AnyTlsSession::new_server_with_initial_data(
        conn,
        PaddingFactory::default_factory(),
        options,
        None,
        resources,
    )
}

use tokio::io::DuplexStream;
type Runner = tokio_util::task::AbortOnDropHandle<io::Result<()>>;
fn run(session: &Arc<AnyTlsSession>, version: u8) -> Runner {
    session
        .received_client_settings
        .store(true, Ordering::Relaxed);
    session.peer_version.store(version, Ordering::Relaxed);
    let runner = session.clone();
    tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move { runner.run().await }))
}
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::time::{Duration, timeout};

#[tokio::test]
async fn alert_payload_is_redacted_from_server_error() {
    let (transport, _peer) = duplex(64);
    let session = framing_session(transport, PaddingFactory::default_factory());
    let frame = Frame::with_data(Command::Alert, 17, Bytes::from_static(b"peer marker"));
    let error = session.handle_frame(frame).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert_eq!(
        error.to_string(),
        "AnyTLS client sent ALERT (stream 17, 11 bytes)"
    );
}

async fn read_frame(stream: &mut tokio::io::DuplexStream) -> Frame {
    timeout(Duration::from_secs(5), async {
        let mut header = [0; FRAME_HEADER_SIZE];
        stream.read_exact(&mut header).await.unwrap();
        let length = u16::from_be_bytes([header[5], header[6]]) as usize;
        let mut wire = BytesMut::from(header.as_slice());
        wire.resize(FRAME_HEADER_SIZE + length, 0);
        stream
            .read_exact(&mut wire[FRAME_HEADER_SIZE..])
            .await
            .unwrap();
        FrameCodec::decode(&mut wire).unwrap().unwrap()
    })
    .await
    .unwrap()
}

mod padding;
#[tokio::test]
async fn padding_segments_preserve_empty_mixed_and_payload_only_writes() {
    padding::segments().await;
}

mod fake_dns;
#[tokio::test]
async fn fake_dns_udp_modes() {
    fake_dns::udp().await;
}
#[tokio::test]
async fn fake_dns_adapter_contract() {
    fake_dns::tcp().await;
}

mod rejection;
#[tokio::test]
async fn unknown_fake_destinations_send_error_synack_then_fin() {
    rejection::unknown().await;
}
#[tokio::test]
async fn sniff_failures_send_one_synack_then_fin() {
    rejection::sniff().await;
}

mod udp_failure;
#[tokio::test(start_paused = true)]
async fn udp_failures_without_sniffing_distinguish_policy_blocks_from_dial_errors() {
    udp_failure::policy().await;
}
#[tokio::test(start_paused = true)]
async fn udp_optimistic_failures_wait_for_fin_or_close_the_session() {
    udp_failure::optimistic().await;
}

mod sniff;
#[tokio::test]
async fn sniff_v2_synack_precedes_payload_and_preserves_early_data() {
    sniff::early().await;
}

mod cancellation;
#[tokio::test]
async fn cancelled_flows_release_reads_and_egress_before_bounded_fin() {
    cancellation::flows().await;
}

mod lifetime;
#[tokio::test(start_paused = true)]
async fn setup_timeout_does_not_limit_established_stream_lifetime() {
    lifetime::established().await;
}
#[tokio::test]
async fn cancelling_run_closes_and_releases_child_tasks() {
    lifetime::cancel().await;
}

mod codec;
#[tokio::test]
async fn test_session_creation() {
    codec::creation().await;
}
#[tokio::test]
async fn test_frame_encoding() {
    codec::encoding().await;
}
#[tokio::test]
async fn test_session_close() {
    codec::close().await;
}
#[tokio::test]
async fn test_settings_frame_parsing() {
    codec::settings().await;
}
#[tokio::test]
async fn test_control_frame_types() {
    codec::control().await;
}
#[tokio::test]
async fn test_heartbeat_frame_roundtrip() {
    codec::heartbeat().await;
}
#[tokio::test]
async fn test_multiple_streams_frame_interleaving() {
    codec::interleaving().await;
}
#[tokio::test]
async fn test_fin_and_syn_sequence() {
    codec::fin().await;
}
#[tokio::test]
async fn test_alert_frame_with_message() {
    codec::alert().await;
}
#[tokio::test]
async fn test_large_frame() {
    codec::large().await;
}
#[tokio::test]
async fn test_partial_frame_decode() {
    codec::partial().await;
}
#[tokio::test]
async fn test_waste_frame_padding() {
    codec::padding().await;
}

mod frames;
#[tokio::test]
async fn test_session_rejects_syn_without_settings() {
    frames::missing_settings().await;
}

#[tokio::test]
async fn test_heartbeat_response() {
    frames::heartbeat().await;
}

// ===== Frame parsing edge case tests =====

#[test]
fn test_frame_zero_length_data() {
    let frame = Frame::data(1, Bytes::new());
    let encoded = frame.encode();

    assert_eq!(encoded.len(), FRAME_HEADER_SIZE); // Just header, no data
    assert_eq!(encoded[0], Command::Psh as u8);

    // Decode should work
    let mut buf = BytesMut::from(&encoded[..]);
    let decoded = FrameCodec::decode(&mut buf).unwrap().unwrap();
    assert!(decoded.data.is_empty());
}

#[test]
fn test_frame_max_stream_id() {
    let frame = Frame::control(Command::Syn, u32::MAX);
    let encoded = frame.encode();

    let mut buf = BytesMut::from(&encoded[..]);
    let decoded = FrameCodec::decode(&mut buf).unwrap().unwrap();
    assert_eq!(decoded.stream_id, u32::MAX);
}

#[test]
fn test_frame_decode_incomplete_header() {
    // Less than 7 bytes
    let mut buf = BytesMut::from(&[0x00, 0x00, 0x00][..]);
    let result = FrameCodec::decode(&mut buf).unwrap();
    assert!(result.is_none());
}

#[test]
fn test_frame_decode_incomplete_data() {
    // Header says 100 bytes of data, but only 50 provided
    let mut buf = BytesMut::with_capacity(64);
    buf.extend_from_slice(&[Command::Psh as u8]); // cmd
    buf.extend_from_slice(&[0, 0, 0, 1]); // stream_id = 1
    buf.extend_from_slice(&[0, 100]); // length = 100
    buf.extend_from_slice(&[0u8; 50]); // only 50 bytes of data

    let result = FrameCodec::decode(&mut buf).unwrap();
    assert!(result.is_none());
}

#[test]
fn test_frame_unknown_command_returns_error() {
    // Command byte 255 is not defined
    let mut buf = BytesMut::with_capacity(16);
    buf.extend_from_slice(&[255u8]); // unknown cmd
    buf.extend_from_slice(&[0, 0, 0, 1]); // stream_id = 1
    buf.extend_from_slice(&[0, 0]); // length = 0

    let result = FrameCodec::decode(&mut buf);
    assert!(result.is_err());
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
}

#[test]
fn test_frame_all_command_types() {
    for cmd in [
        Command::Waste,
        Command::Syn,
        Command::Psh,
        Command::Fin,
        Command::Settings,
        Command::Alert,
        Command::UpdatePaddingScheme,
        Command::SynAck,
        Command::HeartRequest,
        Command::HeartResponse,
        Command::ServerSettings,
    ] {
        let frame = Frame::control(cmd, 1);
        let encoded = frame.encode();
        let mut buf = BytesMut::from(&encoded[..]);
        let decoded = FrameCodec::decode(&mut buf).unwrap().unwrap();
        assert_eq!(decoded.cmd, cmd);
    }
}

#[test]
fn test_frame_max_data_length() {
    // Max u16 = 65535 bytes
    let large_data = vec![0xFFu8; 65535];
    let frame = Frame::data(1, Bytes::from(large_data.clone()));
    let encoded = frame.encode();

    // Verify length field
    let len = u16::from_be_bytes([encoded[5], encoded[6]]);
    assert_eq!(len, 65535);

    let mut buf = BytesMut::from(&encoded[..]);
    let decoded = FrameCodec::decode(&mut buf).unwrap().unwrap();
    assert_eq!(decoded.data.len(), 65535);
}

// ===== Session protocol edge case tests =====

#[tokio::test]
async fn test_session_psh_for_nonexistent_stream() {
    frames::orphan_push().await;
}

#[tokio::test]
async fn test_session_fin_for_nonexistent_stream() {
    frames::orphan_fin().await;
}

#[tokio::test]
async fn test_session_waste_frame_ignored() {
    frames::waste().await;
}

#[tokio::test]
async fn test_session_update_padding_scheme() {
    frames::update().await;
}

#[tokio::test]
async fn test_session_alert_closes_session() {
    frames::alert().await;
}

// ===== StringMap tests =====

#[test]
fn test_stringmap_roundtrip() {
    let mut map = StringMap::new();
    map.insert("key1", "value1");
    map.insert("key2", "value2");
    map.insert("special", "a=b=c");

    let bytes = map.to_bytes();
    let parsed = StringMap::from_bytes(&bytes);

    assert_eq!(parsed.get("key1"), Some(&"value1".to_string()));
    assert_eq!(parsed.get("key2"), Some(&"value2".to_string()));
    assert_eq!(parsed.get("special"), Some(&"a=b=c".to_string()));
}

#[test]
fn test_stringmap_empty() {
    let map = StringMap::new();
    let bytes = map.to_bytes();
    assert!(bytes.is_empty());

    let parsed = StringMap::from_bytes(&[]);
    assert!(parsed.get("anything").is_none());
}

#[test]
fn test_stringmap_newlines_in_values() {
    let mut map = StringMap::new();
    map.insert("multiline", "line1\nline2"); // Should not break parsing

    let bytes = map.to_bytes();
    let parsed = StringMap::from_bytes(&bytes);

    // With newlines, parsing may be affected
    // This test documents current behavior
    let val = parsed.get("multiline");
    // Value may be truncated at newline
    assert!(val.is_none() || val == Some(&"line1".to_string()));
}

#[test]
fn test_stringmap_special_characters() {
    let mut map = StringMap::new();
    map.insert("unicode", "Hello World!");
    map.insert("empty", "");

    let bytes = map.to_bytes();
    let parsed = StringMap::from_bytes(&bytes);

    assert_eq!(parsed.get("unicode"), Some(&"Hello World!".to_string()));
    assert_eq!(parsed.get("empty"), Some(&"".to_string()));
}
