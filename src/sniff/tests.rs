use super::*;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadBuf};

#[test]
fn probe_and_capture_future_do_not_embed_large_buffers() {
    assert!(std::mem::size_of::<StreamProbe>() < 256);
    let probe = StreamProbe::from_prefix(Vec::new());
    let mut reader = tokio::io::empty();
    let future = probe.finish(&mut reader, SNIFF_TIMEOUT);
    assert!(std::mem::size_of_val(&future) < 1024);
}

#[cfg(debug_assertions)]
fn prime(cx: &mut Context<'_>) {
    use std::{future::Future, pin::pin}; // Prime the runtime's timer before measuring the read wait.
    assert!(
        pin!(tokio::time::sleep(SNIFF_TIMEOUT))
            .poll(cx)
            .is_pending()
    );
}
#[cfg(debug_assertions)]
#[tokio::test(start_paused = true)]
async fn empty_probe_does_not_reserve_large_heap_scratch_while_pending() {
    use crate::control::connection_notes_allocation_tests::measure;
    use std::{future::Future, pin::pin, task::Waker};

    let (_writer, mut reader) = tokio::io::duplex(16);
    let mut cx = Context::from_waker(Waker::noop());
    prime(&mut cx);

    let (_, counted) = measure(|| {
        let probe = StreamProbe::from_prefix(Vec::new());
        assert!(
            pin!(probe.finish(&mut reader, SNIFF_TIMEOUT))
                .poll(&mut cx)
                .is_pending()
        );
    });
    assert_scratch(counted.live_bytes, counted.peak_bytes);
}

#[cfg(debug_assertions)]
fn assert_scratch(live_bytes: isize, peak_bytes: isize) {
    // The macOS runtime can retain a small pending-read bookkeeping allocation.
    let live_limit = if cfg!(target_os = "macos") { 64 } else { 0 };
    assert!(
        live_bytes <= live_limit,
        "pending probe retained {} heap bytes",
        live_bytes
    );
    assert!(
        peak_bytes < 4096,
        "pending probe used {} heap bytes",
        peak_bytes
    );
}
pub(crate) fn hello(version: &'static rustls::SupportedProtocolVersion, sni: bool) -> Vec<u8> {
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[version])
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    config.enable_sni = sni;
    let mut client =
        rustls::ClientConnection::new(Arc::new(config), "sniff.example".try_into().unwrap())
            .unwrap();
    let mut bytes = Vec::new();
    client.write_tls(&mut bytes).unwrap();
    bytes
}

pub(crate) fn records(bytes: &[u8], chunk: usize) -> Vec<u8> {
    let mut handshake = Vec::new();
    let mut remaining = bytes;
    while !remaining.is_empty() {
        let len = u16::from_be_bytes([remaining[3], remaining[4]]) as usize;
        handshake.extend_from_slice(&remaining[5..5 + len]);
        remaining = &remaining[5 + len..];
    }
    let mut result = Vec::new();
    for fragment in handshake.chunks(chunk) {
        result.extend_from_slice(&[0x16, 3, 1]);
        result.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
        result.extend_from_slice(fragment);
    }
    result
}

pub(crate) fn extend_hello(mut bytes: Vec<u8>, extensions: &[u8]) -> Vec<u8> {
    assert_eq!(
        bytes.len(),
        5 + u16::from_be_bytes([bytes[3], bytes[4]]) as usize
    );
    let mut offset = 5 + 4 + 2 + 32;
    offset += 1 + bytes[offset] as usize;
    offset += 2 + u16::from_be_bytes([bytes[offset], bytes[offset + 1]]) as usize;
    offset += 1 + bytes[offset] as usize;
    let len = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]) as usize;
    bytes[offset..offset + 2].copy_from_slice(&((len + extensions.len()) as u16).to_be_bytes());
    bytes.extend_from_slice(extensions);
    let body_len = bytes.len() - 9;
    bytes[6..9].copy_from_slice(&(body_len as u32).to_be_bytes()[1..]);
    let record_len = bytes.len() - 5;
    bytes[3..5].copy_from_slice(&(record_len as u16).to_be_bytes());
    records(&bytes, 16384)
}

struct NoRead;

pub(crate) fn http_request() -> Vec<u8> {
    b"POST / HTTP/1.1\r\nHost: sniff.example\r\nContent-Length: 4\r\n\r\nbody".to_vec()
}

#[tokio::test]
async fn http_capture_all_splits_preserve_body_and_later_requests() {
    let mut bytes = http_request();
    bytes.extend_from_slice(b"GET / HTTP/1.1\r\nHost: later.example\r\n\r\n");
    let header_end = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    for split in 0..=bytes.len() {
        let probe = StreamProbe::from_prefix(bytes[..split].to_vec());
        assert_eq!(probe.needs_more(), split < header_end);
        let mut reader = &bytes[split..];
        let result = probe.finish(&mut reader, SNIFF_TIMEOUT).await.unwrap();
        assert_eq!(result.hostname.as_deref(), Some("sniff.example"));
        let mut replay = result.prefix;
        replay.extend_from_slice(reader);
        assert_eq!(replay, bytes);
    }
    let result = StreamProbe::from_prefix(bytes.clone())
        .finish(&mut NoRead, SNIFF_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(result.prefix, bytes);
}

#[tokio::test(start_paused = true)]
async fn http_capture_timeout_eof_and_zero_budget_preserve_partial_headers() {
    let prefix = b"GET / HTTP/1.1\r\nHost: sniff.example\r\n".to_vec();
    let (_writer, mut reader) = tokio::io::duplex(64);
    let start = Instant::now();
    let result = StreamProbe::from_prefix(prefix.clone())
        .finish(&mut reader, SNIFF_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(Instant::now() - start, SNIFF_TIMEOUT);
    assert_eq!(result.hostname, None);
    assert_eq!(result.prefix, prefix);
    for budget in [Duration::ZERO, SNIFF_TIMEOUT] {
        let result = StreamProbe::from_prefix(prefix.clone())
            .finish(&mut tokio::io::empty(), budget)
            .await
            .unwrap();
        assert_eq!(result.hostname, None);
        assert_eq!(result.prefix, prefix);
    }
}

mod limits;
#[tokio::test]
async fn configured_byte_limit_bounds_http_and_tls_inspection_without_losing_prefix() {
    limits::configured().await;
}

#[tokio::test]
async fn fragmented_http_reads_stop_at_non_aligned_cap_and_preserve_every_byte() {
    limits::fragmented().await;
}

#[tokio::test]
async fn tls_inspection_defers_acceptor_until_version_and_skips_exhausted_short_caps() {
    limits::defers().await;
}

#[tokio::test]
async fn http_capture_byte_limit_and_large_prefixes() {
    limits::large().await;
}
impl AsyncRead for NoRead {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        panic!("unexpected sniff read");
    }
}

#[tokio::test]
async fn complete_prefix_and_non_tls_do_not_read() {
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        let mut bytes = hello(version, true);
        bytes.extend_from_slice(b"trailing data");
        let probe = StreamProbe::from_prefix(bytes.clone());
        assert!(!probe.needs_more());
        let result = probe.finish(&mut NoRead, SNIFF_TIMEOUT).await.unwrap();
        assert_eq!(result.hostname.as_deref(), Some("sniff.example"));
        assert_eq!(result.prefix, bytes);
    }
    for bytes in [
        b"SSH-2.0\r\n".to_vec(),
        hello(&rustls::version::TLS13, false),
    ] {
        let probe = StreamProbe::from_prefix(bytes.clone());
        assert!(!probe.needs_more());
        let result = probe.finish(&mut NoRead, SNIFF_TIMEOUT).await.unwrap();
        assert_eq!(result.hostname, None);
        assert_eq!(result.prefix, bytes);
    }
}

#[tokio::test]
async fn all_tcp_splits_and_record_boundaries() {
    let bytes = hello(&rustls::version::TLS13, true);
    for bytes in [bytes.clone(), records(&bytes, 2), records(&bytes, 137)] {
        for split in 0..bytes.len() {
            let probe = StreamProbe::from_prefix(bytes[..split].to_vec());
            assert!(probe.needs_more(), "split {split}");
            let result = probe
                .finish(&mut &bytes[split..], SNIFF_TIMEOUT)
                .await
                .unwrap();
            assert_eq!(result.hostname.as_deref(), Some("sniff.example"));
            assert_eq!(result.prefix, bytes);
        }
    }
}

mod capture;
#[tokio::test]
async fn zero_budget_eof_and_oversized_prefix_preserve_bytes() {
    capture::zero().await;
}

#[tokio::test(start_paused = true)]
async fn deadline_is_absolute_and_replays_a_stalled_fragment() {
    capture::deadline().await;
}

#[tokio::test]
async fn fatal_transport_errors_are_not_sniff_misses() {
    capture::fatal().await;
}

#[tokio::test]
async fn rustls_and_capture_caps_preserve_complete_prefixes() {
    capture::caps().await;
}

#[tokio::test]
async fn coalesced_capture_replays_hello_and_trailing_traffic_exactly_once() {
    capture::coalesced().await;
}

#[tokio::test]
async fn rejected_legacy_duplicate_and_invalid_sni_are_terminal_misses() {
    capture::rejected().await;
}

#[tokio::test]
async fn capture_stops_at_wire_cap_without_consuming_the_tail() {
    capture::cap().await;
}

#[tokio::test]
async fn malformed_and_mutated_prefixes_never_emit_or_lose_bytes() {
    capture::mutated().await;
}

#[tokio::test]
async fn one_byte_reads_preserve_trailing_traffic() {
    capture::one_byte().await;
}

#[tokio::test]
async fn large_padded_hello_and_ech_extension_use_the_visible_name() {
    capture::padded().await;
}
