use super::*;
pub(super) async fn configured() {
    for (head, protocol) in [
        (
            b"GET / HTTP/1.1\r\nHost: sniff.example\r\n\r\n".to_vec(),
            Protocol::Http,
        ),
        (hello(&rustls::version::TLS13, true), Protocol::Tls),
    ] {
        let mut bytes = head.clone();
        bytes.extend_from_slice(b"following bytes");
        for (limit, expected) in [(head.len() - 1, None), (head.len(), Some(protocol))] {
            bounded(&bytes, limit, expected).await;
        }
    }
}
async fn bounded(bytes: &[u8], limit: usize, expected: Option<Protocol>) {
    let bound = TcpInspectionLimit::from_bytes(u32::try_from(limit).unwrap()).unwrap();
    let mut reader = bytes;
    let inspected = StreamProbe::from_prefix_with_limit(Vec::new(), bound)
        .finish(&mut reader, SNIFF_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(inspected.protocol, expected);
    assert_eq!(inspected.prefix, bytes[..limit]);
    assert_eq!(reader, &bytes[limit..]);

    let inspected = StreamProbe::from_prefix_with_limit(bytes.to_vec(), bound)
        .finish(&mut NoRead, SNIFF_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(inspected.protocol, expected);
    assert_eq!(inspected.prefix, bytes);
}
const FIRST_CHUNK: usize = 4096;
const HEAD_BYTES: usize = FIRST_CHUNK + 904;
const TRAILING: &[u8] = b"next application bytes";
pub(super) async fn fragmented() {
    let mut bytes = b"GET / HTTP/1.1\r\nHost: sniff.example\r\nX-Padding: ".to_vec();
    bytes.resize(FIRST_CHUNK, b'a');
    bytes.resize(HEAD_BYTES - 4, b'b');
    bytes.extend_from_slice(b"\r\n\r\n");
    bytes.extend_from_slice(TRAILING);

    for (cap, protocol) in [(HEAD_BYTES - 1, None), (HEAD_BYTES, Some(Protocol::Http))] {
        let limit = TcpInspectionLimit::from_bytes(u32::try_from(cap).unwrap()).unwrap();
        read(&bytes, cap, protocol, limit).await;
        #[cfg(debug_assertions)]
        allocation(&bytes, cap, limit);
    }
}
async fn read(bytes: &[u8], cap: usize, protocol: Option<Protocol>, limit: TcpInspectionLimit) {
    let (first, rest) = bytes.split_at(FIRST_CHUNK);
    let mut tail = rest;
    let result = StreamProbe::from_prefix_with_limit(Vec::new(), limit)
        .finish(&mut first.chain(&mut tail), SNIFF_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(result.protocol, protocol);
    assert_eq!(result.prefix, bytes[..cap]);
    assert_eq!(tail, &bytes[cap..]);
}
#[cfg(debug_assertions)]
fn allocation(bytes: &[u8], cap: usize, limit: TcpInspectionLimit) {
    let (first, rest) = bytes.split_at(FIRST_CHUNK);
    let (probe, counted) = crate::control::connection_notes_allocation_tests::measure(|| {
        let mut probe = StreamProbe::from_prefix_with_limit(Vec::new(), limit);
        probe.append_prefix(first);
        probe.append_prefix(&rest[..cap - FIRST_CHUNK]);
        probe
    });
    assert!(counted.peak_bytes <= isize::try_from(cap).unwrap());
    assert_eq!(probe.prefix, bytes[..cap]);
}
pub(super) async fn defers() {
    let bytes = hello(&rustls::version::TLS13, true);
    for len in 1..3 {
        let probe = StreamProbe::from_prefix(bytes[..len].to_vec());
        assert!(probe.needs_more());
        assert!(probe.acceptor.is_none());
    }

    for len in 1..TLS_RECORD_HEADER {
        let prefix = &bytes[..len];
        exhausted(prefix, len).await;
    }
}
async fn exhausted(prefix: &[u8], len: usize) {
    let limit = TcpInspectionLimit::from_bytes(u32::try_from(len).unwrap()).unwrap();
    let owned = prefix.to_vec();
    let build_probe = || StreamProbe::from_prefix_with_limit(owned, limit);
    #[cfg(debug_assertions)]
    let probe = {
        let (probe, counted) =
            crate::control::connection_notes_allocation_tests::measure(build_probe);
        assert_eq!(counted.allocations, 0, "exhausted TLS cap {len}");
        probe
    };
    #[cfg(not(debug_assertions))]
    let probe = build_probe();
    assert!(!probe.needs_more());
    assert!(probe.acceptor.is_none());
    let result = probe.finish(&mut NoRead, SNIFF_TIMEOUT).await.unwrap();
    assert_eq!(result.protocol, None);
    assert_eq!(result.prefix, prefix);
}
pub(super) async fn large() {
    for length in [
        MAX_INSPECTED_BYTES - 1,
        MAX_INSPECTED_BYTES,
        MAX_INSPECTED_BYTES + 1,
    ] {
        let mut bytes = b"GET / HTTP/1.1\r\nHost: sniff.example\r\nX: ".to_vec();
        bytes.resize(length - 4, b'a');
        bytes.extend_from_slice(b"\r\n\r\n");
        large_head(bytes, length).await;
    }
    let mut bytes = http_request();
    bytes.resize(MAX_INSPECTED_BYTES + 100, 0xff);
    let result = StreamProbe::from_prefix(bytes.clone())
        .finish(&mut NoRead, SNIFF_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(result.hostname.as_deref(), Some("sniff.example"));
    assert_eq!(result.prefix, bytes);
}
async fn large_head(bytes: Vec<u8>, length: usize) {
    let mut reader = bytes.as_slice();
    let result = StreamProbe::from_prefix(Vec::new())
        .finish(&mut reader, SNIFF_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(
        result.hostname.as_deref(),
        (length <= MAX_INSPECTED_BYTES).then_some("sniff.example")
    );
    assert_eq!(result.prefix.len(), length.min(MAX_INSPECTED_BYTES));
    let mut replay = result.prefix;
    replay.extend_from_slice(reader);
    assert_eq!(replay, bytes);
    preserved(bytes).await;
}
async fn preserved(bytes: Vec<u8>) {
    let result = StreamProbe::from_prefix(bytes.clone())
        .finish(&mut NoRead, SNIFF_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(result.prefix, bytes);
}
