use super::*;
use crate::sniff::StreamProbe;
use crate::sniff::tests::{hello, records};
use blazecore_domain::anti_dpi::HostnameSplitPoint::{End, Middle, SniExtensionDataStart, Start};

pub(super) async fn http() {
    let start = b"POST / HTTP/1.1\r\nHost: ".len();
    let hostname = b"example.test";
    let middle = start + hostname.len() / 2;
    let end = start + hostname.len();
    let head = b"POST / HTTP/1.1\r\nHost: example.test:8080\r\nContent-Length: 4\r\n\r\n";
    let trailing = b"bodyGET / HTTP/1.1\r\nHost: later.test\r\n\r\n";
    let request = [head.as_slice(), trailing].concat();
    let head_end = i32::try_from(head.len() - end).unwrap();
    let writer = write_head(&request, http_plan(head_end)).await;
    assert_offers(&writer, start..end, middle, head.len(), trailing.len());
    assert_eq!(writer.accepted, request);
}
fn assert_offers(
    writer: &WriteRecorder,
    positions: std::ops::Range<usize>,
    middle: usize,
    head: usize,
    trailing: usize,
) {
    let std::ops::Range { start, end } = positions;
    assert_eq!(
        writer.offered,
        [
            start,
            start - 2,
            middle - start,
            end - middle,
            head - end,
            trailing,
        ]
    );
}
fn http_plan(head_end: i32) -> HostnameWritePlan {
    HostnameWritePlan::new(
        &[
            Start.into(),
            Middle.into(),
            End.into(),
            HostnameMarker::new(End, head_end),
            HostnameMarker::new(End, head_end + 1),
            HostnameMarker::new(End, head_end + 5),
        ],
        &[],
    )
    .unwrap()
}
async fn write_head(request: &[u8], plan: HostnameWritePlan) -> WriteRecorder {
    let probe = StreamProbe::from_prefix(request.to_vec())
        .finish(&mut tokio::io::empty(), std::time::Duration::ZERO)
        .await
        .unwrap();
    let boundaries = resolve_hostname_write(
        plan,
        &probe.prefix,
        probe.http_head_fields.as_ref(),
        None,
        None,
        0,
    )
    .unwrap();
    let mut writer =
        TcpPrelude::for_write_split(WriteRecorder::default(), boundaries, uniform_delay(0));
    writer.write_all(&probe.prefix).await.unwrap();
    writer.inner
}

pub(super) async fn chunk() {
    let original = records(&hello(&rustls::version::TLS13, false), 64);
    let mut probe = StreamProbe::from_prefix(original.clone())
        .finish(&mut tokio::io::empty(), std::time::Duration::ZERO)
        .await
        .unwrap();
    let tls = probe.validated_tls();
    assert!(matches!(tls, Some(ValidatedTls::WithoutSni)));
    let chunk = NonZeroU16::new(7).unwrap();
    let strategy = Strategy::Stream(StreamStrategy::TcpClientHelloChunk(
        ClientHelloChunkPlan::new(chunk, InterWriteDelay::default()),
    ));
    let unvalidated = prepare(strategy, &mut probe.prefix, None);
    assert!(unvalidated.write.is_none());
    let prepared = prepare(strategy, &mut probe.prefix, tls);
    check_chunk(&probe.prefix, prepared, &original).await;
}
async fn check_chunk(prefix: &[u8], prepared: PreparedSplits, original: &[u8]) {
    let mut writer = TcpPrelude::for_write_split(
        WriteRecorder::default(),
        prepared.write.unwrap(),
        uniform_delay(0),
    );
    writer.write_all(prefix).await.unwrap();
    let mut expected = vec![7, 5]; // The recorder accepts two bytes on the first write.
    expected.extend([7; 7]);
    expected.push(original.len() - 56);
    assert_eq!(writer.inner.offered, expected);
    assert_eq!(writer.inner.accepted, original);
}

fn prepare(strategy: Strategy, bytes: &mut Vec<u8>, tls: Option<ValidatedTls>) -> PreparedSplits {
    prepare_tcp_splits(
        strategy,
        Some(TcpPrefix {
            bytes,
            http_head_fields: None,
            tls,
            protocol: None,
        }),
        true,
    )
}
pub(super) async fn pipeline() {
    let original = hello(&rustls::version::TLS13, true);
    let sni = client_hello_sni(&original).unwrap();
    let seam = sni.extension_data_start - 1;
    let wire = client_hello_records(&original, &[seam]);
    let expected = client_hello_records(&original, &[4, seam, sni.extension_data_start]);
    let expected_end = expected.len();
    let first = NonZeroU16::new(4).unwrap();
    let record = TlsRecordPlan::new(
        TlsRecordBoundaries::new(&[first]),
        &[SniExtensionDataStart.into()],
    )
    .unwrap();

    for boundary in [expected_end - TLS_RECORD_HEADER, expected_end] {
        check_pipeline(&wire, record, boundary, &expected).await;
    }
}
async fn check_pipeline(wire: &[u8], record: TlsRecordPlan, boundary: usize, expected: &[u8]) {
    let mut prefix = wire.to_vec();
    let strategy = chunk_plan(record, boundary);
    let prepared = prepare(strategy, &mut prefix, Some(ValidatedTls::WithSni));
    assert_eq!(prefix.len(), wire.len() + TLS_RECORD_HEADER);
    let tls = prepared.tls_records.unwrap();
    if boundary < expected.len() {
        let write = prepared.write.unwrap();
        assert_eq!(write.offsets(), [boundary as u32]);
        let mut writer = test_pipeline(tls, write);
        writer.write_all(&prefix).await.unwrap();
        assert_eq!(writer.inner.inner.accepted, expected);
    } else {
        assert!(prepared.write.is_none());
    }
}
fn chunk_plan(record: TlsRecordPlan, boundary: usize) -> Strategy {
    Strategy::TcpPipeline {
        prepare: TcpPreparation::TlsRecordSplit(record),
        write: TcpWritePlan::ClientHelloChunk(ClientHelloChunkPlan::new(
            NonZeroU16::new(boundary as u16).unwrap(),
            InterWriteDelay::default(),
        )),
    }
}
pub(super) async fn multiple() {
    let original = records(&hello(&rustls::version::TLS13, true), 16_384);
    let sni = client_hello_sni(&original).unwrap();
    let start = sni.hostname.start;
    let mut prefix = client_hello_records(&original, &[start - 2, start + 5]);
    let numeric = Some(TlsRecordBoundaries::default());
    let tls = record_plan(&sni, start, numeric);
    let prepared = prepare_hostname_pipeline(&mut prefix, tls, write_plan());
    let later_seams = [start - 2, start + 1, start + 3, start + 5, start + 8];
    assert_eq!(prefix, client_hello_records(&original, &later_seams));
    assert_eq!(prepared.tls_records, numeric);
    let write = prepared.write.unwrap();
    check_offsets(write, start);
    let mut writer = test_pipeline(prepared.tls_records.unwrap(), write);
    writer.write_all(&prefix).await.unwrap();
    writer.flush().await.unwrap();
    check_seams(later_seams, &writer.inner.inner.accepted, &original);
}

fn check_seams(later_seams: [usize; 5], accepted: &[u8], original: &[u8]) {
    let [a, b, c, d, e] = later_seams;
    assert_eq!(
        accepted,
        client_hello_records(original, &[4, a, b, c, d, e])
    );
}
fn record_plan(
    sni: &crate::sniff::ClientHelloSni,
    start: usize,
    numeric: Option<TlsRecordBoundaries>,
) -> TlsRecordPlan {
    let offset_from_end = |position| -i32::try_from(sni.hostname.end - position).unwrap();
    TlsRecordPlan::new(
        numeric,
        &[
            HostnameMarker::new(Start, 1),
            HostnameMarker::new(End, offset_from_end(start + 3)),
            HostnameMarker::new(Start, 8),
            HostnameMarker::new(Start, 3), // Same physical cut as the End marker.
            HostnameMarker::new(Start, 5), // An existing record seam.
            HostnameMarker::new(
                End,
                i32::try_from(sni.hello_end - sni.hostname.end + 1).unwrap(),
            ),
            HostnameMarker::new(Start, -i32::try_from(start - 4).unwrap()), // Same as numeric 4.
        ],
    )
    .unwrap()
}
fn write_plan() -> HostnameWritePlan {
    HostnameWritePlan::new(
        &[
            HostnameMarker::new(Start, 3),
            HostnameMarker::new(Start, 4),
            HostnameMarker::new(Start, 10),
        ],
        &[],
    )
    .unwrap()
}
fn check_offsets(write: WriteBoundaries, start: usize) {
    let expected = [
        start + 3 + 4 * TLS_RECORD_HEADER,
        start + 4 + 5 * TLS_RECORD_HEADER,
        start + 10 + 7 * TLS_RECORD_HEADER,
    ];
    assert_eq!(
        write.offsets(),
        expected.map(|offset| u32::try_from(offset).unwrap())
    );
}
pub(super) async fn partial(original: &[u8], offsets: &[u16], expected: &[u8]) {
    let boundaries = partial_boundaries(offsets);
    let (writer, mut reader) = tokio::io::duplex(3);
    let mut writer = TcpPrelude::for_tls(writer, boundaries);
    let write = async {
        writer.write_all(&original[..9]).await.unwrap();
        writer.flush().await.unwrap();
        for chunk in original[9..].chunks(2) {
            writer.write_all(chunk).await.unwrap();
        }
        writer.shutdown().await.unwrap();
    };
    let mut wire = Vec::new();
    let ((), read) = tokio::join!(write, reader.read_to_end(&mut wire));
    read.unwrap();
    assert_eq!(wire, expected);
}

fn partial_boundaries(offsets: &[u16]) -> TlsRecordBoundaries {
    let offsets: Vec<_> = offsets
        .iter()
        .map(|&n| NonZeroU16::new(n).unwrap())
        .collect();
    TlsRecordBoundaries::new(&offsets).unwrap()
}
