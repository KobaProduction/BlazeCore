use super::*;
use crate::sniff::StreamProbe;
use crate::sniff::tests::{hello, records};
use blazecore_domain::anti_dpi::HostnameSplitPoint::{TlsClientHelloEnd, TlsClientHelloStart};
pub(super) async fn split() {
    let hello = records(&hello(&rustls::version::TLS13, false), 16_384);
    let end = client_hello_end(&hello).unwrap();
    let mut probe = StreamProbe::from_prefix(records(&hello, 12))
        .finish(&mut tokio::io::empty(), std::time::Duration::ZERO)
        .await
        .unwrap();
    let tls = probe.validated_tls();
    assert!(matches!(tls, Some(ValidatedTls::WithoutSni)));
    let strategy = split_plan();
    assert!(
        prepare_tcp_splits(strategy, None, true)
            .tls_records
            .is_none()
    );
    let prepared = apply(&mut probe.prefix, strategy, tls);
    check_chunks(&probe.prefix, prepared, &hello, end);
}
fn split_plan() -> Strategy {
    let plan = TlsRecordPlan::for_client_hello_chunks(NonZeroU16::new(4).unwrap())
        .unwrap()
        .with_record_version(Some(TlsRecordVersion::Tls12));
    let write = HostnameWritePlan::new(
        &[
            HostnameMarker::new(TlsClientHelloStart, 8),
            HostnameMarker::new(TlsClientHelloStart, 17),
            TlsClientHelloEnd.into(),
        ],
        &[],
    )
    .unwrap();
    Strategy::TcpPipeline {
        prepare: TcpPreparation::TlsRecordSplit(plan),
        write: TcpWritePlan::Hostname(write),
    }
}
fn apply(wire: &mut Vec<u8>, strategy: Strategy, tls: Option<ValidatedTls>) -> PreparedSplits {
    prepare_tcp_splits(
        strategy,
        Some(TcpPrefix {
            bytes: wire,
            http_head_fields: None,
            tls,
            protocol: None,
        }),
        true,
    )
}
fn check_chunks(wire: &[u8], prepared: PreparedSplits, hello: &[u8], end: usize) {
    assert_eq!(prepared.tls_records.unwrap().offsets(), [4, 8]);
    let mut buffered_cuts = (12..end)
        .step_by(12)
        .chain([16, 20, 28, 32, 40, 44])
        .collect::<Vec<_>>();
    buffered_cuts.sort_unstable();
    let mut expected = client_hello_records(hello, &buffered_cuts);
    expected[2] = 3;
    assert_eq!(wire, expected);
    assert_eq!(
        prepared.write.unwrap().offsets(),
        [18, 42, (expected.len() + 2 * TLS_RECORD_HEADER) as u32]
    );
}
pub(super) async fn coalesce() {
    let whole = records(&hello(&rustls::version::TLS13, false), 16_384);
    let mut fragmented = records(&whole, 13);
    let strategy = coalesce_plan();
    let original = fragmented.clone();
    let skipped = apply(&mut fragmented, strategy, None);
    assert!(skipped.write.is_none());
    assert_eq!(fragmented, original);
    let mut probe = StreamProbe::from_prefix(fragmented)
        .finish(&mut tokio::io::empty(), std::time::Duration::ZERO)
        .await
        .unwrap();
    let tls = probe.validated_tls();
    assert!(matches!(tls, Some(ValidatedTls::WithoutSni)));
    let prepared = apply(&mut probe.prefix, strategy, tls);
    assert!(matches!(prepared.preparation, PreparationStatus::Prepared));
    assert!(prepared.tls_records.is_none());
    assert_eq!(probe.prefix, whole);
    assert_eq!(prepared.write.unwrap().offsets(), [36, whole.len() as u32]);
}
fn coalesce_plan() -> Strategy {
    let write = HostnameWritePlan::new(
        &[
            HostnameMarker::new(TlsClientHelloStart, 31),
            TlsClientHelloEnd.into(),
        ],
        &[],
    )
    .unwrap();
    Strategy::TcpPipeline {
        prepare: TcpPreparation::TlsClientHelloCoalesce,
        write: TcpWritePlan::Hostname(write),
    }
}
