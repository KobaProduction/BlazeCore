use super::*;
use crate::sniff::StreamProbe;
use crate::sniff::tests::{hello, records};
use blazecore_domain::anti_dpi::HostnameSplitPoint::{
    TlsCipherSuitesStart, TlsClientHelloEnd, TlsClientHelloStart, TlsExtensionStart,
    TlsExtensionsStart,
};
pub(super) async fn check() {
    let hello = hello(&rustls::version::TLS13, false);
    let end = client_hello_end(&hello).unwrap();
    let contiguous = records(&hello, 16_384);
    let handshake = &contiguous[TLS_RECORD_HEADER..];
    let fields = Fields::inspect(handshake);
    let probe = StreamProbe::from_prefix(records(&hello, 3))
        .finish(&mut tokio::io::empty(), std::time::Duration::ZERO)
        .await
        .unwrap();
    let tls = probe.validated_tls();
    assert!(matches!(tls, Some(ValidatedTls::WithoutSni)));
    let mut wire = probe.prefix;
    let cuts = expected_cuts(end, fields.supported_versions);
    let expected = client_hello_records(&hello, &cuts);
    let prepared = apply(&mut wire, tls);
    assert!(prepared.tls_records.is_none());
    assert_eq!(wire, expected);
    fields.check_offsets(&cuts, prepared, expected.len());
}
struct Fields {
    suites_start: usize,
    extensions_start: usize,
    supported_versions: usize,
}
impl Fields {
    fn inspect(handshake: &[u8]) -> Self {
        let session_id = 4 + 2 + 32;
        let suites_start = session_id + 1 + usize::from(handshake[session_id]) + 2;
        let suites_len = u16::from_be_bytes(
            handshake[suites_start - 2..suites_start]
                .try_into()
                .unwrap(),
        );
        let compression = suites_start + usize::from(suites_len);
        let extensions_start = compression + 1 + usize::from(handshake[compression]) + 2;
        let supported_versions = find_versions(handshake, extensions_start);
        Self {
            suites_start,
            extensions_start,
            supported_versions,
        }
    }
    fn check_offsets(self, expected_cuts: &[usize], prepared: PreparedSplits, len: usize) {
        let Self {
            suites_start,
            extensions_start,
            supported_versions,
        } = self;
        let field_offset = |position| {
            let preceding_cuts = expected_cuts.partition_point(|&cut| cut < position);
            u32::try_from(position + (1 + preceding_cuts) * TLS_RECORD_HEADER).unwrap()
        };
        assert_eq!(
            prepared.write.unwrap().offsets(),
            [
                5,
                6,
                field_offset(suites_start + 1),
                field_offset(extensions_start - 1),
                field_offset(supported_versions + 2),
                len as u32,
            ]
        );
    }
}
fn find_versions(handshake: &[u8], extensions_start: usize) -> usize {
    let mut supported_versions = extensions_start;
    while handshake[supported_versions..supported_versions + 2] != [0, 43] {
        let size = u16::from_be_bytes(
            handshake[supported_versions + 2..supported_versions + 4]
                .try_into()
                .unwrap(),
        );
        supported_versions += 4 + usize::from(size);
    }
    supported_versions
}
fn expected_cuts(end: usize, supported_versions: usize) -> Vec<usize> {
    let mut expected_cuts = (3..end)
        .step_by(3)
        .chain([1, supported_versions + 1, end - 1])
        .collect::<Vec<_>>();
    expected_cuts.sort_unstable();
    expected_cuts.dedup();
    expected_cuts
}
fn record_plan() -> TlsRecordPlan {
    TlsRecordPlan::new(
        None,
        &[
            TlsClientHelloStart.into(),
            TlsClientHelloEnd.into(),
            HostnameMarker::new(TlsClientHelloStart, 1),
            HostnameMarker::new(TlsClientHelloEnd, -1),
            HostnameMarker::new(TlsExtensionStart(43), 1),
        ],
    )
    .unwrap()
}
fn write_plan() -> HostnameWritePlan {
    HostnameWritePlan::new(
        &[
            TlsClientHelloStart.into(),
            TlsClientHelloEnd.into(),
            HostnameMarker::new(TlsClientHelloStart, 1),
            HostnameMarker::new(TlsClientHelloStart, -1),
            HostnameMarker::new(TlsClientHelloEnd, 1),
            HostnameMarker::new(TlsCipherSuitesStart, 1),
            HostnameMarker::new(TlsExtensionsStart, -1),
            HostnameMarker::new(TlsExtensionStart(43), 2),
        ],
        &[],
    )
    .unwrap()
}
fn apply(wire: &mut Vec<u8>, tls: Option<ValidatedTls>) -> PreparedSplits {
    let records = record_plan();
    let write = write_plan();
    let strategy = Strategy::TcpPipeline {
        prepare: TcpPreparation::TlsRecordSplit(records),
        write: TcpWritePlan::Hostname(write),
    };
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
