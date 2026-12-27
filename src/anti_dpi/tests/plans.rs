use super::*;
use blazecore_domain::anti_dpi::HostnameSplitPoint::{End, SniExtensionDataStart, Start};
pub(super) fn signed(backward: i32) -> HostnameWritePlan {
    HostnameWritePlan::new(
        &[
            HostnameMarker::new(End, backward),
            HostnameMarker::new(Start, 2),
            HostnameMarker::new(SniExtensionDataStart, 2),
        ],
        &[],
    )
    .unwrap()
}
pub(super) fn points(sni: ClientHelloSni) -> TlsSplitPoints {
    TlsSplitPoints {
        hello_end: sni.hello_end,
        sni: Some(sni),
        fields: TlsHelloFields::default(),
        extensions: None,
        labels: TlsDnsLabelPositions::default(),
    }
}
pub(super) fn trailing(delta: i32) -> HostnameWritePlan {
    HostnameWritePlan::new(
        &[
            HostnameMarker::new(End, delta),
            HostnameMarker::new(End, delta + 1),
        ],
        &[],
    )
    .unwrap()
}
pub(super) fn fragment(prefix: &mut Vec<u8>, tls: Option<ValidatedTls>) {
    for (version, minor) in [(TlsRecordVersion::Tls12, 3), (TlsRecordVersion::Tls10, 1)] {
        let mut expected = prefix.clone();
        expected[2] = minor;
        let result = prepare_record_version(prefix, tls, version);
        assert!(matches!(result, PreparationStatus::Prepared));
        assert_eq!(*prefix, expected);

        let result = prepare_record_version(prefix, tls, version);
        assert!(matches!(result, PreparationStatus::NotApplicable));
        assert_eq!(*prefix, expected);
    }
}
pub(super) fn split(wire: &mut Vec<u8>) -> PreparedSplits {
    let records = TlsRecordPlan::new(None, &[])
        .unwrap()
        .with_record_version(Some(TlsRecordVersion::Tls12));
    prepare_tcp_splits(
        Strategy::Stream(StreamStrategy::TlsRecordSplit(records)),
        Some(TcpPrefix {
            bytes: wire,
            http_head_fields: None,
            tls: Some(ValidatedTls::WithoutSni),
            protocol: None,
        }),
        true,
    )
}
pub(super) fn dns(wire: &mut Vec<u8>) -> PreparedSplits {
    use blazecore_domain::anti_dpi::{DnsLabelBoundary, DnsLabelIndex, HostnameSplitPoint};
    let marker = |boundary, index| {
        HostnameSplitPoint::DnsLabel(boundary, DnsLabelIndex::new(index).unwrap()).into()
    };
    let records = TlsRecordPlan::new(None, &[marker(DnsLabelBoundary::Middle, 2)]).unwrap();
    let write = HostnameWritePlan::new(&[marker(DnsLabelBoundary::End, 1)], &[]).unwrap();
    prepare_hostname_pipeline(wire, records, write)
}
pub(super) fn check_tiny(prefix: &[u8], original: &[u8]) {
    let (records, _) = prefix[..18].as_chunks::<6>();
    for (index, record) in records.iter().enumerate() {
        assert_eq!(record[..5], [0x16, 3, 3, 0, 1]);
        assert_eq!(record[5], original[TLS_RECORD_HEADER + index]);
    }
    assert_eq!(prefix[18..23], [0x16, 3, 1, 0, 3]);
}
pub(super) fn with_stop(stop: i32) -> HostnameWritePlan {
    HostnameWritePlan::new(
        &[
            HostnameMarker::new(Start, 1),
            HostnameMarker::new(Start, 2),
            HostnameMarker::new(End, stop),
        ],
        &[NonZeroU16::new(7).unwrap()],
    )
    .unwrap()
}
pub(super) fn later(first_len: usize) -> (TlsRecordPlan, HostnameWritePlan) {
    let cut = NonZeroU16::new(u16::try_from(first_len).unwrap()).unwrap();
    let tls = TlsRecordPlan::new(TlsRecordBoundaries::new(&[cut]), &[Start.into()]).unwrap();
    let write = HostnameWritePlan::new(&[Start.into(), End.into()], &[]).unwrap();
    (tls, write)
}
pub(super) fn padding(size: usize) -> Vec<u8> {
    let mut extension = vec![0; size];
    let extension_len = u16::try_from(extension.len() - 4).unwrap();
    extension[..2].copy_from_slice(&0xffafu16.to_be_bytes());
    extension[2..4].copy_from_slice(&extension_len.to_be_bytes());
    extension
}
