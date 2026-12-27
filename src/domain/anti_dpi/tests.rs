use super::*;
use core::num::{NonZeroU16, NonZeroU32};

#[test]
fn dns_label_markers_number_from_right_and_exclude_root_dot() {
    let names = b"www.alpha.co.uk.";
    for (index, expected) in [(1, 13..15), (2, 10..12), (3, 4..9), (4, 0..3)] {
        assert_eq!(
            DnsLabelIndex::new(index).unwrap().range(names),
            Some(expected)
        );
    }
    let rightmost = DnsLabelIndex::new(1).unwrap();
    assert_eq!(DnsLabelIndex::new(5).unwrap().range(names), None);
    assert_eq!(
        DnsLabelIndex::new(2).unwrap().range(b"_edge.example.com"),
        Some(6..13)
    );
    assert_eq!(rightmost.range(b"bad..example"), None);
    assert!(DnsLabelIndex::new(0).is_none());
    assert!(DnsLabelIndex::new(128).is_none());
}

#[test]
fn middle_marker_uses_the_rightmost_label() {
    let rightmost = DnsLabelIndex::new(1).unwrap();
    let middle: HostnameMarker =
        HostnameSplitPoint::DnsLabel(DnsLabelBoundary::Middle, rightmost).into();
    assert_eq!(
        middle.dns_label_offset(rightmost.range(b"alpha.b.").unwrap(), 9),
        Some(7)
    );
}

#[test]
fn tls_record_plan_merges_signed_sni_markers_with_record_offsets() {
    use HostnameSplitPoint::{End, Middle, Start};
    let absolute = [4, 12, 16, 24].map(|offset| NonZeroU16::new(offset).unwrap());
    let markers = [
        HostnameMarker::new(Middle, -3),
        HostnameMarker::new(End, -2),
        HostnameMarker::new(End, 8),
        HostnameMarker::new(Start, 1),
    ];
    let plan = TlsRecordPlan::new(TlsRecordBoundaries::new(&absolute), &markers).unwrap();
    assert!(plan.sni_positions(10..20, 5, 22).eq([12, 18, 11]));
    assert_eq!(
        plan.resolve(&[18, 0, MAX_TLS_PLAINTEXT_BYTES, 12, 11, 18])
            .unwrap()
            .offsets(),
        &[4, 11, 12, 16, 18, 24]
    );
    assert_eq!(
        plan.resolve(&[1, 2, 3, 5, 6]).unwrap().offsets(),
        &[1, 2, 3, 4, 5, 12, 16, 24]
    );
}

#[test]
fn tls_record_plan_preserves_only_configured_fallbacks() {
    let markers = [HostnameSplitPoint::Middle.into()];
    let marker_only = TlsRecordPlan::new(None, &markers).unwrap();
    assert_eq!(marker_only.resolve(&[]), None);
    assert_eq!(marker_only.resolve(&[0, MAX_TLS_PLAINTEXT_BYTES]), None);
    assert_eq!(
        TlsRecordPlan::new(None, &[]).unwrap().resolve(&[8]),
        Some(TlsRecordBoundaries::default())
    );
}

#[test]
fn hostname_write_points_merge_with_static_fallback() {
    let points = [
        HostnameSplitPoint::End,
        HostnameSplitPoint::Start,
        HostnameSplitPoint::Middle,
    ]
    .map(HostnameMarker::from);
    let absolute = [2, 4, 8, 15, 20].map(|offset| NonZeroU16::new(offset).unwrap());
    let plan = HostnameWritePlan::new(&points, &absolute).unwrap();
    let resolved = plan.resolve(|point| NonZeroU32::new(point.offset(4..18, 20)? as u32));
    assert_eq!(resolved.unwrap().offsets(), &[2, 4, 8, 11, 15, 18, 20]);
    assert_eq!(
        plan.resolve(|_| None).unwrap().offsets(),
        &[2, 4, 8, 15, 20]
    );
    assert_eq!(
        HostnameWritePlan::new(&points, &[])
            .unwrap()
            .resolve(|_| None),
        None
    );
}

#[test]
fn signed_hostname_markers_compact_overlapping_and_out_of_bounds_offsets() {
    use HostnameSplitPoint::{End, Middle, Start};
    let markers = [
        HostnameMarker::new(End, 2),
        HostnameMarker::new(Start, 2),
        HostnameMarker::new(Middle, -6),
        HostnameMarker::new(End, 1),
        HostnameMarker::new(Start, -4),
        HostnameMarker::new(Start, -5),
        HostnameMarker::new(Start, 1),
    ];
    let plan = HostnameWritePlan::new(&markers, &[NonZeroU16::new(6).unwrap()]).unwrap();
    let resolved = plan.resolve(|point| NonZeroU32::new(point.offset(4..18, 19)? as u32));
    assert_eq!(resolved.unwrap().offsets(), &[5, 6, 19]);
}

#[test]
fn hostname_write_plan_keeps_dynamic_offset_above_u16_max() {
    let marker = HostnameMarker::new(HostnameSplitPoint::End, 2);
    let plan = HostnameWritePlan::new(&[marker], &[NonZeroU16::MAX]).unwrap();
    let resolved = plan.resolve(|point| {
        let offset = point.offset(65_530..65_537, 65_540)?;
        NonZeroU32::new(u32::try_from(offset).ok()?)
    });
    assert_eq!(resolved.unwrap().offsets(), &[65_535, 65_539]);
}

#[test]
fn signed_hostname_marker_checks_payload_limit_and_overflow() {
    use HostnameSplitPoint::{End, Start};
    let after_start = HostnameMarker::new(Start, 1);
    assert_eq!(after_start.offset(0..1, 1), Some(1));
    assert_eq!(after_start.offset(0..1, 0), None);
    assert_eq!(after_start.offset(0..0, 1), None);
    assert_eq!(HostnameMarker::new(Start, i32::MIN).offset(0..1, 1), None);
    assert_eq!(
        HostnameMarker::new(End, 1).offset(0..usize::MAX, usize::MAX),
        None
    );
}
