use super::*;
use crate::sniff::client_hello_sni;
use blazecore_domain::anti_dpi::{
    HostnameMarker, StreamStrategy, TcpPreparation, TcpWritePlan, TlsRecordVersion,
};
use std::num::NonZeroU16;

#[test]
fn tls_record_plan_combines_numeric_and_sni_positions() {
    use blazecore_domain::anti_dpi::HostnameSplitPoint;

    let offsets = [4, 10, 20].map(|offset| NonZeroU16::new(offset).unwrap());
    let absolute = TlsRecordBoundaries::new(&offsets).unwrap();
    let plan = TlsRecordPlan::new(Some(absolute), &[HostnameSplitPoint::Middle.into()]).unwrap();
    assert_eq!(plan.sni_positions(10..20, 5, 20).next(), Some(15));
    assert_eq!(plan.resolve(&[15]).unwrap().offsets(), [4, 10, 15, 20]);
    assert_eq!(plan.resolve(&[4]), Some(absolute));
    assert_eq!(plan.resolve(&[]), Some(absolute));
    let only_sni = TlsRecordPlan::new(None, &[HostnameSplitPoint::End.into()]).unwrap();
    assert_eq!(only_sni.resolve(&[]), None);
    assert_eq!(only_sni.sni_positions(6..16, 1, 16).next(), Some(16));
    assert_eq!(only_sni.resolve(&[16]).unwrap().offsets(), [16]);
}

mod chunks;
mod fields;
mod http;
mod plans;

#[tokio::test]
async fn http_pipeline_resolves_hostname_boundaries_after_trimming() {
    http::trimmed().await;
}
#[tokio::test]
async fn http_pipeline_resolves_hostname_boundaries_after_host_formatting() {
    http::formatted().await;
}

#[test]
fn tcp_hostname_split_maps_signed_sni_markers_across_record_headers() {
    use crate::sniff::TLS_RECORD_HEADER;
    use crate::sniff::tests::{hello, records};

    let original = hello(&rustls::version::TLS13, true);
    let sni = client_hello_sni(&original).unwrap();
    let seam = sni.hostname.start + 1;
    let wire = records(&original, seam);
    let backward = -i32::try_from(sni.hostname.end - seam).unwrap();
    let list_on_wire = u32::try_from(sni.hostname.start - 3 + TLS_RECORD_HEADER).unwrap();
    let plan = plans::signed(backward);
    let points = plans::points(sni);
    let boundaries = resolve_hostname_write(plan, &wire, None, Some(&points), None, 0).unwrap();
    let seam_on_wire = u32::try_from(seam + TLS_RECORD_HEADER).unwrap();
    let after_next_header = u32::try_from(seam + 2 * TLS_RECORD_HEADER + 1).unwrap();
    assert_eq!(
        boundaries.offsets(),
        [list_on_wire, seam_on_wire, after_next_header]
    );
    assert_eq!(wire[seam_on_wire as usize], 0x16);
}

#[test]
fn tcp_hostname_split_stops_at_client_hello_even_with_trailing_record_payload() {
    use crate::sniff::TLS_RECORD_HEADER;
    use crate::sniff::tests::{hello, records};

    let mut wire = records(&hello(&rustls::version::TLS13, true), 16_384);
    let sni = client_hello_sni(&wire).unwrap();
    let hello_end = u32::try_from(wire.len()).unwrap();
    wire.extend_from_slice(&[11, 0, 0, 0]);
    let record_payload_len = u16::try_from(wire.len() - TLS_RECORD_HEADER).unwrap();
    wire[3..5].copy_from_slice(&record_payload_len.to_be_bytes());

    let delta = i32::try_from(sni.hello_end - sni.hostname.end).unwrap();
    let plan = plans::trailing(delta);
    let points = plans::points(sni);
    let boundaries = resolve_hostname_write(plan, &wire, None, Some(&points), None, 0).unwrap();
    assert_eq!(boundaries.offsets(), [hello_end]);
}

#[test]
fn tcp_hostname_split_keeps_numeric_fallback_without_a_validated_hostname() {
    use blazecore_domain::anti_dpi::HostnameSplitPoint::Start;

    let offset = NonZeroU16::new(4).unwrap();
    let plan = HostnameWritePlan::new(&[Start.into()], &[offset]).unwrap();
    assert_eq!(
        resolve_hostname_write(plan, b"", None, None, None, 0)
            .unwrap()
            .offsets(),
        [4]
    );
}

pub(super) fn prepare_hostname_pipeline(
    wire: &mut Vec<u8>,
    tls: TlsRecordPlan,
    write: HostnameWritePlan,
) -> PreparedSplits {
    prepare_tcp_splits(
        Strategy::TcpPipeline {
            prepare: TcpPreparation::TlsRecordSplit(tls),
            write: TcpWritePlan::Hostname(write),
        },
        Some(TcpPrefix {
            bytes: wire,
            http_head_fields: None,
            tls: Some(ValidatedTls::WithSni),
            protocol: None,
        }),
        true,
    )
}

pub(super) fn client_hello_records(original: &[u8], cuts: &[usize]) -> Vec<u8> {
    let payload = &original[TLS_RECORD_HEADER..];
    let mut wire = Vec::new();
    let mut start = 0;
    for end in cuts.iter().copied().chain([payload.len()]) {
        let len = u16::try_from(end - start).unwrap();
        wire.extend_from_slice(&original[..3]);
        wire.extend_from_slice(&len.to_be_bytes());
        wire.extend_from_slice(&payload[start..end]);
        start = end;
    }
    wire
}

fn prepare_record_version(
    prefix: &mut Vec<u8>,
    tls: Option<ValidatedTls>,
    version: TlsRecordVersion,
) -> PreparationStatus {
    prepare_tcp_splits(
        Strategy::Stream(StreamStrategy::TlsClientHelloRecordVersion(version)),
        Some(TcpPrefix {
            bytes: prefix,
            http_head_fields: None,
            tls,
            protocol: None,
        }),
        true,
    )
    .preparation
}

#[tokio::test]
async fn tls_client_hello_record_version_changes_only_first_fragment_without_sni() {
    use crate::sniff::StreamProbe;
    use crate::sniff::tests::{hello, records};

    let original = hello(&rustls::version::TLS13, false);
    for fragment in [1, 2, 3, 16_384] {
        let mut probe = StreamProbe::from_prefix(records(&original, fragment))
            .finish(&mut tokio::io::empty(), std::time::Duration::ZERO)
            .await
            .unwrap();
        let tls = probe.validated_tls();
        assert!(matches!(tls, Some(ValidatedTls::WithoutSni)));

        plans::fragment(&mut probe.prefix, tls);
    }
}

#[test]
fn tls_client_hello_record_version_preserves_unvalidated_and_coalesced_records() {
    use crate::sniff::tests::{hello, records};

    let mut wire = records(&hello(&rustls::version::TLS13, false), 16_384);
    let version = TlsRecordVersion::Tls12;
    let original = wire.clone();
    let result = prepare_record_version(&mut wire, None, version);
    assert!(matches!(result, PreparationStatus::NotApplicable));
    assert_eq!(wire, original);

    wire.extend_from_slice(&[11, 0, 0, 0]);
    let payload_len = u16::try_from(wire.len() - TLS_RECORD_HEADER).unwrap();
    wire[3..5].copy_from_slice(&payload_len.to_be_bytes());
    let coalesced = wire.clone();
    let result = prepare_record_version(&mut wire, Some(ValidatedTls::WithoutSni), version);
    assert!(matches!(result, PreparationStatus::NotApplicable));
    assert_eq!(wire, coalesced);
}

#[test]
fn tls_record_split_preserves_version_in_coalesced_initial_record() {
    use crate::sniff::tests::{hello, records};

    let mut wire = records(&hello(&rustls::version::TLS13, false), 16_384);
    wire.extend_from_slice(&[11, 0, 0, 0]);
    let payload_len = u16::try_from(wire.len() - TLS_RECORD_HEADER).unwrap();
    wire[3..5].copy_from_slice(&payload_len.to_be_bytes());
    let original = wire.clone();
    let prepared = plans::split(&mut wire);
    assert_eq!(wire, original);
    assert_eq!(
        first_record_cuts(&wire, &prepared.tls_records.unwrap()),
        [4]
    );
}

#[tokio::test]
async fn client_hello_markers_project_record_and_tcp_boundaries_without_sni() {
    fields::check().await;
}

#[test]
fn tls_dns_label_write_position_includes_prepared_record_headers() {
    use crate::sniff::tests::hello;

    let original = hello(&rustls::version::TLS13, true);
    let sni = client_hello_sni(&original).unwrap();
    let start = sni.hostname.start;
    assert_eq!(
        &original[TLS_RECORD_HEADER + start..TLS_RECORD_HEADER + sni.hostname.end],
        b"sniff.example"
    );
    let original_cuts = [start + 1, start + 7];
    let mut wire = client_hello_records(&original, &original_cuts);
    let prepared = plans::dns(&mut wire);
    assert_eq!(
        wire,
        client_hello_records(&original, &[start + 1, start + 2, start + 7])
    );
    assert_eq!(
        prepared.write.unwrap().offsets(),
        [(sni.hostname.end + 4 * TLS_RECORD_HEADER) as u32]
    );
}

#[test]
fn tls_pipeline_applies_signed_and_numeric_cuts_to_tiny_first_record_in_buffer() {
    use crate::sniff::tests::{hello, records};

    let original = hello(&rustls::version::TLS13, true);
    let sni = client_hello_sni(&original).unwrap();
    let mut prefix = records(&original, 3);
    let [first, second, third] = tiny_markers(&sni);
    let numeric = TlsRecordBoundaries::new(&[NonZeroU16::new(2).unwrap()]);
    let tls = TlsRecordPlan::new(numeric, &[first])
        .unwrap()
        .with_record_version(Some(TlsRecordVersion::Tls12));
    let write = HostnameWritePlan::new(&[first, second, third], &[]).unwrap();
    let original_len = prefix.len();

    let prepared = prepare_hostname_pipeline(&mut prefix, tls, write);
    assert_eq!(prepared.tls_records, numeric);
    assert!(first_record_cuts(&prefix, &numeric.unwrap()).is_empty());
    assert_eq!(prefix.len(), original_len + 2 * TLS_RECORD_HEADER);
    plans::check_tiny(&prefix, &original);
    assert_eq!(prepared.write.unwrap().offsets(), [6, 12, 18]);
}

fn tiny_markers(sni: &ClientHelloSni) -> [HostnameMarker; 3] {
    use blazecore_domain::anti_dpi::HostnameSplitPoint::Start;
    let first = HostnameMarker::new(Start, -i32::try_from(sni.hostname.start - 1).unwrap());
    let second = HostnameMarker::new(Start, -i32::try_from(sni.hostname.start - 2).unwrap());
    let third = HostnameMarker::new(Start, -i32::try_from(sni.hostname.start - 3).unwrap());
    [first, second, third]
}

#[tokio::test]
async fn tls_record_chunks_skip_original_seams_and_project_tcp_writes() {
    chunks::split().await;
}
#[tokio::test]
async fn tls_client_hello_coalesce_projects_write_markers_after_removing_headers() {
    chunks::coalesce().await;
}

#[test]
fn tcp_pipeline_projects_only_hostname_markers_past_actual_first_record_cuts() {
    use crate::sniff::TLS_RECORD_HEADER;
    use crate::sniff::tests::{hello, records};

    let mut wire = records(&hello(&rustls::version::TLS13, true), 16_384);
    let sni = client_hello_sni(&wire).unwrap();
    let seam = sni.hostname.start + 1;
    let cuts = [4, seam, sni.hello_end]
        .map(|point| NonZeroU16::new(u16::try_from(point).unwrap()).unwrap());
    let tls = TlsRecordPlan::new(TlsRecordBoundaries::new(&cuts), &[]).unwrap();
    let stop = i32::try_from(sni.hello_end - sni.hostname.end).unwrap();
    let write = plans::with_stop(stop);
    let prepared = prepare_hostname_pipeline(&mut wire, tls, write);
    let expected = [
        7,
        seam + 2 * TLS_RECORD_HEADER,
        seam + 1 + 3 * TLS_RECORD_HEADER,
        sni.hello_end + 3 * TLS_RECORD_HEADER,
    ]
    .map(|wire| u32::try_from(wire).unwrap());
    assert_eq!(prepared.write.unwrap().offsets(), expected);
}

#[test]
fn tcp_pipeline_resolves_against_rewritten_later_records_without_inapplicable_first_cut() {
    use crate::sniff::TLS_RECORD_HEADER;
    use crate::sniff::tests::{hello, records};

    let original = hello(&rustls::version::TLS13, true);
    let sni = client_hello_sni(&original).unwrap();
    let first_len = sni.hostname.start - 1;
    let mut wire = records(&original, first_len);
    let original_len = wire.len();
    let (tls, write) = plans::later(first_len);

    let prepared = prepare_hostname_pipeline(&mut wire, tls, write);
    let expected = [
        sni.hostname.start + 2 * TLS_RECORD_HEADER,
        sni.hostname.end + 3 * TLS_RECORD_HEADER,
    ]
    .map(|wire| u32::try_from(wire).unwrap());
    assert_eq!(wire.len(), original_len + TLS_RECORD_HEADER);
    assert_eq!(wire[expected[0] as usize], 0x16);
    assert_eq!(prepared.write.unwrap().offsets(), expected);
}

#[test]
fn tcp_pipeline_projects_hostname_marker_beyond_u16_in_a_prepared_client_hello() {
    use crate::sniff::TLS_RECORD_HEADER;
    use crate::sniff::tests::{extend_hello, hello};
    use blazecore_domain::anti_dpi::HostnameSplitPoint::End;

    let original = hello(&rustls::version::TLS13, true);
    let sni = client_hello_sni(&original).unwrap();
    let wire_end = usize::from(u16::MAX) + 1;
    let hello_end = wire_end - 4 * TLS_RECORD_HEADER;
    let extension = plans::padding(hello_end - sni.hello_end);
    let mut wire = extend_hello(original, &extension);
    assert_eq!(wire.len(), wire_end);

    let tls = TlsRecordPlan::new(Some(TlsRecordBoundaries::default()), &[]).unwrap();
    let delta = i32::try_from(hello_end - sni.hostname.end).unwrap();
    let write = HostnameWritePlan::new(&[HostnameMarker::new(End, delta)], &[]).unwrap();
    let prepared = prepare_hostname_pipeline(&mut wire, tls, write);
    let projected = u32::try_from(wire_end + TLS_RECORD_HEADER).unwrap();
    assert_eq!(prepared.write.unwrap().offsets(), [projected]);
}

#[tokio::test]
async fn http_host_case_applies_each_setting_independently() {
    http::independent().await;
}
