use super::*;
#[test]
fn client_hello_boundary_points_require_tls_inspection_without_sni_fields() {
    let points = json!(["tls_client_hello_start", "tls_client_hello_end-1"]);
    let input = json!({
        "strategy": "tcp_pipeline",
        "prepare": {"strategy": "tls_record_split", "sni_split": points.clone()},
        "tcp_hostname_split": {"points": points},
    });
    let config: AntiDpiProfileConfig = serde_json::from_value(input.clone()).unwrap();
    assert_eq!(serde_json::to_value(&config).unwrap(), input);
    let strategy = config.to_strategy().unwrap();
    assert!(strategy.needs_tls_split_markers());
    let record = strategy.tls_record_plan().unwrap();
    assert!(record.uses_client_hello_boundaries());
    assert!(!record.needs_sni_fields());
    assert!(record.tls_positions(None, 50).eq([0, 49]));
    let write = strategy.hostname_write_plan().unwrap();
    assert!(write.uses_client_hello_boundaries());
    assert!(!write.needs_sni_fields());
}

#[test]
fn tls_record_client_hello_chunks_are_exclusive_and_bounded() {
    for bytes in [1, 16383] {
        let value = json!({
            "strategy": "tls_record_split",
            "client_hello_chunk_bytes": bytes,
            "record_version": "tls12",
        });
        let config: AntiDpiProfileConfig = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(&config).unwrap(), value);
        let plan = config.to_strategy().unwrap().tls_record_plan().unwrap();
        assert_eq!(plan.client_hello_chunk_bytes().unwrap().get(), bytes);
        assert_eq!(plan.record_version(), Some(TlsRecordVersion::Tls12));
        assert!(plan.resolve(&[]).is_none());
    }
    reject_conflicting_chunk_settings();
    reject_bad_chunk_sizes();
}
fn reject_conflicting_chunk_settings() {
    for (field, value) in [
        ("record_split_offsets", json!([4])),
        ("sni_split", json!("start")),
    ] {
        let mut chunk = json!({"strategy": "tls_record_split", "client_hello_chunk_bytes": 4});
        chunk[field] = value;
        let config: AntiDpiProfileConfig = serde_json::from_value(chunk).unwrap();
        assert!(
            config
                .to_strategy()
                .unwrap_err()
                .to_string()
                .contains("cannot be combined")
        );
    }
}
fn reject_bad_chunk_sizes() {
    let excessive: AntiDpiProfileConfig = serde_json::from_value(json!({
        "strategy": "tls_record_split", "client_hello_chunk_bytes": 16384,
    }))
    .unwrap();
    assert!(excessive.to_strategy().is_err());
    for invalid in [json!(0), Value::Null] {
        assert!(
            serde_json::from_value::<AntiDpiProfileConfig>(json!({
                "strategy": "tls_record_split", "client_hello_chunk_bytes": invalid,
            }))
            .is_err()
        );
    }
}

#[test]
fn advertised_split_marker_names_match_config_and_tls_record_acceptance() {
    for marker in HostnameSplitPoint::NAMED {
        let parsed = parse_hostname_marker(marker.name).unwrap();
        assert_eq!(parsed, marker.point.into());
        assert_eq!(
            TlsRecordPlan::new(None, &[parsed]).is_some(),
            !marker.point.is_http_only()
        );
    }
}

const INVALID_EXTENSIONS: [&str; 5] = [
    "tls_extension_start",
    "tls_extension_start:",
    "tls_extension_start:65536",
    "tls_extension_start:0x2b",
    "tls_extension_start: 43",
];
#[test]
fn extension_marker_requires_decimal_tls_extension_id() {
    for (text, id, delta) in [
        ("tls_extension_start:0", 0, 0),
        ("tls_extension_start:65535-1", 65535, -1),
        ("tls_extension_start:43+2", 43, 2),
    ] {
        assert_eq!(
            parse_hostname_marker(text),
            Some(HostnameMarker::new(
                HostnameSplitPoint::TlsExtensionStart(id),
                delta
            ))
        );
    }
    for text in INVALID_EXTENSIONS {
        assert_eq!(parse_hostname_marker(text), None);
    }
}

const INVALID_LABELS: [&str; 7] = [
    "dns_label_start",
    "dns_label_start:",
    "dns_label_start:0",
    "dns_label_middle:128",
    "dns_label_end:0x2",
    "dns_label_end: 1",
    "dns_label_end:1+",
];
#[test]
fn dns_label_markers_require_a_bounded_decimal_index() {
    for (text, boundary, index, delta) in [
        ("dns_label_start:1", DnsLabelBoundary::Start, 1, 0),
        ("dns_label_middle:2-1", DnsLabelBoundary::Middle, 2, -1),
        ("dns_label_end:127+2", DnsLabelBoundary::End, 127, 2),
    ] {
        let marker = HostnameMarker::new(
            HostnameSplitPoint::DnsLabel(boundary, DnsLabelIndex::new(index).unwrap()),
            delta,
        );
        assert_eq!(parse_hostname_marker(text), Some(marker));
        let record: AntiDpiProfileConfig = serde_json::from_value(json!({
            "strategy": "tls_record_split", "sni_split": [text],
        }))
        .unwrap();
        assert!(record.to_strategy().is_ok());
    }
    for text in INVALID_LABELS {
        assert_eq!(parse_hostname_marker(text), None);
    }
}

#[test]
fn hostname_write_points_allow_http_anchors_without_widening_tls_sni() {
    for point in [
        "http_method_end-1",
        "http_request_target_start",
        "http_request_target_end-1",
        "http_host_header_start+8",
    ] {
        let write = json!({"strategy": "tcp_hostname_split", "points": [point]});
        let config: AntiDpiProfileConfig = serde_json::from_value(write.clone()).unwrap();
        assert_eq!(serde_json::to_value(&config).unwrap(), write);
        assert!(config.to_strategy().is_ok());
        assert_http_marker_rejected(point);
    }
}
fn assert_http_marker_rejected(point: &str) {
    let tls: AntiDpiProfileConfig = serde_json::from_value(json!({
        "strategy": "tls_record_split", "sni_split": [point],
    }))
    .unwrap();
    assert_eq!(
        tls.to_strategy().unwrap_err().to_string(),
        "tls_record_split.sni_split does not accept HTTP points"
    );
    let marker = parse_hostname_marker(point).unwrap();
    assert!(TlsRecordPlan::new(None, &[marker]).is_none());
    assert!(marker.sni_offset(20..30, 12, 35).is_none());
}

#[test]
fn tls_sni_split_preserves_scalar_and_list_shapes() {
    for (markers, expected) in [
        (json!("middle"), &[15][..]),
        (json!("start+1"), &[11][..]),
        (json!(["start+1", "middle-3", "end-2"]), &[11, 12, 18][..]),
    ] {
        let input = json!({"strategy":"tls_record_split","sni_split":markers});
        let profile: AntiDpiProfileConfig = serde_json::from_value(input.clone()).unwrap();
        assert_eq!(serde_json::to_value(&profile).unwrap(), input);
        let plan = profile.to_strategy().unwrap().tls_record_plan().unwrap();
        assert_eq!(
            plan.sni_positions(10..20, 5, 25).collect::<Vec<_>>(),
            expected
        );
    }
}

#[test]
fn tls_sni_split_rejects_empty_duplicate_and_excess_markers() {
    for (markers, numeric) in [
        (json!([]), json!([4])),
        (json!(["start+1", "start+01"]), json!([4])),
        (json!(["start", "end"]), json!([1, 2, 3, 4, 5, 6, 7])),
        (json!(["start", "end+0"]), json!([4])),
    ] {
        let profile: AntiDpiProfileConfig = serde_json::from_value(json!({
            "strategy": "tls_record_split",
            "sni_split": markers,
            "record_split_offsets": numeric,
        }))
        .unwrap();
        assert!(profile.to_strategy().is_err());
    }
}

#[test]
fn tls_sni_split_is_scoped_to_the_record_preparation_step() {
    let mut pipeline = json!({
        "strategy": "tcp_pipeline",
        "prepare": {"strategy": "tls_record_split", "sni_split": ["start+1", "end"]},
        "tcp_write_split": {"first_write_bytes": 4},
    });
    let profile: AntiDpiProfileConfig = serde_json::from_value(pipeline.clone()).unwrap();
    assert!(profile.to_strategy().unwrap().needs_tls_split_markers());
    pipeline["tcp_write_split"]["sni_split"] = json!(["start+1", "end"]);
    assert!(serde_json::from_value::<AntiDpiProfileConfig>(pipeline).is_err());
}
