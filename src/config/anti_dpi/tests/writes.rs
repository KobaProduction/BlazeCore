use super::*;
fn write_steps() -> [(&'static str, Value); 3] {
    [
        (
            "tcp_write_split",
            json!({"first_write_bytes": 4, "inter_write_delay_ms": 10}),
        ),
        (
            "tcp_hostname_split",
            json!({"points": ["middle-1"], "inter_write_delay_ms": 20}),
        ),
        (
            "tcp_client_hello_chunk",
            json!({"chunk_bytes": 23, "inter_write_delay_ms": 30}),
        ),
    ]
}
#[test]
fn tcp_pipeline_round_trips_each_write_step() {
    for (field, settings) in write_steps() {
        let input = json!({
            "strategy": "tcp_pipeline",
            "prepare": {"strategy": "tls_record_split"},
            field: settings,
        });
        let profile: AntiDpiProfileConfig = serde_json::from_value(input.clone()).unwrap();
        assert_eq!(serde_json::to_value(&profile).unwrap(), input);
        let strategy = profile.to_strategy().unwrap();
        assert!(strategy.tls_record_plan().is_some());
        let Strategy::TcpPipeline { write, .. } = strategy else {
            panic!("expected TCP pipeline");
        };
        assert_step(field, write);
    }
}
fn assert_step(field: &str, write: TcpWritePlan) {
    match write {
        TcpWritePlan::Absolute(plan) => {
            assert_eq!(field, "tcp_write_split");
            assert_eq!(plan.boundaries().offsets(), &[4]);
            assert_eq!(plan.inter_write_delay().at_boundary(0), 10);
        }
        TcpWritePlan::Hostname(plan) => {
            assert_eq!(field, "tcp_hostname_split");
            assert_eq!(plan.inter_write_delay().at_boundary(0), 20);
        }
        TcpWritePlan::ClientHelloChunk(plan) => {
            assert_eq!(field, "tcp_client_hello_chunk");
            assert_eq!(plan.chunk_bytes().get(), 23);
            assert_eq!(plan.inter_write_delay().at_boundary(0), 30);
        }
    }
}
#[test]
fn numeric_write_delay_is_optional_and_bounded() {
    for (delay, expected) in [
        (None, Some(0)),
        (Some(0), Some(0)),
        (Some(100), Some(100)),
        (Some(101), None),
    ] {
        let mut input = json!({"strategy": "tcp_write_split", "first_write_bytes": 4});
        if let Some(delay) = delay {
            input["inter_write_delay_ms"] = json!(delay);
        }
        let profile: AntiDpiProfileConfig = serde_json::from_value(input).unwrap();
        assert_eq!(first_delay(profile), expected);
    }
}
fn first_delay(profile: AntiDpiProfileConfig) -> Option<u8> {
    profile
        .to_strategy()
        .ok()
        .and_then(|strategy| match strategy {
            Strategy::Stream(StreamStrategy::TcpWriteSplit(plan)) => {
                Some(plan.inter_write_delay().at_boundary(0))
            }
            _ => None,
        })
}

#[test]
fn dynamic_write_delays_are_optional_and_bounded() {
    for (strategy, settings) in [
        ("tcp_hostname_split", json!({"points": ["middle"]})),
        ("tcp_client_hello_chunk", json!({"chunk_bytes": 23})),
    ] {
        let mut input = settings;
        input["strategy"] = json!(strategy);
        assert_dynamic_write_delay(input.clone(), 0);
        for delay in [0, 100] {
            input["inter_write_delay_ms"] = json!(delay);
            assert_dynamic_write_delay(input.clone(), delay);
        }
        input["inter_write_delay_ms"] = json!(101);
        let profile: AntiDpiProfileConfig = serde_json::from_value(input).unwrap();
        let error = profile.to_strategy().unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("{strategy}.inter_write_delay_ms must be 0..=100")
        );
    }
}

fn assert_dynamic_write_delay(input: serde_json::Value, delay: u8) {
    let profile: AntiDpiProfileConfig = serde_json::from_value(input).unwrap();
    let resolved = profile.to_strategy().unwrap();
    let actual = match resolved {
        Strategy::Stream(StreamStrategy::TcpHostnameSplit(plan)) => {
            plan.inter_write_delay().at_boundary(0)
        }
        Strategy::Stream(StreamStrategy::TcpClientHelloChunk(plan)) => {
            plan.inter_write_delay().at_boundary(0)
        }
        _ => panic!("expected a dynamic write plan"),
    };
    assert_eq!(actual, delay);
    assert_eq!(
        serde_json::to_value(profile)
            .unwrap()
            .get("inter_write_delay_ms"),
        (delay != 0).then(|| json!(delay)).as_ref(),
    );
}

#[test]
fn write_delay_sequences_are_scoped_validated_and_round_trip() {
    for (strategy, mut settings) in [
        ("tcp_write_split", json!({"first_write_bytes": 4})),
        ("tcp_hostname_split", json!({"points": ["middle"]})),
        ("tcp_client_hello_chunk", json!({"chunk_bytes": 23})),
    ] {
        settings["inter_write_delays_ms"] = json!([10, 0, 100]);
        let pipeline = json!({
            "strategy": "tcp_pipeline",
            "prepare": {"strategy": "tls_record_split"},
            strategy: settings.clone(),
        });
        settings["strategy"] = json!(strategy);
        for input in [settings.clone(), pipeline] {
            assert_delays(input);
        }
        assert_conflict(settings);
    }
    reject_invalid_delays();
}
fn assert_delays(input: Value) {
    let profile: AntiDpiProfileConfig = serde_json::from_value(input.clone()).unwrap();
    assert_eq!(serde_json::to_value(&profile).unwrap(), input);
    let delays = write_delays(profile.to_strategy().unwrap());
    assert_eq!(
        [0, 1, 2, 3].map(|index| delays.at_boundary(index)),
        [10, 0, 100, 0]
    );
}
fn write_delays(strategy: Strategy) -> InterWriteDelay {
    match strategy {
        Strategy::Stream(StreamStrategy::TcpWriteSplit(plan))
        | Strategy::TcpPipeline {
            write: TcpWritePlan::Absolute(plan),
            ..
        } => plan.inter_write_delay(),
        Strategy::Stream(StreamStrategy::TcpHostnameSplit(plan))
        | Strategy::TcpPipeline {
            write: TcpWritePlan::Hostname(plan),
            ..
        } => plan.inter_write_delay(),
        Strategy::Stream(StreamStrategy::TcpClientHelloChunk(plan))
        | Strategy::TcpPipeline {
            write: TcpWritePlan::ClientHelloChunk(plan),
            ..
        } => plan.inter_write_delay(),
        _ => panic!("expected a TCP write plan"),
    }
}
fn assert_conflict(mut settings: Value) {
    settings["inter_write_delay_ms"] = json!(0);
    let profile: AntiDpiProfileConfig = serde_json::from_value(settings).unwrap();
    assert!(
        profile
            .to_strategy()
            .unwrap_err()
            .to_string()
            .contains("cannot combine")
    );
}
fn reject_invalid_delays() {
    for delays in [json!([]), json!([101]), json!([0, 0, 0, 0, 0, 0, 0, 0, 0])] {
        let input = json!({"strategy": "tcp_write_split", "first_write_bytes": 4, "inter_write_delays_ms": delays});
        let profile: AntiDpiProfileConfig = serde_json::from_value(input).unwrap();
        assert!(profile.to_strategy().is_err());
    }
    let null = json!({"strategy": "tcp_write_split", "first_write_bytes": 4, "inter_write_delay_ms": null});
    assert!(serde_json::from_value::<AntiDpiProfileConfig>(null).is_err());
}

#[test]
fn unused_tcp_pipeline_rejects_missing_or_multiple_write_steps() {
    let missing = json!({
        "strategy": "tcp_pipeline",
        "prepare": {"strategy": "tls_record_split"},
    });
    let mut both = missing.clone();
    both["tcp_write_split"] = json!({"first_write_bytes": 4});
    both["tcp_hostname_split"] = json!({"points": ["start"]});
    let mut both_with_chunk = missing.clone();
    both_with_chunk["tcp_write_split"] = json!({"first_write_bytes": 4});
    both_with_chunk["tcp_client_hello_chunk"] = json!({"chunk_bytes": 23});
    for pipeline in [missing, both, both_with_chunk] {
        reject_invalid_pipeline(pipeline);
    }
}
fn reject_invalid_pipeline(pipeline: Value) {
    let error = serde_json::from_value::<crate::config::GlobalSettings>(json!({
        "anti_dpi_profiles": {"unused": pipeline},
    }))
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("tcp_pipeline requires exactly one"),
        "{error}"
    );
}
const INVALID_MARKERS: [&str; 17] = [
    "",
    "start+",
    "start-",
    "start+0",
    "start-00",
    "start+65536",
    "start-65536",
    "start++1",
    "start+-1",
    "start--1",
    "Start+1",
    "start1",
    "start +1",
    "start+ 1",
    "start+1 ",
    "start+١",
    "sni+1",
];
#[test]
fn hostname_marker_parses_bare_and_signed_points() {
    use HostnameSplitPoint::{End, Middle, Start};
    for (value, point, delta) in [
        ("start", Start, 0),
        ("middle", Middle, 0),
        ("end", End, 0),
        ("start+1", Start, 1),
        ("start+01", Start, 1),
        ("middle-3", Middle, -3),
        ("end+8", End, 8),
        ("start-65535", Start, -65535),
        ("end+65535", End, 65535),
    ] {
        assert_eq!(
            parse_hostname_marker(value),
            Some(HostnameMarker::new(point, delta))
        );
    }
    for invalid in INVALID_MARKERS {
        assert_eq!(parse_hostname_marker(invalid), None, "{invalid:?}");
    }
}

#[test]
fn hostname_write_split_requires_unique_points_and_increasing_offsets() {
    let valid: AntiDpiProfileConfig = serde_json::from_value(json!({
        "strategy": "tcp_hostname_split",
        "points": ["start", "start+1", "start-1", "end+65535"],
        "write_offsets": [1, 2, 3, 65535],
    }))
    .unwrap();
    assert!(valid.to_strategy().unwrap().hostname_write_plan().is_some());

    reject_invalid_offsets();
}
fn reject_invalid_offsets() {
    for (points, offsets) in [
        (json!([]), json!([])),
        (json!(["start", "start"]), json!([])),
        (json!(["start+1", "start+01"]), json!([])),
        (json!(["end"]), json!([0])),
        (json!(["end"]), json!([1, 1])),
        (json!(["end"]), json!([2, 1])),
        (json!(["start", "middle", "end"]), json!([1, 2, 3, 4, 5, 6])),
    ] {
        let profile = serde_json::from_value::<AntiDpiProfileConfig>(json!({
            "strategy": "tcp_hostname_split",
            "points": points,
            "write_offsets": offsets,
        }));
        assert!(!profile.is_ok_and(|profile| profile.to_strategy().is_ok()));
    }
}

#[test]
fn tls_client_hello_record_version_requires_supported_value() {
    for (text, version) in [
        ("tls10", TlsRecordVersion::Tls10),
        ("tls12", TlsRecordVersion::Tls12),
    ] {
        let input = json!({
            "strategy": "tls_client_hello_record_version",
            "record_version": text,
        });
        let profile: AntiDpiProfileConfig = serde_json::from_value(input.clone()).unwrap();
        assert_eq!(serde_json::to_value(&profile).unwrap(), input);
        assert_eq!(
            profile.to_strategy().unwrap().client_hello_record_version(),
            Some(version)
        );
    }
    reject_invalid_record_version();
}
fn reject_invalid_record_version() {
    let missing = json!({"strategy": "tls_client_hello_record_version"});
    let mut unsupported = missing.clone();
    unsupported["record_version"] = json!("tls13");
    for invalid in [missing, unsupported] {
        assert!(serde_json::from_value::<AntiDpiProfileConfig>(invalid).is_err());
    }
}

#[test]
fn tls_record_split_accepts_optional_record_version_standalone_and_in_pipeline() {
    for (text, expected) in [(None, None), (Some("tls12"), Some(TlsRecordVersion::Tls12))] {
        let mut split = json!({"strategy": "tls_record_split", "record_split_offsets": [4]});
        if let Some(text) = text {
            split["record_version"] = json!(text);
        }
        let pipeline = json!({
            "strategy": "tcp_pipeline",
            "prepare": split.clone(),
            "tcp_client_hello_chunk": {"chunk_bytes": 64, "inter_write_delay_ms": 10},
        });
        for input in [split, pipeline] {
            assert_record_version(input, expected);
        }
    }
    let invalid = json!({"strategy": "tls_record_split", "record_version": "tls13"});
    assert!(serde_json::from_value::<AntiDpiProfileConfig>(invalid).is_err());
}
fn assert_record_version(input: Value, expected: Option<TlsRecordVersion>) {
    let config: AntiDpiProfileConfig = serde_json::from_value(input.clone()).unwrap();
    assert_eq!(serde_json::to_value(&config).unwrap(), input);
    let strategy = config.to_strategy().unwrap();
    assert_eq!(strategy.client_hello_record_version(), expected);
    assert_eq!(
        strategy
            .tls_record_plan()
            .unwrap()
            .resolve(&[])
            .unwrap()
            .offsets(),
        [4]
    );
}
