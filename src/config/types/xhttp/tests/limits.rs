use super::*;

const FIELDS: [&str; 6] = [
    "max_sessions",
    "max_pending_sessions",
    "max_requests",
    "max_requests_per_session",
    "max_buffered_bytes",
    "max_session_buffered_bytes",
];

fn check_cap(field: &str, value: i32) {
    let mut input = serde_json::json!({});
    input[field] = value.into();
    let limits: XhttpLimits = serde_json::from_value(input).unwrap();
    assert_eq!(
        limits.validate().is_ok(),
        value
            >= if field == "max_requests_per_session" {
                2
            } else {
                1
            },
        "{field}={value}"
    );
    assert_eq!(serde_json::to_value(limits).unwrap()[field], value);
}

fn assert_unlimited(input: serde_json::Value) {
    let limits: XhttpLimits = serde_json::from_value(input.clone()).unwrap();
    limits.validate().unwrap();
    assert_eq!(limits.max_requests_per_connection, 250);
    assert_eq!(limits.request_limit_with(GlobalLimits::default()), 250);
    let serialized = serde_json::to_value(limits).unwrap();
    for field in FIELDS {
        assert!(serialized[field].is_null(), "{field}");
    }
    let config = serde_json::json!({
        "limits": input, "sc_max_each_post_bytes": 8 * 1024 * 1024,
        "protocol": {"type": "socks"}
    });
    let client: XhttpClientConfig = serde_json::from_value(config.clone()).unwrap();
    let server: XhttpServerConfig = serde_json::from_value(config).unwrap();
    client.validate().unwrap();
    server.validate().unwrap();
}

#[test]
fn xhttp_admission_caps_are_opt_in() {
    let mut unlimited = serde_json::json!({});
    for field in FIELDS {
        unlimited[field] = serde_json::Value::Null;
        for value in [0, 1, 2, 8192] {
            check_cap(field, value);
        }
    }
    for input in [serde_json::json!({}), unlimited] {
        assert_unlimited(input);
    }
    assert_eq!(
        XhttpLimits::default().request_limit_with(GlobalLimits {
            max_streams_per_connection: Some(10),
            ..GlobalLimits::default()
        }),
        10
    );
}

#[test]
fn client_validates_session_request_limits() {
    for limit in [0, 1, 2, 5, 128, 129] {
        let config: XhttpClientConfig = serde_json::from_value(serde_json::json!({
            "limits": {"max_requests_per_session": limit},
            "protocol": {"type": "socks"}
        }))
        .unwrap();
        assert_eq!(config.validate().is_ok(), limit >= 2);
    }
}

#[test]
fn server_aggregate_requests_must_fit_the_mode() {
    for mode in ["auto", "packet-up", "stream-up", "stream-one"] {
        for limit in [0, 1, 2, 4096] {
            let config: XhttpServerConfig = serde_json::from_value(serde_json::json!({
                "mode": mode,
                "limits": {"max_requests": limit},
                "protocol": {"type": "socks"}
            }))
            .unwrap();
            assert_eq!(
                config.validate().is_ok(),
                limit >= 2 || (mode == "stream-one" && limit == 1),
                "mode={mode}, max_requests={limit}"
            );
        }
    }
}

#[test]
fn client_download_idle_timeout_defaults_and_validation() {
    let mut config: XhttpClientConfig = serde_json::from_value(serde_json::json!({
        "protocol": {"type": "socks"}
    }))
    .unwrap();
    assert_eq!(config.download_idle_timeout_secs, 900);
    assert_eq!(config.packet_pipeline_depth, 30);
    config.packet_pipeline_depth = 0;
    assert!(config.validate().is_err());
    config.packet_pipeline_depth = 30;
    for seconds in [0, 1, 900, 1800] {
        config.download_idle_timeout_secs = seconds;
        let decoded: XhttpClientConfig =
            serde_json::from_value(serde_json::to_value(&config).unwrap()).unwrap();
        assert_eq!(decoded.download_idle_timeout_secs, seconds);
        assert_eq!(decoded.validate().is_ok(), seconds > 0);
    }
}

#[test]
fn aggregate_caps_derive_session_safeguards() {
    let mut limits = XhttpLimits::default();
    assert_eq!(limits.session_byte_limit(), None);
    assert_eq!(limits.session_request_limit(), None);
    for (global, expected) in [(48, 48), (8 * 1024 * 1024, 4 * 1024 * 1024)] {
        limits.max_buffered_bytes = Some(global);
        assert_eq!(limits.session_byte_limit(), Some(expected));
    }
    for global in [1, 2, 16, 4096] {
        limits.max_requests = Some(global);
        assert_eq!(limits.session_request_limit(), Some(128));
    }
    limits.max_session_buffered_bytes = Some(16 * 1024 * 1024);
    limits.max_requests_per_session = Some(256);
    assert_eq!(limits.session_byte_limit(), Some(16 * 1024 * 1024));
    assert_eq!(limits.session_request_limit(), Some(256));
    assert_session_safeguards();
}

fn assert_session_safeguards() {
    for session_limit in [None, Some(8 * 1024 * 1024)] {
        let config: XhttpServerConfig = serde_json::from_value(serde_json::json!({
            "sc_max_each_post_bytes": 8 * 1024 * 1024,
            "limits": {"max_buffered_bytes": 16 * 1024 * 1024,
                "max_session_buffered_bytes": session_limit},
            "protocol": {"type": "socks"}
        }))
        .unwrap();
        assert_eq!(config.validate().is_ok(), session_limit.is_some());
    }
}

#[test]
fn h2_windows_follow_byte_limits_and_protocol_bounds() {
    let mut limits = XhttpLimits::default();
    assert_eq!(limits.h2_windows(), (4 * 1024 * 1024, 8 * 1024 * 1024));
    assert_eq!(
        limits.h2_client_windows(),
        (4 * 1024 * 1024, 64 * 1024 * 1024)
    );
    limits.max_session_buffered_bytes = Some(16384);
    limits.max_buffered_bytes = Some(32768);
    assert_eq!(limits.h2_windows(), (16384, 65535));
    assert_eq!(limits.h2_client_windows(), (16384, 65535));
    limits.h2_stream_window_bytes = 8192;
    assert_eq!(limits.h2_windows().0, 8192);
    limits.h2_stream_window_bytes = 4 * 1024 * 1024;
    limits.max_session_buffered_bytes = None;
    assert_eq!(limits.h2_windows(), (32768, 65535));
    limits.max_session_buffered_bytes = Some(16384);
    limits.max_buffered_bytes = None;
    assert_eq!(limits.h2_windows(), (16384, 8 * 1024 * 1024));
    limits.h2_connection_window_bytes = Some(i32::MAX as usize + 1);
    assert!(limits.validate().is_err());
}

fn receive_admission() {
    assert!(!XhttpPool::default().h2_receive_admission);
    let pool: XhttpPool = serde_json::from_value(serde_json::json!({
        "h2_receive_admission": true
    }))
    .unwrap();
    assert!(pool.h2_receive_admission);
}

#[test]
fn h2_client_windows_preserve_explicit_limits_and_round_trip_defaults() {
    receive_admission();
    for window in [None, Some(65535), Some(8 * 1024 * 1024)] {
        let limits = XhttpLimits {
            h2_connection_window_bytes: window,
            ..Default::default()
        };
        limits.validate().unwrap();
        let serialized = serde_json::to_value(&limits).unwrap();
        let restored: XhttpLimits = serde_json::from_value(serialized).unwrap();
        assert_eq!(restored.h2_connection_window_bytes, window);
        assert_eq!(restored.h2_client_windows(), limits.h2_client_windows());
        if let Some(window) = window {
            assert_eq!(limits.h2_client_windows().1, window as u32);
            assert!(limits.h2_client_windows().0 <= window as u32);
        }
    }
}

fn packet_config(
    mode: &str,
    packet: &serde_json::Value,
    session: Option<usize>,
    global: Option<usize>,
) -> XhttpServerConfig {
    serde_json::from_value(serde_json::json!({
        "mode": mode, "sc_max_each_post_bytes": packet,
        "limits": {
            "max_session_buffered_bytes": session,
            "max_buffered_bytes": global
        },
        "protocol": {"type": "socks"}
    }))
    .unwrap()
}

fn check_budgets(mode: &str, packet: serde_json::Value, fits: bool) {
    for (session, global) in [
        (Some(32), Some(64)),
        (Some(64), Some(32)),
        (Some(32), Some(32)),
        (Some(32), None),
        (None, Some(32)),
        (None, None),
    ] {
        let config = packet_config(mode, &packet, session, global);
        assert_eq!(
            config.validate().is_ok(),
            fits || mode.starts_with("stream-") || (session.is_none() && global.is_none()),
            "mode={mode}, packet={packet}, session={session:?}, global={global:?}"
        );
    }
}

#[test]
fn server_packet_size_must_fit_both_byte_budgets() {
    for mode in ["auto", "packet-up", "stream-up", "stream-one"] {
        for (packet, fits) in [
            (serde_json::json!(32), true),
            (serde_json::json!(33), false),
            (serde_json::json!("16-32"), true),
            (serde_json::json!("16-33"), false),
            (serde_json::json!(0), false),
        ] {
            check_budgets(mode, packet, fits);
        }
    }
}
