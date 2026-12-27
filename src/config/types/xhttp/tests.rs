use super::*;

#[test]
fn server_request_filters_defaults_and_round_trip() {
    let mut config: XhttpServerConfig = serde_json::from_value(serde_json::json!({
        "protocol": {"type": "socks"}
    }))
    .unwrap();
    assert!(config.matching_headers.is_empty());
    config
        .matching_headers
        .insert("X-Token".into(), "Secret".into());
    config.matching_headers.insert("X-Empty".into(), "".into());
    config.validate().unwrap();
    let encoded = serde_json::to_value(&config).unwrap();
    let decoded: XhttpServerConfig = serde_json::from_value(encoded).unwrap();
    assert_eq!(decoded.matching_headers, config.matching_headers);
    decoded.validate().unwrap();
}

fn invalid_headers() -> Vec<serde_json::Value> {
    vec![
        serde_json::json!({"bad name": "value"}),
        serde_json::json!({"": "value"}),
        serde_json::json!({":authority": "front.test"}),
        serde_json::json!({"x-token": "secret\r\nx-injected: value"}),
        serde_json::json!({"X-Token": "secret", "x-token": "secret"}),
        serde_json::json!({"Host": "front.test"}),
        serde_json::json!({"connection": "keep-alive"}),
        serde_json::json!({"Keep-Alive": "timeout=60"}),
        serde_json::json!({"proxy-connection": "keep-alive"}),
        serde_json::json!({"content-length": "16"}),
        serde_json::json!({"transfer-encoding": "chunked"}),
        serde_json::json!({"upgrade": "websocket"}),
        serde_json::json!({"te": "trailers"}),
        serde_json::json!({"trailer": "x-token"}),
    ]
}

fn invalid_values() -> Vec<serde_json::Value> {
    vec![
        serde_json::json!({"referer": "https://front.test/"}),
        serde_json::json!({"x-token": " secret"}),
        serde_json::json!({"x-token": "secret "}),
        serde_json::json!({"x-token": "\tsecret"}),
        serde_json::json!({"x-token": "secret\t"}),
        serde_json::json!({"x-token": ["secret", "secret "]}),
        serde_json::json!({"x-token": ["secret", "a\r\nb"]}),
    ]
}

#[test]
fn server_rejects_invalid_matching_headers() {
    for headers in invalid_headers().into_iter().chain(invalid_values()) {
        let config: XhttpServerConfig = serde_json::from_value(serde_json::json!({
            "matching_headers": headers, "protocol": {"type": "socks"}
        }))
        .unwrap();
        assert!(config.validate().is_err(), "{headers}");
    }
}

#[test]
fn server_matching_headers_accept_value_lists() {
    let headers = serde_json::json!({"X-Single": "one", "X-Token": ["old", "new"]});
    let config: XhttpServerConfig = serde_json::from_value(serde_json::json!({
        "matching_headers": headers, "protocol": {"type": "socks"}
    }))
    .unwrap();
    config.validate().unwrap();
    assert_eq!(
        serde_json::to_value(&config).unwrap()["matching_headers"],
        headers
    );
    assert!(
        serde_json::from_value::<XhttpServerConfig>(serde_json::json!({
            "matching_headers": {"X-Token": []}, "protocol": {"type": "socks"}
        }))
        .is_err()
    );
}

#[test]
fn client_rejects_invalid_headers() {
    for (headers, valid) in [
        (serde_json::json!({"X-Token": "a", "X-Other": "a"}), true),
        (serde_json::json!({"X-Token": "a", "x-token": "b"}), false),
        (serde_json::json!({"X-Token": "a", "X-TOKEN": "a"}), false),
        (serde_json::json!({"bad name": "value"}), false),
        (serde_json::json!({"x-token": "a\r\nx-injected: b"}), false),
        (serde_json::json!({"Host": "front.test"}), false),
        (serde_json::json!({"Connection": "keep-alive"}), false),
        (serde_json::json!({"x-token": "a b\tc"}), true),
        (serde_json::json!({"x-token": " a"}), false),
        (serde_json::json!({"x-token": "a "}), false),
        (serde_json::json!({"x-token": "\ta"}), false),
        (serde_json::json!({"x-token": "a\t"}), false),
    ] {
        let config: XhttpClientConfig = serde_json::from_value(serde_json::json!({
            "headers": headers, "protocol": {"type": "socks"}
        }))
        .unwrap();
        assert_eq!(config.validate().is_ok(), valid, "{headers}");
    }
}

fn assert_bad_authority(path: &str, host: &str) {
    let value = serde_json::json!({"path": path, "host": host, "protocol": {"type": "socks"}});
    assert!(
        serde_json::from_value::<XhttpClientConfig>(value.clone())
            .unwrap()
            .validate()
            .is_err()
    );
    assert!(
        serde_json::from_value::<XhttpServerConfig>(value)
            .unwrap()
            .validate()
            .is_err()
    );
}

#[test]
fn xhttp_rejects_invalid_wire_settings_before_startup() {
    for (path, host) in [
        ("/?bad=\n", "front.test"),
        ("/", "https://front.test"),
        ("/", "::1"),
    ] {
        assert_bad_authority(path, host);
    }
    let xhttp =
        serde_json::json!({"type": "xhttp", "http_version": "h1", "protocol": {"type": "socks"}});
    for protocol in [
        serde_json::json!({"type": "tls", "default_target": {"cert": "unused", "key": "unused", "alpn_protocols": ["h2"], "protocol": xhttp}}),
        serde_json::json!({"type": "tls", "shadowtls_targets": {"front.test": {"password": "unused", "handshake": {"address": "example.com:443"}, "protocol": xhttp}}}),
        serde_json::json!({"type": "tls", "reality_targets": {"front.test": {"private_key": "unused", "dest": "example.com:443", "protocol": xhttp}}}),
    ] {
        let config = serde_json::from_value(protocol).unwrap();
        assert!(validate_server_transport(&config, &super::super::Transport::Tcp).is_err());
    }
}

fn default_timeouts() {
    let limits: XhttpLimits = serde_json::from_value(serde_json::json!({})).unwrap();
    assert_eq!(limits.packet_timeout_secs, 300);
    assert_eq!(limits.setup_timeout_secs, 60);
    assert_eq!(limits.response_header_timeout_secs, 60);
    assert_eq!(limits.max_requests_per_session, None);
    for limit in [0, 1, 2] {
        let limits = XhttpLimits {
            max_requests_per_session: Some(limit),
            ..limits.clone()
        };
        assert_eq!(limits.validate().is_ok(), limit >= 2);
    }
}

#[test]
fn xhttp_range_defaults_and_sentinels() {
    default_timeouts();
    assert_eq!(
        XhttpRange::Number(0).bounds((100, 1000), false).unwrap(),
        (100, 1000)
    );
    assert_eq!(
        XhttpRange::Number(-1).bounds((20, 80), true).unwrap(),
        (0, 0)
    );
    for value in ["2-1", "-2", "1-4294967296", "hello"] {
        assert!(
            XhttpRange::Range(value.into())
                .bounds((1, 1), false)
                .is_err()
        );
    }
}
mod limits;
#[test]
fn xhttp_metadata_rejects_conflicting_or_invalid_keys() {
    use serde_json::json;
    for fields in [
        json!({"seq_placement":"header", "seq_key":"bad header"}),
        json!({"seq_placement":"header", "seq_key":"content-length"}),
        json!({"seq_placement":"cookie", "seq_key":"x=seq"}),
        json!({
            "sessionIDPlacement":"header","sessionIDKey":"X-Meta",
            "seqPlacement":"header","seqKey":"x-meta"
        }),
    ] {
        let mut settings = json!({"protocol":{"type":"socks"}});
        settings
            .as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        let client: XhttpClientConfig = serde_json::from_value(settings.clone()).unwrap();
        let server: XhttpServerConfig = serde_json::from_value(settings).unwrap();
        assert!(client.validate().is_err());
        assert!(server.validate().is_err());
    }
}

#[test]
fn download_requires_a_split_mode_and_a_valid_endpoint() {
    let value = serde_json::json!({
        "mode": "stream-up", "path": "/tunnel/", "protocol": {"type": "socks"},
        "download_settings": {"address": "download.example:443", "headers": {"x-leg": "down"}}
    });
    let validate = |value| {
        serde_json::from_value::<XhttpClientConfig>(value)
            .unwrap()
            .validate()
    };
    assert!(validate(value.clone()).is_ok());
    let mut single = value.clone();
    single["mode"] = serde_json::json!("stream-one");
    assert!(validate(single).is_err());
    let mut port_zero = value.clone();
    port_zero["download_settings"]["address"] = serde_json::json!("download.example:0");
    assert!(validate(port_zero).is_err());
    let mut framing = value;
    framing["download_settings"]["headers"]["content-length"] = serde_json::json!("1");
    assert!(validate(framing).is_err());
}

#[test]
fn xhttp_alias_and_strict_fields() {
    for mode in ["auto", "packet-up", "stream-up", "stream-one"] {
        let value =
            serde_json::json!({"type":"splithttp", "mode":mode, "protocol":{"type":"socks"}});
        let config: ClientProxyConfig = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(config).unwrap()["type"], "xhttp");
        for field in ["download_settings", "session_id", "x_padding_obfs_mode"] {
            let mut bad = value.clone();
            bad[field] = serde_json::json!({});
            assert!(serde_json::from_value::<ClientProxyConfig>(bad).is_err());
        }
    }
}
