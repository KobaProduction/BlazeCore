use super::*;
#[test]
fn named_direct_tcp_user_timeout_rejects_malformed_values() {
    let mut configs = transport_config();
    for value in [Value::Null, json!(-1), json!("1500"), json!(4294967296u64)] {
        configs[1]["tcp_user_timeout_ms"] = value;
        rejects(configs.clone(), "invalid profiled Direct outbound");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn named_direct_tcp_user_timeout_lowers_socket_bounds_and_requires_tcp_binding() {
    const FIELD: &str = "tcp_user_timeout_ms";
    let mut configs = transport_config();
    for milliseconds in [0, TcpUserTimeout::MAX_MS + 1] {
        configs[1][FIELD] = json!(milliseconds);
        rejects(configs.clone(), "tcp_user_timeout_ms must be between");
    }
    for milliseconds in [TcpUserTimeout::MIN_MS, 1500, TcpUserTimeout::MAX_MS] {
        configs[1][FIELD] = json!(milliseconds);
        assert_timeout(configs.clone(), milliseconds);
    }
    configs[1]["anti_dpi"] = json!("repeat");
    rejects(
        configs,
        "tcp_user_timeout_ms requires a TCP-capable anti_dpi binding",
    );
}

#[cfg(not(target_os = "linux"))]
#[test]
fn named_direct_tcp_user_timeout_rejects_unsupported_builds() {
    let mut configs = transport_config();
    configs[1]["tcp_user_timeout_ms"] = json!(1500);
    let error = validate(configs).err().expect("unsupported configuration");
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert!(
        error
            .to_string()
            .contains("tcp_user_timeout_ms requires Linux")
    );
}

#[test]
fn named_direct_tcp_notsent_lowat_requires_a_positive_u32() {
    let mut configs = transport_config();
    for value in [
        Value::Null,
        json!(0),
        json!(-1),
        json!("4096"),
        json!(4294967296u64),
    ] {
        configs[1]["tcp_notsent_lowat_bytes"] = value;
        rejects(configs.clone(), "invalid profiled Direct outbound");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn named_direct_tcp_notsent_lowat_lowers_and_requires_tcp_binding() {
    const FIELD: &str = "tcp_notsent_lowat_bytes";
    let mut configs = transport_config();
    for bytes in [1, 4096, u32::MAX] {
        configs[1][FIELD] = json!(bytes);
        let result = validate(configs.clone()).unwrap();
        let client = direct_client(server(&result).rules.iter().next().unwrap());
        assert_eq!(
            client.protocol.tcp_notsent_lowat_bytes(),
            NonZeroU32::new(bytes)
        );
        assert_eq!(
            serde_json::to_value(&client.protocol).unwrap()[FIELD],
            bytes
        );
    }
    configs[1]["anti_dpi"] = json!("repeat");
    rejects(
        configs,
        "tcp_notsent_lowat_bytes requires a TCP-capable anti_dpi binding",
    );
}

#[cfg(not(target_os = "linux"))]
#[test]
fn named_direct_tcp_notsent_lowat_rejects_unsupported_builds() {
    let mut configs = transport_config();
    configs[1]["tcp_notsent_lowat_bytes"] = json!(4096);
    let error = validate(configs).err().expect("unsupported configuration");
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert!(
        error
            .to_string()
            .contains("tcp_notsent_lowat_bytes requires Linux")
    );
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn named_direct_udp_dont_fragment_lowers_only_the_selected_route() {
    let mut configs = transport_config();
    configs[1] = json!({
        "client_group": "protected", "client_chain": "direct", "udp_dont_fragment": true,
    });
    append_default_rule(&mut configs);
    assert_roundtrip(&configs);
    assert_fragmentation_routes(configs.clone());

    configs[1]["anti_dpi"] = json!("repeat");
    validate(configs.clone()).unwrap();
    configs[1]["anti_dpi"] = json!("split");
    rejects(
        configs,
        "udp_dont_fragment requires a UDP-capable anti_dpi binding",
    );
}

#[cfg(not(any(target_os = "linux", windows)))]
#[test]
fn named_direct_udp_dont_fragment_requires_linux_or_windows() {
    let mut configs = transport_config();
    configs[1]["anti_dpi"] = json!("repeat");
    configs[1]["udp_dont_fragment"] = json!(true);
    let error = validate(configs).err().expect("unsupported configuration");
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert!(
        error
            .to_string()
            .contains("udp_dont_fragment requires Linux or Windows")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn direct_outbound_mss_lowers_only_the_named_route() {
    let mut configs = mss_config();
    configs[2]["rules"].as_array_mut().unwrap().push(json!({
        "conditions": {"any_destination": true},
    }));
    assert_roundtrip(&configs);
    let result = validate(configs).unwrap();
    let server = server(&result);
    assert_eq!(server.rules.iter().count(), 2);
    for (rule, max_segment_size) in server.rules.iter().zip([NonZeroU16::new(536), None]) {
        let client = direct_client(rule);
        assert!(client.protocol.is_direct());
        assert_eq!(client.protocol.max_segment_size(), max_segment_size);
        assert!(rule.criteria.anti_dpi.is_none());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn direct_outbound_mss_checks_range_and_named_profile_transport() {
    check_mss_bounds();

    let mut configs = transport_config();
    configs[1]["max_segment_size"] = json!(536);
    validate(configs.clone()).unwrap();
    configs[1]["anti_dpi"] = json!("repeat");
    rejects(
        configs,
        "max_segment_size requires a TCP-capable anti_dpi binding",
    );
}

#[cfg(target_os = "linux")]
#[test]
fn direct_outbound_mss_checks_rule_level_profile_transport() {
    let mut configs = mss_config();
    configs[2]["rules"][0]["anti_dpi"] = json!("split");
    let result = validate(configs.clone()).unwrap();
    let server = server(&result);
    let rule = server.rules.iter().next().unwrap();
    let profile = rule.criteria.anti_dpi.as_ref().unwrap();
    assert!(matches!(
        profile.strategies().unwrap().fixed(),
        Some(Strategy::Stream(StreamStrategy::TcpWriteSplit(_)))
    ));

    configs[0]["global_settings"]["anti_dpi_profiles"]["repeat"] =
        json!({"strategy": "quic_initial_repeat"});
    configs[2]["rules"][0]["anti_dpi"] = json!("repeat");
    rejects(
        configs,
        "max_segment_size requires a TCP-capable anti_dpi binding",
    );
}

#[cfg(target_os = "linux")]
fn assert_timeout(configs: Vec<Value>, milliseconds: u32) {
    const FIELD: &str = "tcp_user_timeout_ms";
    let result = validate(configs).unwrap();
    let client = direct_client(server(&result).rules.iter().next().unwrap());
    assert_eq!(
        client.protocol.tcp_user_timeout_ms(),
        TcpUserTimeout::from_millis(milliseconds)
    );
    assert_eq!(
        serde_json::to_value(&client.protocol).unwrap()[FIELD],
        milliseconds
    );
}

#[cfg(any(target_os = "linux", windows))]
fn assert_fragmentation_routes(configs: Vec<Value>) {
    let result = validate(configs).unwrap();
    let server = server(&result);
    assert_eq!(server.rules.iter().count(), 2);
    for (rule, enabled) in server.rules.iter().zip([true, false]) {
        let client = direct_client(rule);
        assert!(client.protocol.is_direct());
        assert_eq!(client.protocol.udp_dont_fragment(), enabled);
        assert_eq!(
            serde_json::to_value(&client.protocol).unwrap()["udp_dont_fragment"],
            if enabled { json!(true) } else { Value::Null }
        );
    }
}

#[cfg(target_os = "linux")]
fn check_mss_bounds() {
    for size in [0, 87, 32768] {
        let mut configs = mss_config();
        configs.pop();
        configs[1]["max_segment_size"] = json!(size);
        rejects(
            configs,
            "max_segment_size must be between 88 and 32767 bytes",
        );
    }
    for size in [88, 32767] {
        assert_eq!(
            validate_max_segment_size(Some(size))
                .unwrap()
                .unwrap()
                .get(),
            size
        );
    }
}
