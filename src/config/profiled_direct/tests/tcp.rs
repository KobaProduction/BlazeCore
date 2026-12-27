use super::*;
#[test]
fn direct_outbound_mss_requires_an_explicit_setting() {
    let mut configs = mss_config();
    configs[1]["max_segment_size"] = Value::Null;
    rejects(configs, "requires anti_dpi or max_segment_size");
}

#[test]
fn direct_outbound_mss_is_rejected_inside_tcp_settings() {
    let mut configs = config();
    configs[1]["client_chain"]["tcp_settings"] = json!({"max_segment_size": 536});
    rejects(configs, "unknown field `max_segment_size`");
}

#[cfg(not(target_os = "linux"))]
#[test]
fn direct_outbound_mss_is_rejected_at_load_on_other_platforms() {
    let mut configs = mss_config();
    configs.pop();
    let error = validate(configs).err().expect("unsupported configuration");
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert!(
        error
            .to_string()
            .contains("max_segment_size requires Linux")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn direct_outbound_receive_window_clamp_lowers_with_mss_and_tcp_profile() {
    let mut configs = mss_config();
    configs[1]["receive_window_clamp"] = json!(8192);
    configs[2]["rules"][0]["anti_dpi"] = json!("split");
    let result = validate(configs.clone()).unwrap();
    let client = direct_client(server(&result).rules.iter().next().unwrap());
    assert_eq!(client.protocol.max_segment_size(), NonZeroU16::new(536));
    assert_eq!(
        client.protocol.receive_window_clamp(),
        NonZeroU16::new(8192)
    );

    configs[1]["max_segment_size"] = Value::Null;
    configs[0]["global_settings"]["anti_dpi_profiles"]["repeat"] =
        json!({"strategy": "quic_initial_repeat"});
    configs[2]["rules"][0]["anti_dpi"] = json!("repeat");
    rejects(
        configs,
        "receive_window_clamp requires a TCP-capable anti_dpi binding",
    );
}

#[cfg(target_os = "linux")]
#[test]
fn direct_outbound_receive_window_clamp_checks_range() {
    let mut configs = mss_config();
    configs[1]["max_segment_size"] = Value::Null;
    for value in [0, 4095] {
        configs[1]["receive_window_clamp"] = json!(value);
        rejects(
            configs.clone(),
            "receive_window_clamp must be between 4096 and 65535 bytes",
        );
    }
    for value in [4096, 65535] {
        configs[1]["receive_window_clamp"] = json!(value);
        validate(configs.clone()).unwrap();
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn direct_outbound_receive_window_clamp_is_rejected_at_load_on_other_platforms() {
    let mut configs = mss_config();
    configs.pop();
    configs[1]["max_segment_size"] = Value::Null;
    configs[1]["receive_window_clamp"] = json!(8192);
    let error = validate(configs).err().expect("unsupported configuration");
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert!(
        error
            .to_string()
            .contains("receive_window_clamp requires Linux")
    );
}
