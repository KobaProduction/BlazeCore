use super::*;
#[cfg(any(target_os = "linux", windows))]
use std::num::NonZeroU8;
#[test]
fn named_direct_udp_dont_fragment_requires_a_boolean_and_enabled_option() {
    let mut configs = transport_config();
    configs[1]["anti_dpi"] = json!("repeat");
    for value in [Value::Null, json!("true"), json!(1)] {
        configs[1]["udp_dont_fragment"] = value;
        rejects(configs.clone(), "invalid profiled Direct outbound");
    }
    configs[1]["udp_dont_fragment"] = json!(false);
    validate(configs.clone()).unwrap();

    configs[1].as_object_mut().unwrap().remove("anti_dpi");
    rejects(
        configs,
        "Direct outbound requires anti_dpi or max_segment_size",
    );
}

#[test]
fn named_direct_udp_hop_limit_requires_nonzero_byte() {
    let mut configs = transport_config();
    configs[1]["anti_dpi"] = json!("repeat");
    for value in [
        Value::Null,
        json!(0),
        json!(-1),
        json!(256),
        json!("37"),
        json!(1.5),
    ] {
        configs[1]["udp_hop_limit"] = value;
        rejects(configs.clone(), "invalid profiled Direct outbound");
    }
}

#[test]
fn named_direct_udp_hop_limit_datagrams_requires_hop_limit_and_nonzero_u16() {
    let mut configs = transport_config();
    configs[1]["udp_hop_limit_datagrams"] = json!(1);
    rejects(
        configs.clone(),
        "udp_hop_limit_datagrams requires udp_hop_limit",
    );
    configs[1]["udp_hop_limit"] = json!(37);
    for value in [Value::Null, json!(0), json!(65536), json!("1")] {
        configs[1]["udp_hop_limit_datagrams"] = value;
        rejects(configs.clone(), "invalid profiled Direct outbound");
    }
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn named_direct_udp_hop_limit_datagrams_lowers_the_configured_count() {
    let mut configs = transport_config();
    configs[1]["udp_hop_limit"] = json!(37);
    configs[1]["udp_hop_limit_datagrams"] = json!(65535);
    let result = validate(configs.clone()).unwrap();
    let client = direct_client(server(&result).rules.iter().next().unwrap());
    assert_eq!(
        client.protocol.udp_hop_limit_datagrams(),
        NonZeroU16::new(65535)
    );
    assert_eq!(
        serde_json::to_value(&client.protocol).unwrap()["udp_hop_limit_datagrams"],
        json!(65535)
    );
    configs[1]["anti_dpi"] = json!("split");
    rejects(
        configs,
        "udp_hop_limit requires a UDP-capable anti_dpi binding",
    );
}

#[test]
fn named_direct_tcp_hop_limit_requires_nonzero_byte() {
    let mut configs = transport_config();
    for value in [Value::Null, json!(0), json!(256), json!("37"), json!(1.5)] {
        configs[1]["tcp_hop_limit"] = value;
        rejects(configs.clone(), "invalid profiled Direct outbound");
    }
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn named_direct_tcp_hop_limit_accepts_bounds_and_tcp_bindings() {
    let mut configs = transport_config();
    configs[1].as_object_mut().unwrap().remove("anti_dpi");
    for limit in [1, 255] {
        configs[1]["tcp_hop_limit"] = json!(limit);
        let result = validate(configs.clone()).unwrap();
        let client = direct_client(server(&result).rules.iter().next().unwrap());
        assert_eq!(client.protocol.tcp_hop_limit(), NonZeroU8::new(limit));
        assert!(client.protocol.udp_hop_limit().is_none());
        assert_eq!(
            serde_json::to_value(&client.protocol).unwrap()["tcp_hop_limit"],
            limit
        );
    }
    check_tcp_bindings(configs);
}

#[cfg(not(any(target_os = "linux", windows)))]
#[test]
fn named_direct_tcp_hop_limit_requires_linux_or_windows() {
    let mut configs = transport_config();
    configs[1]["tcp_hop_limit"] = json!(37);
    let error = validate(configs).err().expect("unsupported configuration");
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert!(
        error
            .to_string()
            .contains("tcp_hop_limit requires Linux or Windows")
    );
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn named_direct_udp_hop_limit_accepts_bounds_and_udp_bindings() {
    let mut configs = transport_config();
    configs[1].as_object_mut().unwrap().remove("anti_dpi");
    for limit in [1, 255] {
        configs[1]["udp_hop_limit"] = json!(limit);
        let result = validate(configs.clone()).unwrap();
        let client = direct_client(server(&result).rules.iter().next().unwrap());
        assert_eq!(client.protocol.udp_hop_limit(), NonZeroU8::new(limit));
        assert_eq!(
            serde_json::to_value(&client.protocol).unwrap()["udp_hop_limit"],
            limit
        );
    }
    check_udp_bindings(configs);
}

#[cfg(not(any(target_os = "linux", windows)))]
#[test]
fn named_direct_udp_hop_limit_requires_linux_or_windows() {
    let mut configs = transport_config();
    configs[1]["anti_dpi"] = json!("repeat");
    configs[1]["udp_hop_limit"] = json!(37);
    let error = validate(configs).err().expect("unsupported configuration");
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert!(
        error
            .to_string()
            .contains("udp_hop_limit requires Linux or Windows")
    );
}

#[cfg(any(target_os = "linux", windows))]
fn check_tcp_bindings(mut configs: Vec<Value>) {
    for binding in [json!("split"), json!({"tcp": "split", "udp": "repeat"})] {
        configs[1]["anti_dpi"] = binding;
        validate(configs.clone()).unwrap();
    }
    configs[1]["anti_dpi"] = json!("repeat");
    rejects(
        configs,
        "tcp_hop_limit requires a TCP-capable anti_dpi binding",
    );
}

#[cfg(any(target_os = "linux", windows))]
fn check_udp_bindings(mut configs: Vec<Value>) {
    configs[1]["udp_dont_fragment"] = json!(true);
    configs[1]["anti_dpi"] = json!("repeat");
    validate(configs.clone()).unwrap();
    configs[1]
        .as_object_mut()
        .unwrap()
        .remove("udp_dont_fragment");
    configs[1]["anti_dpi"] = json!("split");
    rejects(
        configs,
        "udp_hop_limit requires a UDP-capable anti_dpi binding",
    );
}
