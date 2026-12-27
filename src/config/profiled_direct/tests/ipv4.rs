use super::*;
#[cfg(any(target_os = "linux", windows))]
#[test]
fn named_direct_ipv4_option_padding_requires_ipv4_and_aligned_lengths() {
    const FIELD: &str = "udp_ipv4_option_padding_bytes";
    const FAMILY: &str = "udp_ipv4_option_padding_bytes requires ip_family: ipv4_only";
    let mut configs = transport_config();
    configs[1][FIELD] = json!(8);
    rejects(configs.clone(), FAMILY);
    configs[1]["ip_family"] = json!("ipv6_only");
    rejects(configs.clone(), FAMILY);
    configs[1]["ip_family"] = json!("ipv4_only");
    for value in [Value::Null, json!("8"), json!(256)] {
        configs[1][FIELD] = value;
        rejects(configs.clone(), "invalid profiled Direct outbound");
    }
    for length in [0, 3, 5, 39, 44] {
        configs[1][FIELD] = json!(length);
        rejects(configs.clone(), "must be a multiple of 4 from 4 to 40");
    }
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn named_direct_ipv4_option_padding_lowers_and_accepts_udp_bindings() {
    const FIELD: &str = "udp_ipv4_option_padding_bytes";
    let mut configs = transport_config();
    configs[1]["ip_family"] = json!("ipv4_only");
    configs[1]["udp_dont_fragment"] = json!(true);
    for length in [4, 8, 40] {
        configs[1][FIELD] = json!(length);
        let result = validate(configs.clone()).unwrap();
        let client = direct_client(server(&result).rules.iter().next().unwrap());
        assert_eq!(
            client.protocol.udp_ipv4_option_padding_bytes(),
            Ipv4OptionPadding::from_bytes(length)
        );
        assert_eq!(
            serde_json::to_value(&client.protocol).unwrap()[FIELD],
            length
        );
    }
    reject_tcp_padding(configs);
}

#[cfg(not(any(target_os = "linux", windows)))]
#[test]
fn named_direct_ipv4_option_padding_rejects_unsupported_builds() {
    let mut configs = transport_config();
    configs[1]["ip_family"] = json!("ipv4_only");
    configs[1]["udp_ipv4_option_padding_bytes"] = json!(8);
    rejects(
        configs,
        "udp_ipv4_option_padding_bytes requires Linux or Windows",
    );
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn named_direct_ipv4_fragmentation_requires_an_explicit_compatible_route() {
    let mut configs = transport_config();
    configs[1] = json!({
        "client_group": "protected",
        "client_chain": "direct",
        "udp_allow_ipv4_fragmentation": true
    });
    reject_fragmentation_inputs(configs.clone());
    configs[1]["ip_family"] = json!("ipv4_only");
    configs[1]["udp_dont_fragment"] = json!(true);
    rejects(
        configs.clone(),
        "udp_allow_ipv4_fragmentation conflicts with udp_dont_fragment",
    );
    configs[1]
        .as_object_mut()
        .unwrap()
        .remove("udp_dont_fragment");

    assert_fragmentation(configs.clone());
    check_fragmentation_profiles(configs);
}
#[cfg(any(target_os = "linux", windows))]
fn check_fragmentation_profiles(mut configs: Vec<Value>) {
    configs[1]["anti_dpi"] = json!("repeat");
    validate(configs.clone()).unwrap();
    for binding in [json!("split"), json!({"tcp": {"tls": "split"}})] {
        configs[1]["anti_dpi"] = binding;
        rejects(
            configs.clone(),
            "udp_allow_ipv4_fragmentation requires a UDP-capable anti_dpi binding",
        );
    }
    check_disabled_fragmentation(configs);
}
#[cfg(any(target_os = "linux", windows))]
fn check_disabled_fragmentation(mut configs: Vec<Value>) {
    configs[1]["udp_allow_ipv4_fragmentation"] = json!(false);
    let declaration: crate::config::Config = serde_json::from_value(configs[1].clone()).unwrap();
    assert!(
        serde_json::to_value(declaration)
            .unwrap()
            .get("udp_allow_ipv4_fragmentation")
            .is_none()
    );
    validate(configs).unwrap();
}

#[cfg(any(target_os = "linux", windows))]
fn reject_fragmentation_inputs(mut configs: Vec<Value>) {
    for value in [Value::Null, json!(1), json!("true")] {
        let mut invalid_config = configs.clone();
        invalid_config[1]["udp_allow_ipv4_fragmentation"] = value;
        rejects(invalid_config, "invalid profiled Direct outbound");
    }
    rejects(
        configs.clone(),
        "udp_allow_ipv4_fragmentation requires ip_family: ipv4_only",
    );
    configs[1]["ip_family"] = json!("ipv6_only");
    rejects(
        configs.clone(),
        "udp_allow_ipv4_fragmentation requires ip_family: ipv4_only",
    );
}
#[cfg(any(target_os = "linux", windows))]
fn assert_fragmentation(configs: Vec<Value>) {
    assert_roundtrip(&configs);
    let result = validate(configs).unwrap();
    let client = direct_client(server(&result).rules.iter().next().unwrap());
    assert!(client.protocol.udp_allow_ipv4_fragmentation());
    assert_eq!(
        serde_json::to_value(&client.protocol).unwrap()["udp_allow_ipv4_fragmentation"],
        json!(true)
    );
}

#[cfg(any(target_os = "linux", windows))]
fn reject_tcp_padding(mut configs: Vec<Value>) {
    configs[1]
        .as_object_mut()
        .unwrap()
        .remove("udp_dont_fragment");
    configs[1]["anti_dpi"] = json!("split");
    rejects(
        configs,
        "udp_ipv4_option_padding_bytes requires a UDP-capable anti_dpi binding",
    );
}
