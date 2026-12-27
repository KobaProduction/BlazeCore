use super::*;
#[test]
fn named_direct_ip_family_roundtrips_and_scopes_the_selected_route() {
    let mut configs = transport_config();
    configs[1]["ip_family"] = json!("ipv6_only");
    append_default_rule(&mut configs);
    assert_roundtrip(&configs);
    let validated = validate(configs.clone()).unwrap();
    assert_route_families(&validated);
    configs[1].as_object_mut().unwrap().remove("anti_dpi");
    configs[1]["ip_family"] = json!("ipv4_only");
    validate(configs.clone()).unwrap();
    for value in [Value::Null, json!("auto"), json!(6)] {
        configs[1]["ip_family"] = value;
        rejects(configs.clone(), "invalid profiled Direct outbound");
    }
}

#[test]
fn named_direct_tcp_inspection_timeout_requires_a_profile_and_valid_range() {
    let mut configs = inspection_config("tcp_inspection_timeout_ms");
    for value in [0, 301] {
        configs[1]["tcp_inspection_timeout_ms"] = json!(value);
        rejects(configs.clone(), "tcp_inspection_timeout_ms must be 1..=300");
    }
    for value in [1, 300] {
        configs[1]["tcp_inspection_timeout_ms"] = json!(value);
        assert_roundtrip(&configs);
        let valid = validate(configs.clone()).unwrap();
        let profile = first_profile(&valid);
        let budget = profile
            .strategies()
            .unwrap()
            .configured_tcp_inspection_budget()
            .unwrap();
        assert_eq!(budget.as_millis(), value);
    }
}

#[test]
fn named_direct_tcp_inspection_limit_requires_a_profile_and_valid_range() {
    let field = "tcp_inspection_max_bytes";
    let mut configs = inspection_config(field);
    check_limit_inputs(&mut configs);
    reject_out_of_range_limits(configs.clone());

    for value in [1, 65_536] {
        configs[1][field] = json!(value);
        assert_roundtrip(&configs);
        let valid = validate(configs.clone()).unwrap();
        let profile = first_profile(&valid);
        let limit = profile
            .strategies()
            .unwrap()
            .configured_tcp_inspection_limit()
            .unwrap();
        assert_eq!(limit.as_bytes(), value);
    }
}

#[test]
fn named_direct_tcp_reject_before_dial_requires_a_rejecting_protocol_map() {
    let mut configs = transport_config();
    let field = "tcp_reject_before_dial";
    let required = "tcp_reject_before_dial requires a TCP anti_dpi protocol map that can reject";
    configs[1][field] = json!(true);
    for binding in [
        json!("split"),
        json!("repeat"),
        json!({"tcp": {"tls": "split", "http": {"action": "pass"}}}),
    ] {
        configs[1]["anti_dpi"] = binding;
        rejects(configs.clone(), required);
    }

    check_reject_flag(configs.clone());

    assert_reject_bindings(configs);
}
fn assert_reject_bindings(mut configs: Vec<Value>) {
    let field = "tcp_reject_before_dial";
    configs[1][field] = json!(true);
    for binding in [
        json!({"tcp": {"tls": "split", "unmatched": "reject"}}),
        json!({"tcp": {"tls": "split", "http": {"action": "reject"}}}),
    ] {
        configs[1]["anti_dpi"] = binding;
        let validated = validate(configs.clone()).unwrap();
        let profiles = first_profile(&validated);
        assert!(profiles.strategies().unwrap().tcp_reject_before_dial());
    }
}

fn assert_route_families(validated: &ValidatedConfigs) {
    let server = server(validated);
    assert_eq!(server.rules.iter().count(), 2);
    for (rule, expected) in server
        .rules
        .iter()
        .zip([Some(DirectIpFamily::Ipv6Only), None])
    {
        let client = direct_client(rule);
        assert_eq!(client.protocol.direct_ip_family(), expected);
        assert_eq!(
            serde_json::to_value(&client.protocol).unwrap()["ip_family"],
            json!(expected.map(DirectIpFamily::as_str)),
        );
    }
}
fn inspection_config(field: &str) -> Vec<Value> {
    let mut configs = config();
    let required = format!("{field} requires an inspectable TCP anti_dpi binding");
    configs[1][field] = json!(20);
    rejects(configs.clone(), &required);
    for strategy in ["quic_initial_repeat", "tls_record_split"] {
        configs[0]["global_settings"]["anti_dpi_profiles"]["split"] = json!({"strategy":strategy});
        rejects(configs.clone(), &required);
    }
    let mut no_binding = config();
    no_binding[1][field] = json!(20);
    no_binding[1].as_object_mut().unwrap().remove("anti_dpi");
    rejects(no_binding, &required);
    configs[0]["global_settings"]["anti_dpi_profiles"]["split"] =
        json!({"strategy":"tcp_hostname_split","points":["middle"]});
    configs
}
fn check_limit_inputs(configs: &mut [Value]) {
    let field = "tcp_inspection_max_bytes";
    for value in [Value::Null, json!("20"), json!(1.5)] {
        configs[1][field] = value;
        assert!(validate(configs.to_vec()).is_err());
    }
}

fn reject_out_of_range_limits(mut configs: Vec<Value>) {
    let field = "tcp_inspection_max_bytes";
    for value in [0, 65_537] {
        configs[1][field] = json!(value);
        rejects(
            configs.clone(),
            "tcp_inspection_max_bytes must be 1..=65536",
        );
    }
}

fn check_reject_flag(mut configs: Vec<Value>) {
    let field = "tcp_reject_before_dial";
    configs[1][field] = json!(false);
    assert!(validate(configs.clone()).is_ok());
    for invalid in [Value::Null, json!("true"), json!(1)] {
        configs[1][field] = invalid;
        assert!(validate(configs.clone()).is_err());
    }
}
