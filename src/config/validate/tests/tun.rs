use super::*;

#[tokio::test]
async fn test_tun_config_parsing() {
    let yaml = r#"[{
        "device_name":"tun0","address":"10.0.0.1","netmask":"255.255.255.0",
        "mtu":1400,"tcp_enabled":true,"udp_enabled":true,"icmp_enabled":false,
        "rules":[{"masks":"0.0.0.0/0","action":"allow","client_chain":[{"protocol":{"type":"direct"}}]}]
    }]"#;
    let configs: Vec<Config> = serde_json::from_str(yaml).unwrap();
    assert_eq!(configs.len(), 1);

    assert_tun_settings(&configs[0]);
    validate_configs_test(configs).await.unwrap();
}
fn assert_tun_settings(config: &Config) {
    match config {
        Config::TunServer(tun) => {
            assert_eq!(tun.device_name, Some("tun0".to_string()));
            assert_eq!(tun.address, Some("10.0.0.1".parse().unwrap()));
            assert_eq!(tun.netmask, Some("255.255.255.0".parse().unwrap()));
            assert_eq!(tun.mtu, 1400);
            assert!(tun.tcp_enabled);
            assert!(tun.udp_enabled);
            assert!(!tun.icmp_enabled);
        }
        _ => panic!("Expected TunServer config"),
    }
}

#[test]
fn tun_dns_interception_override_roundtrips() {
    for value in [None, Some(false), Some(true)] {
        let mut yaml = serde_json::json!({"device_fd":42});
        if let Some(value) = value {
            yaml["dns_hijack"] = value.into();
        }
        let tun: TunConfig = serde_json::from_value(yaml).unwrap();
        assert_eq!(tun.dns_hijack, value);
        let restored: TunConfig =
            serde_json::from_str(&serde_json::to_string(&tun).unwrap()).unwrap();
        assert_eq!(restored.dns_hijack, value);
    }
}

#[test]
fn tun_managed_options_distinguish_absent_and_disabled_settings() {
    let manual = serde_json::json!({
        "device_fd": 42,
        "auto_route": false,
        "auto_redirect": false,
        "dns_hijack": true,
    });
    let tun: TunConfig = serde_json::from_value(manual.clone()).unwrap();
    assert!(!tun.has_managed_options());
    for (field, value) in managed_options() {
        let mut config = manual.clone();
        config[field] = value;
        let tun: TunConfig = serde_json::from_value(config).unwrap();
        assert!(tun.has_managed_options(), "{field}");
    }
}

#[test]
fn tun_adjacent_dns_addresses_preserve_family_and_check_overflow() {
    for (address, next) in [
        ("10.233.0.1", Some("10.233.0.2")),
        ("fd73::1", Some("fd73::2")),
        ("255.255.255.255", None),
        ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", None),
    ] {
        assert_eq!(
            crate::config::tun::next_ip_address(address.parse().unwrap()),
            next.map(|address| address.parse().unwrap()),
        );
    }
}

#[tokio::test]
async fn test_tun_config_with_device_fd() {
    let configs = crate::config::load_config_str(
        r#"{"version":1,"inbounds":{"device":{"tun":{"device_fd":42,"mtu":1500},"routing":"main"}},"routing":{"main":{"default":{"type":"route","target":"direct"}}}}"#,
    ).unwrap();
    let mut tuns = configs.iter().filter_map(|config| match config {
        Config::TunServer(tun) => Some(tun),
        _ => None,
    });
    let tun = tuns.next().expect("expected named TUN inbound");
    assert!(tuns.next().is_none());
    assert_eq!(tun.name.as_deref(), Some("device"));
    assert_eq!(tun.device_fd, Some(42));
    assert_eq!(tun.device_name, None);
    assert_eq!(tun.mtu, 1500);
}

#[tokio::test]
async fn test_tun_config_defaults() {
    let yaml = r#"[
  {
    "device_name": "tun0",
    "address": "10.0.0.1"
  }
]"#;
    let configs: Vec<Config> = serde_json::from_str(yaml).unwrap();
    assert_eq!(configs.len(), 1);

    match &configs[0] {
        Config::TunServer(tun) => {
            // Check defaults
            assert_eq!(tun.mtu, 1500); // default
            assert!(tun.tcp_enabled); // default true
            assert!(tun.udp_enabled); // default true
            assert!(tun.icmp_enabled); // default true
        }
        _ => panic!("Expected TunServer config"),
    }
}

#[tokio::test]
async fn test_tun_icmp_requires_tcp() {
    // ICMP requires TCP to be enabled
    let tun_config: TunConfig = serde_json::from_value(serde_json::json!({
        "device_name":"tun0","address":"10.0.0.1","tcp_enabled":false,"icmp_enabled":true
    }))
    .unwrap();

    let configs = vec![Config::TunServer(tun_config)];
    let result = validate_configs_test(configs).await;
    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("TCP must be enabled for ICMP"),
        "Expected ICMP/TCP error, got: {err}"
    );
}
fn managed_options() -> [(&'static str, serde_json::Value); 8] {
    [
        ("auto_route", serde_json::json!(true)),
        ("auto_redirect", serde_json::json!(true)),
        ("auto_dns", serde_json::json!(false)),
        ("linux", serde_json::json!({})),
        ("addresses", serde_json::json!(["10.233.0.1/30"])),
        ("bootstrap_dns", serde_json::json!(["192.0.2.53:53"])),
        ("route_address", serde_json::json!(["0.0.0.0/0"])),
        ("route_exclude_address", serde_json::json!(["192.0.2.0/24"])),
    ]
}
