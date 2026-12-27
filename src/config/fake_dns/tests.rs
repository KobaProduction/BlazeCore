use super::*;
use crate::config::test_support::tun_config_for_platform;

fn validate_json(yaml: &str) -> io::Result<ValidatedConfigs> {
    super::super::create_server_configs(serde_json::from_str(yaml).map_err(io::Error::other)?)
}

use serde_json::{Value, json};

fn default_ranges() -> [IpNetwork; 2] {
    [
        "198.18.0.0/15".parse().unwrap(),
        "2001:2::/48".parse().unwrap(),
    ]
}

fn assert_active_and_retained(
    mut configs: Value,
    group: usize,
    ranges: &[IpNetwork],
    label: &str,
) -> ValidatedConfigs {
    let error = validate_json(&configs.to_string())
        .err()
        .expect("active range must be rejected");
    assert!(error.to_string().contains(label), "{error}");
    configs[group]["fake_ip"] = false.into();
    let mut validated = validate_json(&configs.to_string()).unwrap();
    let error = validated.validate_network_endpoints(ranges).unwrap_err();
    assert!(error.to_string().contains(label), "{error}");
    validated
}

#[test]
fn rejects_xhttp_download_endpoints_inside_synthetic_ranges() {
    let config = serde_json::json!([{
        "address": "127.0.0.1:1090", "protocol": {"type":"socks"},
        "rules": [{"masks": "0.0.0.0/0", "client_chain": {
            "address": "192.0.2.1:80", "protocol": {
                "type": "xhttp", "download_settings": {"address": "198.18.0.5:80"},
                "protocol": {"type": "socks"}
            }
        }}]
    }]);
    let mut validated = validate_json(&config.to_string()).unwrap();
    let range = "198.18.0.0/15".parse().unwrap();
    let error = validated.validate_network_endpoints(&[range]).unwrap_err();
    assert!(
        error.to_string().contains("XHTTP download endpoint"),
        "{error}"
    );
}

#[test]
fn ntp_rejects_active_retained_and_tun_only_synthetic_endpoints() {
    for endpoint in [
        "198.18.0.5:123",
        "[::ffff:198.18.0.5]:123",
        "[2001:2::5]:123",
    ] {
        let config = serde_json::json!([
            {"global_settings": {"ntp": {"server": endpoint}}},
            {"dns_group": "fake", "dns_servers": "system", "fake_ip": {"ipv6_range": "2001:2::/48"}}
        ]);
        assert_active_and_retained(config, 1, &default_ranges(), "NTP server");
    }
    #[cfg(target_os = "linux")]
    assert_tun_ntp_rejected();
}

#[cfg(target_os = "linux")]
fn assert_tun_ntp_rejected() {
    for endpoint in ["10.233.0.1:123", "[::ffff:10.233.0.1]:123", "[fd73::1]:123"] {
        let config = serde_json::json!([
            {"global_settings": {"ntp": {"server": endpoint}}},
            {"device_name": "blazecore0", "auto_route": true, "auto_dns": false,
             "addresses": ["10.233.0.1/30", "fd73::1/126"], "bootstrap_dns": ["192.0.2.53:53"]}
        ]);
        let error = validate_json(&config.to_string()).err().unwrap();
        assert!(error.to_string().contains("NTP server"), "{error}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn managed_bootstrap_rejects_active_and_retained_fake_ranges() {
    for endpoint in ["198.18.0.1:53", "198.18.0.5:53", "[2001:2::5]:53"] {
        let configs = json!([
            {"dns_group":"fake", "dns_servers":"system", "fake_ip":{"ipv6_range":"2001:2::/48"}},
            {"device_name":"blazecore0", "auto_route":true, "auto_dns":false,
             "addresses":["10.233.0.1/30", "fd73::1/126"], "bootstrap_dns":[endpoint]}
        ]);
        let mut validated =
            assert_active_and_retained(configs, 0, &default_ranges(), "managed bootstrap endpoint");
        validated
            .validate_network_endpoints(&["192.0.2.0/24".parse().unwrap()])
            .unwrap();
    }
}

#[test]
fn automatic_probe_literals_reject_active_and_retained_custom_fake_ranges() {
    let ranges = [
        "100.64.0.0/10".parse().unwrap(),
        "fd00::/64".parse().unwrap(),
    ];
    for url in [
        "http://100.64.0.2/",
        "http://[::ffff:100.64.0.2]/",
        "http://[fd00::2]/",
    ] {
        let configs = json!([
            {"dns_group":"fake", "dns_servers":"system", "fake_ip":{"ipv4_range":"100.64.0.0/10", "ipv6_range":"fd00::/64"}},
            {"client_group":"auto", "type":"url-test", "url":url, "client_chains":["direct"]}
        ]);
        let mut validated = assert_active_and_retained(configs, 0, &ranges, "url-test URL");
        validated
            .validate_network_endpoints(&["192.0.2.0/24".parse().unwrap()])
            .unwrap();
    }
}

fn tun_entries() -> Vec<ResolvedConfig> {
    crate::config::test_support::from_json(json!([
        {"device_name":"first", "address":"::ffff:198.18.0.1", "destination":"198.18.0.2"},
        {"address":"127.0.0.1:1080", "protocol":{"type":"socks"}},
        {"device_name":"second", "destination":"198.18.0.2"},
        {"device_name":"third", "address":"2001:db8::1"}
    ]))
    .unwrap()
}

#[test]
fn tun_endpoint_iteration_preserves_order_duplicates_and_address_form() {
    let configs = tun_entries();
    let expected: Vec<IpAddr> = [
        "::ffff:198.18.0.1",
        "198.18.0.2",
        "198.18.0.2",
        "2001:db8::1",
    ]
    .into_iter()
    .map(|ip| ip.parse().unwrap())
    .collect();
    assert_eq!(tun_endpoint_ips(&configs).collect::<Vec<_>>(), expected);
}

fn tun_with_pools(field: &str, ip: &str, dns: Option<&str>) -> Value {
    let mut fields = json!({"device_name":"tun0", "device_fd":42});
    fields[field] = ip.into();
    let mut tun = tun_config_for_platform(fields);
    if let Some(dns) = dns {
        tun["dns"] = json!({"servers":dns});
    }
    json!([
        {"dns_group":"fake", "dns_servers":"udp://127.0.0.1:9", "fake_ip":{
            "ipv4_range":"198.18.0.0/29", "ipv6_range":"2001:2::/125", "max_entries":5
        }},
        {"dns_group":"other", "dns_servers":"udp://127.0.0.1:9", "fake_ip":{
            "ipv4_range":"198.19.0.0/29", "max_entries":5
        }},
        tun,
    ])
}

fn check_tun(field: &str, ip: &str, allowed: bool) {
    if cfg!(windows) && (field == "destination" || ip.starts_with("::ffff:")) {
        return;
    }
    for dns in [None, Some("fake"), Some("other")] {
        let configs = tun_with_pools(field, ip, dns);
        let result = validate_json(&configs.to_string());
        if allowed {
            result.unwrap();
        } else {
            let error = result.err().expect("allocatable TUN endpoint accepted");
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert!(
                error.to_string().contains("TUN interface/gateway"),
                "{error}"
            );
        }
    }
}

#[test]
fn tun_endpoints_reject_every_active_pool_regardless_of_selected_context() {
    for field in ["address", "destination"] {
        for (ip, allowed) in [
            ("198.18.0.5", false),
            ("::ffff:198.18.0.5", false),
            ("2001:2::5", false),
            ("198.18.0.1", true),
            ("::ffff:198.18.0.1", true),
            ("2001:2::1", true),
            ("10.99.0.1", true),
        ] {
            check_tun(field, ip, allowed);
        }
    }
}

#[test]
fn tun_reserved_endpoint_must_be_reserved_in_every_overlapping_pool() {
    for (field, wide, narrow, ip) in [
        ("ipv4_range", "198.18.0.0/28", "198.18.0.8/29", "198.18.0.9"),
        ("ipv6_range", "2001:2::/124", "2001:2::8/125", "2001:2::9"),
    ] {
        let configs = serde_json::json!([
            {"dns_group":"wide", "dns_servers":"udp://127.0.0.1:9", "fake_ip":{field:wide, "max_entries":5}},
            {"dns_group":"narrow", "dns_servers":"udp://127.0.0.1:9", "fake_ip":{field:narrow, "max_entries":5}},
            tun_config_for_platform(serde_json::json!({
                "device_name":"tun0", "device_fd":42, "address":ip, "dns":{"servers":"narrow"}
            })),
        ]);
        let error = validate_json(&configs.to_string()).err().unwrap();
        assert!(
            error.to_string().contains("TUN interface/gateway"),
            "{error}"
        );
    }
}

fn socks(port: u16, dns: Value) -> Value {
    json!({"address":format!("127.0.0.1:{port}"),"protocol":{"type":"socks"},"dns":dns})
}

#[test]
fn inline_policy_is_opt_in_private_and_defaults_to_system() {
    let servers = [1080, 1081].map(|port| socks(port, json!({"fake_ip":true})));
    let configs = validate_json(&json!(servers).to_string()).unwrap();
    assert_eq!(configs.dns_groups.len(), 2);
    assert_ne!(configs.dns_groups[0].name, configs.dns_groups[1].name);
    assert!(
        configs
            .dns_groups
            .iter()
            .all(|group| group.fake_ip.is_some() && group.specs[0].url == "system")
    );
    let config =
        validate_json(r#"[{"address":"127.0.0.1:1080","protocol":{"type":"socks"}}]"#).unwrap();
    assert!(config.dns_groups.is_empty());
}

fn private_group(config: Value) -> String {
    let configs = validate_json(&json!([config]).to_string()).unwrap();
    let dns = match &configs.configs[0] {
        ResolvedConfig::Server(server) => &server.dns,
        ResolvedConfig::TunServer(tun) => &tun.dns,
    };
    let group = dns.as_ref().unwrap().resolved_group().unwrap();
    assert_eq!(group, configs.dns_groups[0].name);
    group.to_owned()
}

fn private_entries(fake_ip: bool) -> Vec<Value> {
    let paths = [
        "//tmp/blazecore.sock",
        "/tmp/region://blazecore.sock",
        "/tmp/%2F.sock",
    ];
    let mut entries: Vec<_> = paths
        .iter()
        .map(|path| {
            json!({
                "path":path, "protocol":{"type":"http"}, "dns":{"fake_ip":fake_ip}
            })
        })
        .collect();
    let tun = tun_config_for_platform(serde_json::json!({
        "device_name": "tun://edge", "device_fd": 42, "dns": {"fake_ip": fake_ip}
    }));
    entries.push(tun);
    entries
}

#[test]
fn private_identities_remain_group_references_with_url_like_paths_and_names() {
    let mut names = std::collections::HashSet::new();
    for fake_ip in [true, false] {
        for entry in private_entries(fake_ip) {
            let group = private_group(entry);
            if fake_ip {
                assert!(names.insert(group));
            } else {
                assert!(names.contains(&group));
            }
        }
    }
}

#[cfg(unix)]
fn socket_servers() -> Vec<crate::config::Config> {
    let servers = ["/tmp/first.sock", "/tmp/second.sock"].map(|path| {
        json!({
            "path":path, "protocol":{"type":"http"}, "dns":{"fake_ip":true}
        })
    });
    serde_json::from_value(json!(servers)).unwrap()
}

#[cfg(unix)]
#[test]
fn private_socket_identities_preserve_non_utf8_path_bytes() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let mut configs = socket_servers();
    for (config, byte) in configs.iter_mut().zip([0xfe, 0xff]) {
        let crate::config::Config::Server(server) = config else {
            panic!()
        };
        let mut path = b"/tmp/blazecore-".to_vec();
        path.push(byte);
        server.bind_location = super::super::BindLocation::Path(OsString::from_vec(path).into());
    }
    let configs = super::super::create_server_configs(configs).unwrap();
    assert_eq!(configs.dns_groups.len(), 2);
    assert_ne!(configs.dns_groups[0].name, configs.dns_groups[1].name);
}

fn shared_group() -> ValidatedConfigs {
    let source = json!([
        {"dns_group":"shared", "dns_servers":"system","fake_ip":true},
        socks(1080, json!({"servers":"shared"})),
        socks(1081, json!({"servers":"shared", "fake_ip":false}))
    ]);
    validate_json(&source.to_string()).unwrap()
}

#[test]
fn group_reference_shares_but_override_derives() {
    let configs = shared_group();
    assert_eq!(configs.dns_groups.len(), 2);
    let ResolvedConfig::Server(first) = &configs.configs[0] else {
        panic!()
    };
    let ResolvedConfig::Server(second) = &configs.configs[1] else {
        panic!()
    };
    assert_eq!(first.dns.as_ref().unwrap().resolved_group(), Some("shared"));
    assert_ne!(
        second.dns.as_ref().unwrap().resolved_group(),
        Some("shared")
    );
    assert_override(&configs);
}

fn assert_override(configs: &ValidatedConfigs) {
    assert!(
        configs
            .dns_groups
            .iter()
            .find(|group| group.name != "shared")
            .unwrap()
            .fake_ip
            .is_none()
    );
}

#[test]
fn fake_literal_overrides_and_upstreams_are_rejected() {
    for dns in [
        r#"{"fake_ip":true,"servers":"udp://198.18.0.1"}"#,
        r#"{"fake_ip":{"max_entries":0}}"#,
    ] {
        let server = socks(1080, serde_json::from_str(dns).unwrap());
        assert!(validate_json(&json!([server]).to_string()).is_err());
    }
    for address in ["198.18.0.5:443", "[::ffff:198.18.0.5]:443"] {
        let source = serde_json::json!([{
            "address":"127.0.0.1:1080","protocol":{"type":"socks"},"dns":{"fake_ip":true},
            "rules":[{"masks":"0.0.0.0/0","action":"allow","override_address":address}]
        }]);
        assert!(validate_json(&source.to_string()).is_err());
    }
}

#[test]
fn policy_roundtrip_and_unknown_options() {
    for text in [
        "{}",
        r#"{"fake_ip":false}"#,
        r#"{"fake_ip":true}"#,
        r#"{"fake_ip":{"ipv6_range":"2001:2::/48"}}"#,
    ] {
        let config: crate::config::DnsConfig = serde_json::from_str(text).unwrap();
        let decoded: crate::config::DnsConfig =
            serde_json::from_str(&serde_json::to_string(&config).unwrap()).unwrap();
        assert_eq!(config.fake_ip, decoded.fake_ip);
    }
    assert!(
        serde_json::from_str::<crate::config::DnsConfig>(r#"{"fake_ip":{"surprise":true}}"#)
            .is_err()
    );
}

const ADDRESSES: [&str; 3] = [
    "198.18.0.5:443",
    "[::ffff:198.18.0.5]:443",
    "[2001:2::5]:443",
];

fn protocols(address: &str) -> [Value; 5] {
    [
        json!({"type":"forward", "targets":["192.0.2.1:443", address]}),
        json!({"type":"vless", "user_id":"b85798ef-e9dc-46a4-9a87-8da4499d36d0", "fallback":address}),
        json!({"type":"anytls", "users":[{"password":"test"}], "fallback":address}),
        json!({"type":"tls", "reality_targets":{"cover.example":{
            "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "dest":address, "protocol":{"type":"socks"}
        }}}),
        json!({"type":"tls", "shadowtls_targets":{"cover.example":{
            "password":"test", "handshake":{"address":address}, "protocol":{"type":"socks"}
        }}}),
    ]
}

fn assert_destination(protocol: Value) {
    let mut config = json!([
        {"dns_group":"fake", "dns_servers":"system", "fake_ip":{"ipv6_range":"2001:2::/48"}},
        {"address":"0.0.0.0:1080", "protocol":protocol, "dns":{"servers":"fake"}},
    ]);
    let error = validate_json(&config.to_string()).err().unwrap();
    assert!(
        error
            .to_string()
            .contains("overlaps an active fake IP range"),
        "{error}"
    );
    config[1]["dns"]["fake_ip"] = false.into();
    assert!(validate_json(&config.to_string()).is_err());
    config[1]["dns"] = json!({"servers":"system"});
    assert!(validate_json(&config.to_string()).is_err());
    config[1].as_object_mut().unwrap().remove("dns");
    assert!(validate_json(&config.to_string()).is_err());
    config[0]["fake_ip"] = false.into();
    validate_json(&config.to_string()).unwrap();
}

#[test]
fn server_owned_destinations_reject_all_active_fake_ranges() {
    for address in ADDRESSES {
        for protocol in protocols(address) {
            assert_destination(protocol.clone());
            assert_destination(json!({"type":"websocket","targets":[{"protocol":protocol}]}));
        }
    }
}

fn override_listeners(address: &str) -> [Value; 3] {
    let rules = json!([{"masks":"0.0.0.0/0", "action":"allow", "override_address":address}]);
    [
        json!({"address":"127.0.0.1:1080", "protocol":{"type":"socks"}, "rules":rules}),
        tun_config_for_platform(json!({"device_name":"tun0", "device_fd":42, "rules":rules})),
        json!({"address":"127.0.0.1:1080", "protocol":{"type":"websocket", "targets":[{
            "protocol":{"type":"socks"}, "override_rules":rules
        }]}}),
    ]
}

#[test]
fn rule_overrides_reject_all_active_and_retained_fake_ranges() {
    for address in ADDRESSES {
        for inbound in override_listeners(address) {
            let configs = json!([
                {"dns_group":"fake", "dns_servers":"system", "fake_ip":{"ipv6_range":"2001:2::/48"}},
                inbound,
            ]);
            assert_active_and_retained(configs, 0, &default_ranges(), "rule override");
        }
    }
}
