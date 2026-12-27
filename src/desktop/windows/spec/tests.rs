use super::*;

fn spec(yaml: &str) -> io::Result<Spec> {
    let tun: crate::config::ResolvedTunConfig =
        crate::config::test_support::from_json_str(yaml).unwrap();
    Spec::new(&tun)
}

#[test]
fn defaults_cover_both_configured_families_through_split_prefixes() {
    let spec = spec(DUAL_STACK).unwrap();
    for prefix in ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"] {
        assert!(spec.routes.contains(&prefix.parse().unwrap()));
    }
    assert!(spec.routes.contains(&"192.0.2.2/32".parse().unwrap()));
    assert!(spec.routes.contains(&"2001:db8::2/128".parse().unwrap()));
    assert_eq!(spec.routes.len(), 6);
    assert!(spec.dns.contains(&"192.0.2.2".parse().unwrap()));
    assert!(spec.dns.contains(&"2001:db8::2".parse().unwrap()));
}

#[test]
fn splits_routes_around_exclusions_and_canonicalizes_prefixes() {
    let spec = spec(EXCLUSIONS).unwrap();
    for suffix in 0..=255 {
        let address = std::net::Ipv4Addr::new(198, 51, 100, suffix).into();
        assert_eq!(
            spec.routes.iter().any(|route| route.contains(address)),
            !(24..32).contains(&suffix),
        );
    }
    assert!(
        spec.routes
            .iter()
            .all(|route| route.ip() == route.network())
    );
    assert_eq!(spec.routes.len(), 5);
}

#[test]
fn rejects_missing_egress_bootstrap_and_invalid_dns_peers() {
    for yaml in INVALID_CONFIGS {
        assert_eq!(spec(yaml).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }
}
const DUAL_STACK: &str = r#"{
  "auto_route": true,
  "addresses": [
    "192.0.2.1/30",
    "2001:db8::1/64"
  ],
  "bootstrap_dns": [
    "203.0.113.53:53"
  ]
}"#;
const EXCLUSIONS: &str = r#"{
  "auto_route": true,
  "auto_dns": false,
  "addresses": [
    "192.0.2.1/30"
  ],
  "bootstrap_dns": [
    "203.0.113.53:53"
  ],
  "route_address": [
    "198.51.100.1/24",
    "198.51.100.0/24"
  ],
  "route_exclude_address": [
    "198.51.100.24/30",
    "198.51.100.24/29"
  ]
}"#;
const INVALID_CONFIGS: [&str; 5] = [
    r#"{
  "auto_route": true,
  "addresses": [
    "192.0.2.1/30"
  ]
}"#,
    r#"{
  "auto_route": true,
  "addresses": [
    "192.0.2.1/31"
  ],
  "bootstrap_dns": [
    "203.0.113.53:53"
  ]
}"#,
    r#"{
  "auto_route": true,
  "addresses": [
    "192.0.2.1/30"
  ],
  "bootstrap_dns": [
    "192.0.2.2:53"
  ]
}"#,
    r#"{
  "auto_route": true,
  "addresses": [
    "192.0.2.1/30"
  ],
  "bootstrap_dns": [
    "203.0.113.53:53"
  ],
  "route_address": [
    "::/0"
  ]
}"#,
    r#"{
  "auto_route": true,
  "addresses": [
    "192.0.2.1/30"
  ],
  "bootstrap_dns": [
    "203.0.113.53:53"
  ],
  "route_exclude_address": [
    "192.0.2.2/32"
  ]
}"#,
];
