use super::super::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

fn quic_settings(name: &str, alpn_protocols: NoneOrSome<String>) -> ServerQuicConfig {
    ServerQuicConfig {
        certificate_source: None,
        certificate_binding: None,
        key_exchange_groups: Default::default(),
        cert: format!("{name}.crt"),
        key: format!("{name}.key"),
        alpn_protocols,
        client_ca_certs: NoneOrSome::None,
        client_fingerprints: NoneOrSome::None,
        num_endpoints: 1,
    }
}

fn tls_target(name: &str) -> TlsServerConfig {
    TlsServerConfig {
        certificate_source: None,
        certificate_binding: None,
        key_exchange_groups: Default::default(),
        allow_legacy_tls12_cbc: false,
        cert: format!("{name}.crt"),
        key: format!("{name}.key"),
        alpn_protocols: NoneOrSome::None,
        client_ca_certs: NoneOrSome::None,
        client_fingerprints: NoneOrSome::None,
        vision: false,
        protocol: ServerProxyConfig::Http {
            auth: Default::default(),
        },
        override_rules: NoneOrSome::None,
    }
}
fn tls_protocol() -> ServerProxyConfig {
    let example = TlsServerConfig {
        alpn_protocols: NoneOrSome::Some(vec!["h2".to_string(), "http/1.1".to_string()]),
        client_ca_certs: NoneOrSome::One("ca.crt".to_string()),
        client_fingerprints: NoneOrSome::One("abc123".to_string()),
        ..tls_target("example")
    };
    ServerProxyConfig::Tls {
        tls_targets: HashMap::from([("example.com".to_owned(), example)]),
        default_tls_target: Some(Box::new(tls_target("default"))),
        shadowtls_targets: HashMap::new(),
        reality_targets: HashMap::new(),
        passthrough_targets: HashMap::new(),
        tls_buffer_size: Some(8192),
    }
}
fn websocket_target() -> WebsocketServerConfig {
    WebsocketServerConfig {
        max_early_data: 0,
        early_data_header_name: None,
        matching_path: Some("/ws".to_string()),
        matching_headers: None,
        protocol: ServerProxyConfig::Http {
            auth: Default::default(),
        },
        ping_type: WebsocketPingType::PingFrame,
        override_rules: NoneOrSome::None,
    }
}
fn vless_protocol() -> ServerProxyConfig {
    ServerProxyConfig::Vless {
        user_id: Some("550e8400-e29b-41d4-a716-446655440000".to_string()),
        managed_users: false,
        decryption: Default::default(),
        _invalid_encryption: (),
        vision: false,
        encryption_limits: None,
        udp_enabled: true,
        fallback: None,
    }
}
fn create_test_server_config_http() -> ServerConfig {
    ServerConfig {
        name: None,
        sniff: false,
        bind_location: NetLocation::from_ip_addr(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8080)
            .into(),
        protocol: ServerProxyConfig::Http {
            auth: super::super::ProxyAuthConfig {
                username: Some("user".to_string()),
                password: Some("pass".to_string()),
                ..Default::default()
            },
        },
        transport: Transport::Tcp,
        tcp_settings: Some(ServerTcpConfig::default()),
        quic_settings: None,
        rules: NoneOrSome::None,
        dns: None,
    }
}

fn create_test_server_config_socks() -> ServerConfig {
    ServerConfig {
        name: None,
        sniff: false,
        bind_location: NetLocation::from_ip_addr(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 1080)
            .into(),
        protocol: ServerProxyConfig::Socks {
            auth: Default::default(),
            udp_enabled: false,
        },
        transport: Transport::Tcp,
        tcp_settings: None,
        quic_settings: None,
        rules: NoneOrSome::None,
        dns: None,
    }
}

fn create_test_server_config_shadowsocks() -> ServerConfig {
    ServerConfig {
        name: None,
        sniff: false,
        bind_location: BindLocation::Path(PathBuf::from("/tmp/ss.sock")),
        protocol: ServerProxyConfig::Shadowsocks {
            config: ShadowsocksConfig::Legacy {
                cipher: "aes-256-gcm".try_into().unwrap(),
                password: "secret123".to_string(),
            },
            udp_enabled: true,
        },
        transport: Transport::Tcp,
        tcp_settings: None,
        quic_settings: None,
        rules: NoneOrSome::None,
        dns: None,
    }
}

fn create_test_server_config_vless() -> ServerConfig {
    ServerConfig {
        name: None,
        sniff: false,
        bind_location: NetLocation::from_ip_addr(
            IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1)),
            443,
        )
        .into(),
        protocol: vless_protocol(),
        transport: Transport::Quic,
        tcp_settings: None,
        quic_settings: Some(quic_settings(
            "server",
            NoneOrSome::Some(vec!["h3".to_string()]),
        )),
        rules: NoneOrSome::None,
        dns: None,
    }
}

fn create_test_server_config_trojan() -> ServerConfig {
    ServerConfig {
        name: None,
        sniff: false,
        bind_location: NetLocation::from_ip_addr(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 443)
            .into(),
        protocol: ServerProxyConfig::Trojan {
            password: Some("trojan_password".to_string()),
            managed_users: false,
            shadowsocks: Some(ShadowsocksConfig::Legacy {
                cipher: "chacha20-poly1305".try_into().unwrap(),
                password: "ss_password".to_string(),
            }),
        },
        transport: Transport::Tcp,
        tcp_settings: None,
        quic_settings: None,
        rules: NoneOrSome::None,
        dns: None,
    }
}

fn create_test_server_config_tls() -> ServerConfig {
    ServerConfig {
        bind_location: NetLocation::from_ip_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 8443)
            .into(),
        name: None,
        sniff: false,
        protocol: tls_protocol(),
        transport: Transport::Tcp,
        tcp_settings: None,
        quic_settings: None,
        rules: NoneOrSome::None,
        dns: None,
    }
}

fn create_test_server_config_vmess() -> ServerConfig {
    ServerConfig {
        name: None,
        sniff: false,
        bind_location: NetLocation::from_ip_addr(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)), 10086)
            .into(),
        protocol: ServerProxyConfig::Vmess {
            cipher: "aes-128-gcm".to_string(),
            user_id: Some("b831381d-6324-4d53-ad4f-8cda48b30811".to_string()),
            managed_users: false,
            udp_enabled: false,
        },
        transport: Transport::Tcp,
        tcp_settings: None,
        quic_settings: None,
        rules: NoneOrSome::None,
        dns: None,
    }
}

fn create_test_server_config_websocket() -> ServerConfig {
    ServerConfig {
        name: None,
        sniff: false,
        bind_location: NetLocation::from_ip_addr(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8080)
            .into(),
        protocol: ServerProxyConfig::Websocket {
            targets: Box::new(OneOrSome::One(websocket_target())),
        },
        transport: Transport::Tcp,
        tcp_settings: None,
        quic_settings: None,
        rules: NoneOrSome::None,
        dns: None,
    }
}

fn create_test_server_config_port_forward() -> ServerConfig {
    ServerConfig {
        name: None,
        sniff: false,
        bind_location: NetLocation::from_ip_addr(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 9090)
            .into(),
        protocol: ServerProxyConfig::PortForward {
            targets: OneOrSome::Some(vec![
                NetLocation::from_ip_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 80),
                NetLocation::from_ip_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 80),
            ]),
        },
        transport: Transport::Tcp,
        tcp_settings: None,
        quic_settings: None,
        rules: NoneOrSome::None,
        dns: None,
    }
}

fn create_test_server_config_hysteria2() -> ServerConfig {
    ServerConfig {
        name: None,
        sniff: false,
        bind_location: NetLocation::from_ip_addr(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 443)
            .into(),
        protocol: ServerProxyConfig::Hysteria2 {
            password: Some("hysteria_pass".to_string()),
            managed_users: false,
            udp_enabled: true,
        },
        transport: Transport::Quic,
        tcp_settings: None,
        quic_settings: Some(quic_settings(
            "hysteria",
            NoneOrSome::One("hysteria".to_string()),
        )),
        rules: NoneOrSome::None,
        dns: None,
    }
}

fn create_test_server_config_tuic() -> ServerConfig {
    ServerConfig {
        name: None,
        sniff: false,
        bind_location: NetLocation::from_ip_addr(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8443)
            .into(),
        protocol: ServerProxyConfig::TuicV5 {
            uuid: Some("550e8400-e29b-41d4-a716-446655440000".into()),
            password: Some("tuic_password".into()),
            managed_users: false,
            zero_rtt_handshake: false,
        },
        transport: Transport::Quic,
        tcp_settings: None,
        quic_settings: Some(quic_settings("tuic", NoneOrSome::None)),
        rules: NoneOrSome::None,
        dns: None,
    }
}

// Test individual server config variants
#[test]
fn test_server_config_http() {
    let original = create_test_server_config_http();
    let json_str = serde_json::to_string(&original).expect("Failed to serialize");
    println!("HTTP config JSON:\n{json_str}");
    let deserialized: ServerConfig =
        serde_json::from_str(&json_str).expect("Failed to deserialize");
    assert!(matches!(
        deserialized.protocol,
        ServerProxyConfig::Http { .. }
    ));
}

#[test]
fn test_server_config_socks() {
    let original = create_test_server_config_socks();
    let json_str = serde_json::to_string(&original).expect("Failed to serialize");
    let deserialized: ServerConfig =
        serde_json::from_str(&json_str).expect("Failed to deserialize");
    assert!(matches!(
        deserialized.protocol,
        ServerProxyConfig::Socks { .. }
    ));
}

#[test]
fn test_server_config_shadowsocks() {
    let original = create_test_server_config_shadowsocks();
    let json_str = serde_json::to_string(&original).expect("Failed to serialize");
    println!("Shadowsocks JSON: {json_str}");
    let deserialized: ServerConfig =
        serde_json::from_str(&json_str).expect("Failed to deserialize");
    assert!(matches!(
        deserialized.protocol,
        ServerProxyConfig::Shadowsocks { .. }
    ));
}

#[test]
fn test_server_config_vless() {
    let original = create_test_server_config_vless();
    let json_str = serde_json::to_string(&original).expect("Failed to serialize");
    let deserialized: ServerConfig =
        serde_json::from_str(&json_str).expect("Failed to deserialize");
    assert!(matches!(
        deserialized.protocol,
        ServerProxyConfig::Vless { .. }
    ));
}

#[test]
fn test_server_config_trojan() {
    let original = create_test_server_config_trojan();
    let json_str = serde_json::to_string(&original).expect("Failed to serialize");
    let deserialized: ServerConfig =
        serde_json::from_str(&json_str).expect("Failed to deserialize");
    assert!(matches!(
        deserialized.protocol,
        ServerProxyConfig::Trojan { .. }
    ));
}

#[test]
fn test_server_config_tls() {
    let original = create_test_server_config_tls();
    let json_str = serde_json::to_string(&original).expect("Failed to serialize");
    let deserialized: ServerConfig =
        serde_json::from_str(&json_str).expect("Failed to deserialize");
    assert!(matches!(
        deserialized.protocol,
        ServerProxyConfig::Tls { .. }
    ));
}

#[test]
fn test_server_config_vmess() {
    let original = create_test_server_config_vmess();
    let json_str = serde_json::to_string(&original).expect("Failed to serialize");
    let deserialized: ServerConfig =
        serde_json::from_str(&json_str).expect("Failed to deserialize");
    assert!(matches!(
        deserialized.protocol,
        ServerProxyConfig::Vmess { .. }
    ));
}

#[test]
fn test_server_config_websocket() {
    let original = create_test_server_config_websocket();
    let json_str = serde_json::to_string(&original).expect("Failed to serialize");
    let deserialized: ServerConfig =
        serde_json::from_str(&json_str).expect("Failed to deserialize");
    assert!(matches!(
        deserialized.protocol,
        ServerProxyConfig::Websocket { .. }
    ));
}

#[test]
fn test_server_config_port_forward() {
    let original = create_test_server_config_port_forward();
    let json_str = serde_json::to_string(&original).expect("Failed to serialize");
    let deserialized: ServerConfig =
        serde_json::from_str(&json_str).expect("Failed to deserialize");
    assert!(matches!(
        deserialized.protocol,
        ServerProxyConfig::PortForward { .. }
    ));
}

#[test]
fn test_server_config_hysteria2() {
    let original = create_test_server_config_hysteria2();
    let json_str = serde_json::to_string(&original).expect("Failed to serialize");
    let deserialized: ServerConfig =
        serde_json::from_str(&json_str).expect("Failed to deserialize");
    assert!(matches!(
        deserialized.protocol,
        ServerProxyConfig::Hysteria2 { .. }
    ));
}

#[test]
fn test_server_config_tuic() {
    let original = create_test_server_config_tuic();
    let json_str = serde_json::to_string(&original).expect("Failed to serialize");
    let deserialized: ServerConfig =
        serde_json::from_str(&json_str).expect("Failed to deserialize");
    assert!(matches!(
        deserialized.protocol,
        ServerProxyConfig::TuicV5 { .. }
    ));
}
