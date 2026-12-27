use super::*;

const WINTUN: &str = "ccb2a1ff-5091-4973-9794-573598b3721e";
fn interface() -> WindowsWireguardInterfaceConfig {
    WindowsWireguardInterfaceConfig {
        role: WindowsWireguardRole::Server,
        backend: WireguardBackendPolicy::RequireNative,
        adapter_name: "NativeTest".into(),
        adapter_guid: "acb2a1ff-5091-4973-9794-573598b3721e".into(),
        underlay_guid: "bcb2a1ff-5091-4973-9794-573598b3721e".into(),
        underlay_prefix: "192.0.2.0/24".parse().unwrap(),
        mtu: 1280,
        addresses: vec!["10.255.0.1/32".parse().unwrap()],
        routes: vec!["0.0.0.0/0".parse().unwrap()],
        listen_port: 51820,
        public_key: WireguardKey([1; 32]),
        peers: vec![WindowsWireguardPeer {
            public_key: WireguardKey([2; 32]),
            endpoint: Some("203.0.113.1:51820".into()),
            allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
            persistent_keepalive: 25,
        }],
    }
}
fn config() -> WindowsWireguardConfig {
    WindowsWireguardConfig {
        interfaces: vec![interface()],
        forwarding: vec![],
        packet_bridge: None,
    }
}
#[test]
fn default_upstream_and_specific_city_source_are_valid_lpm() {
    let mut c = config();
    c.interfaces[0].peers.push(WindowsWireguardPeer {
        public_key: WireguardKey([3; 32]),
        endpoint: Some("203.0.113.2:51820".into()),
        allowed_ips: vec!["10.2.0.0/16".parse().unwrap()],
        persistent_keepalive: 25,
    });
    c.interfaces[0].routes.push("10.2.0.0/16".parse().unwrap());
    let plan = compile(c, GlobalLimits::default()).unwrap();
    assert!(plan.clone().validate_ipc().is_ok());
}
#[test]
fn duplicate_peer_prefix_and_missing_endpoint_fail_before_os_mutation() {
    let mut c = config();
    let mut peer = c.interfaces[0].peers[0].clone();
    peer.public_key = WireguardKey([3; 32]);
    c.interfaces[0].peers.push(peer);
    assert!(compile(c, GlobalLimits::default()).is_err());
    let mut c = config();
    c.interfaces[0].peers[0].endpoint = None;
    assert_eq!(
        compile(c, GlobalLimits::default()).err().unwrap().kind(),
        io::ErrorKind::Unsupported
    );
}

fn bridge_config(source: IpNetwork, destination: IpNetwork) -> WindowsWireguardConfig {
    let mut config = config();
    let native = config.interfaces[0].adapter_guid.clone();
    config.packet_bridge = Some(Bridge {
        device_name: "Blaze Packet".into(),
        adapter_guid: WINTUN.to_owned(),
        mtu: 1408,
    });
    config.forwarding.push(Rule {
        ingress_guid: native.clone(),
        source,
        egress_guid: WINTUN.to_owned(),
        destination,
    });
    config.forwarding.push(Rule {
        ingress_guid: WINTUN.to_owned(),
        source: destination,
        egress_guid: native,
        destination: source,
    });
    config
}
#[test]
fn packet_bridge_requires_routes_both_ways_and_round_trips_ipc() {
    let source = "10.1.0.0/24".parse().unwrap();
    let destination = "10.2.0.0/24".parse().unwrap();
    let mut config = bridge_config(source, destination);
    let reply = config.forwarding.pop().unwrap();
    assert!(compile(config.clone(), GlobalLimits::default()).is_err());
    config.forwarding.push(reply);
    let plan = compile(config, GlobalLimits::default())
        .unwrap()
        .validate_ipc()
        .unwrap();
    let bridge = plan.packet_bridge.unwrap();
    validate_bridge_sources(&plan.forwarding, &bridge.adapter_guid, &[source]).unwrap();
    assert!(
        validate_bridge_sources(&plan.forwarding, &bridge.adapter_guid, &[destination]).is_err()
    );
}

#[test]
fn packet_bridge_default_requires_a_scoped_reverse_route() {
    let site = "10.1.0.0/24".parse().unwrap();
    let any = "0.0.0.0/0".parse().unwrap();
    let mut preset = bridge_config(site, any);
    preset.interfaces[0].routes = vec![site];
    preset.interfaces[0].peers[0].allowed_ips = vec![site];
    let plan = compile(preset.clone(), GlobalLimits::default()).unwrap();
    validate_bridge_sources(&plan.forwarding, WINTUN, &[site]).unwrap();
    let mut no_reply = preset.clone();
    no_reply.forwarding[1].source = "198.51.100.0/24".parse().unwrap();
    assert!(compile(no_reply, GlobalLimits::default()).is_err());
    preset.packet_bridge = None;
    assert!(compile(preset, GlobalLimits::default()).is_err());
}

#[cfg(feature = "wireguard")]
fn packet_config() -> serde_json::Value {
    let source = "10.1.0.0/24".parse().unwrap();
    let destination = "10.2.0.0/24".parse().unwrap();
    let native = bridge_config(source, destination);
    serde_json::json!({
        "version":1,
        "settings":{"windows_wireguard":native},
        "inbounds":{"packet":{
            "routing":"main",
            "tun":{
                "stack":"raw_ip","device_name":"Blaze Packet","mtu":1408,
                "source_prefixes":["10.1.0.0/24"]
            }
        }},
    "outbounds":packet_outbounds(),
        "routing":{"main":{
            "rules":[{"match":["10.2.0.0/24"],"action":{"type":"route","target":"vpn"}}],
            "default":{"type":"reject"}
        }}
    })
}
#[cfg(feature = "wireguard")]
fn packet_outbounds() -> serde_json::Value {
    serde_json::json!({"vpn":{
        "server":"127.0.0.1:51821",
        "protocol":{
            "type":"wireguard","traffic":"raw_ip","backend":"require_userspace",
            "private_key":WireguardKey([3; 32]),"public_key":WireguardKey([4; 32]),
            "addresses":["10.3.0.1/32"],"allowed_ips":["10.2.0.0/24"]
        }
    }})
}
#[cfg(feature = "wireguard")]
#[tokio::test]
async fn windows_packet_bridge_compiles_with_operator_owned_wintun_settings() {
    let mut input = packet_config();
    let configs = crate::config::load_config_str(&input.to_string()).unwrap();
    let compiled = crate::config::compile_configs(configs).await.unwrap();
    let [crate::config::ResolvedConfig::TunServer(tun)] = compiled.configs.as_slice() else {
        panic!("expected the borrowed TUN");
    };
    assert_eq!(tun.windows_packet_bridge, Some(guid(WINTUN).unwrap()));
    assert!(tun.packet_port.is_some());

    input["inbounds"]["packet"]["tun"]["address"] = serde_json::json!("10.3.0.2");
    let configs = crate::config::load_config_str(&input.to_string()).unwrap();
    let error = crate::config::compile_configs(configs).await.err().unwrap();
    assert_eq!(
        error.to_string(),
        "a borrowed Wintun bridge uses the operator's interface settings",
    );
}

#[test]
fn physical_default_forwarding_egress_and_uncompiled_ipc_are_rejected() {
    let mut c = config();
    c.forwarding.push(Rule {
        ingress_guid: c.interfaces[0].adapter_guid.clone(),
        source: "10.2.0.0/16".parse().unwrap(),
        egress_guid: c.interfaces[0].underlay_guid.clone(),
        destination: "0.0.0.0/0".parse().unwrap(),
    });
    assert!(compile(c, GlobalLimits::default()).is_err());
    let mut plan = compile(config(), GlobalLimits::default()).unwrap();
    plan.interfaces[0].listen_port = 0;
    assert!(plan.validate_ipc().is_err());
}
