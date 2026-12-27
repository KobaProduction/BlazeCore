use super::*;

pub(super) async fn report_profiles() {
    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (proxy_reservation, proxy) = reserve();
    let (controller_reservation, controller) = reserve();
    let (mut config, direct) = initial_profiles(proxy, controller, &origin);
    let (mut process, directory) =
        launch((proxy_reservation, controller_reservation), &config, &[]).await;
    let path = directory.path().join("config.json");
    let before = authenticated_rules(controller).await;
    assert_initial_profiles(&before, direct);
    invalid_reload(&mut config, &path, &mut process).await;
    assert_eq!(rules_snapshot(controller).await, before);
    drop(keep_udp_exchange_live(proxy, &origin, true).await);
    valid_reload(&mut config, &path, &mut process).await;
    assert_loaded_profiles(controller).await;
    drop(keep_udp_exchange_live(proxy, &origin, false).await);
}

fn initial_profiles(
    proxy: SocketAddr,
    controller: SocketAddr,
    origin: &tokio::net::UdpSocket,
) -> (Value, Value) {
    let direct = if cfg!(any(windows, target_os = "linux")) {
        json!({
            "ip_family": "ipv4_only", "udp_allow_ipv4_fragmentation": true,
            "tcp_hop_limit": 37, "udp_hop_limit": 41, "udp_hop_limit_datagrams": 2,
        })
    } else {
        json!({"ip_family": "ipv4_only"})
    };
    let mut scalar_outbound = direct.clone();
    scalar_outbound["client_group"] = json!("socket-options");
    scalar_outbound["client_chain"] = json!("direct");
    let local_socks = json!({
        "address": origin.local_addr().unwrap(), "protocol": {"type": "socks"},
    });
    let config = reload_config(proxy, controller, scalar_outbound, local_socks);
    (config, direct)
}

async fn authenticated_rules(controller: SocketAddr) -> Bytes {
    assert_eq!(
        controller_request(controller, Method::GET, "/rules", false)
            .await
            .0,
        hyper::StatusCode::UNAUTHORIZED
    );
    rules_snapshot(controller).await
}

fn assert_initial_profiles(before: &Bytes, direct: Value) {
    assert_eq!(
        configured_anti_dpi_plans_without_udp_repeats(before),
        [
            Some(json!({"tcp": "tls_record_split", "udp": "quic_initial_repeat"})),
            Some(json!({"tcp": "tls_record_split", "udp": "discord_discovery_repeat"})),
            None,
            None,
            None,
            None,
            None,
        ]
    );
    assert_eq!(
        configured_rule_metadata(before, "direct"),
        [None, None, Some(direct), None, None, None, None]
    );
}

async fn invalid_reload(config: &mut Value, path: &std::path::Path, process: &mut Process) {
    config[1]["anti_dpi"] = json!({"tcp": "split", "udp": "discovery"});
    config[2]["anti_dpi"]["udp"] = json!("split");
    replace_config(path, config);
    process
        .wait_for("anti_dpi.udp requires a UDP profile")
        .await;
}

async fn valid_reload(config: &mut Value, path: &std::path::Path, process: &mut Process) {
    config[2]["anti_dpi"]["udp"] = json!("discovery");
    config[4]["rules"][1]["client_chain"] = json!("direct");
    config[4]["rules"][2]["client_chain"] = json!("direct");
    replace_config(path, config);
    process.wait_for("Servers ready").await;
}

async fn assert_loaded_profiles(controller: SocketAddr) {
    let after = rules_snapshot(controller).await;
    assert_eq!(
        configured_anti_dpi_plans_without_udp_repeats(&after),
        [
            Some(json!({"tcp": "tcp_write_split", "udp": "discord_discovery_repeat"})),
            None,
            None,
            None,
            None,
            None,
            None,
        ]
    );
    assert_eq!(configured_rule_metadata(&after, "direct"), vec![None; 7]);
}

pub(super) async fn report_budgets() {
    let (_stand, _, controller) = start_case(budgets_config).await;
    let [quic, stun, wireguard, dtls] = repeat_budgets();
    assert_eq!(
        configured_anti_dpi_plans(&rules_snapshot(controller).await),
        expected_budgets(&quic, &stun, &wireguard, &dtls)
    );
}

fn reload_config(
    proxy: SocketAddr,
    controller: SocketAddr,
    scalar_outbound: serde_json::Value,
    local_socks: serde_json::Value,
) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {
            "tls": {"strategy": "tls_record_split", "sni_split": "middle"},
            "quic": {"strategy": "quic_initial_repeat"},
            "discovery": {"strategy": "discord_discovery_repeat"},
            "split": {"strategy": "tcp_write_split", "first_write_bytes": 4},
        }}},
        {"client_group": "profiled-direct", "client_chain": "direct", "anti_dpi": {"tcp": "tls", "udp": "quic"}},
        {"client_group": "detached-direct", "client_chain": "direct", "anti_dpi": {"tcp": "tls", "udp": "discovery"}},
        {"clash_api_address": controller, "secret": SECRET},
        {
            "address": proxy,
            "protocol": {"type": "socks"},
            "sniff": false,
            "rules": reload_rules(local_socks),
        },
        scalar_outbound,
    ])
}

fn budgets_config(proxy: SocketAddr, controller: SocketAddr) -> Value {
    json!([
        budget_profiles(),
        {"client_group": "all-repeats", "client_chain": "direct", "anti_dpi": {
            "udp": {"quic": "quic", "discord": "discord-windowed", "stun": "stun", "wireguard": "wireguard", "dtls": "dtls"}
        }},
        {"client_group": "quic-and-actions", "client_chain": "direct", "anti_dpi": {
            "udp": {"quic": "quic", "discord": {"action": "pass"}, "stun": {"action": "reject"}, "unmatched": "reject"}
        }},
        {"client_group": "quic-reorder-and-stun", "client_chain": "direct", "anti_dpi": {
            "udp": {"quic": "quic-reorder-wide", "stun": "stun"}
        }},
        {"clash_api_address": controller, "secret": SECRET},
        {"address": proxy, "protocol": {"type": "socks"}, "sniff": false, "rules": budget_rules()}
    ])
}

fn reload_rules(local_socks: Value) -> Value {
    json!([
        {"conditions": {"ip_cidr": ["127.0.0.1/32"]}, "client_chain": "profiled-direct"},
        {"conditions": {"domain": ["detached.test"]}, "client_chain": "detached-direct"},
        {"conditions": {"domain": ["options.test"]}, "client_chain": "socket-options"},
        {"conditions": {"domain": [ORDINARY]}, "client_chain": "direct"},
        {"conditions": {"domain": ["multi-hop.test"]},
         "client_chain": {"chain": ["direct", local_socks]}},
        {"conditions": {"domain": ["alternatives.test"]},
         "client_chains": [{"chain": ["direct"]}, {"chain": [local_socks]}]},
        {"conditions": {"any_destination": true}, "action": "block"},
    ])
}

fn budget_profiles() -> Value {
    json!({"global_settings": {"anti_dpi_profiles": {
        "split": {"strategy": "tcp_write_split", "first_write_bytes": 4},
        "discord-immediate": {"strategy": "discord_discovery_repeat", "max_repeat_payload_bytes": 74},
        "discord-windowed": {"strategy": "discord_discovery_repeat", "repeat_copies": 2,
                             "repeat_window_ms": 70, "max_repeat_payload_bytes": 148},
        "stun": {"strategy": "stun_binding_repeat", "repeat_delay_ms": 55},
        "wireguard": {"strategy": "wireguard_initiation_repeat", "repeat_copies": 2,
                      "repeat_delay_ms": 15, "repeat_window_ms": 75, "max_repeat_payload_bytes": 296},
        "dtls": dtls_profile(),
        "quic": {"strategy": "quic_initial_repeat", "repeat_delay_ms": 25,
                 "repeat_window_ms": 110, "max_initial_datagrams": 1, "max_repeat_payload_bytes": 1200},
        "quic-reorder": {"strategy": "quic_initial_reorder", "hold_ms": 12},
        "quic-reorder-wide": wide_reorder(),
        "composite": {"strategy": "udp_initial_repeat", "repeat_copies": 2, "repeat_delay_ms": 35,
                      "repeat_window_ms": 90, "max_initial_datagrams": 3, "max_repeat_payload_bytes": 2400},
    }}})
}

fn budget_rules() -> Value {
    let fixed = |domain, profile| json!({"conditions": {"domain": [domain]}, "anti_dpi": profile});
    json!([
        fixed("tcp.test", "split"),
        fixed("discord.test", "discord-immediate"),
        fixed("stun.test", "stun"),
        fixed("wireguard.test", "wireguard"),
        fixed("dtls.test", "dtls"),
        fixed("composite.test", "composite"),
        {"conditions": {"domain": ["map.test"]}, "client_chain": "all-repeats"},
        {"conditions": {"domain": ["actions.test"]}, "client_chain": "quic-and-actions"},
        fixed("reorder.test", "quic-reorder"),
        {"conditions": {"domain": ["reorder-and-stun.test"]}, "client_chain": "quic-reorder-and-stun"},
        {"conditions": {"domain": [ORDINARY]}, "client_chain": "direct"},
        {"conditions": {"any_destination": true}, "action": "block"},
    ])
}

fn wide_reorder() -> Value {
    json!({"strategy": "quic_initial_reorder", "hold_ms": 12,
                                  "max_initial_datagrams": 4, "initial_order": [3, 1, 4, 2],
                                  "inter_send_delay_ms": 19})
}

fn dtls_profile() -> Value {
    json!({"strategy": "dtls_client_hello_repeat", "repeat_delay_ms": 10,
                     "repeat_window_ms": 80, "max_repeat_payload_bytes": 500, "max_initial_datagrams": 3,
                     "repeat_after_cookie": true})
}

fn discovery_plan() -> Value {
    json!({
        "udp": "discord_discovery_repeat",
        "udp_repeats": {"discord": {
            "repeat_copies": 1, "repeat_delay_ms": null, "repeat_window_ms": null,
            "max_repeat_payload_bytes": 74,
        }},
    })
}

fn composite_plan() -> Value {
    json!({
        "udp": "udp_initial_repeat", "max_repeat_payload_bytes": 2400,
        "udp_repeats": {
            "quic": {"repeat_copies": 2, "repeat_delay_ms": 35, "repeat_window_ms": 90,
                     "max_repeat_payload_bytes": 2400, "max_initial_datagrams": 3},
            "discord": {"repeat_copies": 2, "repeat_delay_ms": 35, "repeat_window_ms": 300,
                        "max_repeat_payload_bytes": null},
        },
    })
}

fn protocol_map_plan(quic: &Value, stun: &Value, wireguard: &Value, dtls: &Value) -> Value {
    json!({
        "udp_protocols": {"quic": "quic_initial_repeat", "discord": "discord_discovery_repeat", "stun": "stun_binding_repeat",
                          "wireguard": "wireguard_initiation_repeat", "dtls": "dtls_client_hello_repeat"},
        "max_repeat_payload_bytes": 1200,
        "udp_repeats": {"quic": quic, "discord": {
            "repeat_copies": 2, "repeat_delay_ms": null, "repeat_window_ms": 70,
            "max_repeat_payload_bytes": 148,
        }, "stun": stun, "wireguard": wireguard, "dtls": dtls},
    })
}

fn actions_plan(quic: &Value) -> Value {
    json!({
        "udp_protocols": {"quic": "quic_initial_repeat", "discord": {"action": "pass"}, "stun": {"action": "reject"}, "unmatched": "reject"},
        "max_repeat_payload_bytes": 1200,
        "udp_repeats": {"quic": quic},
    })
}

fn reorder_with_stun_plan(stun: &Value) -> Value {
    json!({
        "udp_protocols": {"quic": "quic_initial_reorder", "stun": "stun_binding_repeat"},
        "quic_reorder_hold_ms": 12,
        "quic_reorder_max_initial_datagrams": 4,
        "quic_reorder_initial_order": [3, 1, 4, 2],
        "quic_reorder_inter_send_delay_ms": 19,
        "udp_repeats": {"stun": stun},
    })
}

fn expected_budgets(
    quic: &Value,
    stun: &Value,
    wireguard: &Value,
    dtls: &Value,
) -> [Option<Value>; 12] {
    [
        Some(json!({"tcp": "tcp_write_split"})),
        Some(discovery_plan()),
        Some(json!({"udp": "stun_binding_repeat", "udp_repeats": {"stun": stun}})),
        Some(
            json!({"udp": "wireguard_initiation_repeat", "udp_repeats": {"wireguard": wireguard}}),
        ),
        Some(json!({"udp": "dtls_client_hello_repeat", "udp_repeats": {"dtls": dtls}})),
        Some(composite_plan()),
        Some(protocol_map_plan(quic, stun, wireguard, dtls)),
        Some(actions_plan(quic)),
        Some(
            json!({"udp": "quic_initial_reorder", "quic_reorder_hold_ms": 12,
                       "quic_reorder_max_initial_datagrams": 2}),
        ),
        Some(reorder_with_stun_plan(stun)),
        None,
        None,
    ]
}

fn repeat_budgets() -> [Value; 4] {
    let quic = json!({
        "repeat_copies": 1, "repeat_delay_ms": 25, "repeat_window_ms": 110,
        "max_repeat_payload_bytes": 1200, "max_initial_datagrams": 1,
    });
    let stun = json!({
        "repeat_copies": 1, "repeat_delay_ms": 55, "repeat_window_ms": 300,
        "max_repeat_payload_bytes": null,
    });
    let wireguard = json!({
        "repeat_copies": 2, "repeat_delay_ms": 15, "repeat_window_ms": 75,
        "max_repeat_payload_bytes": 296,
    });
    let dtls = json!({
        "repeat_copies": 1, "repeat_delay_ms": 10, "repeat_window_ms": 80,
        "max_repeat_payload_bytes": 500, "max_initial_datagrams": 3,
        "repeat_after_cookie": true,
    });
    [quic, stun, wireguard, dtls]
}
