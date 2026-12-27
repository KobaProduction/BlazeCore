use super::*;

#[derive(Clone, Copy)]
enum Limit {
    Depth,
    Nodes,
}
impl Limit {
    fn groups(self, over_limit: bool) -> (Vec<Value>, usize) {
        let mut configs = vec![
            json!({"clash_api_address":"127.0.0.1:0","secret":"test"}),
            json!({"client_group":"g0","client_chain":"direct"}),
        ];
        let levels = match self {
            Self::Depth => 63 + usize::from(over_limit),
            Self::Nodes => 13,
        };
        for index in 1..=levels {
            let previous = format!("g{}", index - 1);
            configs.push(if matches!(self,Self::Depth) {
                    json!({"client_group":format!("g{index}"),"type":"selector","client_chain":previous})
                } else {
                    json!({"client_group":format!("g{index}"),"client_chains":[
                        {"chain":[previous]},{"chain":[previous]}
                    ]})
                });
        }
        (configs, levels)
    }

    fn catalog(self, over_limit: bool) -> Value {
        let (mut configs, levels) = self.groups(over_limit);
        let mut carrier = vec![json!(format!("g{levels}"))];
        if matches!(self, Self::Nodes) && over_limit {
            carrier.push(json!({"address":"192.0.2.1:443","protocol":{
                "type":"vless","user_id":"550e8400-e29b-41d4-a716-446655440000"
            }}));
        }
        let mut client = wireguard();
        client["protocol"]["peer_client_chain"] = json!(carrier);
        configs.push(json!({"rule_group":"unused","rules":[{
            "masks":"0.0.0.0/0","client_chain":client
        }]}));
        json!(configs)
    }
}
#[test]
fn catalog_only_carriers_obey_complete_client_node_and_depth_limits() {
    for limit in [Limit::Depth, Limit::Nodes] {
        let result = compile(limit.catalog(true));
        let error = result
            .err()
            .expect("catalog leaf exceeds the complete route limit");
        let expected = if matches!(limit, Limit::Depth) {
            "64 levels"
        } else {
            "16384 nodes"
        };
        assert!(error.to_string().contains(expected), "{error}");
        let result = compile(limit.catalog(false));
        let validated = result.unwrap();
        assert!(validated.wireguard_endpoints.is_empty());
        let route = validated.catalog.unwrap().route("vpn").unwrap();
        crate::config::composition::validate(&route.hops).unwrap();
    }
}

fn consumers(client: &Value, rule: &Value) -> Vec<Value> {
    let dns = json!({"url":"tcp://192.0.2.53","client_chain":client});
    vec![
        json!({"client_group":"out","client_chain":client}),
        json!({"client_group":"out","client_chain":{"name":"relay","chain":[client]}}),
        json!({"client_group":"out","client_chain":{"name":"relay","chain":[{"pool":[client]}]}}),
        json!({"rule_group":"unused","rules":[rule]}),
        json!({"dns_group":"dns","dns_servers":[dns]}),
        json!({"address":"127.0.0.1:0","protocol":{"type":"socks"},"rules":[rule]}),
        json!({"address":"127.0.0.1:0","protocol":{"type":"socks"},"dns":{"servers":[dns]}}),
        tun_config_for_platform(json!({"device_fd":42,"rules":[rule]})),
        tun_config_for_platform(json!({"device_fd":42,"dns":{"servers":[dns]}})),
    ]
}

fn server_protocols(client: &Value, rule: &Value) -> [Value; 7] {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let target = json!({"cert":certificate.cert.pem(),"key":certificate.signing_key.serialize_pem(),
        "protocol":{"type":"socks"},"override_rules":[rule]});
    [
        json!({"type":"tls","default_target":target}),
        json!({"type":"tls","tls_targets":{"localhost":target}}),
        json!({"type":"tls","shadowtls_targets":{"localhost":{
            "password":"secret","protocol":{"type":"socks"},
            "handshake":{"address":"localhost:443","client_chain":[client]}
        }}}),
        json!({"type":"tls","reality_targets":{"localhost":{
            "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","dest":"localhost:443",
            "protocol":{"type":"socks"},"dest_client_chain":[client]
        }}}),
        json!({"type":"websocket","targets":[{"protocol":{"type":"socks"},"override_rules":[rule]}]}),
        json!({"type":"sudoku_mask","protocol":{"type":"websocket",
            "targets":[{"protocol":{"type":"socks"},"override_rules":[rule]}]}}),
        json!({"type":"xhttp","protocol":{"type":"websocket",
            "targets":[{"protocol":{"type":"socks"},"override_rules":[rule]}]}}),
    ]
}
#[test]
fn recursive_carriers_are_resolved_at_every_consumer_and_in_unused_catalog_leaves() {
    let client = wireguard();
    let rule = json!({"masks":"0.0.0.0/0","action":"allow","client_chain":client});
    let mut sources = consumers(&client, &rule);
    for protocol in server_protocols(&client, &rule) {
        sources.push(json!({"address":"127.0.0.1:0","protocol":protocol}));
    }
    for source in sources {
        let mut validated = compile(json!([
            {"clash_api_address":"127.0.0.1:0","secret":"test"},
            {"client_group":"carrier","type":"selector","client_chains":["direct"]},
            source
        ]))
        .unwrap_or_else(|error| panic!("{source}: {error}"));
        assert_catalog(&validated);
        assert_runtime(&mut validated, &source);
    }
}
fn assert_catalog(validated: &ValidatedConfigs) {
    let catalog = validated.catalog.as_ref().unwrap();
    let CatalogNode::Leaf(client) = &catalog.nodes["vpn"] else {
        panic!("expected leaf")
    };
    let ResolvedClientProxyConfig::Wireguard(wg) = &client.protocol else {
        panic!("expected WireGuard")
    };
    let chain = wg.peer_client_chain.as_ref().unwrap();
    let HopPlan::Choice(choice) = chain.hops.iter().next().unwrap() else {
        panic!("policy boundary lost")
    };
    assert_eq!(choice.name, "carrier");
    assert_eq!(choice.labels, ["DIRECT"]);
    assert!(wg.connector.is_none());
    assert!(catalog.route("vpn").is_ok());
}
fn assert_runtime(validated: &mut ValidatedConfigs, source: &Value) {
    let mut found = 0;
    validated
        .visit_clients(&mut |client| {
            if let ResolvedClientProxyConfig::Wireguard(wg) = &client.protocol {
                assert!(wg.peer_client_chain.is_some());
                found += 1;
            }
            Ok(())
        })
        .unwrap();
    if validated.configs.is_empty() {
        assert!(
            validated.wireguard_endpoints.is_empty(),
            "unused leaf activated a device"
        );
    } else {
        assert!(found > 0, "runtime traversal missed {source}");
    }
}
#[test]
fn invalid_wireguard_placement_and_settings_precede_hidden_references() {
    let client = wireguard();
    let mut invalid = client.clone();
    invalid["protocol"]["peer_client_chain"] = json!("missing");
    assert_invalid_pool(&invalid);
    assert_invalid_wrapper(&invalid);
    assert_invalid_mtu(&client);
}
fn assert_invalid_pool(invalid: &Value) {
    let invalid_inline = json!({"address":"192.0.2.1:443",
        "protocol":{"type":"tls","protocol":{"type":"direct"}}});
    let error = compile(json!([{"address":"127.0.0.1:0","protocol":{"type":"socks"},
    "rules":[{"masks":"0.0.0.0/0","action":"allow","client_chain":[
        {"pool":[invalid_inline, invalid]}
    ]}]}]))
    .err()
    .unwrap();
    assert!(
        error.to_string().contains("Unknown client group: missing"),
        "{error}"
    );
}
fn assert_invalid_wrapper(invalid: &Value) {
    let wrapped = json!({"address":"192.0.2.1:443","protocol":{
        "type":"tls","protocol":invalid["protocol"]
    }});
    let error = compile(json!([{"address":"127.0.0.1:0","protocol":{"type":"socks"},
        "rules":[{"masks":"0.0.0.0/0","action":"allow","client_chain":wrapped}]}]))
    .err()
    .unwrap();
    assert!(
        error
            .to_string()
            .contains("WireGuard cannot be used as an inner"),
        "{error}"
    );
}
fn assert_invalid_mtu(client: &Value) {
    let mut server = json!({"protocol":{"type":"wireguard",
        "private_key":client["protocol"]["private_key"],"addresses":["10.77.0.1/32"],"mtu":1200,
        "peer_client_chain":"missing","peers":[{"public_key":client["protocol"]["public_key"],
        "endpoint":"192.0.2.1:51820","allowed_ips":["10.77.0.2/32"],"persistent_keepalive":25}]},
        "rules":"block-all"});
    let error = compile(json!([server])).err().unwrap();
    assert!(error.to_string().contains("MTU must be"), "{error}");
    server["protocol"]["mtu"] = json!(1280);
    let error = compile(json!([server])).err().unwrap();
    assert!(
        error.to_string().contains("Unknown client group: missing"),
        "{error}"
    );
}
