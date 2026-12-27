use super::*;

#[test]
fn sudoku_masks_preserve_inner_protocol_type() {
    let protocol = crate::config::test_support::from_json(serde_json::json!({
        "type": "sudoku_mask",
        "protocol": {
            "type": "sudoku_mask",
            "protocol": {
                "type": "tls",
                "protocol": {"type": "socks"}
            }
        }
    }))
    .unwrap();
    assert_eq!(protocol_type(&protocol), "Socks5");
}

#[cfg(unix)]
fn unused_client(named_pems: bool) -> serde_json::Value {
    use serde_json::json;
    let mut client = json!({
        "name":"unused-tls", "address":"localhost:443",
        "protocol":{"type":"tls", "server_fingerprints":"any",
            "protocol":{"type":"vless", "user_id":"b85798ef-e9dc-46a4-9a87-8da4499d36d0"}}
    });
    if named_pems {
        client["protocol"]["cert"] = json!("client-cert");
        client["protocol"]["key"] = json!("client-key");
    }
    client
}
#[cfg(unix)]
fn unused_definition(nested: bool, client: serde_json::Value) -> serde_json::Value {
    use base64::Engine;
    use serde_json::json;
    if nested {
        json!({"client_group":"unused", "client_chains":{
            "name":"unused-wireguard", "address":"192.0.2.1:51820",
            "protocol":{"type":"wireguard",
                "private_key":base64::engine::general_purpose::STANDARD.encode([42;32]),
                "public_key":base64::engine::general_purpose::STANDARD.encode([43;32]),
                "addresses":["10.77.0.2/32"], "peer_client_chain":[client]}
        }})
    } else {
        json!({"rule_group":"unused", "rules":[{
            "mask":"0.0.0.0/0", "action":"allow", "client_chain":[client]
        }]})
    }
}
#[cfg(unix)]
fn unused_catalog(definition: serde_json::Value, cert: &str, key: &str) -> Catalog {
    use serde_json::json;
    let configs = serde_json::from_str(
        &json!([
            {"clash_api_address":"127.0.0.1:0", "secret":"test"},
            {"pem":"client-cert", "data":cert},
            {"pem":"client-key", "data":key},
            definition
        ])
        .to_string(),
    )
    .unwrap();
    let validated = crate::config::create_server_configs(configs).unwrap();
    assert!(validated.wireguard_endpoints.is_empty());
    validated.catalog.unwrap()
}
#[cfg(unix)]
fn check_unused(catalog: Catalog, named_pems: bool, cert: &str, key: &str) {
    assert!(
        crate::clash_api::dto::leaf_udp_support(&catalog)["unused-tls"],
        "named_pems={named_pems}"
    );
    let CatalogNode::Leaf(client) = &catalog.nodes["unused-tls"] else {
        panic!()
    };
    let ResolvedClientProxyConfig::Tls(tls) = &client.protocol else {
        panic!()
    };
    assert!(tls.server_fingerprints.is_unspecified());
    if named_pems {
        assert_eq!(tls.cert.as_deref(), Some(cert));
        assert_eq!(tls.key.as_deref(), Some(key));
    }
}
#[cfg(unix)]
#[test]
fn unused_catalog_leaves_are_normalized_without_activating_wireguard() {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = certificate.cert.pem();
    let key = certificate.signing_key.serialize_pem();
    for nested in [
        false,
        #[cfg(feature = "wireguard")]
        true,
    ] {
        for named_pems in [false, true] {
            let definition = unused_definition(nested, unused_client(named_pems));
            let catalog = unused_catalog(definition, &cert, &key);
            check_unused(catalog, named_pems, &cert, &key);
        }
    }
}

const CONFIG: &str = r#"
[
  {
    "client_group": "child",
    "client_chains": [
      {
        "chain": [
          {
            "name": "east",
            "address": "east.example:1080",
            "protocol": {
              "type": "socks"
            }
          }
        ]
      },
      {
        "chain": [
          {
            "name": "west",
            "address": "west.example:1080",
            "protocol": {
              "type": "socks"
            }
          }
        ]
      }
    ]
  },
  {
    "client_group": "outbound",
    "type": "selector",
    "default": "child",
    "client_chains": [
      {
        "chain": [
          "child"
        ]
      },
      {
        "chain": [
          "direct"
        ]
      }
    ]
  },
  {
    "address": "127.0.0.1:1080",
    "name": "inbound",
    "protocol": {
      "type": "socks"
    },
    "rules": [
      {
        "mask": "0.0.0.0/0",
        "action": "allow",
        "client_chain": "outbound"
      }
    ]
  }
]
"#;

fn check_origins(hop: &ResolvedClientHop) {
    let origins: Vec<_> = crate::config::composition::clients(hop)
        .map(|client| client.control.as_ref().unwrap())
        .collect();
    assert_eq!(
        origins.iter().map(|o| o.name.as_ref()).collect::<Vec<_>>(),
        ["east", "west", "DIRECT"]
    );
    assert_eq!(
        origins[0].path,
        [
            ("outbound".into(), "child".into()),
            ("child".into(), "east".into())
        ]
    );
}
#[test]
fn composition_retains_definition_identity_and_every_group_branch() {
    let validated =
        crate::config::create_server_configs(serde_json::from_str(CONFIG).unwrap()).unwrap();
    let crate::config::ResolvedConfig::Server(server) = &validated.configs[0] else {
        panic!()
    };
    let rule = server.rules.iter().next().unwrap();
    assert_eq!(
        rule.criteria.description.as_ref().unwrap().proxy,
        "outbound"
    );
    let crate::config::ResolvedRuleActionConfig::Allow { client_chains, .. } = &rule.action else {
        panic!()
    };
    let chain = client_chains.iter().next().unwrap();
    check_origins(chain.hops.iter().next().unwrap());
}
#[test]
fn selector_default_uses_declared_direct_name() {
    let mut first: serde_json::Value = serde_json::from_str(CONFIG).unwrap();
    first[1]["default"] = "direct".into();
    let mut second = first.clone();
    second[1]["client_chains"][1]["chain"][0] =
        serde_json::json!({"name":"direct","protocol":{"type":"direct"}});
    for (input, expected) in [(first, "DIRECT"), (second, "direct")] {
        let validated =
            crate::config::create_server_configs(serde_json::from_value(input).unwrap()).unwrap();
        assert_eq!(
            validated.catalog.unwrap().selection.snapshot()["outbound"],
            expected
        );
    }
}

fn target(name: &str) -> serde_json::Value {
    use serde_json::json;
    json!({
        "protocol": {"type": "socks"},
        "override_rules": [{
            "url": "https://remote.invalid/rules.json", "path": format!("/unused/{name}.json"),
            "download": {"bootstrap_url": "system", "client_chain": {
                "address": format!("{name}:1080"), "protocol": {"type": "socks"}
            }},
            "action": "block"
        }]
    })
}
fn tls_target(name: &str, category: &str) -> serde_json::Value {
    use serde_json::json;
    let mut config = target(name);
    if category == "shadowtls" {
        config["password"] = json!("test");
        config["handshake"] = json!({"address": "front.invalid:443", "client_chain": "direct"});
    } else if category == "reality" {
        config["private_key"] = json!("test");
        config["dest"] = json!("front.invalid:443");
    }
    config
}
fn ordered_targets() -> (serde_json::Value, Vec<String>) {
    use serde_json::json;
    let mut protocol = json!({"type": "tls", "default_tls_target": target("default")});
    let mut ordered = Vec::new();
    for category in ["tls", "shadowtls", "reality"] {
        for letter in 'a'..='h' {
            let name = format!("{category}-{letter}");
            let config = tls_target(&name, category);
            protocol[format!("{category}_targets")][letter.to_string()] = config;
            ordered.push(format!("{name}:1080"));
        }
        if category == "tls" {
            ordered.push("default:1080".into());
        }
    }
    let config = json!([
        {"clash_api_address": "127.0.0.1:0", "secret": "test"},
        {"address": "127.0.0.1:0", "rules": [{"masks": "0.0.0.0/0", "action": "block"}], "protocol": protocol}
    ]);
    (config, ordered)
}
fn source_addresses(config: serde_json::Value) -> Vec<(String, String)> {
    let mut configs: Vec<Config> = serde_json::from_value(config).unwrap();
    let catalog = CatalogDraft::capture(&mut configs).unwrap().unwrap();
    catalog
        .nodes
        .into_iter()
        .filter_map(|(name, node)| match node {
            CatalogEntry::Leaf(client) if name != "DIRECT" => match *client {
                DraftLeaf::Source(client) => Some((name, client.address.to_string())),
                DraftLeaf::Resolved(_) => {
                    panic!("draft capture must preserve source clients")
                }
            },
            _ => None,
        })
        .collect()
}
#[test]
fn download_client_names_follow_lexical_tls_target_order() {
    let (config, ordered) = ordered_targets();
    let expected: Vec<_> = ordered
        .into_iter()
        .enumerate()
        .map(|(index, address)| (format!("client-2-{}", index + 1), address))
        .collect();
    for _ in 0..16 {
        let actual = source_addresses(config.clone());
        assert_eq!(actual, expected);
    }
}

fn anonymous_clients() -> serde_json::Value {
    let mut input: serde_json::Value = serde_json::from_str(CONFIG).unwrap();
    for index in 0..2 {
        input[0]["client_chains"][index]["chain"][0]
            .as_object_mut()
            .unwrap()
            .remove("name");
    }
    input
}
#[test]
fn names_are_not_connector_identity_and_anonymous_ids_are_repeatable() {
    let mut client: ClientConfig = serde_json::from_str(
        r#"{"name":"east","address":"host:1080","protocol":{"type":"socks"}}"#,
    )
    .unwrap();
    let before = serde_json::to_string(&client).unwrap();
    client.name = Some("west".into());
    assert_eq!(serde_json::to_string(&client).unwrap(), before);
    let input = anonymous_clients();
    let capture = || {
        crate::config::create_server_configs(serde_json::from_value(input.clone()).unwrap())
            .unwrap()
            .catalog
            .unwrap()
            .nodes
            .keys()
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(capture(), capture());
}

fn invalid_names() -> [(&'static str, serde_json::Value); 6] {
    [
        ("/1/default", serde_json::json!("missing")),
        ("/1/client_chains/1/chain/0", serde_json::json!("child")),
        ("/0/client_chains/1/chain/0/name", serde_json::json!("east")),
        (
            "/0/client_chains/1/chain/0/name",
            serde_json::json!("GLOBAL"),
        ),
        ("/1/type", serde_json::json!("round-robin")),
        (
            "/1/client_chains",
            serde_json::json!([{"protocol":{"type":"direct"}}]),
        ),
    ]
}
#[test]
fn rejects_ambiguous_selectors_and_reserved_or_duplicate_names() {
    let source: serde_json::Value = serde_json::from_str(CONFIG).unwrap();
    for (pointer, replacement) in invalid_names() {
        let mut input = source.clone();
        *input.pointer_mut(pointer).unwrap() = replacement;
        let configs = serde_json::from_value(input);
        assert!(
            configs.is_err() || crate::config::create_server_configs(configs.unwrap()).is_err()
        );
    }
}
