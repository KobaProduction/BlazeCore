use super::*;
use crate::{
    config::{ValidatedConfigs, create_server_configs},
    control::{catalog::Catalog, runtime::Generation},
    resources::ResourceScope,
};
use serde_json::{Value, json};

fn validate(value: Value) -> ValidatedConfigs {
    create_server_configs(serde_json::from_value(value).unwrap()).unwrap()
}
fn group(
    mut validated: ValidatedConfigs,
    resources: &Arc<ResourceScope>,
    resolver: &Arc<dyn Resolver>,
) -> (ClientChainGroup, Catalog) {
    let catalog = validated.catalog.take().unwrap();
    let crate::config::ResolvedConfig::Server(server) = validated.configs.remove(0) else {
        panic!()
    };
    let rule = server.rules.into_vec().remove(0);
    let crate::config::ResolvedRuleActionConfig::Allow { client_chains, .. } = rule.action else {
        panic!()
    };
    let group = crate::tcp::chain_builder::try_build_client_chain_group(
        client_chains,
        resolver.clone(),
        resources,
    )
    .unwrap();
    (group, catalog)
}
fn dashboard(
    catalog: Catalog,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> Generation {
    crate::control::runtime::Generation {
        id: 1,
        managed_inbounds: None,
        #[cfg(all(
            any(unix, windows),
            any(feature = "flow-stack", not(target_os = "linux")),
            any(feature = "wireguard", feature = "amneziawg")
        ))]
        wireguard_servers: Default::default(),
        shared_inbounds: Default::default(),
        leaf_udp_support: crate::clash_api::dto::leaf_udp_support(&catalog),
        catalog,
        rules: Vec::new(),
        probes: crate::clash_api::probes::ProbeState::new(resolver, Vec::new(), resources),
    }
}
#[test]
fn url_test_nested_groups_and_each_chain_hop_preserve_udp_eligibility() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    for route in ["outer", "inner-twice"] {
        let config = nested(route);
        let validated = crate::config::load_config_str(&config.to_string())
            .and_then(crate::config::create_server_configs)
            .unwrap();
        assert!(validated.control.listeners.is_empty());
        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
        let (group, catalog) = group(validated, &resources, &resolver);
        check_eligibility(route, &group.chains[0], &catalog);
    }
}
fn nested(route: &str) -> Value {
    serde_json::json!({
        "version": 1,
        "inbounds": {
            "socks": {"listen": "127.0.0.1:1080", "protocol": {"type": "socks"}, "routing": "main"}
        },
        "routing": {"main": {"default": {"type": "route", "target": route}}},
        "chains": {"inner-twice": {"chain": ["inner", "inner"]}},
        "groups": {
    "inner":inner(),
            "manual": {
                "type": "selector",
                "client_chains": [{"chain": ["inner"]}, {"chain": ["direct"]}]
            },
            "outer": {
                "type": "url-test",
                "url": "http://outer.invalid/",
                "client_chains": [{"chain": ["manual"]}, {"chain": ["direct"]}]
            }
        }
    })
}
fn inner() -> Value {
    json!({
                        "type": "url-test",
                        "url": "http://inner.invalid/",
                        "client_chains": [
                            {"chain": [{"name": "http", "address": "127.0.0.1:8000", "protocol": {"type": "http"}}]},
                            {"chain": [{
                                "name": "udp",
                                "address": "127.0.0.1:8001",
                                "protocol": {"type": "vless", "user_id": "550e8400-e29b-41d4-a716-446655440000"}
                            }]}
                        ]
    })
}
fn check_eligibility(route: &str, chain: &ClientProxyChain, catalog: &Catalog) {
    let auto = &catalog.selection.automatic;
    auto.record("http", "http://inner.invalid/", Some(10));
    auto.record("udp", "http://inner.invalid/", Some(100));
    auto.record("manual", "http://outer.invalid/", Some(10));
    auto.record("DIRECT", "http://outer.invalid/", Some(200));
    if route == "outer" {
        assert_eq!(chain.select_indices(false).unwrap(), [0]);
        assert_eq!(chain.select_indices(true).unwrap(), [1]);
        let mut owner = crate::control::selection::SelectionOwner::new(None).unwrap();
        owner.activate(catalog.selection.clone()).unwrap();
        assert!(owner.select("inner", "udp").is_err());
        owner.select("manual", "DIRECT").unwrap();
        assert_eq!(chain.select_indices(false).unwrap(), [2]);
        assert_eq!(chain.select_indices(true).unwrap(), [2]);
    } else {
        assert_eq!(chain.select_indices(false).unwrap(), [0, 0]);
        assert_eq!(chain.select_indices(true).unwrap(), [0, 1]);
    }
}
#[test]
fn url_test_deep_udp_selection_survives_dashboard_reads() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let (group, catalog) = group(validate(deep()), &resources, &resolver);
    let generation = dashboard(catalog, resolver, &resources);
    let chain = &group.chains[0];
    assert_eq!(chain.select_indices(true).unwrap(), [0]);
    let nodes = crate::clash_api::dto::proxies(&generation);
    assert_eq!(chain.select_indices(true).unwrap(), [0]);
    assert_eq!(nodes["proxies"]["auto"]["udpNow"], "deep-0");
}
fn deep() -> Value {
    let mut configs: Vec<_> = (0..128).map(member).collect();
    configs.push(json!({
        "client_group":"auto", "type":"url-test", "url":"http://probe.invalid/",
        "client_chains":[{"chain": ["deep-0"]}, {"chain": [{"name":"other", "protocol":{"type":"direct"}}]}]
    }));
    configs.push(json!({
        "address":"127.0.0.1:1080", "protocol":{"type":"socks"},
        "rules":[{"mask":"0.0.0.0/0", "action":"allow", "client_chain":"auto"}]
    }));
    json!(configs)
}
fn member(index: usize) -> Value {
    let member = if index == 127 {
        "direct".into()
    } else {
        format!("deep-{}", index + 1)
    };
    json!({
        "client_group": format!("deep-{index}"),
        "client_chains": [member]
    })
}
#[test]
fn nonterminal_url_test_udp_selection_survives_dashboard_reads() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let (group, catalog) = group(validate(nonterminal()), &resources, &resolver);
    catalog
        .selection
        .automatic
        .record("http", "http://probe.invalid/", Some(100));
    catalog
        .selection
        .automatic
        .record("udp", "http://probe.invalid/", Some(140));
    let generation = dashboard(catalog, resolver, &resources);
    let chain = &group.chains[0];
    assert_eq!(chain.select_indices(true).unwrap(), [0, 0]);
    for _ in 0..2 {
        let nodes = crate::clash_api::dto::proxies(&generation);
        assert_eq!(nodes["proxies"]["auto"]["now"], "http");
        assert_eq!(nodes["proxies"]["auto"]["udpNow"], "udp");
        assert_eq!(chain.select_indices(true).unwrap(), [0, 0]);
    }
}
fn nonterminal() -> Value {
    json!([
        {"client_group":"auto", "type":"url-test", "url":"http://probe.invalid/",
         "tolerance":50, "client_chains":[
            {"chain":[{"name":"http", "address":"127.0.0.1:8000", "protocol":{"type":"http"}}]},
            {"chain":[{"name":"udp", "address":"127.0.0.1:8001", "protocol":{
                "type":"vless", "user_id":"550e8400-e29b-41d4-a716-446655440000"}}]}
         ]},
        {"address":"127.0.0.1:1080", "protocol":{"type":"socks"}, "rules":[
            {"mask":"0.0.0.0/0", "action":"allow", "client_chain":["auto",
                {"address":"127.0.0.1:8002", "protocol":{
                    "type":"vless", "user_id":"550e8400-e29b-41d4-a716-446655440000"}}
            ]}
        ]}
    ])
}

const WEIGHTED: &str = r#"[
  {
    "client_group": "leaves",
    "client_chains": [
      {
        "chain": [
          {
            "name": "http",
            "address": "127.0.0.1:8000",
            "protocol": {
              "type": "http"
            }
          }
        ]
      },
      {
        "chain": [
          {
            "name": "udp",
            "address": "127.0.0.1:8001",
            "protocol": {
              "type": "vless",
              "user_id": "550e8400-e29b-41d4-a716-446655440000"
            }
          }
        ]
      }
    ]
  },
  {
    "client_group": "weighted",
    "client_chains": [
      {
        "chain": [
          "leaves"
        ]
      },
      {
        "chain": [
          "leaves"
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
    "client_group": "choose",
    "type": "selector",
    "client_chains": [
      {
        "chain": [
          "weighted"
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
    "protocol": {
      "type": "socks"
    },
    "rules": [
      {
        "mask": "0.0.0.0/0",
        "action": "allow",
        "client_chain": "choose"
      }
    ]
  }
]"#;
#[test]
fn selectors_preserve_declared_branch_weights_and_duplicate_tickets() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let validated =
        crate::config::create_server_configs(serde_json::from_str(WEIGHTED).unwrap()).unwrap();
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let (group, catalog) = group(validated, &resources, &resolver);
    let chain = &group.chains[0];
    for index in [0, 2, 4, 1, 3, 4, 0, 2, 4, 1, 3, 4] {
        assert_eq!(chain.select_indices(false).unwrap(), [index]);
    }
    for index in [1, 3, 4, 1, 3, 4] {
        assert_eq!(chain.select_indices(true).unwrap(), [index]);
    }
    let mut owner = crate::control::selection::SelectionOwner::new(None).unwrap();
    owner.activate(catalog.selection.clone()).unwrap();
    owner.select("choose", "DIRECT").unwrap();
    assert_eq!(chain.select_indices(false).unwrap(), [5]);
    assert_eq!(chain.select_indices(true).unwrap(), [5]);
}

const HTTP_DEFAULT: &str = r#"[
  {
    "client_group": "leaves",
    "type": "selector",
    "default": "http",
    "client_chains": [
      {
        "chain": [
          {
            "name": "http",
            "address": "127.0.0.1:8000",
            "protocol": {
              "type": "http"
            }
          }
        ]
      },
      {
        "chain": [
          {
            "name": "udp",
            "address": "127.0.0.1:8001",
            "protocol": {
              "type": "vless",
              "user_id": "550e8400-e29b-41d4-a716-446655440000"
            }
          }
        ]
      }
    ]
  },
  {
    "address": "127.0.0.1:1080",
    "protocol": {
      "type": "socks"
    },
    "rules": [
      {
        "mask": "0.0.0.0/0",
        "action": "allow",
        "client_chain": "leaves"
      }
    ]
  }
]"#;
#[tokio::test]
async fn udp_selection_rejects_ineligible_member_without_falling_back() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let tcp_only = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let udp_capable = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    for listener in [&tcp_only, &udp_capable] {
        listener.set_nonblocking(true).unwrap();
    }
    let validated = http_default(&tcp_only, &udp_capable);
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let (group, catalog) = group(validated, &resources, &resolver);
    let chain = &group.chains[0];
    let mut owner = crate::control::selection::SelectionOwner::new(None).unwrap();
    owner.activate(catalog.selection.clone()).unwrap();
    reject(chain, &resolver).await;
    for listener in [&tcp_only, &udp_capable] {
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
        );
    }
    owner.select("leaves", "udp").unwrap();
    assert_eq!(chain.select_indices(true).unwrap(), [1]);
}
async fn reject(chain: &ClientProxyChain, resolver: &Arc<dyn Resolver>) {
    assert_eq!(
        chain.select_indices(true).unwrap_err().kind(),
        std::io::ErrorKind::Unsupported
    );
    let error = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        chain.connect_udp_bidirectional(
            resolver,
            NetLocation::from_str("192.0.2.1:53", None).unwrap().into(),
        ),
    )
    .await
    .unwrap()
    .err()
    .expect("selected HTTP branch must reject UDP");
    assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
}
fn http_default(
    tcp_only: &std::net::TcpListener,
    udp_capable: &std::net::TcpListener,
) -> ValidatedConfigs {
    let mut config: serde_json::Value = serde_json::from_str(HTTP_DEFAULT).unwrap();
    for (index, listener) in [tcp_only, udp_capable].into_iter().enumerate() {
        config[0]["client_chains"][index]["chain"][0]["address"] =
            format!("127.0.0.1:{}", listener.local_addr().unwrap().port()).into();
    }
    validate(config)
}
