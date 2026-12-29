use serde_json::{Value, json};
use std::collections::HashMap;
mod reachability;
use reachability::{Target, reachable};

use crate::config::{GroupType, ProbeStrategy};
use crate::control::catalog::{Catalog, CatalogNode, protocol_type};
use crate::control::runtime::Generation;
use crate::control::selection::Choices;
use crate::control::url_test::AutomaticGroup;

pub fn leaf_udp_support(catalog: &Catalog) -> HashMap<String, bool> {
    catalog
        .nodes
        .iter()
        .filter_map(|(name, node)| {
            let CatalogNode::Leaf(client) = node else {
                return None;
            };
            Some((name.clone(), client.protocol.supports_udp()))
        })
        .collect()
}

pub fn proxy(generation: &Generation, choices: &Choices, name: &str) -> Option<Value> {
    let node = generation.catalog.nodes.get(name)?;
    let udp = reachable(generation, choices, name, Target::UdpCapability);
    let mut value = describe(node, choices, name, udp);
    generation.probes.decorate(name, &mut value);
    if let Some(group) = generation.catalog.selection.automatic.0.get(name) {
        describe_automatic(generation, choices, group, &mut value);
    }
    Some(value)
}
fn describe_automatic(
    generation: &Generation,
    choices: &Choices,
    group: &AutomaticGroup,
    value: &mut Value,
) {
    let selected = automatic_member(generation, choices, group, false);
    let health = selected
        .as_deref()
        .map_or("unavailable", |name| group.health(name));
    value["now"] = json!(selected);
    value["udpNow"] = json!(automatic_member(generation, choices, group, true));
    value["testUrl"] = json!(group.config.url);
    value["health"] = json!(health);
    value["alive"] = json!(health == "healthy");
    value["history"] = selected.map_or_else(|| json!([]), |name| group.history(&name));
    value["strategy"] = json!(group.config.strategy);
    value["fallback"] = json!(group.config.fallback);
    value["expectedStatus"] = json!(group.config.expected());
    value["members"] = member_states(group);
}

fn member_states(group: &AutomaticGroup) -> Value {
    Value::Array(
        group
            .members
            .iter()
            .map(|name| {
                let mut member = json!({"name": name, "health": group.health(name)});
                if group.config.strategy == ProbeStrategy::LeastLoad {
                    member["activeLoad"] = json!(group.active_load(name));
                }
                member
            })
            .collect(),
    )
}

fn describe(node: &CatalogNode, choices: &Choices, name: &str, udp: bool) -> Value {
    match node {
        CatalogNode::Leaf(client) => {
            json!({"name":name,"type":protocol_type(&client.protocol),"udp":udp})
        }
        CatalogNode::Chain(chain) => {
            let all: Vec<_> = chain
                .hops
                .iter()
                .map(crate::control::catalog::hop_target)
                .collect();
            json!({"name":name,"type":"Relay","all":all,"udp":udp})
        }
        CatalogNode::Reject => json!({"name":name,"type":"Reject","udp":false}),
        CatalogNode::Group {
            members,
            group_type,
        } => describe_group(name, members, group_type, choices, udp),
    }
}
fn describe_group(
    name: &str,
    members: &[String],
    group_type: &GroupType,
    choices: &Choices,
    udp: bool,
) -> Value {
    let proxy_type = match group_type {
        GroupType::Selector => "Selector",
        GroupType::RoundRobin => "LoadBalance",
        GroupType::UrlTest(config) => match config.strategy {
            ProbeStrategy::UrlTest => "URLTest",
            ProbeStrategy::Fallback => "Fallback",
            ProbeStrategy::RoundRobin | ProbeStrategy::LeastLoad => "LoadBalance",
        },
    };
    let mut value = json!({
        "name": name,
        "type": proxy_type,
        "all": members,
        "udp": udp,
    });
    if let Some(selected) = choices.get(name) {
        value["now"] = json!(selected);
    }
    value
}
fn automatic_member(
    generation: &Generation,
    choices: &Choices,
    group: &AutomaticGroup,
    udp: bool,
) -> Option<String> {
    let target = if udp { Target::Udp } else { Target::Tcp };
    let eligible = group
        .members
        .iter()
        .filter(|name| reachable(generation, choices, name, target))
        .map(String::as_str)
        .collect();
    group.peek(&eligible, udp)
}

pub fn proxies(generation: &Generation) -> Value {
    let choices = generation.catalog.selection.snapshot();
    let nodes: serde_json::Map<_, _> = generation
        .catalog
        .nodes
        .keys()
        .map(|name| (name.clone(), proxy(generation, &choices, name).unwrap()))
        .collect();
    json!({"proxies":nodes})
}

pub fn groups(generation: &Generation) -> Value {
    let choices = generation.catalog.selection.snapshot();
    let groups: Vec<_> = generation
        .catalog
        .nodes
        .iter()
        .filter(|(_, node)| matches!(node, CatalogNode::Group { .. }))
        .map(|(name, _)| proxy(generation, &choices, name).unwrap())
        .collect();
    json!({"proxies": groups})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::selection::SelectionOwner;
    use std::sync::Arc;

    fn fixture(value: Value) -> (Generation, SelectionOwner) {
        let catalog = read_catalog(value);
        let resources = crate::resources::test_support::new_scope(Default::default());
        let probes = super::super::probes::ProbeState::new(
            Arc::new(crate::resolver::NativeResolver::new()),
            Vec::new(),
            &resources,
        );
        let generation = test_generation(catalog, probes);
        let mut owner = SelectionOwner::new(None).unwrap();
        owner
            .activate(generation.catalog.selection.clone())
            .unwrap();
        (generation, owner)
    }

    fn test_generation(catalog: Catalog, probes: super::super::probes::ProbeState) -> Generation {
        Generation {
            id: 1,
            managed_inbounds: None,
            #[cfg(all(
                any(unix, windows),
                any(feature = "flow-stack", not(target_os = "linux")),
                any(feature = "wireguard", feature = "amneziawg")
            ))]
            wireguard_servers: Default::default(),
            shared_inbounds: Default::default(),
            leaf_udp_support: leaf_udp_support(&catalog),
            catalog,
            rules: Vec::new(),
            probes,
        }
    }

    fn read_catalog(value: Value) -> Catalog {
        let configs = serde_json::from_value(value).unwrap();
        crate::config::create_server_configs(configs)
            .unwrap()
            .catalog
            .unwrap()
    }
    fn relays() -> Value {
        json!([
                    {"client_group":"prefix", "client_chains":[
                        {"address":"192.0.2.4:80", "protocol":{"type":"http"}}
                    ]},
                    {"client_group":"relays", "client_chains":[
                        {"name":"via-manual", "chain":["prefix", "manual"]},
                        {"name":"inline", "chain":["prefix",
                            {"name":"inline-udp", "address":"192.0.2.3:443", "protocol":{
                                "type":"vless", "user_id":"b85798ef-e9dc-46a4-9a87-8da4499d36d0"
                            }}
                        ]},
                        {"name":"pooled", "chain":[{"pool":["manual", "direct"]}]},
                        {"name":"pooled-prefix", "chain":[{"pool":["prefix", "prefix"]}, "manual"]}
                    ]}
        ])
    }
    fn relay_config() -> Value {
        let mut config = json!([
                    {"client_group":"manual", "type":"selector", "default":"tcp", "client_chains":[
                        {"chain": [{"name":"tcp", "address":"192.0.2.1:80", "protocol":{"type":"http"}}]},
                        {"chain": [{"name":"udp", "address":"192.0.2.2:443", "protocol":{
                            "type":"vless", "user_id":"b85798ef-e9dc-46a4-9a87-8da4499d36d0"
                        }}]}
                    ]},
        ]);
        config
            .as_array_mut()
            .unwrap()
            .extend(relays().as_array().unwrap().iter().cloned());
        config
    }
    #[test]
    fn relay_udp_support_follows_only_terminal_members_and_selector_choices() {
        let (generation, mut owner) = fixture(relay_config());
        for (selected, expected) in [("tcp", false), ("udp", true)] {
            owner.select("manual", selected).unwrap();
            let choices = generation.catalog.selection.snapshot();
            assert_eq!(
                proxy(&generation, &choices, "via-manual").unwrap()["udp"],
                expected
            );
            assert_eq!(proxy(&generation, &choices, "inline").unwrap()["udp"], true);
            assert_eq!(proxy(&generation, &choices, "pooled").unwrap()["udp"], true);
            assert_eq!(
                proxy(&generation, &choices, "pooled-prefix").unwrap()["udp"],
                expected
            );
            check_targets(&generation, &choices);
        }
    }

    fn check_targets(generation: &Generation, choices: &Choices) {
        for (name, expected) in [
            ("via-manual", json!(["prefix", "manual"])),
            ("inline", json!(["prefix", "inline-udp"])),
            ("pooled", json!(["pool[manual | DIRECT]"])),
            ("pooled-prefix", json!(["pool[prefix | prefix]", "manual"])),
        ] {
            assert_eq!(proxy(generation, choices, name).unwrap()["all"], expected);
        }
    }

    #[test]
    fn url_test_dto_reports_transport_eligible_members_and_url_health() {
        let (generation, mut owner) = fixture(automatic_config());
        let node = proxies(&generation)["proxies"]["auto"].clone();
        assert_eq!(node["now"], "manual");
        assert_eq!(node["udpNow"], "udp");
        assert_eq!(node["health"], "unprobed");
        assert_eq!(node["alive"], false);
        let automatic = &generation.catalog.selection.automatic;
        automatic.record("manual", "http://probe.invalid/", Some(5));
        automatic.record("udp", "http://probe.invalid/", Some(100));
        let node = proxies(&generation)["proxies"]["auto"].clone();
        assert_eq!(node["type"], "URLTest");
        assert_eq!(node["now"], "manual");
        assert_eq!(node["udpNow"], "udp");
        assert_eq!(node["udp"], true);
        assert_eq!(node["health"], "healthy");
        owner.select("manual", "DIRECT").unwrap();
        assert_eq!(proxies(&generation)["proxies"]["auto"]["udpNow"], "manual");
    }
    #[test]
    fn unavailable_automatic_group_remains_visible_with_member_load() {
        let mut config = automatic_config();
        config[1]["type"] = json!("least-load");
        config[1]["fallback"] = json!("udp");
        let (generation, _owner) = fixture(config);
        let automatic = &generation.catalog.selection.automatic;
        for member in ["manual", "udp"] {
            automatic.record(member, "http://probe.invalid/", None);
        }
        let node = proxies(&generation)["proxies"]["auto"].clone();
        assert_eq!(node["strategy"], "least-load");
        assert_eq!(node["fallback"], "udp");
        assert_eq!(node["expectedStatus"], "200-299");
        assert_eq!(
            node["members"][0],
            json!({"name":"manual","health":"dead","activeLoad":0})
        );
        assert_eq!(node["now"], Value::Null);
        assert_eq!(node["health"], "unavailable");
        assert_eq!(node["alive"], false);
        assert_eq!(node["history"], json!([]));
    }

    #[test]
    fn unavailable_inner_udp_uses_outer_backup_without_hiding_udp_capability() {
        let mut config = automatic_config();
        config[1]["type"] = json!("round-robin");
        config.as_array_mut().unwrap().push(json!({
            "client_group":"outer", "type":"fallback", "url":"http://outer.invalid/",
            "client_chains":[{"chain":["auto"]}, {"chain":["direct"]}]
        }));
        let (generation, _owner) = fixture(config);
        let groups = &generation.catalog.selection.automatic;
        groups.record("udp", "http://probe.invalid/", None);
        let nodes = proxies(&generation);
        assert_eq!(nodes["proxies"]["auto"]["udp"], true);
        assert_eq!(nodes["proxies"]["outer"]["now"], "auto");
        assert_eq!(nodes["proxies"]["outer"]["udpNow"], "DIRECT");
    }

    #[test]
    fn unavailable_chain_prefix_excludes_a_healthy_final_hop() {
        let mut config = automatic_config();
        config[1]["type"] = json!("round-robin");
        config.as_array_mut().unwrap().push(json!({
            "client_group":"outer", "type":"fallback", "url":"http://outer.invalid/",
            "client_chains":[{"name":"via-auto","chain":["auto",{"name":"final-hop","address":"192.0.2.1:443","protocol":{
                "type":"vless","user_id":"b85798ef-e9dc-46a4-9a87-8da4499d36d0"
            }}]}, {"chain":["direct"]}]
        }));
        let (generation, _owner) = fixture(config);
        let groups = &generation.catalog.selection.automatic;
        assert_eq!(proxies(&generation)["proxies"]["outer"]["now"], "via-auto");
        for name in ["manual", "udp"] {
            groups.record(name, "http://probe.invalid/", None);
        }
        let nodes = proxies(&generation);
        assert_eq!(nodes["proxies"]["outer"]["now"], "DIRECT");
        assert_eq!(nodes["proxies"]["outer"]["udpNow"], "DIRECT");
    }

    fn automatic_config() -> Value {
        json!([            {"client_group":"manual", "type":"selector", "default":"tcp", "client_chains":[
            {"chain": ["direct"]}, {"chain": [{"name":"tcp", "address":"proxy.invalid:80", "protocol":{"type":"http"}}]}
        ]},
        {"client_group":"auto", "type":"url-test", "url":"http://probe.invalid/", "client_chains":[
            {"chain": ["manual"]}, {"chain": [{"name":"udp", "protocol":{"type":"direct"}}]}
        ]}])
    }
    #[test]
    fn catalog_dtos_preserve_group_types_members_and_selected_udp_support() {
        let (generation, mut owner) = fixture(selected_catalog());
        let nodes = proxies(&generation);
        check_leaves(&nodes);
        check_groups(&generation, &nodes);
        owner.select("outbound", "west").unwrap();
        let selected = proxies(&generation);
        assert_eq!(selected["proxies"]["outbound"]["now"], "west");
        assert_eq!(selected["proxies"]["outbound"]["udp"], false);
        assert_eq!(selected["proxies"]["child"], nodes["proxies"]["child"]);
        assert_eq!(
            groups(&generation)["proxies"][1],
            selected["proxies"]["outbound"]
        );
    }

    fn selected_catalog() -> Value {
        json!([
                            {"client_group":"child", "client_chains":[
                                {"chain": [{"name":"east", "address":"east.invalid:1080", "protocol":{"type":"socks"}}]},
                                {"chain": ["direct"]}
                            ]},
                            {"client_group":"outbound", "type":"selector", "default":"child", "client_chains":[
                                {"chain": ["child"]},
                                {"chain": [{"name":"west", "address":"west.invalid:1080", "protocol":{"type":"socks"}}]}
                            ]}
        ])
    }
    fn check_leaves(nodes: &Value) {
        for (name, kind, udp) in [
            ("DIRECT", "Direct", true),
            ("REJECT", "Reject", false),
            ("east", "Socks5", false),
            ("west", "Socks5", false),
        ] {
            assert_eq!(
                nodes["proxies"][name],
                json!({"name":name, "type":kind, "udp":udp, "alive":true, "history":[]})
            );
        }
    }
    fn check_groups(generation: &Generation, nodes: &Value) {
        assert_eq!(
            nodes["proxies"]["child"],
            json!({"name":"child", "type":"LoadBalance", "all":["east","DIRECT"], "udp":true, "alive":true, "history":[]})
        );
        assert_eq!(
            nodes["proxies"]["outbound"],
            json!({"name":"outbound", "type":"Selector", "all":["child","west"], "now":"child", "udp":true, "alive":true, "history":[]})
        );
        assert_eq!(
            groups(generation),
            json!({"proxies":[nodes["proxies"]["child"], nodes["proxies"]["outbound"]]})
        );
        assert!(
            proxy(
                generation,
                &generation.catalog.selection.snapshot(),
                "missing"
            )
            .is_none()
        );
    }
}
