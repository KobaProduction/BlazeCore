use super::*;
#[test]
fn route_names_preserve_nested_aliases_and_repeated_group_occurrences() {
    for kind in ["round-robin", "selector", "url-test"] {
        let config = aliases(kind);
        for (route, expected) in routes() {
            let (chain, _) = build(config.clone(), route.clone());
            for udp in [false, true] {
                let path = chain.select(udp).unwrap();
                assert_eq!(path.route_names(), expected, "{kind}, {route}, UDP={udp}");
                assert_eq!(path.origins.len(), path.num_hops());
            }
        }
    }
}
fn aliases(kind: &str) -> Value {
    let mut config = json!([
        {"clash_api_address":"127.0.0.1:0","secret":"test"},
        {"client_group":"a","client_chain":leaf("first")},
        {"client_group":"b","client_chain":leaf("second")},
        {"client_group":"inner","type":kind,"client_chains":[{"name":"via","chain":["a","b"]}]},
        {"client_group":"alias","client_chain":"inner"},
        {"client_group":"outer","type":kind,"client_chains":[{"name":"twice","chain":["alias","alias"]}]},
        {"client_group":"pooled","client_chain":{"chain":[{"pool":["alias"]}]}},
        {"client_group":"mixed","type":kind,"client_chains":[{"name":"pool-and-leaf","chain":["pooled","a"]}]},
        {"client_group":"fixed-alias","client_chain":"a"}
    ]);
    if kind == "url-test" {
        add_url(&mut config, kind)
    }
    config
}
fn add_url(config: &mut Value, kind: &str) {
    for group in config.as_array_mut().unwrap() {
        if group["type"] == kind {
            group["url"] = json!("http://192.0.2.9/");
        }
    }
}
fn routes() -> [(Value, Vec<&'static str>); 5] {
    let pair = vec!["second", "b", "first", "a", "inner", "alias"];
    let twice = pair.repeat(2);
    let mut outer = twice.clone();
    outer.push("outer");
    [
        (json!("alias"), pair),
        (json!(["alias", "alias"]), twice),
        (json!("outer"), outer),
        (
            json!("mixed"),
            vec![
                "first", "a", "second", "b", "first", "a", "inner", "alias", "pooled", "mixed",
            ],
        ),
        (
            json!(["fixed-alias", "fixed-alias"]),
            vec!["first", "a", "fixed-alias", "first", "a", "fixed-alias"],
        ),
    ]
}
#[test]
fn route_names_keep_direct_stage_and_anonymous_catalog_identity() {
    let (chain, catalog) = build(
        json!([
            {"client_group":"a1-entrypoint","client_chain":"direct"},
            {"client_group":"a1-reality-vision-vless","client_chain":["a1-entrypoint",
                {"address":"192.0.2.1:443","protocol":{"type":"vless","user_id":"550e8400-e29b-41d4-a716-446655440000"}}
            ]},
            {"client_group":"a1-selected","type":"selector","client_chain":"a1-reality-vision-vless"}
        ]),
        json!("a1-selected"),
    );
    for udp in [false, true] {
        assert_anonymous(&chain, &catalog, udp);
    }
}
fn assert_anonymous(chain: &ClientProxyChain, catalog: &Catalog, udp: bool) {
    let path = chain.select(udp).unwrap();
    assert_eq!(path.num_hops(), 2);
    assert!(matches!(path.initial.as_ref(), InitialHopEntry::Direct(_)));
    assert_eq!(
        path.subsequent[0].proxy_location().to_string(),
        "192.0.2.1:443"
    );
    let names = path.route_names();
    assert_eq!(names, anonymous_names());
    for name in &names {
        assert!(catalog.nodes.contains_key(name), "{name}");
    }
}
fn anonymous_names() -> [&'static str; 5] {
    [
        "client-2-1",
        "DIRECT",
        "a1-entrypoint",
        "a1-reality-vision-vless",
        "a1-selected",
    ]
}

fn clear_origins(leaves: &mut [Leaf], names: &[&str]) {
    for leaf in leaves {
        if leaf
            .origin
            .as_ref()
            .is_some_and(|origin| names.contains(&origin.name.as_ref()))
        {
            leaf.origin = None;
        }
    }
}
#[test]
fn route_names_ignore_untracked_leaves_without_losing_shared_ancestry() {
    for (untracked, expected) in [
        (vec!["entrance"], vec!["exit-leaf", "exit", "out"]),
        (vec!["exit-leaf"], vec!["entrance", "entry", "out"]),
        (vec!["entrance", "exit-leaf"], vec![]),
    ] {
        check_origins(untracked, expected);
    }
}
fn check_origins(untracked: Vec<&str>, expected: Vec<&str>) {
    let (mut chain, catalog) = fixture();
    let mut owner = crate::control::selection::SelectionOwner::new(None).unwrap();
    owner.activate(catalog.selection.clone()).unwrap();
    owner.select("out", "via-exit").unwrap();
    let ChainPlan::Composed(tree) = &mut chain.plan else {
        panic!()
    };
    clear_origins(&mut Arc::get_mut(tree).unwrap().leaves, &untracked);
    for udp in [false, true] {
        let path = chain.select(udp).unwrap();
        assert_eq!(path.num_hops(), 2);
        assert_eq!(path.origins.len(), 2);
        assert_eq!(path.route_names(), expected);
    }
}

fn leaf(name: &str) -> Value {
    json!({
        "name":name, "address":"192.0.2.1:443",
        "protocol":{"type":"vless","user_id":"550e8400-e29b-41d4-a716-446655440000"}
    })
}
