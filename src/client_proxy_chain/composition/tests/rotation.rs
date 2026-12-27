use super::*;
fn alternatives(kind: &str) -> (ClientProxyChain, Catalog) {
    build(
        json!([
            {"clash_api_address":"127.0.0.1:0","secret":"test"},
            {"client_group":"out","type":kind,"client_chains":[
                {"name":"left","chain":[{"address":"192.0.2.1:80","protocol":{"type":"http"}},{"address":"192.0.2.2:80","protocol":{"type":"http"}}]},
                {"name":"right","chain":[{"address":"192.0.2.3:80","protocol":{"type":"http"}},{"address":"192.0.2.4:80","protocol":{"type":"http"}}]}
            ]}
        ]),
        json!("out"),
    )
}
#[test]
fn same_length_alternatives_never_mix_their_hops() {
    for kind in ["selector", "round-robin"] {
        check_alternatives(kind);
    }
}
fn assert_pair(pinned: &SelectedPath, left: bool) {
    let InitialHopEntry::Proxy { proxy, .. } = pinned.initial.as_ref() else {
        panic!()
    };
    assert_eq!(
        proxy.proxy_location().to_string(),
        if left { "192.0.2.1:80" } else { "192.0.2.3:80" }
    );
    assert_eq!(
        pinned.subsequent[0].proxy_location().to_string(),
        if left { "192.0.2.2:80" } else { "192.0.2.4:80" }
    );
}

const MEMBERS: usize = 2048;
#[test]
fn config_round_robin_precomputes_transport_indices() {
    let chain = round_robin();
    let tree = chain.composition().unwrap();
    assert_indices(tree);
    for index in 0..MEMBERS + 2 {
        for (udp, expected) in [(false, index % MEMBERS), (true, (2 * index + 1) % MEMBERS)] {
            let pinned = tree.select(udp).unwrap();
            assert_eq!(
                pinned.origin(0).unwrap().name.as_ref(),
                format!("member-{expected}")
            );
        }
    }

    for kind in ["selector", "url-test"] {
        check_dynamic(kind);
    }
}
fn round_robin() -> ClientProxyChain {
    let members: Vec<_> = (0..MEMBERS)
        .map(|index| {
            json!({"chain":[{
                "name":format!("member-{index}"),"address":"192.0.2.1:80",
                "protocol":{"type":if index % 2 == 0 { "http" } else { "direct" }}
            }]})
        })
        .collect();
    let (chain, _) = build(
        json!([
            {"clash_api_address":"127.0.0.1:0","secret":"test"},
            {"client_group":"out","client_chains":members}
        ]),
        json!("out"),
    );
    chain
}
fn assert_indices(tree: &Composition) {
    let Node::Choice(choice) = tree.graph.root() else {
        panic!()
    };
    let indices = choice
        .static_eligible
        .as_ref()
        .expect("policy-free round-robin must use precomputed indices");
    assert_eq!(indices[0], (0..MEMBERS).collect::<Vec<_>>());
    assert_eq!(indices[1], (1..MEMBERS).step_by(2).collect::<Vec<_>>());
}
fn check_dynamic(kind: &str) {
    let mut dynamic = json!({"client_group":"dynamic","type":kind,"client_chain":"direct"});
    if kind == "url-test" {
        dynamic["url"] = json!("http://192.0.2.1/");
    }
    let (chain, _) = build(
        json!([dynamic, {"client_group":"out","client_chains":[{"chain":["dynamic"]},{"chain":["direct"]}]}]),
        json!("out"),
    );
    let Node::Choice(choice) = chain.composition().unwrap().graph.root() else {
        panic!()
    };
    let static_eligible_indices = &choice.static_eligible;
    assert_eq!(
        static_eligible_indices.is_some(),
        kind == "url-test",
        "{kind}"
    );
}
#[cfg(unix)]
#[test]
fn download_rotation_resumes_nested_and_repeated_choices() {
    let config = repeated();
    let route = json!(["out", "out"]);
    let (original, _) = build(config.clone(), route.clone());
    for _ in 0..7 {
        select(&original);
    }
    let state = original.tcp_selection_indices();
    assert_eq!(state.len(), 8);
    let (mut resumed, _) = build(config, route);
    resumed.restore_tcp_selection_indices(&state);
    for _ in 0..32 {
        assert_eq!(select(&original), select(&resumed));
        assert_eq!(
            original.tcp_selection_indices(),
            resumed.tcp_selection_indices()
        );
    }
}
#[cfg(unix)]
fn repeated() -> Value {
    json!([
        {"clash_api_address":"127.0.0.1:0","secret":"test"},
        {"client_group":"inner","client_chains":[
            {"chain":[{"name":"a","address":"192.0.2.1:80","protocol":{"type":"http"}}]},
            {"chain":[{"name":"b","address":"192.0.2.2:80","protocol":{"type":"http"}}]}
        ]},
        {"client_group":"out","client_chains":[
            {"name":"short","chain":["inner"]},
            {"name":"long","chain":["inner","inner"]}
        ]}
    ])
}
#[cfg(unix)]
fn select(chain: &ClientProxyChain) -> Vec<RouteOrigin> {
    chain
        .composition()
        .unwrap()
        .select(false)
        .unwrap()
        .origins
        .into_iter()
        .map(|pool| {
            let origin = pool.unwrap();
            (origin.name, origin.path)
        })
        .collect::<Vec<_>>()
}
#[test]
fn nonterminal_choices_rotate_tcp_and_udp_independently() {
    for nested_selector in [false, true] {
        let chain = nonterminal(nested_selector);
        let tree = chain.composition().unwrap();
        for index in 0..8 {
            let expected = if index % 2 == 0 {
                ["a", "c"]
            } else {
                ["b", "d"]
            };
            for udp in [false, true] {
                check_cursor(tree, udp, expected);
            }
        }
    }
}
fn nonterminal(nested_selector: bool) -> ClientProxyChain {
    let (chain, _) = build(
        json!([
            {"client_group":"entry","client_chain":{"name":"a","address":"192.0.2.1:80","protocol":{"type":"http"}}},
            {"client_group":"inner","type":"selector","client_chain":"entry"},
            {"client_group":"out","client_chains":[
                {"chain":[if nested_selector { "inner" } else { "entry" }]},
                {"chain":[{"name":"b","address":"192.0.2.2:80","protocol":{"type":"http"}}]}
            ]}
        ]),
        json!(["out", {"pool":[
                    {"name":"c","address":"192.0.2.3:80","protocol":{"type":"http"}},
                    {"name":"d","address":"192.0.2.4:80","protocol":{"type":"http"}}
                ]}, {"address":"192.0.2.5:80","protocol":{"type":"vless","user_id":"550e8400-e29b-41d4-a716-446655440000"}}]),
    );
    chain
}
fn check_cursor(tree: &Composition, udp: bool, expected: [&str; 2]) {
    #[cfg(unix)]
    let before = tree.tcp_selection_indices();
    let pinned = tree.select(udp).unwrap();
    for (hop, name) in expected.into_iter().enumerate() {
        assert_eq!(pinned.origin(hop).unwrap().name.as_ref(), name);
    }
    #[cfg(unix)]
    if udp {
        assert_eq!(tree.tcp_selection_indices(), before);
    }
}
fn rejected() -> (ClientProxyChain, Catalog) {
    build(
        json!([
            {"client_group":"prefix","client_chains":[
                {"name":"short","chain":[{"name":"a","address":"192.0.2.1:80","protocol":{"type":"http"}}]},
                {"name":"long","chain":[
                    {"name":"b","address":"192.0.2.2:80","protocol":{"type":"http"}},
                    {"name":"c","address":"192.0.2.3:80","protocol":{"type":"http"}}
                ]}
            ]},
            {"client_group":"exit","type":"selector","default":"tcp","client_chains":[
                {"chain":[{"name":"tcp","address":"192.0.2.4:80","protocol":{"type":"http"}}]},
                {"chain":[{"name":"udp","address":"192.0.2.5:80","protocol":{"type":"vless","user_id":"550e8400-e29b-41d4-a716-446655440000"}}]}
            ]}
        ]),
        json!(["prefix", "exit"]),
    )
}
#[test]
fn rejected_udp_paths_do_not_advance_earlier_round_robin_choices() {
    let (chain, catalog) = rejected();
    let tree = chain.composition().unwrap();
    let mut owner = owner(&catalog);
    let names = |udp| selected_names(tree, udp);
    assert_eq!(names(false), ["a", "tcp"]);
    for _ in 0..3 {
        assert_unsupported(tree);
    }
    owner.select("exit", "udp").unwrap();
    assert_eq!(names(true), ["a", "udp"]);
    assert_eq!(names(false), ["b", "c", "udp"]);
    owner.select("exit", "tcp").unwrap();
    assert_unsupported(tree);
    owner.select("exit", "udp").unwrap();
    assert_eq!(names(true), ["b", "c", "udp"]);
    assert_eq!(names(false), ["a", "udp"]);
}
fn selected_names(tree: &Composition, udp: bool) -> Vec<String> {
    tree.select(udp)
        .unwrap()
        .origins
        .iter()
        .map(|origin| origin.as_ref().unwrap().name.to_string())
        .collect::<Vec<_>>()
}
fn assert_unsupported(tree: &Composition) {
    assert_eq!(
        tree.select(true).unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
}

fn check_alternatives(kind: &str) {
    let (chain, catalog) = alternatives(kind);
    let mut owner = owner(&catalog);
    for index in 0..20 {
        let left = index % 2 == 0;
        if kind == "selector" {
            owner
                .select("out", if left { "left" } else { "right" })
                .unwrap();
        }
        assert_pair(&chain.composition().unwrap().select(false).unwrap(), left);
    }
}
