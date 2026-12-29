use super::*;
use serde_json::json;

use crate::control::{catalog::Catalog, selection::SelectionOwner};
use serde_json::Value;
mod automatic;
mod least_load;
mod names;
mod rotation;
fn build(
    mut config: serde_json::Value,
    chain: serde_json::Value,
) -> (ClientProxyChain, crate::control::catalog::Catalog) {
    let resources = crate::resources::test_support::new_scope(Default::default());
    config.as_array_mut().unwrap().push(json!({
        "address":"127.0.0.1:0", "protocol":{"type":"socks"},
        "rules":[{"mask":"0.0.0.0/0", "action":"allow", "client_chain":chain}]
    }));
    let mut validated =
        crate::config::create_server_configs(serde_json::from_value(config).unwrap()).unwrap();
    let hops = first_chain(&validated.configs[0]);
    let chain = crate::tcp::chain_builder::try_build_client_proxy_chain(
        hops,
        Arc::new(crate::resolver::NativeResolver::new()),
        &resources,
    )
    .unwrap();
    (chain, validated.catalog.take().unwrap())
}
fn first_chain(config: &crate::config::ResolvedConfig) -> OneOrSome<ResolvedClientHop> {
    use crate::config::{ResolvedConfig, ResolvedRuleActionConfig};
    let ResolvedConfig::Server(server) = config else {
        panic!()
    };
    let ResolvedRuleActionConfig::Allow { client_chains, .. } =
        &server.rules.iter().next().unwrap().action
    else {
        panic!()
    };
    client_chains.iter().next().unwrap().hops.clone()
}
fn fixture() -> (ClientProxyChain, crate::control::catalog::Catalog) {
    build(
        json!([
            {"client_group":"entry","client_chains":[{"name":"entrance","address":"192.0.2.1:80","protocol":{"type":"http"}}]},
            {"client_group":"exit","client_chains":[{"name":"exit-leaf","address":"192.0.2.2:80","protocol":{"type":"vless","user_id":"550e8400-e29b-41d4-a716-446655440000"}}]},
            {"client_group":"out","type":"selector","client_chains":[{"chain": ["entry"]},{"name":"via-exit","chain":["entry","exit"]},{"chain": ["direct"]}]}
        ]),
        json!("out"),
    )
}

fn forwarding_fixture() -> (ClientProxyChain, Catalog) {
    build(
        json!([
            {"client_group":"left","client_chain":{"name":"a","address":"192.0.2.1:80","protocol":{"type":"http"}}},
            {"client_group":"right","client_chain":{"name":"b","address":"192.0.2.2:80","protocol":{"type":"vless","user_id":"550e8400-e29b-41d4-a716-446655440000"}}},
            {"client_group":"alias","client_chain":"left"},
            {"client_group":"manual","type":"selector","client_chains":[{"chain":["alias"]},{"chain":["right"]}]},
            {"client_group":"auto","type":"url-test","url":"http://probe.invalid/","client_chains":[{"chain":["left"]},{"chain":["right"]}]},
            {"client_group":"out","client_chains":[
                {"name":"via","chain":["manual","right"]},
                {"chain":["right"]},
                {"name":"pooled","chain":[{"pool":["manual","auto"]}]}
            ]}
        ]),
        json!(["out", "out"]),
    )
}
fn probe_chain(catalog: &Catalog) -> ClientProxyChain {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let hops = catalog.route("out").unwrap().hops.into_vec();
    crate::tcp::chain_builder::try_build_client_proxy_chain(
        OneOrSome::Some(hops.iter().chain(&hops).cloned().collect()),
        Arc::new(crate::resolver::NativeResolver::new()),
        &resources,
    )
    .unwrap()
}
fn owner(catalog: &Catalog) -> SelectionOwner {
    let mut owner = crate::control::selection::SelectionOwner::new(None).unwrap();
    owner.activate(catalog.selection.clone()).unwrap();
    owner
}
#[test]
fn forwarding_and_probe_routes_select_the_same_paths() {
    let (forwarding, catalog) = forwarding_fixture();
    let probe = probe_chain(&catalog);
    let mut owner = owner(&catalog);
    for member in ["alias", "right", "alias"] {
        owner.select("manual", member).unwrap();
        record_latency(&catalog);
        for _ in 0..12 {
            for udp in [false, true] {
                assert_eq!(selected(&forwarding, udp), selected(&probe, udp));
            }
        }
    }
}
fn record_latency(catalog: &Catalog) {
    catalog
        .selection
        .automatic
        .record("left", "http://probe.invalid/", Some(10));
    catalog
        .selection
        .automatic
        .record("right", "http://probe.invalid/", Some(100));
}
type RouteOrigin = (Arc<str>, Vec<(String, String)>);

#[derive(Debug, PartialEq)]
struct Route {
    endpoints: Vec<NetLocation>,
    origins: Vec<RouteOrigin>,
    names: Vec<String>,
}
fn selected(chain: &ClientProxyChain, udp: bool) -> Route {
    let path = chain.select(udp).unwrap();
    let endpoints = endpoints(&path);
    let origins = path
        .origins
        .iter()
        .map(|origin| {
            let origin = origin.as_ref().unwrap();
            (origin.name.clone(), origin.path.clone())
        })
        .collect::<Vec<_>>();
    Route {
        endpoints,
        origins,
        names: path.route_names(),
    }
}
fn endpoints(path: &SelectedPath) -> Vec<NetLocation> {
    let initial = match path.initial.as_ref() {
        InitialHopEntry::Proxy { proxy, .. } => proxy.proxy_location().clone(),
        _ => panic!("fixture contains only proxy clients"),
    };
    std::iter::once(initial)
        .chain(
            path.subsequent
                .iter()
                .map(|proxy| proxy.proxy_location().clone()),
        )
        .collect::<Vec<_>>()
}
fn assert_two_hop_origin(path: &SelectedPath, catalog: &crate::control::catalog::Catalog) {
    assert_eq!(path.num_hops(), 2);
    assert!(path.supports_udp());
    assert_eq!(path.origin(0).unwrap().name.as_ref(), "entrance");
    assert_eq!(path.origin(1).unwrap().name.as_ref(), "exit-leaf");
    assert_eq!(
        path.route_names(),
        ["exit-leaf", "exit", "entrance", "entry", "out"]
    );
    for hop in 0..2 {
        let origin = path.origin(hop).unwrap();
        assert_eq!(origin.path[0], ("out".into(), "via-exit".into()));
        assert!(Arc::ptr_eq(&origin.selection, &catalog.selection));
    }
}

fn associate_chain() -> ClientProxyChain {
    let (chain, _) = build(
        json!([
            {"clash_api_address":"127.0.0.1:0","secret":"test"},
            {"client_group":"entry","type":"round-robin","client_chains":[
                {"name":"stream-path","chain":[{"name":"tcp-only","address":"192.0.2.1:8080","protocol":{"type":"http"}}]},
                {"name":"datagram-path","chain":[{"name":"datagrams","address":"192.0.2.2:1080","protocol":{"type":"socks","udp_mode":"uot_v2"}}]}
            ]},
            {"client_group":"relay","client_chains":[
                {"name":"associate","address":"192.0.2.3:1080","protocol":{"type":"socks","udp_mode":"associate"}}
            ]}
        ]),
        json!(["entry", "relay"]),
    );
    chain
}
#[test]
fn socks_associate_excludes_a_tcp_only_previous_pool_member() {
    let chain = associate_chain();
    assert!(chain.supports_udp());
    for _ in 0..2 {
        let path = chain.select(true).unwrap();
        assert_eq!(path.num_hops(), 2);
        assert_eq!(path.origin(0).unwrap().name.as_ref(), "datagrams");
        assert!(path.supports_udp());
    }
    let tcp = chain.select(false).unwrap();
    assert_eq!(tcp.origin(0).unwrap().name.as_ref(), "tcp-only");
    assert!(!tcp.supports_udp());
}

#[test]
fn mixed_length_selection_pins_the_whole_path_and_fails_udp_closed() {
    let (chain, catalog) = fixture();
    assert!(chain.may_connect_directly());
    assert!(!chain.is_direct_only());
    let tree = chain.composition().unwrap();
    let mut owner = owner(&catalog);
    let single = single_path(tree);
    owner.select("out", "via-exit").unwrap();
    let two = tree.select(true).unwrap();
    assert_two_hop_origin(&two, &catalog);
    choose_direct(tree, &mut owner);
    assert_eq!(two.num_hops(), 2);
    assert!(!single.is_direct_only());
    reselect(tree, &two, &mut owner);
}
fn single_path(tree: &Composition) -> SelectedPath {
    let single = tree.select(false).unwrap();
    assert_eq!(single.num_hops(), 1);
    assert_eq!(
        tree.select(true).unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
    single
}
fn choose_direct(tree: &Composition, owner: &mut SelectionOwner) {
    owner.select("out", "DIRECT").unwrap();
    let direct = tree.select(true).unwrap();
    assert!(direct.is_direct_only());
    assert_eq!(direct.origin(0).unwrap().name.as_ref(), "DIRECT");
}
fn reselect(tree: &Composition, two: &SelectedPath, owner: &mut SelectionOwner) {
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let target: ResolvedLocation = crate::address::NetLocation::from_str("192.0.2.2:80", None)
        .unwrap()
        .into();
    let before = two.selected_route(&resolver).prefix(target.clone());
    owner.select("out", "via-exit").unwrap();
    let again = tree.select(false).unwrap();
    let after = again.selected_route(&resolver).prefix(target);
    assert_eq!(
        before.route_key(),
        after.route_key(),
        "reselecting a path must retain its carrier identities"
    );
}
mod pinned;
