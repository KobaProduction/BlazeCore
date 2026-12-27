use super::*;
use crate::{resolver::NativeResolver, tcp::ingress::IngressCapability};

use crate::client_proxy_selector::IngressTarget;
use crate::control::flows::FlowGuard;
fn overrides(protocol: &crate::config::ResolvedServerProxyConfig) -> Pending {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let clock = Arc::new(crate::clock::RuntimeClock::default());
    let factory = ClientTransportFactory::new(
        &resources,
        crate::thread_util::WorkerCount::STANDALONE,
        &clock,
        &crate::socket_util::EgressSockets::Standalone,
    );
    let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    let parent = ClientProxySelector::new(vec![]);
    let mut routes = Policies::new();
    prepare_overrides(&mut routes, protocol, &parent, &resolver, &factory).unwrap();
    Pending(routes)
}
fn nested_policies(
    registry: &Arc<crate::control::flows::FlowRegistry>,
    generation: u64,
    first: &str,
) -> Pending {
    let config = serde_json::from_value(serde_json::json!([{
        "name":"entry", "address":"127.0.0.1:1080", "rules":"block-all",
        "protocol":{"type":"websocket","targets":[
            {"protocol":{"type":"socks"},"override_rules":first},
            {"protocol":{"type":"socks"},"override_rules":"allow-all-direct"}
        ]}
    }]))
    .unwrap();
    let mut validated = crate::config::create_server_configs(config).unwrap();
    crate::control::rules::attach(&mut validated, generation, Some(registry.clone())).unwrap();
    let ResolvedConfig::Server(server) = &validated.configs[0] else {
        panic!()
    };
    overrides(&server.protocol)
}

fn snapshot(table: &Table, index: usize) -> Snapshot {
    let route = Route {
        key: PolicyKey {
            inbound: "entry".into(),
            scope: format!("root/websocket/{index}"),
        },
        table: table.clone(),
    };
    route.current().unwrap()
}

async fn register(snapshot: Snapshot) -> FlowGuard {
    let target = crate::address::NetLocation::from_str("127.0.0.1:80", None).unwrap();
    let IngressTarget::Forward(input) = snapshot.selector.prepare(target.into()).unwrap() else {
        panic!()
    };
    let info = input.flow_info();
    let routed = snapshot
        .selector
        .judge_prepared(input, None, &snapshot.resolver)
        .await
        .unwrap();
    register_route(routed.decision, info)
}

fn register_route(
    decision: ConnectDecision<'_>,
    mut info: crate::control::flows::FlowInfo,
) -> FlowGuard {
    let ConnectDecision::Allow {
        chain_group,
        remote_location,
    } = decision
    else {
        panic!()
    };
    let (description, context) = chain_group.tracking().unwrap();
    info.policy_target = Some(description.proxy.clone());
    context.register("tcp", &remote_location, vec![], "all", info)
}
async fn block_first(table: &Table, registry: &Arc<FlowRegistry>) {
    table.publish(nested_policies(registry, 2, "block-all"));
    table
        .retire_flows(
            registry,
            2,
            &serde_json::json!({}),
            &serde_json::json!({"routing":{"first":{}}}),
        )
        .await;
}
#[tokio::test]
async fn nested_policy_swap_closes_only_the_changed_websocket_target() {
    let registry = Arc::new(FlowRegistry::managed(false));
    let table = Table::default();
    table.publish(nested_policies(&registry, 1, "allow-all-direct"));
    let guards = [
        register(snapshot(&table, 0)).await,
        register(snapshot(&table, 1)).await,
    ];
    block_first(&table, &registry).await;
    assert!(guards[0].entry.cancel.is_cancelled());
    assert!(!guards[1].entry.cancel.is_cancelled());
}

fn publish(table: &Table) -> Arc<dyn Resolver> {
    let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    let route = Snapshot {
        selector: Arc::new(ClientProxySelector::new(vec![])),
        resolver: resolver.clone(),
    };
    table.publish(Pending(BTreeMap::from([(
        PolicyKey::root("proxy".into()),
        route,
    )])));
    resolver
}
#[test]
fn rebound_listener_pins_each_stream_across_a_thousand_publications() {
    let table = Table::default();
    let initial = publish(&table);
    let mut selector = ClientProxySelector::new(vec![]);
    selector.live_route = Some(table.route("proxy"));
    let listener = IngressCapability::from(Arc::new(selector)).bind_listener(initial.clone());
    let pinned = listener.for_stream();
    for _ in 0..1000 {
        let next = publish(&table);
        assert!(Arc::ptr_eq(listener.for_stream().resolver(), &next));
        assert!(Arc::ptr_eq(pinned.resolver(), &initial));
    }
}
