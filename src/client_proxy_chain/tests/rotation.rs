use super::*;
#[derive(Debug)]
struct RecordingSocket(Arc<std::sync::Mutex<Vec<u16>>>);

#[async_trait]
impl SocketConnector for RecordingSocket {
    async fn connect(
        &self,
        _: &Arc<dyn Resolver>,
        address: &ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncStream>> {
        self.0.lock().unwrap().push(address.port());
        Err(std::io::ErrorKind::ConnectionRefused.into())
    }

    async fn connect_udp_bidirectional(
        &self,
        _: &Arc<dyn Resolver>,
        _: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        panic!("proxy routes require a TCP carrier, not direct UDP")
    }

    fn bind_interface(&self) -> Option<&str> {
        None
    }
}

fn recording_group(calls: &Arc<std::sync::Mutex<Vec<u16>>>) -> ClientChainGroup {
    ClientChainGroup::new(
        (0..3)
            .map(|index| {
                ClientProxyChain::new(
                    vec![InitialHopEntry::Proxy {
                        socket: Arc::new(RecordingSocket(calls.clone())),
                        proxy: mock_proxy(1080 + index, index != 1),
                    }],
                    vec![],
                )
            })
            .collect(),
    )
}
#[tokio::test]
async fn group_connect_attempts_rotate_tcp_and_udp_eligible_routes_independently() {
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let group = recording_group(&calls);
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let target: ResolvedLocation = NetLocation::from_str("192.0.2.1:80", None).unwrap().into();
    for (tcp_port, udp_port) in [(1080, 1080), (1081, 1082), (1082, 1080), (1080, 1082)] {
        let tcp = group.connect_tcp(target.clone(), &resolver).await;
        assert_refused(tcp, &calls, tcp_port);
        let udp = group
            .connect_udp_with_info(&resolver, target.clone(), Default::default())
            .await;
        assert_refused(udp, &calls, udp_port);
    }
}
fn assert_refused<T>(result: std::io::Result<T>, calls: &std::sync::Mutex<Vec<u16>>, port: u16) {
    assert_eq!(
        result.err().unwrap().kind(),
        std::io::ErrorKind::ConnectionRefused
    );
    assert_eq!(calls.lock().unwrap().drain(..).collect::<Vec<_>>(), [port]);
}

#[test]
fn compiled_routes_keep_flat_fast_path_and_independent_choice_counters() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    use serde_json::json;
    let socks = |port| json!({"address":format!("127.0.0.1:{port}"),"protocol":{"type":"socks"}});
    for (route, composed) in [
        (json!([socks(1080), socks(1081)]), false),
        (json!([{"pool":[socks(1080), socks(1081)]}]), true),
    ] {
        let plan = compile(route);
        let build = || {
            crate::tcp::chain_builder::try_build_client_proxy_chain(
                plan.hops.clone(),
                Arc::new(crate::resolver::NativeResolver::new()),
                &resources,
            )
            .unwrap()
        };
        assert_counters(build(), build(), composed);
    }
}
fn assert_counters(first: ClientProxyChain, second: ClientProxyChain, composed: bool) {
    assert_eq!(first.composition().is_some(), composed);
    if composed {
        assert_eq!(first.select_indices(false).unwrap(), [0]);
        assert_eq!(first.select_indices(false).unwrap(), [1]);
        assert_eq!(second.select_indices(false).unwrap(), [0]);
    } else {
        assert_eq!(first.num_hops(), 2);
    }
}
fn compile(route: serde_json::Value) -> crate::config::ResolvedClientChain {
    use crate::config::{ResolvedConfig, ResolvedRuleActionConfig};
    use serde_json::json;
    let mut configs = crate::config::create_server_configs(
        serde_json::from_value(json!([
            {"address":"127.0.0.1:0","protocol":{"type":"socks"},
             "rules":[{"masks":"0.0.0.0/0","action":"allow","client_chain":route}]}
        ]))
        .unwrap(),
    )
    .unwrap();
    let ResolvedConfig::Server(server) = configs.configs.remove(0) else {
        panic!("expected server")
    };
    let ResolvedRuleActionConfig::Allow { client_chains, .. } =
        server.rules.into_vec().remove(0).action
    else {
        panic!("expected route")
    };
    client_chains.into_vec().remove(0)
}
