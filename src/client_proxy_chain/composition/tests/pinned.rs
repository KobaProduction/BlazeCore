use super::*;
#[tokio::test]
async fn pinned_chain_keeps_connectors_after_composition_is_dropped() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
        let pinned = local();
        let target = crate::address::NetLocation::from_str(
            &format!("127.0.0.1:{}", listener.local_addr().unwrap().port()),
            None,
        )
        .unwrap();
        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
        let mut connection = pinned.connect_tcp(target.into(), &resolver).await.unwrap();
        connection.client_stream.write_all(b"pinned").await.unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let mut received = [0; 6];
        peer.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"pinned");
    })
    .await
    .unwrap();
}
fn local() -> SelectedPath {
    let (chain, _) = build(
        json!([{"client_group":"out", "type":"selector", "client_chains":[
            {"chain":[{"name":"local", "protocol":{"type":"direct"}}]},
            {"chain":["direct"]}
        ]}]),
        json!("out"),
    );
    let composition = chain.composition().unwrap();
    let weak = Arc::downgrade(composition);
    let pinned = composition.select(false).unwrap();
    drop(chain);
    assert!(weak.upgrade().is_none());
    assert_eq!(pinned.origin(0).unwrap().name.as_ref(), "local");
    pinned
}
fn probes() -> (ClientProxyChain, Catalog) {
    build(
        json!([
            {"client_group":"pool","client_chains":[
                {"chain": [{"name":"a","address":"192.0.2.1:80","protocol":{"type":"http"}}]},
                {"chain": [{"name":"b","address":"192.0.2.2:80","protocol":{"type":"http"}}]}
            ]},
            {"client_group":"auto","type":"url-test","url":"http://192.0.2.3/",
             "client_chains":[{"chain": ["pool"]},{"chain": ["direct"]}]}
        ]),
        json!("auto"),
    )
}
#[test]
fn probe_connectors_do_not_advance_forwarding_counters_or_reselect_pinned_flows() {
    let (chain, catalog) = probes();
    let _probe = select_probe(&catalog);
    let pinned = chain.composition().unwrap().select(false).unwrap();
    let InitialHopEntry::Proxy { proxy, .. } = pinned.initial.as_ref() else {
        panic!()
    };
    assert_eq!(proxy.proxy_location().to_string(), "192.0.2.1:80");
    catalog
        .selection
        .automatic
        .record("DIRECT", "http://192.0.2.3/", Some(1));
    let direct = chain.composition().unwrap().select(false).unwrap();
    assert!(direct.is_direct_only());
    assert!(!pinned.is_direct_only());
    assert_eq!(proxy.proxy_location().to_string(), "192.0.2.1:80");
}
fn select_probe(catalog: &Catalog) -> ClientProxyChain {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let probe = crate::tcp::chain_builder::try_build_client_proxy_chain(
        catalog.route("pool").unwrap().hops,
        resolver,
        &resources,
    )
    .unwrap();
    for _ in 0..3 {
        probe.composition().unwrap().select(false).unwrap();
    }
    probe
}
