use super::*;
#[tokio::test]
async fn cached_route_rechecks_changed_ip() {
    let selector = ClientProxySelector::with_options(
        vec![
            block_rule(vec!["127.0.0.0/8"]),
            allow_rule(vec!["0.0.0.0/0"]),
        ],
        true,
    );
    let resolver = mock_resolver();
    let hostname = NetLocation::from_str("example.com:443", None).unwrap();
    let public = ResolvedLocation::with_resolved(hostname.clone(), "1.1.1.1:443".parse().unwrap());
    assert!(matches!(
        selector.judge(public, &resolver).await.unwrap(),
        ConnectDecision::Allow { .. }
    ));
    let private = ResolvedLocation::with_resolved(hostname, "127.0.0.1:443".parse().unwrap());
    assert!(matches!(
        selector.judge(private, &resolver).await.unwrap(),
        ConnectDecision::Block
    ));
}

#[derive(Debug)]
struct ChangingLookup(parking_lot::Mutex<SocketAddr>);
impl Resolver for ChangingLookup {
    fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
        let address = *self.0.lock();
        Box::pin(async move { Ok(vec![address]) })
    }
}
#[tokio::test(start_paused = true)]
async fn native_cache_refresh_changes_new_flow_routing_without_retargeting_pinned_flow() {
    let first = "192.0.2.1:443".parse().unwrap();
    let lookup = Arc::new(ChangingLookup(parking_lot::Mutex::new(first)));
    let resolver: Arc<dyn Resolver> = Arc::new(
        crate::resolver::CachingNativeResolver::with_lookup(lookup.clone(), 60),
    );
    let selector = on_demand(filter_loopback());
    let hostname = NetLocation::from_str("changing.test:443", None).unwrap();
    let mut remote_location = first_route(&selector, &resolver, &hostname).await;
    pin_first(&mut remote_location, &resolver, first).await;
    *lookup.0.lock() = "127.0.0.1:443".parse().unwrap();
    tokio::time::advance(std::time::Duration::from_secs(59)).await;
    allowed(&selector, &resolver, hostname.clone()).await;
    tokio::time::advance(std::time::Duration::from_secs(1)).await;
    blocked(&selector, &resolver, hostname).await;
    let pinned = resolve_location(&mut remote_location, &resolver)
        .await
        .unwrap();
    assert_eq!(pinned, first);
    assert_eq!(selector.cache_size(), 0);
}
async fn pin_first(remote: &mut ResolvedLocation, resolver: &Arc<dyn Resolver>, first: SocketAddr) {
    assert_eq!(remote.resolved_addr(), None);
    assert_eq!(resolve_location(remote, resolver).await.unwrap(), first);
}

fn filter_loopback() -> ClientProxySelector {
    selector_with_cache(vec![
        block_rule(vec!["127.0.0.0/8"]),
        allow_rule(vec!["0.0.0.0/0"]),
    ])
}
#[tokio::test]
async fn domain_rules_agree_with_cache_on_case_and_root_dot() {
    for capacity in [0, 10] {
        let selector = domain_filter(capacity);
        for name in [
            "BLOCKED.example:443",
            "blocked.EXAMPLE.:443",
            "sub.blocked.example:443",
        ] {
            let destination = NetLocation::from_str(name, None).unwrap();
            blocked(&selector, &mock_resolver(), destination).await;
        }
        if capacity == 0 {
            assert!(!selector.is_cache_enabled());
        }
    }
}
fn domain_filter(capacity: usize) -> ClientProxySelector {
    ClientProxySelector::with_options_and_cache_size(
        vec![
            block_rule(vec!["Blocked.Example."]),
            allow_rule(vec!["0.0.0.0/0"]),
        ],
        true,
        capacity,
    )
}
async fn first_route(
    selector: &ClientProxySelector,
    resolver: &Arc<dyn Resolver>,
    hostname: &NetLocation,
) -> ResolvedLocation {
    let initial = selector
        .judge(hostname.clone().into(), resolver)
        .await
        .unwrap();
    remote(initial)
}
