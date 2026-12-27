use super::*;
use crate::resolver::{Resolver, resolve_location};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Debug)]
struct NoDns;

impl Resolver for NoDns {
    fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
        panic!("unexpected DNS lookup");
    }
}

fn prepared(selector: &ClientProxySelector, location: &str) -> PreparedDestination {
    match selector
        .prepare(NetLocation::from_str(location, None).unwrap().into())
        .unwrap()
    {
        IngressTarget::Forward(target) => target,
        _ => panic!("expected forwarding target"),
    }
}

#[tokio::test]
async fn empty_rule_matching_still_validates_the_routing_hostname() {
    let selector = ClientProxySelector::new(vec![]);
    let resolver: Arc<dyn Resolver> = Arc::new(NoDns);
    let target: ResolvedLocation =
        NetLocation::new(Address::Hostname("invalid..example".into()), 443).into();
    let error = selector.judge(target, &resolver).await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(error.to_string(), "invalid hostname label");
}

fn on_demand(mut selector: ClientProxySelector) -> ClientProxySelector {
    selector.strategy = DomainStrategy::IpOnDemand;
    selector
}

mod addresses;
mod cache;
mod cached_routes;
mod dns_routes;
mod fake;
mod interception;
mod policies;
mod refresh;
mod sniff;
mod strategies;
mod traffic;

#[derive(Debug, Default)]
struct MockResolver {
    mappings: std::collections::HashMap<String, Vec<SocketAddr>>,
}

impl Resolver for MockResolver {
    fn resolve_location(&self, location: &NetLocation) -> crate::resolver::ResolveFuture {
        let key = format!("{}:{}", location.address(), location.port());
        let result = self.mappings.get(&key).cloned();
        Box::pin(async move {
            result.ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("No mock mapping for {}", key),
                )
            })
        })
    }
}

fn mock_resolver() -> Arc<dyn Resolver> {
    Arc::new(MockResolver::default())
}

// Rule-matching fixtures use a single direct chain; rotation is tested in client_proxy_chain.
fn mock_chain_group() -> ClientChainGroup {
    use crate::resolver::NativeResolver;
    use crate::tcp::chain_builder::build_direct_chain_group;
    let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    let resources = crate::resources::test_support::new_scope(Default::default());
    build_direct_chain_group(resolver, &resources)
}

fn allow_rule(masks: Vec<&str>) -> ConnectRule {
    let masks: Vec<NetLocationMask> = masks
        .into_iter()
        .map(|s| NetLocationMask::from(s).unwrap())
        .collect();
    ConnectRule::new(masks, ConnectAction::new_allow(None, mock_chain_group()))
}

fn block_rule(masks: Vec<&str>) -> ConnectRule {
    let masks: Vec<NetLocationMask> = masks
        .into_iter()
        .map(|s| NetLocationMask::from(s).unwrap())
        .collect();
    ConnectRule::new(masks, ConnectAction::new_block())
}

fn allow_rule_with_override(masks: Vec<&str>, override_addr: &str) -> ConnectRule {
    let masks: Vec<NetLocationMask> = masks
        .into_iter()
        .map(|s| NetLocationMask::from(s).unwrap())
        .collect();
    let override_location = NetLocation::from_str(override_addr, Some(0)).unwrap();
    ConnectRule::new(
        masks,
        ConnectAction::new_allow(Some(override_location), mock_chain_group()),
    )
}

#[test]
fn test_matches_domain_exact_match() {
    assert!(matches_domain_for_test("example.com", "example.com"));
    assert!(matches_domain_for_test("foo.bar.com", "foo.bar.com"));
}

#[test]
fn test_matches_domain_subdomain_match() {
    assert!(matches_domain_for_test("example.com", "www.example.com"));
    assert!(matches_domain_for_test(
        "example.com",
        "sub.www.example.com"
    ));
    assert!(matches_domain_for_test("bar.com", "foo.bar.com"));
}

#[test]
fn test_matches_domain_no_match_different_domain() {
    assert!(!matches_domain_for_test("example.com", "notexample.com"));
    assert!(!matches_domain_for_test("example.com", "example.org"));
    assert!(!matches_domain_for_test("foo.com", "bar.com"));
}

#[test]
fn test_matches_domain_no_match_partial_suffix() {
    // "malicious-example.com" ends with "example.com" as a string,
    // but it's not a subdomain
    assert!(!matches_domain_for_test(
        "example.com",
        "malicious-example.com"
    ));
    assert!(!matches_domain_for_test("example.com", "fakeexample.com"));
    assert!(!matches_domain_for_test("bar.com", "foobar.com"));
}

#[test]
fn test_matches_domain_no_match_base_longer() {
    assert!(!matches_domain_for_test("www.example.com", "example.com"));
    assert!(!matches_domain_for_test("sub.example.com", "example.com"));
}

#[test]
fn test_matches_domain_empty_strings() {
    assert!(!matches_domain_for_test("example.com", ""));
    assert!(!matches_domain_for_test("", "example.com"));
    assert!(matches_domain_for_test("", "")); // Both empty matches
}

#[test]
fn test_matches_domain_single_label() {
    assert!(matches_domain_for_test("localhost", "localhost"));
    assert!(!matches_domain_for_test("localhost", "notlocalhost"));
    assert!(!matches_domain_for_test("host", "localhost")); // partial suffix
}

/// Force the cache below its normal rule-count threshold.
fn selector_with_cache(rules: Vec<ConnectRule>) -> ClientProxySelector {
    ClientProxySelector::with_options(rules, true)
}

#[test]
fn test_netmask_value_for_cidr_0() {
    // Verify that 0.0.0.0/0 actually produces netmask == 0
    let mask = NetLocationMask::from("0.0.0.0/0").unwrap();
    assert_eq!(
        mask.address_mask.netmask, 0,
        "0.0.0.0/0 should have netmask == 0, got {}",
        mask.address_mask.netmask
    );
}

#[test]
fn test_netmask_value_for_cidr_24() {
    // Verify that /24 does NOT produce netmask == 0
    let mask = NetLocationMask::from("172.17.0.0/24").unwrap();
    assert_ne!(
        mask.address_mask.netmask, 0,
        "172.17.0.0/24 should have netmask != 0"
    );
}

async fn allowed(
    selector: &ClientProxySelector,
    resolver: &Arc<dyn Resolver>,
    location: NetLocation,
) {
    let decision = selector
        .judge(location.clone().into(), resolver)
        .await
        .unwrap();
    assert!(
        matches!(decision, ConnectDecision::Allow { .. }),
        "expected to allow {location}"
    );
}
async fn blocked(
    selector: &ClientProxySelector,
    resolver: &Arc<dyn Resolver>,
    location: NetLocation,
) {
    let decision = selector
        .judge(location.clone().into(), resolver)
        .await
        .unwrap();
    assert!(
        matches!(decision, ConnectDecision::Block),
        "expected to block {location}"
    );
}
fn remote(decision: ConnectDecision<'_>) -> ResolvedLocation {
    let ConnectDecision::Allow {
        remote_location, ..
    } = decision
    else {
        panic!("expected a forwarding decision")
    };
    remote_location
}
fn forward(selector: &ClientProxySelector, wire: &NetLocation) -> PreparedDestination {
    let IngressTarget::Forward(target) = selector.prepare(wire.clone().into()).unwrap() else {
        panic!("not a forward target")
    };
    target
}
