use super::*;
const PRIMARY: &str = "8.8.8.8:53";
const SECONDARY: &str = "8.8.4.4:53";
fn udp(addr: &str) -> ParsedDnsServer {
    ParsedDnsServer::Udp {
        addr: addr.parse().unwrap(),
    }
}
pub(super) fn compatible() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (chain, bootstrap) = shared_test_deps(&resources);
    let entries = vec![
        make_entry(udp(PRIMARY), &chain, &bootstrap),
        make_entry(udp(SECONDARY), &chain, &bootstrap),
    ];

    let resolver = build_resolver(entries, &resources).unwrap();
    let debug = format!("{:?}", resolver);
    assert!(
        debug.contains("pool["),
        "compatible entries should be pooled into one HickoryResolver, got: {}",
        debug
    );
    assert!(
        !debug.contains("CompositeResolver"),
        "compatible entries should NOT produce CompositeResolver, got: {}",
        debug
    );
}

pub(super) fn timeout() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (chain, bootstrap) = shared_test_deps(&resources);
    let mut entry_a = make_entry(udp(PRIMARY), &chain, &bootstrap);
    entry_a.timeout_secs = 5;

    let mut entry_b = make_entry(udp(SECONDARY), &chain, &bootstrap);
    entry_b.timeout_secs = 10;

    let resolver = build_resolver(vec![entry_a, entry_b], &resources).unwrap();
    let debug = format!("{:?}", resolver);
    assert!(
        debug.contains("CompositeResolver"),
        "incompatible timeouts should fall back to CompositeResolver, got: {}",
        debug
    );
}

pub(super) fn attempts() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (chain, bootstrap) = shared_test_deps(&resources);
    let mut entry_a = make_entry(udp(PRIMARY), &chain, &bootstrap);
    entry_a.attempts = 1;

    let mut entry_b = make_entry(udp(SECONDARY), &chain, &bootstrap);
    entry_b.attempts = 3;

    let resolver = build_resolver(vec![entry_a, entry_b], &resources).unwrap();
    let debug = format!("{:?}", resolver);
    assert!(
        debug.contains("CompositeResolver"),
        "incompatible attempts should fall back to CompositeResolver, got: {}",
        debug
    );
}

pub(super) fn strategy() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (chain, bootstrap) = shared_test_deps(&resources);
    let mut entry_a = make_entry(udp(PRIMARY), &chain, &bootstrap);
    entry_a.ip_strategy = IpStrategy::Ipv4Only;

    let mut entry_b = make_entry(udp(SECONDARY), &chain, &bootstrap);
    entry_b.ip_strategy = IpStrategy::Ipv6Only;

    let resolver = build_resolver(vec![entry_a, entry_b], &resources).unwrap();
    let debug = format!("{:?}", resolver);
    assert!(
        debug.contains("CompositeResolver"),
        "incompatible ip_strategy should fall back to CompositeResolver, got: {}",
        debug
    );
}

pub(super) fn groups() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    let chain_a = Arc::new(build_direct_chain_group(resolver.clone(), &resources));
    let chain_b = Arc::new(build_direct_chain_group(resolver.clone(), &resources));

    let entry_a = make_entry(udp(PRIMARY), &chain_a, &resolver);
    let entry_b = make_entry(udp(SECONDARY), &chain_b, &resolver);

    let result = build_resolver(vec![entry_a, entry_b], &resources).unwrap();
    let debug = format!("{:?}", result);
    assert!(
        debug.contains("CompositeResolver"),
        "different chain groups should fall back to CompositeResolver, got: {}",
        debug
    );
}

pub(super) fn bootstrap() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (chain, _) = shared_test_deps(&resources);
    let bootstrap_a: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    let bootstrap_b: Arc<dyn Resolver> = Arc::new(NativeResolver::new());

    let entry_a = make_entry(udp(PRIMARY), &chain, &bootstrap_a);
    let entry_b = make_entry(udp(SECONDARY), &chain, &bootstrap_b);
    let result = build_resolver(vec![entry_a, entry_b], &resources).unwrap();
    let debug = format!("{:?}", result);
    assert!(
        debug.contains("CompositeResolver"),
        "different bootstrap resolvers should fall back to CompositeResolver, got: {}",
        debug
    );
}

pub(super) fn system() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (chain, bootstrap) = shared_test_deps(&resources);
    let entries = vec![
        make_entry(ParsedDnsServer::System, &chain, &bootstrap),
        make_entry(udp(PRIMARY), &chain, &bootstrap),
    ];

    let resolver = build_resolver(entries, &resources).unwrap();
    let debug = format!("{:?}", resolver);
    assert!(
        !debug.contains("pool["),
        "system resolver entry should prevent pooling, got: {}",
        debug
    );
}

pub(super) fn single() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (chain, bootstrap) = shared_test_deps(&resources);
    let entries = vec![make_entry(udp(PRIMARY), &chain, &bootstrap)];

    let resolver = build_resolver(entries, &resources).unwrap();
    let debug = format!("{:?}", resolver);
    // Single entry should not go through pooling (no benefit).
    assert!(
        !debug.contains("pool["),
        "single entry should not be pooled, got: {}",
        debug
    );
    assert!(
        !debug.contains("CompositeResolver"),
        "single entry should not be composited, got: {}",
        debug
    );
}

pub(super) fn three() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (chain, bootstrap) = shared_test_deps(&resources);
    let entries = vec![
        make_entry(udp(PRIMARY), &chain, &bootstrap),
        make_entry(udp(SECONDARY), &chain, &bootstrap),
        make_entry(tcp(), &chain, &bootstrap),
    ];

    let resolver = build_resolver(entries, &resources).unwrap();
    let debug = format!("{:?}", resolver);
    assert!(
        debug.contains("pool["),
        "three compatible entries should be pooled, got: {}",
        debug
    );
}

fn tcp() -> ParsedDnsServer {
    ParsedDnsServer::Tcp {
        addr: "1.1.1.1:53".parse().unwrap(),
    }
}
pub(super) fn connect() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (chain, bootstrap) = shared_test_deps(&resources);
    let mut entry_a = make_entry(udp(PRIMARY), &chain, &bootstrap);
    entry_a.connect_timeout_secs = 5;

    let mut entry_b = make_entry(udp(SECONDARY), &chain, &bootstrap);
    entry_b.connect_timeout_secs = 2;

    let resolver = build_resolver(vec![entry_a, entry_b], &resources).unwrap();
    let debug = format!("{:?}", resolver);
    assert!(
        debug.contains("CompositeResolver"),
        "incompatible connect_timeout should fall back to CompositeResolver, got: {}",
        debug
    );
}
