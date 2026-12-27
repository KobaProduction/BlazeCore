use super::*;
use crate::resources::ResourceScope;

fn groups(state: std::path::PathBuf, range: &str) -> Vec<ExpandedDnsGroup> {
    let mut groups = super::tests::fake_groups(true);
    groups[0].specs = vec![super::tests::make_spec("udp://127.0.0.1:9")];
    let options = groups[0].fake_ip.as_mut().unwrap();
    options.state_file = Some(state);
    options.ipv4_range = Some(range.into());
    options.ipv6_range = None;
    options.max_entries = 64;
    groups
}

#[tokio::test]
async fn registry_reuse_requires_same_runtime_before_retaining_fake_pools() {
    let directory = tempfile::tempdir().unwrap();
    let first_state = directory.path().join("first.json");
    let second_state = directory.path().join("second.json");
    let first_scope = crate::resources::test_support::new_scope(GlobalLimits::default());
    let second_scope = crate::resources::test_support::new_scope(GlobalLimits::default());
    let (first, _same, address) = first_runtime(&first_state, &first_scope, &second_scope).await;

    let second = build_dns_registry(groups(second_state.clone(), "198.19.0.0/24"), &second_scope)
        .await
        .unwrap();
    distinct(&first, &second, address);
    first.checkpoint().await.unwrap();
    second.checkpoint().await.unwrap();
    assert_persistent_owner(&first_state, "first.test", "second.test");
    assert_persistent_owner(&second_state, "second.test", "first.test");
}

async fn first_runtime(
    first_state: &std::path::Path,
    first_scope: &Arc<ResourceScope>,
    second_scope: &Arc<ResourceScope>,
) -> (DnsRegistry, DnsRegistry, std::net::IpAddr) {
    let first_groups = groups(first_state.to_path_buf(), "198.18.0.0/24");
    let first = build_dns_registry(first_groups.clone(), first_scope)
        .await
        .unwrap();
    let address = context(&first).allocate("first.test", false).unwrap();
    reject(&first, first_groups.clone(), second_scope).await;
    let same = reload(&first, first_groups, first_scope).await;
    assert_eq!(
        context(&first).restore(address).unwrap().as_deref(),
        Some("first.test")
    );
    (first, same, address)
}
fn context(first: &DnsRegistry) -> Arc<DnsContext> {
    first
        .get_by_name("fake")
        .unwrap()
        .fake_dns_context()
        .unwrap()
}
async fn reject(
    first: &DnsRegistry,
    first_groups: Vec<ExpandedDnsGroup>,
    second_scope: &Arc<ResourceScope>,
) {
    let error = build_dns_registry_reusing(first_groups, first.limits, Some(first), second_scope)
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(
        error.to_string(),
        "DNS registry belongs to a different runtime resource scope"
    );
}
async fn reload(
    first: &DnsRegistry,
    first_groups: Vec<ExpandedDnsGroup>,
    first_scope: &Arc<ResourceScope>,
) -> DnsRegistry {
    let same = build_dns_registry_reusing(first_groups, first.limits, Some(first), first_scope)
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&first.runtime, &same.runtime));
    assert!(Arc::ptr_eq(
        &first.pools["fake"].pool,
        &same.pools["fake"].pool
    ));
    same
}
fn distinct(first: &DnsRegistry, second: &DnsRegistry, address: std::net::IpAddr) {
    assert!(!Arc::ptr_eq(&first.runtime, &second.runtime));
    assert!(!Arc::ptr_eq(
        &first.pools["fake"].pool,
        &second.pools["fake"].pool
    ));
    assert!(
        !second
            .forbidden_ranges()
            .iter()
            .any(|range| range.contains(address))
    );
    let second_context = context(second);
    assert!(second_context.restore(address).unwrap().is_none());
    second_context.allocate("second.test", false).unwrap();
}
fn assert_persistent_owner(path: &std::path::Path, own: &str, other: &str) {
    let state = std::fs::read_to_string(path).unwrap();
    assert!(state.contains(own));
    assert!(!state.contains(other));
}
