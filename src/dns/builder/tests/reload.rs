use super::*;
use crate::resources::ResourceScope;

fn fake(registry: &DnsRegistry) -> Arc<DnsContext> {
    registry
        .get_by_name("fake")
        .unwrap()
        .fake_dns_context()
        .unwrap()
}
async fn reload(
    groups: Vec<ExpandedDnsGroup>,
    previous: &DnsRegistry,
    resources: &Arc<ResourceScope>,
) -> DnsRegistry {
    build_dns_registry_reusing(groups, previous.limits, Some(previous), resources)
        .await
        .unwrap()
}
pub(super) async fn retired() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    check_default(&resources).await;
    let initial = build_dns_registry(fake_groups(true), &resources)
        .await
        .unwrap();
    let old = fake(&initial);
    old.allocate("before.test", false).unwrap();
    let removed = reload(Vec::new(), &initial, &resources).await;
    assert_eq!(removed.pools.len(), 1);
    removed.shutdown_checkpoint().await.unwrap();
    assert_eq!(
        old.allocate("after.test", false).unwrap_err().kind(),
        std::io::ErrorKind::BrokenPipe
    );
}
async fn check_default(resources: &Arc<ResourceScope>) {
    let configs = omitted();
    assert!(configs.dns_groups[0].use_default_resolver);
    let name = configs.dns_groups[0].name.clone();
    let mut registry = build_dns_registry(configs.dns_groups, resources)
        .await
        .unwrap();
    assert!(Arc::ptr_eq(
        &registry.get_by_name(&name).unwrap(),
        &registry.get_or_create_default()
    ));
}
fn omitted() -> crate::config::ValidatedConfigs {
    crate::config::create_server_configs(
        crate::config::load_config_str(
            r#"{
            "version": 1,
            "inbounds": {"local": {"listen": "0.0.0.0:1080", "protocol": {"type": "socks"},
                "routing": "main", "dns": {"fake_ip": false}}},
            "routing": {"main": {"default": {"type": "route", "target": "direct"}}}
        }"#,
        )
        .unwrap(),
    )
    .unwrap()
}
pub(super) async fn checkpoint() {
    let directory = tempfile::tempdir().unwrap();
    let mut pools = Vec::new();
    for index in 0..2 {
        let options = FakeIpOptions {
            state_file: Some(directory.path().join(format!("{index}.json"))),
            ..Default::default()
        };
        pools.push(Arc::new(FakeIpPool::new(&options).unwrap()));
    }
    std::fs::create_dir(directory.path().join("0.json")).unwrap();
    assert!(checkpoint_pools(pools).is_err());
    assert!(directory.path().join("1.json").is_file());
}

pub(super) fn snapshot() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let mut registry = DnsRegistry::new(&resources);
    assert!(registry.snapshot_task().0.is_none());
    let options = FakeIpOptions::default();
    registry.pools.insert(
        "memory".into(),
        PoolState {
            pool: Arc::new(FakeIpPool::new(&options).unwrap()),
            options,
        },
    );
    assert!(registry.snapshot_task().0.is_none());
}

pub(super) async fn guards() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let mut groups = fake_groups(true);
    groups[0].specs = vec![make_spec("udp://192.0.2.53")];
    let initial = runtime(groups, "10.99.0.1", false, &resources)
        .await
        .unwrap();
    let disabled = reload(fake_groups(false), &initial, &resources).await;
    let mut removed = reload(Vec::new(), &disabled, &resources).await;
    assert_eq!(initial.forbidden_ranges(), removed.forbidden_ranges());
    assert_eq!(initial.synthetic_ranges(), removed.synthetic_ranges());
    assert!(
        !removed
            .synthetic_ranges()
            .iter()
            .any(|pool| pool.contains("10.99.0.1".parse::<std::net::IpAddr>().unwrap()))
    );
    check_resolver(&mut removed).await;
    check_endpoints(&initial, &removed, &resources).await;
}
async fn runtime(
    groups: Vec<ExpandedDnsGroup>,
    endpoint: &str,
    intercept: bool,
    resources: &Arc<ResourceScope>,
) -> std::io::Result<DnsRegistry> {
    let tun = TunProtection {
        endpoints: &[endpoint.parse().unwrap()],
        protect_endpoints: intercept,
    };
    build_dns_registry_for_runtime(groups, resources.limits(), None, tun, resources).await
}
async fn check_resolver(removed: &mut DnsRegistry) {
    let resolver = removed.get_or_create_default();
    for address in ["198.18.0.5:443", "10.99.0.1:443"] {
        assert_eq!(
            resolver
                .resolve_location(&crate::address::NetLocation::from_str(address, None).unwrap())
                .await
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );
    }
}
async fn check_endpoints(
    initial: &DnsRegistry,
    removed: &DnsRegistry,
    resources: &Arc<ResourceScope>,
) {
    for endpoint in ["udp://198.18.0.5", "udp://10.99.0.1"] {
        let mut groups = fake_groups(false);
        groups[0].specs = vec![make_spec(endpoint)];
        assert_eq!(
            build_dns_registry_reusing(groups, initial.limits, Some(removed), resources)
                .await
                .err()
                .unwrap()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
    }
}
pub(super) async fn endpoints() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    for endpoint in ["10.99.0.1", "::ffff:10.99.0.1"] {
        let mut groups = fake_groups(true);
        groups[0].specs = vec![make_spec("udp://10.99.0.1:53")];
        let failure = runtime(groups, endpoint, false, &resources)
            .await
            .err()
            .unwrap();
        assert_eq!(failure.kind(), std::io::ErrorKind::InvalidInput);
    }
}

pub(super) async fn intercept() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    for intercept in [false, true] {
        let mut groups = fake_groups(false);
        groups[0].specs = vec![make_spec("udp://10.99.0.1:53")];
        let result = runtime(groups, "10.99.0.1", intercept, &resources).await;
        if intercept {
            assert_eq!(
                result.err().unwrap().kind(),
                std::io::ErrorKind::InvalidInput
            );
        } else {
            assert!(result.unwrap().forbidden_ranges().is_empty());
        }
    }
}

pub(super) async fn identity() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let initial = build_dns_registry(fake_groups(true), &resources)
        .await
        .unwrap();
    let context = fake(&initial);
    let ip = context.allocate("stable.test", false).unwrap();
    assert!(Arc::ptr_eq(&context, &fake(&initial)));
    let next = reload(updated(), &initial, &resources).await;
    check_ip(&next, ip);
    let disabled = reload(fake_groups(false), &next, &resources).await;
    check_disabled(&disabled);
    let enabled = reload(fake_groups(true), &disabled, &resources).await;
    check_ip(&enabled, ip);
    incompatible(&enabled, &resources).await;
    assert_eq!(context.restore(ip).unwrap().as_deref(), Some("stable.test"));
}

fn check_disabled(disabled: &DnsRegistry) {
    assert!(
        disabled
            .get_by_name("fake")
            .unwrap()
            .fake_dns_context()
            .is_none()
    );
}
fn updated() -> Vec<ExpandedDnsGroup> {
    let mut updated = fake_groups(true);
    updated[0]
        .fake_ip
        .as_mut()
        .unwrap()
        .bypass_domains
        .push("new.test".into());
    updated
}
fn check_ip(registry: &DnsRegistry, ip: std::net::IpAddr) {
    assert_eq!(
        fake(registry).restore(ip).unwrap().as_deref(),
        Some("stable.test")
    );
}
async fn incompatible(enabled: &DnsRegistry, resources: &Arc<ResourceScope>) {
    let mut incompatible = fake_groups(true);
    incompatible[0].fake_ip.as_mut().unwrap().max_entries -= 1;
    assert!(
        build_dns_registry_reusing(incompatible, enabled.limits, Some(enabled), resources)
            .await
            .is_err()
    );
}
pub(super) async fn ranges() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let mut groups = fake_groups(true);
    groups[0].specs = vec![make_spec("udp://127.0.0.1:9")];
    groups[0].fake_ip.as_mut().unwrap().ipv6_range = Some("fd00::/64".into());
    let initial = build_dns_registry(groups.clone(), &resources)
        .await
        .unwrap();
    let context = fake(&initial);
    let v4 = context.allocate("stable.test", false).unwrap();
    let v6 = context.allocate("stable.test", true).unwrap();
    groups[0].fake_ip.as_mut().unwrap().ipv6_range = Some("FD00:0::/64".into());
    let next = reload(groups.clone(), &initial, &resources).await;
    shared(&initial, &next);
    for ip in [v4, v6] {
        check_ip(&next, ip);
    }
    check_ranges(groups, &next, &resources).await;
}
fn shared(initial: &DnsRegistry, next: &DnsRegistry) {
    assert!(Arc::ptr_eq(
        &initial.pools["fake"].pool,
        &next.pools["fake"].pool
    ));
}
async fn check_ranges(
    groups: Vec<ExpandedDnsGroup>,
    next: &DnsRegistry,
    resources: &Arc<ResourceScope>,
) {
    let options = groups[0].fake_ip.as_ref().unwrap();
    for incompatible in variants(options) {
        let mut candidate = groups.clone();
        candidate[0].fake_ip = Some(incompatible);
        let error = build_dns_registry_reusing(candidate, next.limits, Some(next), resources)
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("explicit restart required"));
    }
}

fn variants(options: &FakeIpOptions) -> [FakeIpOptions; 4] {
    [
        FakeIpOptions {
            ipv4_range: Some("198.19.0.0/16".into()),
            ..options.clone()
        },
        FakeIpOptions {
            ipv6_range: Some("fd01::/64".into()),
            ..options.clone()
        },
        FakeIpOptions {
            ipv6_range: None,
            ..options.clone()
        },
        FakeIpOptions {
            max_entries: 32,
            ..options.clone()
        },
    ]
}
#[cfg(unix)]
pub(super) async fn paths() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let files = Files::new();
    let mut groups = fake_groups(true);
    groups[0].specs = vec![make_spec("udp://127.0.0.1:9")];
    groups[0].fake_ip.as_mut().unwrap().state_file = Some(files.path.clone());
    let initial = build_dns_registry(groups.clone(), &resources)
        .await
        .unwrap();
    let context = fake(&initial);
    let ip = context.allocate("stable.test", false).unwrap();
    groups[0].fake_ip.as_mut().unwrap().state_file = Some(files.alias.join("state.json"));
    let next = reload(groups.clone(), &initial, &resources).await;
    shared(&initial, &next);

    files.check(groups, next, &resources, (context, ip)).await;
}
#[cfg(unix)]
struct Files {
    directory: tempfile::TempDir,
    parent: std::path::PathBuf,
    alias: std::path::PathBuf,
    path: std::path::PathBuf,
}
#[cfg(unix)]
impl Files {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let parent = directory.path().join("parent");
        let alias = directory.path().join("alias");
        std::fs::create_dir(&parent).unwrap();
        std::os::unix::fs::symlink(&parent, &alias).unwrap();
        let path = parent.join("state.json");
        Self {
            directory,
            parent,
            alias,
            path,
        }
    }
    async fn check(
        &self,
        groups: Vec<ExpandedDnsGroup>,
        next: DnsRegistry,
        resources: &Arc<ResourceScope>,
        stable: (Arc<DnsContext>, std::net::IpAddr),
    ) {
        self.reject(&groups, &next, resources).await;
        let (context, ip) = stable;
        let other = self.change_link();
        assert!(
            build_dns_registry_reusing(groups, next.limits, Some(&next), resources)
                .await
                .is_err()
        );
        assert_eq!(context.restore(ip).unwrap().as_deref(), Some("stable.test"));
        next.checkpoint().await.unwrap();
        assert!(self.path.is_file());
        assert!(!other.join("state.json").exists());
    }

    fn change_link(&self) -> std::path::PathBuf {
        let Self {
            directory, alias, ..
        } = self;
        let other = directory.path().join("other");
        std::fs::create_dir(&other).unwrap();
        std::fs::remove_file(alias).unwrap();
        std::os::unix::fs::symlink(&other, alias).unwrap();
        other
    }
    async fn reject(
        &self,
        groups: &[ExpandedDnsGroup],
        next: &DnsRegistry,
        resources: &Arc<ResourceScope>,
    ) {
        let Self { parent, path, .. } = self;
        let file_alias = parent.join("alias.json");
        std::os::unix::fs::symlink(path, &file_alias).unwrap();
        for state_file in [None, Some(parent.join("different.json")), Some(file_alias)] {
            let mut candidate = groups.to_vec();
            candidate[0].fake_ip.as_mut().unwrap().state_file = state_file;
            let error = build_dns_registry_reusing(candidate, next.limits, Some(next), resources)
                .await
                .err()
                .unwrap();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            assert!(error.to_string().contains("explicit restart required"));
        }
    }
}
