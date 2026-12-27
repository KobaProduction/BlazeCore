use super::*;
type Pair = [crate::dns::builder::plans::HickoryResolverPlan; 2];
async fn pair(registry: &DnsRegistry, spec_a: &ExpandedDnsSpec, spec_b: &ExpandedDnsSpec) -> Pair {
    let mut bootstraps = FxHashMap::default();
    let (_, plan_a) = build_entry_and_plan(spec_a, registry, &mut bootstraps)
        .await
        .unwrap();
    let (_, plan_b) = build_entry_and_plan(spec_b, registry, &mut bootstraps)
        .await
        .unwrap();
    [plan_a.unwrap(), plan_b.unwrap()]
}
pub(super) async fn equivalent() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let registry = DnsRegistry::new(&resources);
    let spec_a = make_spec("udp://8.8.8.8");
    let spec_b = make_spec("udp://8.8.4.4");
    let plans = pair(&registry, &spec_a, &spec_b).await;
    let resolver = build_hickory_resolver_group(&plans).await.unwrap();
    let debug = format!("{:?}", resolver);
    assert!(
        debug.contains("pool["),
        "equivalent specs should pool through the refresh builder path, got: {}",
        debug
    );
    assert!(
        !debug.contains("CompositeResolver"),
        "equivalent specs should not de-pool into CompositeResolver, got: {}",
        debug
    );
}
#[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
pub(super) async fn selector() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let configs = serde_json::from_str(SELECTORS).unwrap();
    let validated = crate::config::create_server_configs(configs).unwrap();
    let specs = &validated.dns_groups[0].specs;
    assert_distinct_chains(&specs[0], &specs[1]);
    let registry = DnsRegistry::new(&resources);
    let plans = pair(&registry, &specs[0], &specs[1]).await;
    check_distinct(&plans).await;
    interfaces(&plans, "east", "west");
    let mut owner = crate::control::selection::SelectionOwner::new(None).unwrap();
    owner
        .activate(validated.catalog.unwrap().selection)
        .unwrap();
    owner.select("first", "west").unwrap();
    interfaces(&plans, "west", "west");
    owner.select("second", "east").unwrap();
    interfaces(&plans, "west", "east");
}
#[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
fn assert_distinct_chains(first: &ExpandedDnsSpec, second: &ExpandedDnsSpec) {
    assert_ne!(
        serde_json::to_string(&first.client_chains).unwrap(),
        serde_json::to_string(&second.client_chains).unwrap()
    );
}

#[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
async fn check_distinct(plans: &Pair) {
    assert!(!plans[0].is_pool_compatible_with(&plans[1]));
    assert!(
        try_build_hickory_pool_from_plans(plans)
            .await
            .unwrap()
            .is_none()
    );
    let resolver = build_hickory_resolver_group(plans).await.unwrap();
    assert!(format!("{resolver:?}").contains("CompositeResolver"));
}
#[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
fn interfaces(plans: &Pair, a: &str, b: &str) {
    assert_eq!(
        plans[0]
            .chain_group
            .select_bind_interface()
            .unwrap()
            .as_deref(),
        Some(a)
    );
    assert_eq!(
        plans[1]
            .chain_group
            .select_bind_interface()
            .unwrap()
            .as_deref(),
        Some(b)
    );
}
#[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
const SELECTORS: &str = r#"[
  {
    "client_group": "east",
    "client_chains": [
      {
        "name": "east-direct",
        "protocol": {
          "type": "direct"
        },
        "bind_interface": "east"
      }
    ]
  },
  {
    "client_group": "west",
    "client_chains": [
      {
        "name": "west-direct",
        "protocol": {
          "type": "direct"
        },
        "bind_interface": "west"
      }
    ]
  },
  {
    "client_group": "first",
    "type": "selector",
    "default": "east",
    "client_chains": [
      {
        "chain": [
          "east"
        ]
      },
      {
        "chain": [
          "west"
        ]
      }
    ]
  },
  {
    "client_group": "second",
    "type": "selector",
    "default": "west",
    "client_chains": [
      {
        "chain": [
          "east"
        ]
      },
      {
        "chain": [
          "west"
        ]
      }
    ]
  },
  {
    "dns_group": "selected",
    "dns_servers": [
      {
        "url": "udp://192.0.2.1",
        "client_chain": "first"
      },
      {
        "url": "udp://192.0.2.2",
        "client_chain": "second"
      }
    ]
  }
]"#;
pub(super) async fn fallback() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let registry = DnsRegistry::new(&resources);
    let spec_a = make_spec("udp://8.8.8.8");
    let mut spec_b = make_spec("udp://8.8.4.4");
    spec_b.attempts = 3;
    let plans = pair(&registry, &spec_a, &spec_b).await;
    let resolver = build_hickory_resolver_group(&plans).await.unwrap();
    let debug = format!("{:?}", resolver);
    assert!(
        debug.contains("CompositeResolver"),
        "incompatible specs should fall back to CompositeResolver, got: {}",
        debug
    );
}
