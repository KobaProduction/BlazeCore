use super::*;
use crate::resources::ResourceScope;
use serde_json::json;
pub(super) async fn policy() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    for (dns, window) in [
        (None, Some(60)),
        (Some(json!({})), Some(60)),
        (Some(json!({"servers": []})), Some(60)),
        (Some(json!({"servers": "system"})), None),
        (Some(json!({"servers": {"url": "system"}})), None),
        (
            Some(json!({"servers": {"url": "system", "native_cache_secs": 0}})),
            None,
        ),
        (
            Some(json!({"servers": {"url": "system", "native_cache_secs": 7}})),
            Some(7),
        ),
    ] {
        policy_case(&resources, dns, window).await;
    }
}
fn config(dns: &Option<serde_json::Value>) -> crate::config::ValidatedConfigs {
    let mut inbound = json!({
        "listen": "127.0.0.1:1080", "protocol": {"type": "socks"}, "routing": "main"
    });
    if let Some(dns) = dns {
        inbound["dns"] = dns.clone();
    }
    let document = json!({
        "version": 1,
        "inbounds": {"local": inbound},
        "routing": {"main": {"default": {"type": "route", "target": "direct"}}}
    });
    let config = crate::config::load_config_str(&document.to_string()).unwrap();
    crate::config::create_server_configs(config).unwrap()
}
async fn policy_case(
    resources: &Arc<ResourceScope>,
    dns: Option<serde_json::Value>,
    window: Option<u32>,
) {
    let configs = config(&dns);
    let mut registry = build_dns_registry(configs.dns_groups, resources)
        .await
        .unwrap();
    let crate::config::ResolvedConfig::Server(server) = &configs.configs[0] else {
        panic!("expected server")
    };
    let resolver = registry.get_for_server(server.dns.as_ref());
    check_cache(&resolver, &dns, window);
    let literal = crate::address::NetLocation::from_str("127.0.0.1:443", None).unwrap();
    assert_eq!(
        resolver.resolve_location(&literal).await.unwrap(),
        vec!["127.0.0.1:443".parse::<std::net::SocketAddr>().unwrap()]
    );
}
fn check_cache(resolver: &Arc<dyn Resolver>, dns: &Option<serde_json::Value>, window: Option<u32>) {
    let debug = format!("{resolver:?}");
    assert!(debug.contains("SystemResolver"), "{debug}");
    match window {
        Some(seconds) => {
            let expected = format!("CachingNativeResolver {{ result_timeout_secs: {seconds} }}");
            assert!(debug.contains(&expected), "{dns:?}: {debug}");
        }
        None => assert!(!debug.contains("CachingNativeResolver"), "{dns:?}: {debug}"),
    }
}
pub(super) async fn rules() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let forbidden: Arc<[IpNetwork]> =
        Arc::from(["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()]);
    let guard = DnsRegistry {
        forbidden: forbidden.clone(),
        ..DnsRegistry::new(&resources)
    };
    let error = guard.rule_bootstrap("system").await.err().unwrap();
    assert!(error.to_string().contains("system DNS"));
    let mut cached = build_dns_registry(fake_groups(false), &resources)
        .await
        .unwrap();
    cached.forbidden = forbidden;
    reject_cached_bootstrap(&cached).await;
}

pub(super) fn precedence() {
    let mut groups = fake_groups(false);
    let group = &mut groups[0];
    let mut known = std::collections::HashMap::from([("system".into(), false)]);
    group.specs[0] = make_spec("https://upstream.invalid/dns-query");
    assert!(group_uses_system(group, &known).unwrap());
    group.specs[0].bootstrap_url = Some("system".into());
    assert!(!group_uses_system(group, &known).unwrap());
    known.insert("system".into(), true);
    assert!(group_uses_system(group, &known).unwrap());
    group.specs[0] = make_spec("udp://127.0.0.1:53");
    assert!(!group_uses_system(group, &known).unwrap());
    check_proxy(group, known);
}
fn check_proxy(group: &mut ExpandedDnsGroup, mut known: std::collections::HashMap<String, bool>) {
    group.specs[0].client_chains = vec![
        crate::config::test_support::from_json(serde_json::json!({
            "address": "proxy.invalid:1080", "protocol": {"type": "socks"}
        }))
        .unwrap(),
    ];
    assert!(group_uses_system(group, &known).unwrap());
    group.specs[0].bootstrap_url = Some("udp://127.0.0.1:53".into());
    assert!(!group_uses_system(group, &known).unwrap());
    group.specs[0].bootstrap_url = Some("system".into());
    assert!(group_uses_system(group, &known).unwrap());
    known.insert("system".into(), false);
    assert!(!group_uses_system(group, &known).unwrap());
}

pub(super) async fn explicit() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let mut groups = fake_groups(false);
    let spec = &mut groups[0].specs[0];
    spec.url = "tcp://127.0.0.1:53".into();
    spec.bootstrap_url = Some("udp://127.0.0.1:54".into());
    spec.client_chains = vec![
        crate::config::test_support::from_json(serde_json::json!({
            "address": "proxy.invalid:1080", "protocol": {"type": "socks"}
        }))
        .unwrap(),
    ];
    let mut registry = build_dns_registry(groups, &resources).await.unwrap();
    registry.forbidden = Arc::from(["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()]);
    assert!(registry.rule_bootstrap("fake").await.is_ok());
    assert!(registry.rule_bootstrap("system").await.is_err());
}

async fn reject_cached_bootstrap(cached: &DnsRegistry) {
    for bootstrap in ["system", "fake"] {
        let error = cached.rule_bootstrap(bootstrap).await.err().unwrap();
        assert!(
            error.to_string().contains("system DNS"),
            "{bootstrap}: {error}"
        );
    }
}
