use super::*;
use serde_json::json;
use std::io::ErrorKind;

use crate::address::{NetLocation, NetLocationMask};
use crate::client_proxy_selector::IngressTarget;
use crate::config::ResolvedRuleActionConfig;
use crate::dns::DnsContext;
#[test]
fn override_selectors_inherit_context_and_sniff_but_keep_their_own_rules() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let context = Arc::new(DnsContext::new(Default::default(), resolver.clone()).unwrap());
    let services = HandlerServices::new(&resources);
    let parent = Arc::new(
        ClientProxySelector::new(vec![])
            .with_sniff(true)
            .with_fake_dns_context(Some(context.clone()))
            .unwrap(),
    );
    for (mask, should_sniff) in [("0.0.0.0/0", false), ("child.example", true)] {
        let child =
            create_override_selector(rule_for(mask), &parent, &resolver, &services).unwrap();
        assert!(!Arc::ptr_eq(&child, &parent));
        assert_policy(&child, &context, should_sniff);
    }
    reject_synthetic(&parent, &resolver, &services);
}
fn rule_for(mask: &str) -> NoneOrSome<ResolvedRuleConfig> {
    let mut rule = ResolvedRuleConfig {
        criteria: crate::config::rules::RuleCriteria {
            expression: crate::rules::Expression::Legacy(OneOrSome::One(
                NetLocationMask::from(mask).unwrap(),
            )),
            ..Default::default()
        },
        ..Default::default()
    };
    rule.compile(&mut crate::rules::Compiler::default())
        .unwrap();
    NoneOrSome::One(rule)
}
fn assert_policy(child: &Arc<ClientProxySelector>, context: &Arc<DnsContext>, should_sniff: bool) {
    assert_shared_pool(child, context);
    assert_child_sniff(child, should_sniff);
}

fn assert_shared_pool(child: &ClientProxySelector, context: &DnsContext) {
    let IngressTarget::LocalDns {
        context: inherited, ..
    } = child
        .prepare(NetLocation::from_str("198.18.0.9:53", None).unwrap().into())
        .unwrap()
    else {
        panic!("DNS was not intercepted");
    };
    let fake = context.allocate("shared.example", false).unwrap();
    assert_eq!(
        inherited.restore(fake).unwrap().as_deref(),
        Some("shared.example")
    );
}

fn assert_child_sniff(child: &ClientProxySelector, should_sniff: bool) {
    let IngressTarget::Forward(target) = child
        .prepare(
            NetLocation::from_str("203.0.113.7:443", None)
                .unwrap()
                .into(),
        )
        .unwrap()
    else {
        panic!("not a forward target");
    };
    assert_eq!(child.should_sniff(&target), should_sniff);
}
fn reject_synthetic(
    parent: &Arc<ClientProxySelector>,
    resolver: &Arc<dyn Resolver>,
    services: &HandlerServices,
) {
    let mut rule = ResolvedRuleConfig::default();
    let ResolvedRuleActionConfig::Allow {
        override_address, ..
    } = &mut rule.action
    else {
        panic!("default rule is not Allow");
    };
    *override_address = Some(NetLocation::from_str("198.18.0.9:53", None).unwrap());
    rule.compile(&mut crate::rules::Compiler::default())
        .unwrap();
    let error =
        create_override_selector(NoneOrSome::One(rule), parent, resolver, services).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    assert_eq!(
        error.to_string(),
        "synthetic address cannot be an outbound target"
    );
}
#[test]
fn native_vless_services_share_only_within_one_generation_and_protocol_path() {
    for mask_depth in 0..=2 {
        check_native_service_scope(mask_depth);
    }
}

fn native_config(mask_depth: usize) -> Protocol {
    let mut value = json!({
        "type": "vless", "user_id": "550e8400-e29b-41d4-a716-446655440000",
        "decryption": "mlkem768x25519plus.native.600s.CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    });
    for _ in 0..mask_depth {
        value = json!({"type":"sudoku_mask","protocol":value});
    }
    crate::config::test_support::from_json(value).unwrap()
}
fn check_native_service_scope(mask_depth: usize) {
    let config = native_config(mask_depth);
    let resources = crate::resources::test_support::new_scope(Default::default());
    let selector = Arc::new(ClientProxySelector::new(vec![]));
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let routes = Routing {
        selector: &selector,
        resolver: &resolver,
        bind_ip: None,
    };
    let path = vec!["sudoku_mask".to_owned(); mask_depth];
    let mut services = HandlerServices::new(&resources);
    let handlers = shared_handlers(routes, &config, &mut services, &path);
    let session = services.vless[&path].clone();
    let scoped = other_target(routes, config.clone(), &mut services, &path);
    let mut next_generation = HandlerServices::new(&resources);
    let next = listener(routes, config, None, &mut next_generation);

    assert!(!Arc::ptr_eq(&session, &next_generation.vless[&path]));
    drop((handlers, scoped, next, services, next_generation));
    assert_eq!(Arc::strong_count(&session), 1);
}
fn listener(
    routes: Routing<'_>,
    config: Protocol,
    bind_ip: Option<IpAddr>,
    services: &mut HandlerServices,
) -> Handler {
    create_tcp_server_handler_shared(config, routes.selector, routes.resolver, bind_ip, services)
        .unwrap()
}
fn shared_handlers(
    routes: Routing<'_>,
    config: &Protocol,
    services: &mut HandlerServices,
    path: &[String],
) -> [Handler; 2] {
    let first = listener(
        routes,
        config.clone(),
        Some("127.0.0.1".parse().unwrap()),
        services,
    );
    let session = services.vless[path].clone();
    let second = listener(
        routes,
        config.clone(),
        Some("127.0.0.2".parse().unwrap()),
        services,
    );

    assert_eq!(services.vless.len(), 1);
    assert!(Arc::ptr_eq(&session, &services.vless[path]));
    assert_eq!(Arc::strong_count(&session), 4);
    [first, second]
}
fn other_target(
    routes: Routing<'_>,
    config: Protocol,
    services: &mut HandlerServices,
    path: &[String],
) -> Handler {
    let mut other_path = vec!["other-target".into()];
    let mut scope = ServiceScope {
        services,
        path: other_path.clone(),
    };
    let scoped = routes.build(config, &mut scope).unwrap();
    other_path.extend_from_slice(path);
    assert!(!Arc::ptr_eq(
        &services.vless[path],
        &services.vless[&other_path]
    ));
    scoped
}
#[test]
fn unsupported_protocols_return_errors_without_credentials() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let selector = Arc::new(ClientProxySelector::new(vec![]));
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    for (value, expected_kind, expected_message) in
        unsupported().into_iter().chain(invalid_vision())
    {
        let protocol = crate::config::test_support::from_json(value).unwrap();
        let error = create_tcp_server_handler(protocol, &selector, &resolver, None, &resources)
            .unwrap_err();
        assert_eq!(error.kind(), expected_kind);
        assert_eq!(error.to_string(), expected_message);
        assert!(!error.to_string().contains("do-not-log"));
    }
}
type Rejection = (serde_json::Value, ErrorKind, &'static str);
fn unsupported() -> [Rejection; 3] {
    [
        (
            json!({"type": "hysteria2", "password": "do-not-log"}),
            ErrorKind::Unsupported,
            "Unsupported TCP proxy protocol: Hysteria2",
        ),
        (
            json!({"type": "tuic", "uuid": "550e8400-e29b-41d4-a716-446655440000", "password": "do-not-log"}),
            ErrorKind::Unsupported,
            "Unsupported TCP proxy protocol: TuicV5",
        ),
        (
            json!({"type": "naive", "users": [{"username": "user", "password": "do-not-log"}]}),
            ErrorKind::InvalidInput,
            "NaiveProxy must be used inside a TLS or Reality protocol",
        ),
    ]
}
fn invalid_vision() -> [Rejection; 2] {
    [
        (
            json!({"type": "tls", "default_target": {"cert": "unused", "key": "unused", "vision": true, "protocol": {"type": "trojan", "password": "do-not-log"}}}),
            ErrorKind::InvalidInput,
            "Vision requires VLESS",
        ),
        (
            json!({"type": "tls", "reality_targets": {"localhost": {"private_key": "unused", "dest": "localhost:443", "vision": true, "protocol": {"type": "trojan", "password": "do-not-log"}}}}),
            ErrorKind::InvalidInput,
            "Vision requires VLESS",
        ),
    ]
}
