use super::*;

pub(super) fn binding_data(kind: RecordType) -> RData {
    let binding = rdata::SVCB::new(1, Name::root(), vec![]);
    if kind == RecordType::HTTPS {
        RData::HTTPS(rdata::HTTPS(binding))
    } else {
        RData::SVCB(binding)
    }
}

#[tokio::test]
async fn probes_inherit_named_and_inline_defaults_despite_an_empty_listener_override() {
    let group = json!({
        "hosts":{"service.example":"192.0.2.17"},
        "servers":{"url":"tcp://192.0.2.10","client_chain":"edge"},
        "fake_ip":true
    });
    let named = json!({"default":{"servers":"tunnel"},"groups":{"tunnel":group}});
    for dns in [named, json!({"default":group})] {
        let mut document = fixture(dns);
        document["inbounds"]["local"]["dns"] = json!({});
        verify_probe(document).await;
    }
}

async fn verify_probe(document: serde_json::Value) {
    let raw = crate::config::load_config_str(&document.to_string()).unwrap();
    let config = crate::config::create_server_configs(raw).unwrap();
    let scope = crate::resources::test_support::new_scope(Default::default());
    let mut registry = build_dns_registry(config.dns_groups, &scope).await.unwrap();
    let crate::config::ResolvedConfig::Server(listener) = &config.configs[0] else {
        panic!()
    };
    let inbound = registry.get_for_server(listener.dns.as_ref());
    assert!(Arc::ptr_eq(&inbound, &registry.get_for_server(None)));
    assert!(inbound.fake_dns_context().is_none());
    let resolver = resolver_for(&registry.get_for_probes(), DnsRoute::Proxy);
    assert!(resolver.fake_dns_context().is_some());
    let addresses = resolver.resolve_family(&target(), false).await.unwrap();
    assert_eq!(addresses, [address(17, 443)]);
}

fn context(options: serde_json::Value, calls: &Calls) -> DnsContext {
    let options = serde_json::from_value(options).unwrap();
    DnsContext::new(options, binding(calls)).unwrap()
}

async fn query(context: &DnsContext, kind: RecordType) -> Message {
    let bytes = request("service.example", kind);
    let response = context.exchange(bytes, false).await.unwrap().unwrap();
    message::decode(&response).unwrap()
}

#[tokio::test]
async fn interception_requires_explicit_forward_for_https_and_svcb() {
    for kind in [RecordType::HTTPS, RecordType::SVCB] {
        let calls = Calls::default();
        for options in [json!({}), json!({"https_records":"suppress"})] {
            let dns = context(options, &calls).with_routing(|_| DnsRoute::Proxy);
            let answer = query(&dns, kind).await;
            assert_eq!(answer.metadata.response_code, ResponseCode::NoError);
            assert!(answer.answers.is_empty());
        }
        let dns = context(json!({"https_records":"forward"}), &calls);
        let blocked = query(&dns.with_routing(|_| DnsRoute::Block), kind).await;
        assert_eq!(blocked.metadata.response_code, ResponseCode::Refused);
        assert!(calls.lock().is_empty());
        assert_forwarded(&dns, kind).await;
        assert_eq!(*calls.lock(), [1, 2, 3]);
    }
}

async fn assert_forwarded(context: &DnsContext, kind: RecordType) {
    for role in [DnsRoute::Direct, DnsRoute::Proxy, DnsRoute::Unknown] {
        let dns = context.with_routing(move |_| role);
        let answer = query(&dns, kind).await;
        assert_eq!(answer.answers[0].record_type(), kind);
    }
}

#[tokio::test]
async fn ordinary_fake_ip_still_forwards_https_and_svcb_by_default() {
    let calls = Calls::default();
    let dns = context(json!({}), &calls);
    for kind in [RecordType::HTTPS, RecordType::SVCB] {
        let answer = query(&dns, kind).await;
        assert_eq!(answer.answers[0].record_type(), kind);
    }
    assert_eq!(*calls.lock(), [5, 5]);
}

#[tokio::test]
async fn matching_https_and_svcb_stop_serial_fallback() {
    let calls = Calls::default();
    let servers = vec![
        candidate(1, &calls, &[], (false, false)),
        candidate(2, &calls, &[], (false, false)),
    ];
    let pool = Pool::build(servers, GroupPolicy::default()).unwrap();
    let options = serde_json::from_value(json!({"https_records":"forward"})).unwrap();
    let context = DnsContext::new(options, pool).unwrap();
    let dns = context.with_routing(|_| DnsRoute::Direct);
    for kind in [RecordType::HTTPS, RecordType::SVCB] {
        let answer = query(&dns, kind).await;
        assert_eq!(answer.answers[0].record_type(), kind);
    }
    assert_eq!(*calls.lock(), [1, 1]);
}
