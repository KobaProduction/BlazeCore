use super::*;
use crate::config::{ResolvedConfig, create_server_configs};
use crate::dns::DnsRegistry;
use crate::dns::build_dns_registry_reusing;
use crate::resources::ResourceScope;

pub(super) async fn defaults() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let validated = configs();
    let groups = validated.dns_groups;
    assert!(groups.iter().all(|group| group.use_default_resolver));
    let mut registry = build_dns_registry(groups, &resources).await.unwrap();
    for (config, ip) in validated.configs.iter().zip(["192.0.2.1", "192.0.2.2"]) {
        let ResolvedConfig::Server(server) = config else {
            panic!()
        };
        let resolver = registry.get_for_server(server.dns.as_ref());
        mapped(&resolver, ip).await;
        native(&resolver).await;
    }
}
fn configs() -> crate::config::ValidatedConfigs {
    create_server_configs(
        serde_json::from_value(json!([
            {"global_settings": {"default_dns": {"hosts": {"proxy.invalid": "192.0.2.1"}}}},
            {"address": "0.0.0.0:1080", "protocol": {"type": "socks"}},
            {"address": "0.0.0.0:1081", "protocol": {"type": "socks"},
             "dns": {"hosts": {"proxy.invalid": "192.0.2.2"}}}
        ]))
        .unwrap(),
    )
    .unwrap()
}
async fn mapped(resolver: &Arc<dyn Resolver>, ip: &str) {
    assert_eq!(
        resolver
            .resolve_location(&NetLocation::from_str("proxy.invalid:443", None).unwrap())
            .await
            .unwrap(),
        vec![SocketAddr::new(ip.parse().unwrap(), 443)]
    );
    let reply = resolver
        .exchange(request("proxy.invalid", RecordType::A).to_vec().unwrap())
        .await
        .unwrap();
    assert_eq!(
        Message::from_vec(&reply).unwrap().answers[0].data,
        RData::A(rdata::A(ip.parse().unwrap()))
    );
}
async fn native(resolver: &Arc<dyn Resolver>) {
    let native = resolver
        .resolve_location(&NetLocation::from_str("localhost:443", None).unwrap())
        .await
        .unwrap();
    assert!(!native.is_empty());
    assert!(native.iter().all(|address| address.ip().is_loopback()));
}
pub(super) async fn variants() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let trap = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let endpoint = format!("udp://127.0.0.1:{}", trap.local_addr().unwrap().port());
    for servers in [
        json!("system"),
        json!([endpoint.clone(), endpoint.clone()]),
        json!([endpoint.clone(), "system"]),
        json!({"url": endpoint, "ip_strategy": "ipv6_only"}),
    ] {
        for fake in [false, true] {
            variant(&resources, &servers, fake).await;
        }
    }
    assert_eq!(
        trap.try_recv(&mut [0; 512]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}
async fn variant(resources: &Arc<ResourceScope>, servers: &serde_json::Value, fake: bool) {
    let specs = groups(json!([{
        "dns_group": "static", "dns_servers": servers, "fake_ip": fake,
        "hosts": {"proxy.invalid": ["192.0.2.1", "192.0.2.2"], "localhost": "192.0.2.11"}
    }]));
    let registry = build_dns_registry(specs, resources).await.unwrap();
    let resolver = registry.get_by_name("static").unwrap();
    check_localhost(&resolver).await;
    let context = resolver
        .fake_dns_context()
        .unwrap_or_else(|| Arc::new(DnsContext::real(resolver.clone())));
    for _ in 0..2 {
        check_static(&resolver, &context).await;
    }
    if fake {
        check_fake(&context).await;
    }
}
async fn check_localhost(resolver: &Arc<dyn Resolver>) {
    let localhost = resolver
        .resolve_location(&NetLocation::from_str("localhost:443", None).unwrap())
        .await
        .unwrap();
    assert_eq!(
        localhost,
        vec!["192.0.2.11:443".parse::<SocketAddr>().unwrap()]
    );
}
async fn check_static(resolver: &Arc<dyn Resolver>, context: &DnsContext) {
    let addresses = resolver
        .resolve_location(&NetLocation::from_str("PROXY.invalid.:443", None).unwrap())
        .await
        .unwrap();
    assert_eq!(addresses.len(), 2);
    for (kind, count) in [(RecordType::A, 2), (RecordType::AAAA, 0)] {
        let bytes = request("proxy.invalid", kind).to_vec().unwrap();
        let answer = resolver.exchange(bytes.clone()).await.unwrap();
        assert_eq!(Message::from_vec(&answer).unwrap().answers.len(), count);
        context_answers(context, bytes, count).await;
    }
}
async fn context_answers(context: &DnsContext, bytes: Vec<u8>, count: usize) {
    for tcp in [false, true] {
        let answer = context.exchange(bytes.clone(), tcp).await.unwrap().unwrap();
        let answer = Message::from_vec(&answer).unwrap();
        assert_eq!(answer.answers.len(), count);
        assert_eq!(answer.metadata.response_code, ResponseCode::NoError);
        assert!(
            answer
                .answers
                .iter()
                .all(|record| !context.contains(match record.data {
                    RData::A(ip) => ip.0.into(),
                    RData::AAAA(ip) => ip.0.into(),
                    _ => panic!(),
                }))
        );
    }
}
async fn check_fake(context: &DnsContext) {
    let answer = context
        .exchange(
            request("unmapped.invalid", RecordType::A).to_vec().unwrap(),
            true,
        )
        .await
        .unwrap()
        .unwrap();
    let answer = Message::from_vec(&answer).unwrap();
    let RData::A(ip) = answer.answers[0].data else {
        panic!()
    };
    assert!(context.contains(ip.0.into()));
}
pub(super) async fn reload() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let old = build_dns_registry(groups(config("192.0.2.1")), &resources)
        .await
        .unwrap();
    let new = build_dns_registry_reusing(
        groups(config("192.0.2.2")),
        crate::config::GlobalLimits::default(),
        Some(&old),
        &resources,
    )
    .await
    .unwrap();
    compare(&old, &new).await;
    let fake = synthetic(&resources).await;
    overlap(&resources, &fake).await;
    endpoint(&resources).await;
}
fn config(ip: &str) -> serde_json::Value {
    json!([
        {"dns_group": "bootstrap", "dns_servers": "udp://127.0.0.1:9", "hosts": {"dns.invalid": "127.0.0.1"}},
        {"dns_group": "static", "dns_servers": {"url": "tcp://dns.invalid:9", "bootstrap_url": "bootstrap"}, "hosts": {"proxy.invalid": ip}},
        {"dns_group": "other", "dns_servers": "system", "hosts": {"proxy.invalid": "192.0.2.99"}}
    ])
}
async fn compare(old: &DnsRegistry, new: &DnsRegistry) {
    let location = NetLocation::from_str("proxy.invalid:443", None).unwrap();
    for (registry, name, expected) in [
        (old, "static", "192.0.2.1"),
        (new, "static", "192.0.2.2"),
        (old, "other", "192.0.2.99"),
        (new, "other", "192.0.2.99"),
    ] {
        let addresses = registry
            .get_by_name(name)
            .unwrap()
            .resolve_location(&location)
            .await
            .unwrap();
        assert_eq!(addresses[0].ip(), expected.parse::<IpAddr>().unwrap());
    }
}
async fn synthetic(resources: &Arc<ResourceScope>) -> DnsRegistry {
    build_dns_registry(
        groups(json!([{"dns_group": "fake", "dns_servers": "udp://127.0.0.1:9", "fake_ip": true}])),
        resources,
    )
    .await
    .unwrap()
}
async fn overlap(resources: &Arc<ResourceScope>, fake: &DnsRegistry) {
    let mut protected = groups(config("192.0.2.1"));
    protected
        .iter_mut()
        .find(|group| group.name == "other")
        .unwrap()
        .hosts = hosts(r#"{"bad.test": "198.18.0.5"}"#);
    let error = build_dns_registry_reusing(
        protected,
        crate::config::GlobalLimits::default(),
        Some(fake),
        resources,
    )
    .await
    .err()
    .unwrap();
    assert_overlap(error);
}
fn assert_overlap(error: std::io::Error) {
    assert!(
        error
            .to_string()
            .contains("hosts address overlaps a synthetic endpoint"),
        "{error}"
    );
}
async fn endpoint(resources: &Arc<ResourceScope>) {
    let error = crate::dns::build_dns_registry_for_runtime(
        groups(config("192.0.2.1")),
        crate::config::GlobalLimits::default(),
        None,
        crate::dns::TunProtection {
            endpoints: &["192.0.2.1".parse().unwrap()],
            protect_endpoints: true,
        },
        resources,
    )
    .await
    .err()
    .unwrap();
    assert_overlap(error);
}
