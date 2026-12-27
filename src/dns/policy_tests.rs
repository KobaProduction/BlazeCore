use super::policy::{Candidate, Pool};
use super::routes::Roles;
use super::*;
use crate::address::NetLocation;
use crate::config::dns::{DnsRole, GroupPolicy, ServerPolicy};
use crate::resolver::{DnsExchangeFuture, ResolveFuture, Resolver, ResolverCache};
use crate::resources::NetworkRevision;
use ::hickory_resolver::proto::{
    op::{Message, Query, ResponseCode},
    rr::{Name, RData, Record, RecordType, rdata},
};
use parking_lot::Mutex;
use serde_json::json;
use std::{io, net::SocketAddr, sync::Arc};

mod defaults;
mod responses;
mod upstreams;

type Calls = Arc<Mutex<Vec<u8>>>;
type Handle = Arc<dyn Resolver>;

#[derive(Debug)]
struct Recorder(u8, Calls);

fn address(id: u8, port: u16) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, id], port))
}

impl Resolver for Recorder {
    fn resolve_location(&self, location: &NetLocation) -> ResolveFuture {
        let Recorder(id, calls) = self;
        calls.lock().push(*id);
        let addr = address(*id, location.port());
        Box::pin(async move { Ok(vec![addr]) })
    }

    fn exchange(&self, request: Vec<u8>) -> DnsExchangeFuture {
        let Self(id, calls) = self;
        calls.lock().push(*id);
        let wire = reply(*id, &request);
        Box::pin(async move { wire })
    }
}

fn reply(id: u8, request: &[u8]) -> io::Result<Vec<u8>> {
    let mut message = message::decode(request)?.into_response();
    let question = &message.queries[0];
    let name = question.name.clone();
    if id == 0 {
        message.metadata.response_code = ResponseCode::NXDomain;
    } else if matches!(question.query_type, RecordType::HTTPS | RecordType::SVCB) {
        let data = defaults::binding_data(question.query_type);
        message.add_answer(Record::from_rdata(name, 60, data));
    } else {
        let data = ip_data(question.query_type, id);
        message.add_answer(Record::from_rdata(name, 60, data));
    }
    message.to_vec().map_err(io::Error::other)
}

fn ip_data(kind: RecordType, id: u8) -> RData {
    if kind == RecordType::AAAA {
        RData::AAAA(rdata::AAAA(std::net::Ipv6Addr::LOCALHOST))
    } else {
        RData::A(rdata::A([192, 0, 2, id].into()))
    }
}

fn recorder(id: u8, calls: &Calls) -> Handle {
    Arc::new(Recorder(id, calls.clone()))
}
fn binding(calls: &Calls) -> Handle {
    let mut roles = Roles::default();
    roles.set(DnsRole::Direct, recorder(1, calls));
    roles.set(DnsRole::Proxy, recorder(2, calls));
    roles.set(DnsRole::Routing, recorder(3, calls));
    roles.set(DnsRole::ProxyBootstrap, recorder(4, calls));
    roles.bind(recorder(5, calls), recorder(6, calls))
}

fn request(name: &str, kind: RecordType) -> Vec<u8> {
    let mut message = Message::query();
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
    message.to_vec().unwrap()
}

fn target() -> NetLocation {
    NetLocation::from_str("service.example:443", None).unwrap()
}

#[tokio::test]
async fn block_precedes_fake_hosts_and_all_upstreams() {
    let calls = Calls::default();
    let base = DnsContext::new(Default::default(), binding(&calls)).unwrap();
    let hosts = serde_json::from_value(json!({"service.example":"192.0.2.10"})).unwrap();
    let context = base
        .with_hosts(Arc::new(hosts))
        .with_routing(|_| DnsRoute::Block);
    for kind in [
        RecordType::A,
        RecordType::AAAA,
        RecordType::HTTPS,
        RecordType::SVCB,
    ] {
        let bytes = request("service.example", kind);
        let response = context.exchange(bytes, false).await.unwrap().unwrap();
        let reply = message::decode(&response).unwrap();
        assert_eq!(reply.metadata.response_code, ResponseCode::Refused);
        assert!(reply.answers.is_empty());
    }
    assert!(calls.lock().is_empty());
}

#[tokio::test]
async fn intercepted_dns_selects_role_by_canonical_name_and_handles_non_ip_locally() {
    let calls = Calls::default();
    let context = DnsContext::real(binding(&calls)).with_routing(|name| match name {
        "direct.example" => DnsRoute::Direct,
        "proxy.example" => DnsRoute::Proxy,
        _ => DnsRoute::Unknown,
    });
    for name in ["DIRECT.Example.", "proxy.example", "undecided.example"] {
        for kind in [
            RecordType::A,
            RecordType::AAAA,
            RecordType::HTTPS,
            RecordType::SVCB,
        ] {
            check_record(&context, name, kind).await;
        }
    }
    assert_eq!(*calls.lock(), [1, 1, 2, 2, 3, 3]);
}

async fn check_record(context: &DnsContext, name: &str, kind: RecordType) {
    let bytes = context
        .exchange(request(name, kind), true)
        .await
        .unwrap()
        .unwrap();
    let reply = message::decode(&bytes).unwrap();
    assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
    assert_eq!(
        reply.answers.is_empty(),
        matches!(kind, RecordType::HTTPS | RecordType::SVCB)
    );
}

#[tokio::test]
async fn resolving_proxy_target_by_family_keeps_bootstrap_independent() {
    let calls = Calls::default();
    let bound = binding(&calls);
    let proxy = resolver_for(&bound, DnsRoute::Proxy);
    let v6 = proxy.resolve_family(&target(), true).await.unwrap();
    let v4 = proxy.resolve_family(&target(), false).await.unwrap();
    let bootstrap = proxy.proxy_bootstrap().unwrap();
    let endpoint = bootstrap.resolve_location(&target()).await.unwrap();
    assert_eq!(v6, ["[::1]:443".parse::<SocketAddr>().unwrap()]);
    assert_eq!(v4, [address(2, 443)]);
    assert_eq!(endpoint, [address(4, 443)]);
    assert_eq!(*calls.lock(), [2, 2, 4]);
}

fn candidate(id: u8, calls: &Calls, domains: &[&str], flags: (bool, bool)) -> Candidate {
    let policy = ServerPolicy {
        domains: domains.iter().map(|s| s.to_string()).collect(),
        skip_fallback: flags.0,
        final_query: flags.1,
    };
    Candidate::new(recorder(id, calls), &policy, IpStrategy::default()).unwrap()
}

fn group(calls: &Calls, policy: GroupPolicy, final_query: bool) -> Handle {
    let servers = vec![
        candidate(1, calls, &["full:other.example"], (false, false)),
        candidate(0, calls, &["domain:example"], (false, final_query)),
        candidate(2, calls, &["regexp:^unrelated"], (true, false)),
    ];
    Pool::build(servers, policy).unwrap()
}

async fn ask(resolver: &Handle) -> ResponseCode {
    let wire = request("service.example", RecordType::A);
    let reply = resolver.exchange(wire).await.unwrap();
    message::decode(&reply).unwrap().metadata.response_code
}

#[tokio::test]
async fn matching_dns_is_first_and_nxdomain_can_fall_back() {
    let calls = Calls::default();
    let resolver = group(&calls, GroupPolicy::default(), false);
    assert_eq!(ask(&resolver).await, ResponseCode::NoError);
    assert_eq!(*calls.lock(), [0, 1]);
}

#[tokio::test]
async fn final_query_and_disabled_fallback_limit_the_candidate_list() {
    for flags in [
        (true, false, false),
        (false, true, false),
        (false, false, true),
    ] {
        let calls = Calls::default();
        let policy = GroupPolicy {
            disable_fallback: flags.0,
            disable_fallback_if_match: flags.1,
            ..Default::default()
        };
        let resolver = group(&calls, policy, flags.2);
        assert_eq!(ask(&resolver).await, ResponseCode::NXDomain);
        assert_eq!(*calls.lock(), [0]);
    }
}

#[tokio::test]
async fn parallel_starts_reserve_but_prefers_the_matching_policy() {
    let calls = Calls::default();
    let policy = GroupPolicy {
        enable_parallel_query: true,
        ..Default::default()
    };
    let resolver = group(&calls, policy, false);
    let ips = resolver.resolve_location(&target()).await.unwrap();
    assert_eq!(ips, [address(0, 443)]);
    assert_eq!(*calls.lock(), [0, 1]);
}

#[tokio::test]
async fn network_change_replaces_resolver_and_invalidates_poll_cache() {
    let calls = Calls::default();
    let revision = NetworkRevision::default();
    revision.monitor_started();
    let count = Arc::new(std::sync::atomic::AtomicU8::new(1));
    let observed = calls.clone();
    let resolver = revision::native(&revision, move || {
        recorder(
            count.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            &observed,
        )
    });
    let mut cache = ResolverCache::new(resolver);
    for id in [1, 2] {
        let expected = address(id, 443);
        assert_eq!(cache.resolve_location(&target()).await.unwrap(), expected);
        assert_eq!(cache.resolve_location(&target()).await.unwrap(), expected);
        revision.advance();
    }
    assert_eq!(*calls.lock(), [1, 2]);
}

#[tokio::test]
async fn stale_generation_never_publishes_a_late_answer() {
    let revision = NetworkRevision::default();
    revision.monitor_started();
    let resolver = revision::native(&revision, || recorder(1, &Calls::default()));
    let old = resolver.resolve_location(&target());
    revision.advance();
    assert_eq!(old.await.unwrap_err().kind(), io::ErrorKind::Interrupted);
    assert_eq!(
        resolver.resolve_location(&target()).await.unwrap(),
        [address(1, 443)]
    );
}

fn compile(dns: serde_json::Value) -> io::Result<crate::config::ValidatedConfigs> {
    let json = fixture(dns);
    crate::config::create_server_configs(crate::config::load_config_str(&json.to_string())?)
}

fn fixture(dns: serde_json::Value) -> serde_json::Value {
    json!({
        "version":1,"dns":dns,
        "outbounds":{"edge":{"server":"proxy.example:8080","protocol":{"type":"http"}}},
        "inbounds":{"local":{"listen":"127.0.0.1:1080","protocol":{"type":"socks"},"routing":"main"}},
        "routing":{"main":{"default":{"type":"route","target":"edge"}}}
    })
}

#[test]
fn invalid_dns_paths_and_cycles_are_rejected_before_io() {
    for dns in [
        json!({"routing":"unknown"}),
        json!({"proxy":"a","groups":{"a":{"servers":"system"}}}),
        json!({"routing":"a","groups":{"a":{"servers":"udp://192.0.2.1"}}}),
        json!({"proxy_bootstrap":"a","groups":{"a":{"servers":"system"}}}),
        json!({"proxy_bootstrap":"a","groups":{"a":{"servers":{"url":"tcp://dns.example","bootstrap_url":"a"}}}}),
        json!({"direct":"a","groups":{"a":{"servers":{"url":"tcp://192.0.2.1","client_chain":"edge"}}}}),
        json!({"groups":{"a":{"servers":{"url":"tcp://192.0.2.1","domains":["regexp:["]}}}}),
    ] {
        assert!(compile(dns.clone()).is_err(), "{dns}");
    }
}

#[tokio::test]
async fn json_registry_separates_resolvers_including_the_bootstrap() {
    let validated = compile(document()).unwrap();
    let scope = crate::resources::test_support::new_scope(Default::default());
    let mut registry = build_dns_registry(validated.dns_groups, &scope)
        .await
        .unwrap();
    let inbound = registry.get_for_server(None);
    let direct = resolver_for(&inbound, DnsRoute::Direct);
    let proxy = resolver_for(&inbound, DnsRoute::Proxy);
    let routing = resolver_for(&inbound, DnsRoute::Unknown);
    let bootstrap = proxy.proxy_bootstrap().unwrap();
    for (resolver, id) in [(direct, 1), (proxy, 2), (routing, 2), (bootstrap, 3)] {
        let ips = resolver.resolve_location(&target()).await.unwrap();
        assert_eq!(ips, [address(id, 443)]);
    }
}

fn document() -> serde_json::Value {
    json!({
        "direct":"a","proxy":"b","routing":"b","proxy_bootstrap":"c",
        "groups":{
            "a":{"hosts":{"service.example":"192.0.2.1"},"servers":"udp://192.0.2.10"},
            "b":{"hosts":{"service.example":"192.0.2.2"},"servers":{"url":"tcp://192.0.2.11","client_chain":"edge"}},
            "c":{"hosts":{"service.example":"192.0.2.3"},"servers":"udp://192.0.2.12"}
        }
    })
}
