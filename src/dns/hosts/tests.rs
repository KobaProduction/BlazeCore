use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use hickory_resolver::proto::op::{Edns, Query};
use hickory_resolver::proto::rr::Name;
use serde_json::json;

use crate::dns::{DnsContext, build_dns_registry};

fn hosts(json: &str) -> StaticHosts {
    serde_json::from_str(json).unwrap()
}

fn request(name: &str, kind: RecordType) -> Message {
    let mut request = Message::query();
    request.metadata.id = 123;
    request.metadata.recursion_desired = true;
    request.metadata.checking_disabled = true;
    request.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
    request
}

#[test]
fn hosts_validate_normalize_and_round_trip() {
    let table = hosts(MIXED);
    let expected =
        ["192.0.2.2", "2001:db8::1", "192.0.2.1"].map(|ip| ip.parse::<IpAddr>().unwrap());
    assert_eq!(table.lookup("MIXED.EXAMPLE").unwrap(), expected);
    assert_eq!(
        table.lookup("single.").unwrap()[0],
        "192.0.2.2".parse::<IpAddr>().unwrap()
    );
    let table: StaticHosts = serde_json::from_str(&serde_json::to_string(&table).unwrap()).unwrap();
    assert_eq!(table.lookup("mixed.example.").unwrap(), expected);
    for json in INVALID {
        assert!(
            serde_json::from_str::<StaticHosts>(json).is_err(),
            "accepted {json}"
        );
    }
}
const MIXED: &str = r#"{
  "MiXeD.Example.": [
    "192.0.2.2",
    "2001:db8::1",
    "192.0.2.1",
    "192.0.2.2"
  ],
  "single": "192.0.2.2"
}"#;
const INVALID: [&str; 19] = [
    r#"{"example": []}"#,
    r#"{"example": null}"#,
    r#"{"example": "bogus"}"#,
    r#"{"example": 123}"#,
    r#"{"example": ["192.0.2.1", "invalid"]}"#,
    r#"{"example": "0.0.0.0"}"#,
    r#"{"example": "::"}"#,
    r#"{"example": "::ffff:0.0.0.0"}"#,
    r#"{"*.example":"192.0.2.1"}"#,
    r#"{"":"192.0.2.1"}"#,
    r#"{"127.0.0.1":"192.0.2.1"}"#,
    r#"{"bad_name": "192.0.2.1"}"#,
    r#"{"foo..bar": "192.0.2.1"}"#,
    r#"{"-example":"192.0.2.1"}"#,
    r#"{"example..": "192.0.2.1"}"#,
    "null",
    "[]",
    r#"{
  "example": "192.0.2.1",
  "EXAMPLE.": "192.0.2.2"
}"#,
    r#"{"example":"192.0.2.1","example":"192.0.2.2"}"#,
];
#[derive(Debug, Default)]
struct Fallback {
    lookups: AtomicUsize,
    exchanges: AtomicUsize,
    deadlines: AtomicUsize,
}

impl Resolver for Fallback {
    fn resolve_location(&self, _: &NetLocation) -> ResolveFuture {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(vec!["192.0.2.99:99".parse().unwrap()]) })
    }

    fn exchange(&self, bytes: Vec<u8>) -> DnsExchangeFuture {
        self.exchanges.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move { Ok(bytes) })
    }

    fn exchange_with_deadline(&self, bytes: Vec<u8>, _: tokio::time::Instant) -> DnsExchangeFuture {
        self.deadlines.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move { Ok(bytes) })
    }
}

#[tokio::test]
async fn hosts_connection_lookup_preserves_all_candidates_and_ports_without_fallback() {
    let fallback = Arc::new(Fallback::default());
    let resolver = HostsResolver::wrap(
        Arc::new(hosts(
            r#"{"proxy.test": ["47.238.193.242", "2001:db8::1", "47.238.137.75", "47.238.193.242"]}"#,
        )),
        fallback.clone(),
    );
    proxy_addresses(&resolver).await;
    assert_eq!(fallback.lookups.load(Ordering::SeqCst), 0);
    resolver
        .resolve_location(&NetLocation::from_str("other.test:443", None).unwrap())
        .await
        .unwrap();
    assert_eq!(fallback.lookups.load(Ordering::SeqCst), 1);
}
async fn proxy_addresses(resolver: &Arc<dyn Resolver>) {
    for name in ["proxy.test", "PrOxY.TeSt."] {
        for port in [0, 443, 8443] {
            let location = NetLocation::new(crate::address::Address::Hostname(name.into()), port);
            let addresses = resolver.resolve_location(&location).await.unwrap();
            let expected = ["47.238.193.242", "2001:db8::1", "47.238.137.75"]
                .map(|ip| SocketAddr::new(ip.parse().unwrap(), port));
            assert_eq!(addresses, expected);
            assert_eq!(location.address().hostname(), Some(name));
        }
    }
}
mod mapped;
#[tokio::test]
async fn hosts_exchange_answers_both_families_and_nodata_without_fallback() {
    mapped::answers().await;
}
fn groups(config: serde_json::Value) -> Vec<crate::config::ExpandedDnsGroup> {
    crate::config::create_server_configs(serde_json::from_value(config).unwrap())
        .unwrap()
        .dns_groups
}

mod malformed;
#[tokio::test]
async fn hosts_malformed_mapped_queries_never_fall_through() {
    malformed::reject().await;
}
mod refresh;
#[tokio::test]
async fn hosts_survive_backend_refresh_without_using_it() {
    refresh::exercise().await;
}
mod registry;
#[tokio::test]
async fn hosts_only_inline_and_default_maps_share_native_fallback_without_leaking() {
    registry::defaults().await;
}

#[tokio::test]
async fn hosts_registry_covers_native_pooled_mixed_and_fake_resolvers() {
    registry::variants().await;
}

#[tokio::test]
async fn hosts_bootstrap_and_reload_remain_scoped() {
    registry::reload().await;
}
#[tokio::test]
async fn hosts_static_answers_obey_tcp_framing_udp_limits_and_prechecks() {
    let resources = crate::resources::test_support::new_scope(Default::default());

    let ips: Vec<_> = (1..=100).map(|last| format!("192.0.2.{last}")).collect();
    for fake in [false, true] {
        let registry = build_dns_registry(
            groups(json!([{
                "dns_group": "static", "dns_servers": "udp://127.0.0.1:9", "fake_ip": fake,
                "hosts": {"large.test": ips}
            }])),
            &resources,
        )
        .await
        .unwrap();
        let resolver = registry.get_by_name("static").unwrap();
        let context = resolver
            .fake_dns_context()
            .unwrap_or_else(|| Arc::new(DnsContext::real(resolver)));
        check_frames(&context).await;
    }
}
async fn check_frames(context: &Arc<DnsContext>) {
    frames(context).await;
    prechecks(context).await;
    assert!(
        context
            .exchange(vec![1, 2, 3], true)
            .await
            .unwrap()
            .is_none()
    );
}
async fn frames(context: &Arc<DnsContext>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let bytes = request("large.test", RecordType::A).to_vec().unwrap();
    let udp = context
        .exchange(bytes.clone(), false)
        .await
        .unwrap()
        .unwrap();
    assert!(udp.len() <= 512);
    assert!(Message::from_vec(&udp).unwrap().metadata.truncation);
    let mut tcp = context.tcp_stream();
    tcp.write_u16(bytes.len() as u16).await.unwrap();
    tcp.write_all(&bytes).await.unwrap();
    let length = tcp.read_u16().await.unwrap();
    let mut reply = vec![0; length as usize];
    tcp.read_exact(&mut reply).await.unwrap();
    let answer = Message::from_vec(&reply).unwrap();
    assert_eq!(answer.answers.len(), 100);
    assert!(!answer.metadata.truncation);
}
async fn prechecks(context: &DnsContext) {
    for (mutation, expected) in [
        (0, ResponseCode::FormErr),
        (1, ResponseCode::BADVERS),
        (2, ResponseCode::Refused),
    ] {
        let query = mutated(mutation);
        let answer = context
            .exchange(query.to_vec().unwrap(), true)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            u16::from(Message::from_vec(&answer).unwrap().metadata.response_code),
            u16::from(expected)
        );
    }
}
fn mutated(mutation: u8) -> Message {
    let mut query = request("large.test", RecordType::A);
    match mutation {
        0 => query.queries.clear(),
        1 => {
            let mut edns = Edns::new();
            edns.set_version(1);
            query.edns = Some(edns);
        }
        _ => query.metadata.op_code = hickory_resolver::proto::op::OpCode::Update,
    }
    query
}
#[tokio::test]
async fn hosts_candidates_reach_real_socket_with_first_address_unavailable() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    use crate::tcp::chain_builder::build_direct_chain_group;
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let fallback = Arc::new(Fallback::default());
    let resolver = candidates(&fallback);
    let chain = build_direct_chain_group(resolver.clone(), &resources);
    let target = NetLocation::from_str(&format!("proxy.invalid:{port}"), None).unwrap();
    let (result, accepted) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(
            chain.connect_tcp(target.into(), &resolver),
            listener.accept()
        )
    })
    .await
    .unwrap();
    assert!(result.is_ok());
    assert!(accepted.is_ok());
    assert_eq!(fallback.lookups.load(Ordering::SeqCst), 0);
}
fn candidates(fallback: &Arc<Fallback>) -> Arc<dyn Resolver> {
    HostsResolver::wrap(
        Arc::new(hosts(r#"{"proxy.invalid": ["::1", "127.0.0.1"]}"#)),
        fallback.clone(),
    )
}
