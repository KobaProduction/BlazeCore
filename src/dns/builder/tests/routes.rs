use super::*;
use hickory_resolver::net::runtime::RuntimeProvider;

#[derive(Debug)]
struct Bootstrap(tokio::sync::mpsc::UnboundedSender<String>);
impl Resolver for Bootstrap {
    fn resolve_location(
        &self,
        location: &crate::address::NetLocation,
    ) -> crate::resolver::ResolveFuture {
        self.0.send(location.to_string()).unwrap();
        Box::pin(std::future::pending())
    }
}
use crate::resources::ResourceScope;
use hickory_resolver::proto::op::{Message, Query};
use hickory_resolver::proto::rr::{Name, RData, Record, RecordType, rdata};
use serde_json::json;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::task::AbortOnDropHandle;
pub(super) async fn bootstrap() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let validated = proxy_config();
    let (sent, mut calls) = tokio::sync::mpsc::unbounded_channel();
    let mut registry = DnsRegistry::new(&resources);
    registry.register("system".into(), Arc::new(Bootstrap(sent)));
    let provider = provider(&validated, &registry, &resources).await;
    tokio::select! {
        _result = provider.connect_tcp("192.0.2.53:53".parse().unwrap(), None, None) => {
            panic!("connection finished before using configured bootstrap: {:?}", _result.err());
        }
        _call = tokio::time::timeout(Duration::from_secs(5), calls.recv()) => {
            assert_eq!(_call.unwrap().unwrap(), "private-proxy.invalid:80");
        }
    }
}
fn proxy_config() -> crate::config::ValidatedConfigs {
    let configs = serde_json::from_value(serde_json::json!([
        {
            "client_group": "out",
            "client_chains": [{
                "address": "private-proxy.invalid:80",
                "protocol": {"type": "http"}
            }]
        },
        {
            "dns_group": "dns",
            "dns_servers": [{
                "url": "tcp://192.0.2.53",
                "bootstrap_url": "system",
                "client_chain": "out"
            }]
        }
    ]))
    .unwrap();
    crate::config::create_server_configs(configs).unwrap()
}
async fn provider(
    validated: &crate::config::ValidatedConfigs,
    registry: &DnsRegistry,
    resources: &Arc<ResourceScope>,
) -> crate::dns::proxy_runtime::ProxyRuntimeProvider {
    let spec = &validated
        .dns_groups
        .iter()
        .find(|group| group.name == "dns")
        .unwrap()
        .specs[0];
    let (_, plan) = build_entry_and_plan(spec, registry, &mut FxHashMap::default())
        .await
        .unwrap();
    let plan = plan.unwrap();
    crate::dns::proxy_runtime::ProxyRuntimeProvider::with_bootstrap(
        plan.chain_group,
        plan.bootstrap_resolver,
        Duration::from_secs(2),
        resources,
    )
}
async fn socks_hop(stream: &mut tokio::net::TcpStream, hop: SocketAddr) {
    let mut greeting = [0; 3];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    stream.write_all(&[5, 0]).await.unwrap();
    let mut connect = [0; 10];
    stream.read_exact(&mut connect).await.unwrap();
    let std::net::IpAddr::V4(ip) = hop.ip() else {
        panic!()
    };
    assert_eq!(&connect[..4], &[5, 1, 0, 1]);
    assert_eq!(&connect[4..8], &ip.octets());
    assert_eq!(&connect[8..], &hop.port().to_be_bytes());
    stream
        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
        .await
        .unwrap();
}

async fn peer(listener: TcpListener, hops: Vec<SocketAddr>, names: &[&str], tag: u8) {
    let (mut stream, _) = listener.accept().await.unwrap();
    for hop in hops {
        socks_hop(&mut stream, hop).await;
    }
    for name in names {
        answer(&mut stream, name, tag).await;
    }
}
async fn answer(stream: &mut tokio::net::TcpStream, name: &str, tag: u8) {
    let size = stream.read_u16().await.unwrap();
    let mut bytes = vec![0; size as usize];
    stream.read_exact(&mut bytes).await.unwrap();
    let mut reply = Message::from_vec(&bytes).unwrap().into_response();
    assert_eq!(reply.queries[0].name().to_ascii(), name);
    assert_eq!(reply.queries[0].query_type, RecordType::A);
    reply.add_answer(Record::from_rdata(
        reply.queries[0].name().clone(),
        0,
        RData::A(rdata::A::new(203, 0, 113, tag)),
    ));
    let bytes = reply.to_vec().unwrap();
    stream.write_u16(bytes.len() as u16).await.unwrap();
    stream.write_all(&bytes).await.unwrap();
}
async fn query(resolver: &Arc<dyn Resolver>, name: &str, tag: u8) {
    let mut request = Message::query();
    request.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    let bytes = resolver.exchange(request.to_vec().unwrap()).await.unwrap();
    let reply = Message::from_vec(&bytes).unwrap();
    assert_eq!(reply.answers.len(), 1);
    assert_eq!(
        reply.answers[0].data,
        RData::A(rdata::A::new(203, 0, 113, tag))
    );
}
pub(super) async fn reconnect() {
    tokio::time::timeout(Duration::from_secs(10), exercise())
        .await
        .unwrap();
}
fn address(listener: &TcpListener) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], listener.local_addr().unwrap().port()))
}
async fn exercise() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let trap = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let short = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let long = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let target = address(&trap);
    let downstream: SocketAddr = "192.0.2.2:1080".parse().unwrap();
    let (mut owner, registry) =
        activate(config(&short, &long, target, downstream), &resources).await;
    let resolver = registry.get_by_name("dns").unwrap();
    let short_peer = short_server(short, target);
    let long_peer = long_server(long, downstream, target);
    query(&resolver, "before.test.", 1).await;
    owner.select("dns-route", "long").unwrap();
    query(&resolver, "pinned.test.", 1).await;
    short_peer.await.unwrap();
    query(&resolver, "reconnected.test.", 2).await;
    long_peer.await.unwrap();
    check_trap(trap).await;
}
async fn check_trap(trap: TcpListener) {
    assert!(
        tokio::time::timeout(Duration::from_millis(20), trap.accept())
            .await
            .is_err()
    );
}
async fn activate(
    mut validated: crate::config::ValidatedConfigs,
    resources: &Arc<ResourceScope>,
) -> (crate::control::selection::SelectionOwner, DnsRegistry) {
    let mut owner = crate::control::selection::SelectionOwner::new(None).unwrap();
    owner
        .activate(validated.catalog.take().unwrap().selection)
        .unwrap();
    let registry = build_dns_registry(validated.dns_groups, resources)
        .await
        .unwrap();
    (owner, registry)
}
fn config(
    short: &TcpListener,
    long: &TcpListener,
    target: SocketAddr,
    downstream: SocketAddr,
) -> crate::config::ValidatedConfigs {
    crate::config::create_server_configs(serde_json::from_value(json!([
            {"client_group":"dns-route", "type":"selector", "default":"short", "client_chains":[
                {"name":"short", "chain":[{"address":address(short).to_string(), "protocol":{"type":"socks"}}]},
                {"name":"long", "chain":[
                    {"address":address(long).to_string(), "protocol":{"type":"socks"}},
                    {"address":downstream.to_string(), "protocol":{"type":"socks"}}
                ]}
            ]},
            {"dns_group":"dns", "dns_servers":[{
                "url":format!("tcp://{target}"), "client_chain":"dns-route", "attempts":1, "timeout_secs":2
            }]}
        ])).unwrap()).unwrap()
}
fn short_server(short: TcpListener, target: SocketAddr) -> AbortOnDropHandle<()> {
    AbortOnDropHandle::new(tokio::spawn(async move {
        peer(short, vec![target], &["before.test.", "pinned.test."], 1).await;
    }))
}
fn long_server(
    long: TcpListener,
    downstream: SocketAddr,
    target: SocketAddr,
) -> AbortOnDropHandle<()> {
    AbortOnDropHandle::new(tokio::spawn(async move {
        peer(long, vec![downstream, target], &["reconnected.test."], 2).await;
    }))
}
