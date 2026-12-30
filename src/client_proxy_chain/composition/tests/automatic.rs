use super::*;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{Instant, timeout};
#[tokio::test]
async fn forwarding_failure_rechecks_only_the_selected_automatic_group() {
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let address = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    let (chain, catalog) = automatic_fixture(&address);
    let now = schedule(&catalog);
    fail_handshake(listener, &chain).await;
    let automatic = &catalog.selection.automatic;
    assert_eq!(
        automatic.0["auto"].due_members(now + Duration::from_secs(1)),
        Some(0..2)
    );
    assert!(
        automatic.0["other"]
            .due_members(now + Duration::from_secs(1))
            .is_none()
    );
}
fn automatic_fixture(address: &str) -> (ClientProxyChain, Catalog) {
    let member =
        |name| json!({"name":name,"chain":[{"address":address,"protocol":{"type":"socks"}}]});
    build(
        json!([
            {"client_group":"auto","type":"url-test","url":"http://probe.invalid/",
             "client_chains":[member("a"),member("b")]},
            {"client_group":"other","type":"url-test","url":"http://probe.invalid/",
             "client_chains":[member("c"),member("d")]},
            {"client_group":"out","type":"selector","default":"auto",
             "client_chains":[{"chain":["auto"]},{"chain":["other"]}]}
        ]),
        json!("out"),
    )
}
fn schedule(catalog: &Catalog) -> Instant {
    let automatic = &catalog.selection.automatic;
    for (member, delay) in [("a", 1), ("b", 100), ("c", 1), ("d", 100)] {
        automatic.record(member, "http://probe.invalid/", Some(delay));
    }
    let now = Instant::now();
    for group in automatic.0.values() {
        assert_eq!(group.due_members(now), Some(0..2));
        assert!(group.due_members(now + Duration::from_secs(1)).is_none());
    }
    now
}
pub(super) async fn fail_handshake(listener: TcpListener, chain: &ClientProxyChain) {
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let target = NetLocation::from_str("192.0.2.1:80", None).unwrap();
    let peer = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut greeting = [0; 3];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        stream.shutdown().await.unwrap();
    };
    let (_, result) = timeout(Duration::from_secs(5), async {
        tokio::join!(peer, chain.connect_tcp(target.into(), &resolver))
    })
    .await
    .unwrap();
    let error = result
        .err()
        .expect("peer must close during SOCKS negotiation");
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
}

fn mixed() -> (ClientProxyChain, Catalog) {
    build(
        json!([{"client_group":"out", "type":"url-test", "url":"http://probe.invalid/", "tolerance":10,
        "client_chains":[
            {"name":"short", "chain":[{"name":"a", "address":"192.0.2.1:80", "protocol":{"type":"http"}}]},
            {"name":"long", "chain":[
                {"name":"b", "address":"192.0.2.2:80", "protocol":{"type":"http"}},
                {"name":"c", "address":"192.0.2.3:80", "protocol":{"type":"vless", "user_id":"550e8400-e29b-41d4-a716-446655440000"}}
            ]}
        ]}]),
        json!("out"),
    )
}
#[test]
fn url_test_selects_complete_mixed_length_members_by_chain_label() {
    let (chain, catalog) = mixed();
    let automatic = &catalog.selection.automatic;
    automatic.record("short", "http://probe.invalid/", Some(10));
    automatic.record("long", "http://probe.invalid/", Some(100));
    let short = chain.select(false).unwrap().into_owned();
    assert_eq!(short.num_hops(), 1);
    assert_eq!(short.origin(0).unwrap().name.as_ref(), "a");
    automatic.record("short", "http://probe.invalid/", Some(100));
    automatic.record("long", "http://probe.invalid/", Some(10));
    let long = chain.select(false).unwrap().into_owned();
    assert_long(&long);
    automatic.record("short", "http://probe.invalid/", Some(1));
    automatic.record("long", "http://probe.invalid/", Some(100));
    let chosen = chain.select(false).unwrap();
    assert_eq!(chosen.origin(0).unwrap().name.as_ref(), "a");
    assert_eq!(chain.select(true).unwrap().num_hops(), 2);
}
fn assert_long(long: &SelectedPath) {
    assert_eq!(long.num_hops(), 2);
    for (hop, name) in ["b", "c"].into_iter().enumerate() {
        let origin = long.origin(hop).unwrap();
        assert_eq!(origin.name.as_ref(), name);
        assert_eq!(origin.path[0], ("out".into(), "long".into()));
    }
}
#[tokio::test]
async fn forwarding_and_carrier_demand_wake_nested_lazy_groups() {
    timeout(Duration::from_secs(5), async {
        for activity in ["tcp", "udp", "carrier"] {
            wake(activity).await;
        }
    })
    .await
    .unwrap();
}
async fn wake(activity: &str) {
    let (chain, catalog) = lazy_groups();
    let due = schedule_lazy(&catalog);
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let target = loopback(listener.local_addr().unwrap().port());
    demand(activity, &chain, &listener, target.clone()).await;
    for group in catalog.selection.automatic.0.values() {
        assert!(group.due_members(due).is_some());
        assert!(group.due_members(due + Duration::from_secs(1)).is_none());
    }
    drop(listener);
    if activity == "tcp" {
        failed_demand(&chain, &catalog, target, due).await;
    }
}
fn nested_fallback() -> (ClientProxyChain, Catalog) {
    build(
        json!([
            {"client_group":"inner", "type":"round-robin", "url":"http://inner.invalid/",
             "client_chains":[
                {"chain":[{"name":"tcp", "address":"192.0.2.1:8080", "protocol":{"type":"http"}}]},
                {"chain":[{"name":"udp", "protocol":{"type":"direct"}}]}
             ]},
            {"client_group":"outer", "type":"fallback", "url":"http://outer.invalid/",
             "fallback":"reserve", "client_chains":[
                {"chain":["inner"]}, {"chain":[{"name":"reserve", "protocol":{"type":"direct"}}]}
             ]}
        ]),
        json!("outer"),
    )
}

#[test]
fn healthy_tcp_probe_cannot_hide_a_nested_udp_outage_from_fallback() {
    let (chain, catalog) = nested_fallback();
    let groups = &catalog.selection.automatic;
    groups.record("tcp", "http://inner.invalid/", Some(1));
    groups.record("udp", "http://inner.invalid/", None);
    groups.record("inner", "http://outer.invalid/", Some(1));
    groups.record("reserve", "http://outer.invalid/", Some(2));
    let selected = |udp| {
        chain
            .select(udp)
            .unwrap()
            .origin(0)
            .unwrap()
            .name
            .to_string()
    };
    assert_eq!(selected(false), "tcp");
    assert_eq!(selected(true), "reserve");
    groups.record("udp", "http://inner.invalid/", Some(1));
    assert_eq!(selected(true), "udp");
}

fn lazy_groups() -> (ClientProxyChain, Catalog) {
    build(
        json!([
            {"client_group":"inner", "type":"url-test", "url":"http://probe.invalid/", "interval":10,
             "client_chain":{"name":"local", "protocol":{"type":"direct"}}},
            {"client_group":"outer", "type":"url-test", "url":"http://probe.invalid/", "interval":10,
             "client_chain":"inner"}
        ]),
        json!("outer"),
    )
}
async fn demand(
    activity: &str,
    chain: &ClientProxyChain,
    listener: &TcpListener,
    target: ResolvedLocation,
) {
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    if activity == "carrier" {
        chain.record_carrier_demand();
    } else if activity == "udp" {
        udp_demand(chain, &resolver).await;
    } else {
        drop(chain.connect_tcp(target.clone(), &resolver).await.unwrap());
        drop(listener.accept().await.unwrap());
    }
}
async fn udp_demand(chain: &ClientProxyChain, resolver: &Arc<dyn Resolver>) {
    let peer = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let udp_target = loopback(peer.local_addr().unwrap().port());
    let mut stream = chain
        .connect_udp_bidirectional(resolver, udp_target)
        .await
        .unwrap();
    exchange(&mut stream, &peer).await;
}
pub(super) async fn exchange(
    stream: &mut Box<dyn AsyncMessageStream>,
    peer: &tokio::net::UdpSocket,
) {
    use crate::async_stream::AsyncReadMessage;
    write_demand(stream).await;
    let mut bytes = [0; 32];
    let (size, source) = peer.recv_from(&mut bytes).await.unwrap();
    assert_eq!(&bytes[..size], b"demand");
    peer.send_to(b"reply", source).await.unwrap();
    let mut buf = tokio::io::ReadBuf::new(&mut bytes);
    futures::future::poll_fn(|cx| std::pin::Pin::new(&mut *stream).poll_read_message(cx, &mut buf))
        .await
        .unwrap();
    assert_eq!(buf.filled(), b"reply");
}
async fn write_demand(stream: &mut Box<dyn AsyncMessageStream>) {
    use crate::async_stream::AsyncWriteMessage;
    futures::future::poll_fn(|cx| {
        std::pin::Pin::new(&mut *stream).poll_write_message(cx, b"demand")
    })
    .await
    .unwrap();
}
async fn failed_demand(
    chain: &ClientProxyChain,
    catalog: &Catalog,
    target: ResolvedLocation,
    due: Instant,
) {
    let groups = &catalog.selection.automatic.0;
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let error = chain
        .connect_tcp(target.clone(), &resolver)
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
    for group in groups.values() {
        assert!(group.due_members(due + Duration::from_secs(1)).is_some());
    }
    let background = crate::control::url_test::BACKGROUND
        .scope((), async { chain.connect_tcp(target, &resolver).await })
        .await;
    assert!(background.is_err());
    for group in groups.values() {
        assert!(group.due_members(due + Duration::from_secs(2)).is_none());
    }
}

fn incumbent_fixture() -> (ClientProxyChain, Catalog) {
    build(
        json!([{"client_group":"out","type":"url-test","url":"http://192.0.2.1/","tolerance":50,"client_chains":[
            {"chain":[{"name":"a","address":"192.0.2.1:80","protocol":{"type":"http"}}]},
            {"chain":[{"name":"b","address":"192.0.2.2:80","protocol":{"type":"http"}}]}
        ]}]),
        json!(["out", {"address":"192.0.2.3:80","protocol":{"type":"vless","user_id":"550e8400-e29b-41d4-a716-446655440000"}}]),
    )
}
#[test]
fn nonterminal_url_test_keeps_tcp_and_udp_incumbents_separate() {
    let (chain, catalog) = incumbent_fixture();
    let tree = chain.composition().unwrap();
    let automatic = &catalog.selection.automatic;
    automatic.record("a", "http://192.0.2.1/", Some(100));
    automatic.record("b", "http://192.0.2.1/", Some(120));
    assert_member(tree, false, "a");
    automatic.record("a", "http://192.0.2.1/", Some(120));
    automatic.record("b", "http://192.0.2.1/", Some(100));
    assert_member(tree, true, "b");
    assert_member(tree, false, "a");
}
fn assert_member(tree: &Composition, udp: bool, name: &str) {
    assert_eq!(
        tree.select(udp).unwrap().origin(0).unwrap().name.as_ref(),
        name
    );
}
fn sample_fixture() -> (ClientProxyChain, Catalog) {
    build(
        json!([{"client_group":"out","type":"url-test","url":"http://192.0.2.1/","client_chains":[
            {"chain":[{"name":"primary","address":"192.0.2.10:80","protocol":{"type":"http"}}]},
            {"chain":[{"name":"backup","address":"192.0.2.11:80","protocol":{"type":"http"}}]}
        ]}]),
        json!([{"pool":[
                {"address":"192.0.2.50:80","protocol":{"type":"http"}},
                {"address":"192.0.2.51:80","protocol":{"type":"http"}}
            ]}, "out", "out"]),
    )
}
#[test]
fn url_test_uses_group_samples_across_callers_without_overriding_round_robin() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (chain, catalog) = sample_fixture();
    let other = crate::tcp::chain_builder::try_build_client_proxy_chain(
        catalog.route("out").unwrap().hops,
        Arc::new(crate::resolver::NativeResolver::new()),
        &resources,
    )
    .unwrap();
    let automatic = &catalog.selection.automatic;
    automatic.record("primary", "http://192.0.2.1/", Some(100));
    automatic.record("backup", "http://192.0.2.1/", Some(1));
    assert_eq!(chain.select_indices(false).unwrap(), [0, 1, 1]);
    assert_eq!(chain.select_indices(false).unwrap(), [1, 1, 1]);
    assert_eq!(other.select_indices(false).unwrap(), [1]);
    assert_eq!(catalog.selection.automatic.0.len(), 1);
}

fn loopback(port: u16) -> ResolvedLocation {
    NetLocation::from_ip_addr("127.0.0.1".parse().unwrap(), port).into()
}

fn schedule_lazy(catalog: &Catalog) -> Instant {
    let groups = &catalog.selection.automatic.0;
    let start = Instant::now();
    let due = start + Duration::from_secs(10);
    for group in groups.values() {
        assert!(group.due_members(start).is_some());
        assert!(group.due_members(due).is_none());
    }
    due
}
