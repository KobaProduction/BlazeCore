use super::*;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::time::timeout;

fn nested() -> (ClientChainGroup, Catalog) {
    let (chain, catalog) = build(
        json!([
            {"client_group":"inner", "type":"least-load", "url":"https://probe.invalid/",
             "client_chains":[
                {"chain":[{"name":"a", "protocol":{"type":"direct"}}]},
                {"chain":[{"name":"b", "protocol":{"type":"direct"}}]}
             ]},
            {"client_group":"outer", "type":"least-load", "url":"https://probe.invalid/",
             "client_chain":"inner"}
        ]),
        json!("outer"),
    );
    (ClientChainGroup::new(vec![chain]), catalog)
}

fn assert_load(catalog: &Catalog, expected: usize) {
    let groups = &catalog.selection.automatic.0;
    let a = groups["inner"].active_load("a");
    let b = groups["inner"].active_load("b");
    assert_eq!(groups["outer"].active_load("inner"), expected);
    assert_eq!(a + b, expected);
    assert!(a <= 1 && b <= 1);
}

fn target(listener: &TcpListener) -> ResolvedLocation {
    let addr = listener.local_addr().unwrap();
    NetLocation::from_ip_addr(addr.ip(), addr.port()).into()
}

#[tokio::test]
async fn nested_load_follows_tcp_and_udp_without_tracking() {
    let (group, catalog) = nested();
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp = group
        .connect_tcp(target(&listener), &resolver)
        .await
        .unwrap();
    assert_load(&catalog, 1);
    check_socket(&tcp, &listener);
    for _ in 0..2 {
        timeout(
            Duration::from_secs(5),
            check_udp(&group, &catalog, &resolver),
        )
        .await
        .unwrap();
        assert_load(&catalog, 1);
    }
    drop(tcp);
    assert_load(&catalog, 0);
}

async fn check_udp(group: &ClientChainGroup, catalog: &Catalog, resolver: &Arc<dyn Resolver>) {
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = peer.local_addr().unwrap();
    let target = NetLocation::from_ip_addr(addr.ip(), addr.port()).into();
    let mut udp = group
        .connect_udp_with_info(resolver, target, Default::default())
        .await
        .unwrap();
    assert_load(catalog, 2);
    super::automatic::exchange(&mut udp, &peer).await;
}

fn check_socket(tcp: &TcpClientSetupResult, listener: &TcpListener) {
    assert_eq!(tcp.client_stream.peer_addr(), listener.local_addr().ok());
    #[cfg(target_os = "linux")]
    assert!(tcp.client_stream.plain_tcp().is_some());
}

#[tokio::test]
async fn background_and_interface_selection_never_reserve() {
    let (group, catalog) = nested();
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let path = group
        .select_group_path(Purpose::DnsDirectInterface, None)
        .unwrap();
    let probe = crate::control::url_test::BACKGROUND
        .scope((), group.connect_tcp(target(&listener), &resolver))
        .await
        .unwrap();
    assert_load(&catalog, 0);
    drop((path, probe));
}

#[test]
fn abandoned_udp_selection_releases_every_group() {
    let (group, catalog) = nested();
    let selected = group.select_udp(&FlowInfo::default()).unwrap();
    assert_load(&catalog, 1);
    drop(selected);
    assert_load(&catalog, 0);
}

fn socks(listener: &TcpListener) -> (ClientProxyChain, Catalog) {
    let address = listener.local_addr().unwrap().to_string();
    build(
        json!([{"client_group":"auto","type":"least-load","url":"https://probe.invalid/",
            "client_chain":{"name":"proxy","address":address,"protocol":{"type":"socks"}}}]),
        json!("auto"),
    )
}

#[tokio::test]
async fn cancelled_and_failed_setup_release_load() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (chain, catalog) = socks(&listener);
    let load = || catalog.selection.automatic.0["auto"].active_load("proxy");
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let remote = NetLocation::from_str("192.0.2.1:80", None).unwrap();
    let mut dial = Box::pin(chain.connect_tcp(remote.into(), &resolver));
    let accepted = tokio::select! {
        _ = &mut dial => panic!("SOCKS negotiation must wait for the proxy"),
        result = timeout(Duration::from_secs(5), listener.accept()) => result.unwrap().unwrap(),
    };
    assert_eq!(load(), 1);
    drop(dial);
    assert_eq!(load(), 0);
    drop(accepted);
    super::automatic::fail_handshake(listener, &chain).await;
    assert_eq!(load(), 0);
}
