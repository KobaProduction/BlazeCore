use super::*;
use crate::resources::ResourceScope;
use hickory_resolver::config::{ConnectionConfig, NameServerConfig};
use hickory_resolver::proto::{
    op::{Message, Query},
    rr::{Name, RecordType},
};
use tokio::io::AsyncReadExt;

use std::net::SocketAddr;
#[cfg(target_os = "linux")]
#[tokio::test]
async fn native_preflight_checks_managed_bootstrap_instead_of_os_dns() {
    const CHILD: &str = "BLAZECORE_NATIVE_PREFLIGHT_TEST";
    if std::env::var_os(CHILD).is_none() {
        blazecore_test_support::isolated::run_isolated(
            "dns::system::tests::native_preflight_checks_managed_bootstrap_instead_of_os_dns",
            CHILD,
            "1",
        );
        return;
    }
    managed().await;
}
#[cfg(target_os = "linux")]
fn policy(endpoint: SocketAddr) -> Arc<crate::socket_policy::LinuxSocketPolicy> {
    crate::socket_policy::LinuxSocketPolicy::new(
        "tun-test".into(),
        1,
        1,
        vec!["10.233.0.1/30".parse().unwrap()],
        vec![endpoint],
    )
    .unwrap()
}
#[cfg(target_os = "linux")]
async fn managed() {
    let (os_endpoints, endpoint) = endpoints();
    let policy = policy(endpoint);
    let egress = crate::socket_util::EgressSockets::ManagedLinux(policy.clone());
    let resources = crate::resources::test_support::new_scope(Default::default());
    let clock = Arc::default();
    let factory = crate::tcp::chain_builder::ClientTransportFactory::new(
        &resources,
        crate::thread_util::WorkerCount::STANDALONE,
        &clock,
        &egress,
    );
    let bootstrap = crate::dns::controlled_bootstrap_for(&[endpoint], &factory).unwrap();
    policy.set_bootstrap(&bootstrap).unwrap();
    verify(os_endpoints, endpoint, &egress).await;
}
#[cfg(target_os = "linux")]
async fn verify(
    os_endpoints: Vec<IpNetwork>,
    endpoint: SocketAddr,
    egress: &crate::socket_util::EgressSockets,
) {
    SystemResolver::check_native_configuration(os_endpoints.into(), egress)
        .await
        .unwrap();
    let error = SystemResolver::check_native_configuration(
        Arc::from([IpNetwork::from(endpoint.ip())]),
        egress,
    )
    .await
    .unwrap_err();
    assert!(
        error.to_string().contains("system DNS endpoint overlaps"),
        "{error}"
    );
}
#[cfg(target_os = "linux")]
fn endpoints() -> (Vec<IpNetwork>, SocketAddr) {
    let (config, _) = discover().unwrap();
    let os_endpoints: Vec<_> = config
        .name_servers
        .iter()
        .map(|server| IpNetwork::from(server.ip.to_canonical()))
        .collect();
    let endpoint = ["192.0.2.53:53", "198.51.100.53:53"]
        .into_iter()
        .map(|value| value.parse::<std::net::SocketAddr>().unwrap())
        .find(|endpoint| {
            !os_endpoints
                .iter()
                .any(|range| range.contains(endpoint.ip()))
        })
        .unwrap();
    (os_endpoints, endpoint)
}
#[tokio::test]
async fn cached_system_exchange_retains_partial_at_caller_deadline() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (tcp, udp) = crate::dns::bind_tcp_and_udp().await;
    let addr = udp.local_addr().unwrap();
    let server = tokio::spawn(partial(tcp, udp));
    let system = system(&resources, addr).await;
    assert_reply(&system).await;
    server.abort();
    let _ = server.await;
}
async fn partial(tcp: tokio::net::TcpListener, udp: tokio::net::UdpSocket) {
    let mut bytes = [0; 2048];
    let (len, peer) = udp.recv_from(&mut bytes).await.unwrap();
    let mut response = Message::from_vec(&bytes[..len]).unwrap().into_response();
    response.metadata.truncation = true;
    udp.send_to(&response.to_vec().unwrap(), peer)
        .await
        .unwrap();
    let (mut stream, _) = tcp.accept().await.unwrap();
    let len = stream.read_u16().await.unwrap();
    let mut request = vec![0; len as usize];
    stream.read_exact(&mut request).await.unwrap();
    std::future::pending::<()>().await;
}
async fn system(resources: &Arc<ResourceScope>, addr: SocketAddr) -> SystemResolver {
    let lookup: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let raw = raw(resources, lookup.clone(), addr);
    let system = SystemResolver::new(
        lookup,
        Arc::from([]),
        Duration::from_secs(1),
        &super::super::runtime::RuntimeDns::standalone(resources),
    );
    *system.snapshot.cached.lock().await = Some(Snapshot {
        checkpoint: resources.network_revision().checkpoint(),
        loaded: Instant::now(),
        exchange: Arc::new(raw),
    });
    system
}
fn raw(
    resources: &Arc<ResourceScope>,
    lookup: Arc<dyn Resolver>,
    addr: SocketAddr,
) -> RawDnsExchange {
    let provider = ProxyRuntimeProvider::with_bootstrap(
        Arc::new(crate::tcp::chain_builder::build_direct_chain_group(
            lookup.clone(),
            resources,
        )),
        lookup.clone(),
        Duration::from_secs(1),
        resources,
    );
    let connections = [ConnectionConfig::udp(), ConnectionConfig::tcp()].map(|mut config| {
        config.port = addr.port();
        config
    });
    RawDnsExchange::new(
        vec![NameServerConfig::new(addr.ip(), true, connections.to_vec())],
        provider,
        ResolverOpts::default(),
    )
}
async fn assert_reply(system: &SystemResolver) {
    let mut request = Message::query();
    request.metadata.id = 17;
    request.add_query(Query::query(
        Name::from_ascii("partial.test.").unwrap(),
        RecordType::TXT,
    ));
    let query = request.to_vec().unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(150);
    let response = system.exchange_with_deadline(query, deadline);
    let reply = tokio::time::timeout(Duration::from_secs(2), response)
        .await
        .unwrap()
        .unwrap();
    let reply = Message::from_vec(&reply).unwrap();
    assert!(reply.metadata.truncation);
    assert_eq!(reply.metadata.id, request.metadata.id);
    assert_eq!(reply.queries, request.queries);
}
#[tokio::test(start_paused = true)]
async fn caller_deadline_bounds_system_snapshot_lock_wait() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let system = SystemResolver::new(
        Arc::new(crate::resolver::NativeResolver::new()),
        Arc::from([]),
        Duration::from_secs(1),
        &super::super::runtime::RuntimeDns::standalone(&resources),
    );
    let _guard = system.snapshot.cached.lock().await;
    let error = system
        .exchange_with_deadline(
            Vec::new(),
            tokio::time::Instant::now() + Duration::from_millis(10),
        )
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

#[test]
fn discovery_filters_fake_and_unspecified_but_keeps_real_loopback_stubs() {
    let servers = ["198.18.0.1", "::ffff:198.18.0.1", "0.0.0.0", "127.0.0.53"]
        .into_iter()
        .map(|ip| NameServerConfig::new(ip.parse().unwrap(), true, vec![ConnectionConfig::udp()]))
        .collect();
    let mut config = ResolverConfig::from_parts(None, vec![], servers);
    filter_endpoints(&mut config, &["198.18.0.0/15".parse().unwrap()]).unwrap();
    assert_eq!(config.name_servers.len(), 1);
    assert_eq!(config.name_servers[0].ip.to_string(), "127.0.0.53");
    assert!(filter_endpoints(&mut config, &["127.0.0.0/8".parse().unwrap()]).is_err());
}
