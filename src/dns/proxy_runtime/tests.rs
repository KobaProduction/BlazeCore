use super::*;
use crate::async_stream::AsyncMessageStream;
use crate::client_proxy_chain::{ClientProxyChain, InitialHopEntry};
use crate::resolver::NativeResolver;

#[cfg(all(target_os = "linux", feature = "ffi"))]
#[tokio::test]
async fn protected_dns_datagram_binds_never_fall_back() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let egress = EgressSockets::required(Arc::new(crate::tun::FnSocketProtector::new(|_| {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "DNS socket rejected",
        ))
    })));
    let provider = protected_provider(&resources, &egress);
    let local = "127.0.0.1:0".parse().unwrap();
    let peer = "127.0.0.1:53".parse().unwrap();
    let udp_error = provider.bind_udp(local, peer).await.unwrap_err();
    assert_eq!(udp_error.kind(), io::ErrorKind::PermissionDenied);
    let quic_error = provider
        .quic_binder()
        .unwrap()
        .bind_quic(local, peer)
        .err()
        .unwrap();
    assert_eq!(quic_error.kind(), io::ErrorKind::PermissionDenied);
}
#[cfg(all(target_os = "linux", feature = "ffi"))]
fn protected_provider(
    resources: &Arc<ResourceScope>,
    egress: &EgressSockets,
) -> ProxyRuntimeProvider {
    let clock = Arc::default();
    let factory = crate::tcp::chain_builder::ClientTransportFactory::new(
        resources,
        crate::thread_util::WorkerCount::STANDALONE,
        &clock,
        egress,
    );
    let bootstrap = crate::dns::scoped_native_resolver(&factory);
    let chain = Arc::new(factory.build_direct_group(bootstrap.clone()));
    ProxyRuntimeProvider::with_egress(chain, bootstrap, TEST_CONNECT_TIMEOUT, resources, egress)
}
use crate::tcp::chain_builder::build_direct_chain_group;
use crate::tcp::socket_connector::SocketConnector;
use async_trait::async_trait;

mod forwarding;
#[tokio::test]
async fn downstream_dns_proxy_names_remain_remote_for_forwarding() {
    forwarding::exercise().await;
}
#[derive(Debug)]
struct PendingSocketConnector;

#[async_trait]
impl SocketConnector for PendingSocketConnector {
    async fn connect(
        &self,
        _resolver: &Arc<dyn Resolver>,
        _address: &crate::address::ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncStream>> {
        std::future::pending().await
    }

    async fn connect_udp_bidirectional(
        &self,
        _resolver: &Arc<dyn Resolver>,
        _target: crate::address::ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        unreachable!("TCP timeout tests do not open UDP streams")
    }

    fn bind_interface(&self) -> Option<&str> {
        None
    }
}

fn build_pending_chain_group() -> ClientChainGroup {
    ClientChainGroup::new(vec![ClientProxyChain::new(
        vec![InitialHopEntry::Direct(Arc::new(PendingSocketConnector))],
        vec![],
    )])
}

#[test]
fn test_provider_is_clone() {
    // RuntimeProvider requires Clone
    let resources = crate::resources::test_support::new_scope(Default::default());
    let resolver = Arc::new(NativeResolver::new());
    let chain_group = Arc::new(build_direct_chain_group(resolver.clone(), &resources));
    let provider = ProxyRuntimeProvider::with_bootstrap(
        chain_group,
        resolver,
        TEST_CONNECT_TIMEOUT,
        &resources,
    );
    let _cloned = provider.clone();
}

#[test]
fn test_spawn_handle_is_clone() {
    let handle = TokioSpawnHandle;
    let _cloned = handle.clone();
}

#[tokio::test]
async fn test_bind_udp_works_directly() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let resolver = Arc::new(NativeResolver::new());
    let chain_group = Arc::new(build_direct_chain_group(resolver.clone(), &resources));
    let provider = ProxyRuntimeProvider::with_bootstrap(
        chain_group,
        resolver,
        TEST_CONNECT_TIMEOUT,
        &resources,
    );

    let local_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let server_addr: SocketAddr = "8.8.8.8:53".parse().unwrap();

    // UDP DNS works directly (not through proxy)
    let result = provider.bind_udp(local_addr, server_addr).await;
    assert!(
        result.is_ok(),
        "bind_udp should succeed: {:?}",
        result.err()
    );
}

#[cfg(target_os = "linux")]
mod selector;
#[cfg(target_os = "linux")]
#[tokio::test]
async fn new_dns_sockets_follow_direct_selector_changes() {
    selector::change().await;
}
#[tokio::test]
async fn test_connect_tcp_with_direct_chain_connects_to_target() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let resources = crate::resources::test_support::new_scope(Default::default());
    let resolver = Arc::new(NativeResolver::new());
    let chain_group = Arc::new(build_direct_chain_group(resolver.clone(), &resources));
    let provider = ProxyRuntimeProvider::with_bootstrap(
        chain_group,
        resolver,
        TEST_CONNECT_TIMEOUT,
        &resources,
    );

    let result = provider.connect_tcp(server_addr, None, None).await;
    assert!(result.is_ok());
    assert!(
        tokio::time::timeout(TEST_CONNECT_TIMEOUT, listener.accept())
            .await
            .is_ok()
    );
}

#[test]
fn test_create_handle() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let resolver = Arc::new(NativeResolver::new());
    let chain_group = Arc::new(build_direct_chain_group(resolver.clone(), &resources));
    let provider = ProxyRuntimeProvider::with_bootstrap(
        chain_group,
        resolver,
        TEST_CONNECT_TIMEOUT,
        &resources,
    );
    let _handle = provider.create_handle();
}

#[test]
fn test_quic_binder_available() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let resolver = Arc::new(NativeResolver::new());
    let chain_group = Arc::new(build_direct_chain_group(resolver.clone(), &resources));
    let provider = ProxyRuntimeProvider::with_bootstrap(
        chain_group,
        resolver,
        TEST_CONNECT_TIMEOUT,
        &resources,
    );
    assert!(provider.quic_binder().is_some());
}

fn quic_scope() -> Arc<crate::resources::ResourceScope> {
    crate::resources::test_support::new_scope(crate::config::GlobalLimits {
        quic_memory_bytes: Some(16 << 20),
        ..Default::default()
    })
}

mod budget;
#[tokio::test]
async fn quic_binder_keeps_candidate_reservation_without_publishing_limits() {
    budget::candidate().await;
}

#[tokio::test]
async fn quic_binder_reserves_shared_memory_until_last_socket_drop() {
    budget::shared().await;
}
mod http3;
#[tokio::test]
async fn h3_lookup_uses_budgeted_socket_and_releases_it_on_teardown() {
    http3::lookup().await;
}
#[tokio::test]
async fn test_connect_tcp_respects_timeout() {
    let elapsed = timed_connect(TEST_CONNECT_TIMEOUT, Some(Duration::from_millis(100))).await;
    // Verify timeout was respected (should complete in ~100ms, not 5+ seconds)
    assert!(
        elapsed < Duration::from_secs(1),
        "timeout should fire quickly, but took {:?}",
        elapsed
    );
}

#[tokio::test]
async fn test_connect_tcp_caps_passed_timeout_by_configured_connect_timeout() {
    let elapsed = timed_connect(Duration::from_millis(100), Some(Duration::from_secs(5))).await;
    assert!(
        elapsed < Duration::from_secs(1),
        "configured connect timeout should cap a longer request timeout, but took {:?}",
        elapsed
    );
}

#[tokio::test]
async fn test_connect_tcp_uses_configured_timeout_when_none() {
    let elapsed = timed_connect(TEST_CONNECT_TIMEOUT, None).await;
    assert!(
        elapsed < Duration::from_secs(1),
        "configured timeout should apply, but took {:?}",
        elapsed
    );
    assert!(
        elapsed >= Duration::from_millis(50),
        "configured timeout fired too early after {:?}",
        elapsed
    );
}
async fn timed_connect(configured: Duration, requested: Option<Duration>) -> Duration {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let provider = pending(&resources, configured);

    let server_addr: SocketAddr = "192.0.2.1:53".parse().unwrap();

    let start = std::time::Instant::now();
    let result = provider.connect_tcp(server_addr, None, requested).await;
    let elapsed = start.elapsed();

    let err = match result {
        Err(e) => e,
        Ok(_) => panic!("connection should fail"),
    };
    assert_eq!(
        err.kind(),
        io::ErrorKind::TimedOut,
        "should be timeout error"
    );
    elapsed
}
fn pending(resources: &Arc<ResourceScope>, configured: Duration) -> ProxyRuntimeProvider {
    let resolver = Arc::new(NativeResolver::new());
    let chain_group = Arc::new(build_pending_chain_group());

    ProxyRuntimeProvider::with_bootstrap(chain_group, resolver, configured, resources)
}
