use super::*;

fn provider(resources: &Arc<ResourceScope>) -> ProxyRuntimeProvider {
    let resolver = Arc::new(NativeResolver::new());
    ProxyRuntimeProvider::with_bootstrap(
        Arc::new(build_direct_chain_group(resolver.clone(), resources)),
        resolver,
        TEST_CONNECT_TIMEOUT,
        resources,
    )
    .with_quic_memory(1 << 20)
    .with_quic_socket_buffer(65536)
}
fn configure(resources: &Arc<ResourceScope>, memory: usize) {
    resources
        .configure(crate::config::GlobalLimits {
            quic_memory_bytes: Some(memory),
            ..Default::default()
        })
        .unwrap();
}
fn bind(binder: &dyn QuicSocketBinder) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
    binder.bind_quic(
        "0.0.0.0:0".parse().unwrap(),
        "127.0.0.1:443".parse().unwrap(),
    )
}
pub(super) async fn candidate() {
    let resources = quic_scope();
    let provider = provider(&resources);
    assert_eq!(resources.limits().quic_dns_memory_bytes, 16 << 20);
    assert_eq!(resources.limits().quic_socket_buffer, 8 << 20);
    assert_eq!(provider.quic_binder.socket_buffer, 65536);
    let binder = provider.quic_binder().unwrap();
    configure(&resources, 512 << 10);
    rejected(bind(binder).unwrap_err());
    candidate_usage(binder, &resources);
}
fn rejected(error: io::Error) {
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
    assert!(
        error
            .to_string()
            .contains("requested 1048576 bytes, active 0 bytes, live cap 524288")
    );
}
fn candidate_usage(binder: &dyn QuicSocketBinder, resources: &Arc<ResourceScope>) {
    configure(resources, 2 << 20);
    let socket = bind(binder).unwrap();
    assert_eq!(resources.snapshot().quic_buffer_bytes.active, 1 << 20);
    let second = bind(binder).unwrap();
    configure(resources, 1 << 20);
    assert_eq!(resources.snapshot().quic_buffer_bytes.active, 2 << 20);
    assert!(bind(binder).is_err());
    drop(second);
    assert!(bind(binder).is_err());
    drop(socket);
    assert_eq!(resources.snapshot().quic_buffer_bytes.active, 0);
    assert!(bind(binder).is_ok());
}
fn shared_binder(resources: &Arc<ResourceScope>) -> ProxyQuicBinder {
    ProxyQuicBinder {
        egress: EgressSockets::Standalone,
        chain_group: Arc::new(build_direct_chain_group(
            Arc::new(NativeResolver::new()),
            resources,
        )),
        resources: resources.clone(),
        memory_bytes: resources.limits().quic_dns_memory_bytes,
        socket_buffer: resources.limits().quic_socket_buffer,
    }
}
pub(super) async fn shared() {
    let resources = quic_scope();
    let binder = shared_binder(&resources);
    let local_addr = "0.0.0.0:0".parse().unwrap();
    let server_addr = "127.0.0.1:443".parse().unwrap();
    let memory_bytes = crate::resources::configure_quic_transport_with_limits(
        &mut quinn::TransportConfig::default(),
        resources.limits(),
    );
    assert!(resources.try_quic_memory(memory_bytes).is_some());
    let socket = binder.bind_quic(local_addr, server_addr).unwrap();
    assert_eq!(resources.snapshot().quic_buffer_bytes.active, 16 << 20);
    assert!(resources.try_quic_memory(memory_bytes).is_none());
    reject_second(&binder, local_addr, server_addr);
    check_shared_release(socket, &resources);
    occupied(&binder, &resources, local_addr, server_addr);
}
fn reject_second(binder: &ProxyQuicBinder, local_addr: SocketAddr, server_addr: SocketAddr) {
    assert_eq!(
        binder
            .bind_quic(local_addr, server_addr)
            .unwrap_err()
            .kind(),
        io::ErrorKind::ConnectionRefused,
    );
}
fn occupied(
    binder: &ProxyQuicBinder,
    resources: &Arc<ResourceScope>,
    local_addr: SocketAddr,
    server_addr: SocketAddr,
) {
    let occupied = std::net::UdpSocket::bind(local_addr).unwrap();
    assert!(
        binder
            .bind_quic(occupied.local_addr().unwrap(), server_addr)
            .is_err()
    );
    assert_eq!(resources.snapshot().quic_buffer_bytes.active, 0);
    assert!(binder.bind_quic(local_addr, server_addr).is_ok());
}

fn check_shared_release(socket: Arc<dyn quinn::AsyncUdpSocket>, resources: &ResourceScope) {
    let clone = socket.clone();
    drop(socket);
    assert_eq!(resources.snapshot().quic_buffer_bytes.active, 16 << 20);
    drop(clone);
    assert_eq!(resources.snapshot().quic_buffer_bytes.active, 0);
}
