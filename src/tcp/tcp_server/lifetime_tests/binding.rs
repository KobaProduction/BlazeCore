use super::*;
fn http_configs(address: impl serde::Serialize) -> Vec<ResolvedConfig> {
    let source = serde_json::json!([{"address":address,"protocol":{"type":"http"}}]);
    crate::config::create_server_configs(serde_json::from_str(&source.to_string()).unwrap())
        .unwrap()
        .configs
}
#[tokio::test]
async fn ephemeral_tcp_activation_does_not_cache_automatic_ports() {
    let mut sockets = TcpListeners::default();
    let first = sockets.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let second = sockets.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    assert_ne!(first.local_addr().unwrap(), second.local_addr().unwrap());
    assert!(sockets.sockets.is_empty());
    assert_eq!(sockets.automatic_sockets.len(), 2);
    drop((first, second));
    let _next = sockets.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    assert_eq!(sockets.automatic_sockets.len(), 1);
}

#[tokio::test]
async fn tcp_preparation_defers_reported_http_overlap_before_binding() {
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = reservation.local_addr().unwrap();
    let configs = http_configs(address);
    drop(reservation);
    for retiring in [
        address,
        SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), address.port()),
    ] {
        let next = TcpListeners::prepare(&configs, &TcpListeners::default(), &[retiring]).unwrap();
        assert!(next.sockets.is_empty(), "overlapping listener was prebound");
        std::net::TcpListener::bind(address).expect("preparation claimed a retiring address");
    }
}

#[tokio::test]
async fn tcp_preparation_defers_live_automatic_ports_without_retaining_them() {
    let mut previous = TcpListeners::default();
    let live = previous.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = live.local_addr().unwrap();
    let configs = http_configs(address);
    let next = TcpListeners::prepare(&configs, &previous, &[]).unwrap();
    assert!(
        next.sockets.is_empty(),
        "automatic port was prebound or reused"
    );
    drop(live);
    let next = TcpListeners::prepare(&configs, &previous, &[]).unwrap();
    assert!(
        next.sockets.contains_key(&address),
        "retired port was still deferred"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn tcp_preparation_defers_ipv4_mapped_listener_transitions() {
    timeout(Duration::from_secs(5), async {
        for (old_ip, new_ip) in [
            ("127.0.0.1", "::ffff:127.0.0.1"),
            ("::ffff:127.0.0.1", "127.0.0.1"),
        ] {
            mapped_transition(old_ip, new_ip).await;
        }
    })
    .await
    .unwrap();
}
#[cfg(target_os = "linux")]
async fn mapped_transition(old_ip: &str, new_ip: &str) {
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = reservation.local_addr().unwrap().port();
    drop(reservation);
    let mut previous = TcpListeners::default();
    let live = previous
        .bind(SocketAddr::new(old_ip.parse().unwrap(), port))
        .unwrap();
    let address = SocketAddr::new(new_ip.parse().unwrap(), port);
    let configs = http_configs(address);
    let mut next = TcpListeners::prepare(&configs, &previous, &[]).unwrap();
    assert!(next.sockets.is_empty(), "mapped address was prebound");
    drop(live);
    previous.retain_shared(&next);
    let replacement = next.bind(address).unwrap();
    check_listener(replacement, port).await;
}
#[cfg(target_os = "linux")]
async fn check_listener(replacement: Arc<tokio::net::TcpListener>, port: u16) {
    use tokio::io::AsyncReadExt;
    let mut peer = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (mut accepted, _) = replacement.accept().await.unwrap();
    peer.write_all(b"live").await.unwrap();
    let mut bytes = [0; 4];
    accepted.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"live");
}
#[tokio::test]
async fn direct_tcp_startup_rejects_duplicate_fixed_but_allows_automatic_ports() {
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = reservation.local_addr().unwrap();
    drop(reservation);
    for port in [address.port(), 0] {
        let address = SocketAddr::new(address.ip(), port);
        check_duplicate(address).await;
    }
}
async fn check_duplicate(address: SocketAddr) {
    let resources = resources();
    let configs = http_configs([address, address]);
    let result = start_servers(
        configs.into_iter().next().unwrap(),
        Arc::new(crate::resolver::NativeResolver::new()),
        &resources,
    )
    .await;
    if address.port() == 0 {
        abort_both(result.unwrap()).await;
    } else {
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::AddrInUse);
        std::net::TcpListener::bind(address).expect("duplicate bind leaked a listener");
    }
}
async fn abort_both(handles: Vec<tokio::task::JoinHandle<()>>) {
    assert_eq!(handles.len(), 2);
    for handle in &handles {
        handle.abort();
    }
    for handle in handles {
        assert!(handle.await.unwrap_err().is_cancelled());
    }
}
#[tokio::test]
async fn tcp_bind_failure_releases_all_prepared_listeners() {
    let resources = resources();
    let first = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let first_addr = first.local_addr().unwrap();
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let configs = http_configs([first_addr, occupied.local_addr().unwrap()]);
    drop(first);
    let error = start_servers(
        configs.into_iter().next().unwrap(),
        Arc::new(crate::resolver::NativeResolver::new()),
        &resources,
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
    std::net::TcpListener::bind(first_addr).expect("earlier bind leaked after startup failed");
}
