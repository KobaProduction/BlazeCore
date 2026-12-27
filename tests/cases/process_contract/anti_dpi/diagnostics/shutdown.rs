use super::*;

pub(super) async fn start_shutdown_case(
    http_origin: &tokio::net::TcpListener,
    udp_origin: &tokio::net::UdpSocket,
) -> (SocketAddr, Process, tempfile::TempDir) {
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = reservation.local_addr().unwrap();
    let [mut global, listener] = profile_routes(
        proxy,
        http_origin.local_addr().unwrap(),
        udp_origin.local_addr().unwrap(),
    );
    global["global_settings"]["reload_grace_secs"] = json!(60);
    let (process, _directory) =
        launch(reservation, &json!([global, listener]), &["--no-reload"]).await;
    (proxy, process, _directory)
}

pub(super) async fn assert_sockets_open(
    proxy: SocketAddr,
    relay: SocketAddr,
    outbound: SocketAddr,
) {
    use std::io::ErrorKind;
    for address in [relay, outbound] {
        let error = UdpSocket::bind(address)
            .await
            .expect_err("UDP socket is open");
        assert_eq!(error.kind(), ErrorKind::AddrInUse, "{address}");
    }
    #[cfg(target_os = "linux")]
    assert_eq!(
        bind_listener(proxy)
            .expect_err("SOCKS listener is open")
            .kind(),
        ErrorKind::AddrInUse
    );
    #[cfg(windows)]
    let _ = proxy;
}

pub(super) async fn assert_sockets_released(
    proxy: SocketAddr,
    relay: SocketAddr,
    outbound: SocketAddr,
) {
    let (_relay_socket, _outbound_socket) = tokio::join!(
        super::super::cancellation::bind_after_release(relay),
        super::super::cancellation::bind_after_release(outbound),
    );
    #[cfg(target_os = "linux")]
    let _listener = bind_listener(proxy).expect("SOCKS listening address was not released");
    #[cfg(windows)]
    {
        // Windows TIME_WAIT can prevent rebinding this TCP address after the
        // listener closes. Verify the stopped listener refuses a new connection.
        let error = timeout(TIMEOUT, TcpStream::connect(proxy))
            .await
            .expect("post-shutdown TCP connection did not return")
            .expect_err("SOCKS listener still accepts connections");
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
    }
}

pub(super) async fn assert_peers_closed(
    client: &mut tokio::net::TcpStream,
    upstream: &mut tokio::net::TcpStream,
    udp: &mut Socks5UdpAssociation,
) {
    async fn assert_eof(stream: &mut TcpStream, connection: &str) {
        let length = stream.read(&mut [0]).await.unwrap();
        assert_eq!(length, 0, "{connection} remained open");
    }
    timeout(TIMEOUT, async {
        tokio::join!(
            assert_eof(client, "SOCKS TCP connection"),
            assert_eof(upstream, "HTTP origin connection"),
            assert_eof(udp.control_mut(), "SOCKS UDP control connection"),
        );
    })
    .await
    .expect("profiled peers did not close after shutdown");
}

#[cfg(target_os = "linux")]
fn bind_listener(proxy: SocketAddr) -> std::io::Result<TcpListener> {
    use tokio::net::TcpSocket;
    let socket = TcpSocket::new_v4()?;
    // Use the server's ordinary rebinding semantics even with established
    // connections still in TCP TIME_WAIT.
    socket.set_reuseaddr(true)?;
    socket.bind(proxy)?;
    socket.listen(1)
}
