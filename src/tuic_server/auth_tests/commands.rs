use super::*;
#[derive(Debug)]
struct LocalResolver;
impl Resolver for LocalResolver {
    fn resolve_location(&self, location: &NetLocation) -> crate::resolver::ResolveFuture {
        let port = location.port();
        Box::pin(async move { Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]) })
    }
}
#[tokio::test]
async fn early_udp_streams_wait_for_auth_and_keep_each_destination() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    tokio::time::timeout(Duration::from_secs(10), async {
        for stream_mode in [true, false] {
            destinations(&resources, stream_mode).await;
        }
    })
    .await
    .unwrap();
}
async fn destinations(resources: &Arc<ResourceScope>, stream_mode: bool) {
    let first = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = local_peer(resources).await;
    let first_target = NetLocation::new(
        Address::Hostname("localhost".into()),
        first.local_addr().unwrap().port(),
    );
    send_packet(&peer, stream_mode, &first_target, 1).await;
    assert_pending(&first).await;
    authenticate(&peer).await;
    echo(&peer, stream_mode, &first).await;
    let addr = second.local_addr().unwrap();
    let target = NetLocation::from_ip_addr(addr.ip(), addr.port());
    send_packet(&peer, stream_mode, &target, 2).await;
    echo(&peer, stream_mode, &second).await;
    close(peer).await;
}
async fn local_peer(resources: &Arc<ResourceScope>) -> Peer {
    let resolver: Arc<dyn Resolver> = Arc::new(LocalResolver);
    connect_with_resolver(
        Arc::new(
            create_test_selector(
                vec![crate::config::ResolvedRuleConfig::default()],
                resolver.clone(),
                resources,
            )
            .unwrap(),
        ),
        resolver,
    )
    .await
}
async fn send_packet(peer: &Peer, stream_mode: bool, target: &NetLocation, id: u16) {
    let mut bytes = vec![5, COMMAND_TYPE_PACKET, 0, 1];
    bytes.extend_from_slice(&id.to_be_bytes());
    bytes.extend_from_slice(&[1, 0, 0, 5]);
    bytes.extend_from_slice(&serialize_address(target));
    bytes.extend_from_slice(b"hello");
    if stream_mode {
        send_uni(&peer.connection, &bytes).await;
    } else {
        peer.connection.send_datagram(bytes.into()).unwrap();
    }
}
async fn assert_pending(first: &UdpSocket) {
    let mut buf = [0; 32];
    assert!(
        timeout(Duration::from_millis(50), first.recv_from(&mut buf))
            .await
            .is_err()
    );
}
async fn echo(peer: &Peer, stream_mode: bool, socket: &UdpSocket) {
    let mut buf = [0; 32];
    let (count, from) = socket.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..count], b"hello");
    socket.send_to(b"reply", from).await.unwrap();
    let response = response(peer, stream_mode).await;
    let parsed = parse_udp_packet(&response).unwrap();
    assert_eq!(parsed.payload_fragment, b"reply");
    assert_eq!(
        parsed.remote_location.unwrap().port(),
        socket.local_addr().unwrap().port()
    );
}
async fn response(peer: &Peer, stream_mode: bool) -> Vec<u8> {
    if stream_mode {
        peer.connection
            .accept_uni()
            .await
            .unwrap()
            .read_to_end(1024)
            .await
            .unwrap()
    } else {
        loop {
            let data = peer.connection.read_datagram().await.unwrap();
            if data.get(1) == Some(&COMMAND_TYPE_PACKET) {
                break data.to_vec();
            }
        }
    }
}

#[tokio::test]
async fn authenticated_clients_can_connect_after_earlier_commands() {
    timeout(Duration::from_secs(10), earlier_commands())
        .await
        .unwrap();
}
async fn earlier_commands() {
    let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = echo.local_addr().unwrap().port();
    let echo_task = tokio::spawn(echo_tcp(echo));
    let peer = native_peer().await;
    let mut partial = earlier(&peer).await;
    connect_tcp(&peer, port).await;
    partial
        .write_all(&[COMMAND_TYPE_DISSOCIATE, 0, 2])
        .await
        .unwrap();
    partial.finish().unwrap();
    echo_task.await.unwrap();
    assert!(!peer.server.is_finished());
    peer.connection.close(0u32.into(), b"done");
    let _ = peer.server.await;
}
async fn echo_tcp(echo: TcpListener) {
    let (mut socket, _) = echo.accept().await.unwrap();
    let mut request = [0; 5];
    socket.read_exact(&mut request).await.unwrap();
    socket.write_all(&request).await.unwrap();
    socket.shutdown().await.unwrap();
}
async fn native_peer() -> Peer {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    connect(Arc::new(
        create_test_selector(
            vec![crate::config::ResolvedRuleConfig::default()],
            resolver,
            &resources,
        )
        .unwrap(),
    ))
    .await
}
async fn earlier(peer: &Peer) -> quinn::SendStream {
    // Commands may precede authentication and are dispatched only after it succeeds.
    let mut partial = peer.connection.open_uni().await.unwrap();
    partial.write_all(&[5]).await.unwrap();
    send_uni(&peer.connection, &[5, COMMAND_TYPE_DISSOCIATE, 0, 1]).await;
    authenticate(peer).await;
    partial
}
async fn connect_tcp(peer: &Peer, port: u16) {
    let (mut send, mut recv) = peer.connection.open_bi().await.unwrap();
    let mut connect = vec![5, COMMAND_TYPE_CONNECT, 0x01, 127, 0, 0, 1];
    connect.extend_from_slice(&port.to_be_bytes());
    connect.extend_from_slice(b"hello");
    send.write_all(&connect).await.unwrap();
    send.finish().unwrap();
    assert_eq!(recv.read_to_end(1024).await.unwrap(), b"hello");
}

#[tokio::test]
async fn packet_before_auth_is_retained_without_pre_auth_dispatch() {
    timeout(Duration::from_secs(10), retained()).await.unwrap();
}
async fn retained() {
    let echo = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let target = NetLocation::from_str(
        &format!("127.0.0.1:{}", echo.local_addr().unwrap().port()),
        None,
    )
    .unwrap();
    let peer = native_peer().await;
    let mut packet = vec![5, COMMAND_TYPE_PACKET, 0, 7, 0, 9, 1, 0, 0, 5];
    packet.extend_from_slice(&serialize_address(&target));
    packet.extend_from_slice(b"first");
    send_uni(&peer.connection, &packet).await;
    assert_pending(&echo).await;
    authenticate(&peer).await;
    check_retained(&peer, &echo).await;
    close(peer).await;
}
async fn check_retained(peer: &Peer, echo: &UdpSocket) {
    let mut buffer = [0; 64];
    let (length, remote) = echo.recv_from(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..length], b"first");
    echo.send_to(b"reply", remote).await.unwrap();
    let mut receive = peer.connection.accept_uni().await.unwrap();
    let response = receive.read_to_end(1024).await.unwrap();
    assert!(response.ends_with(b"reply"));
}

#[tokio::test]
async fn rejected_authentication_closes_the_connection() {
    tokio::time::timeout(Duration::from_secs(10), async {
        for (case, version, uuid, password) in [
            ("wrong uuid", 5, [0x66; 16], PASSWORD),
            ("wrong password", 5, UUID, "wrong-password"),
            ("unsupported version", 4, UUID, PASSWORD),
        ] {
            reject(case, version, uuid, password).await;
        }
    })
    .await
    .unwrap();
}
async fn reject(case: &str, version: u8, uuid: [u8; 16], password: &str) {
    let peer = connect(Arc::new(ClientProxySelector::new(Vec::new()))).await;
    // The token always binds UUID, so a wrong UUID is sent with a valid token.
    let mut command = authenticate_command(&peer.connection, password);
    command[0] = version;
    command[2..18].copy_from_slice(&uuid);
    send_uni(&peer.connection, &command).await;
    match peer.connection.closed().await {
        quinn::ConnectionError::ApplicationClosed(close) => {
            assert_eq!(&close.reason[..], b"auth failed", "{case}");
        }
        other => panic!("{case}: unexpected close {other:?}"),
    }
    assert!(peer.server.await.unwrap().is_err(), "{case}");
}
