use super::*;
pub(super) async fn wrappers() {
    let handler = handler(PoolOptions::default());
    let (dialer, mut peers) = dialer(1);
    let order = parking_lot::Mutex::new(Vec::new());
    let wrapped_transport = || wrapped(&dialer, &order);
    let transport = wrapped_transport();
    assert!(order.lock().is_empty());
    assert_eq!(dialer.calls.load(Ordering::Relaxed), 0);
    let stream = open(&handler, transport).await;
    let mut peer = Peer::new(peers.recv().await.unwrap()).await;
    peer.opened(1).await;
    assert_eq!(*order.lock(), [1, 2]);
    drop(stream);
    assert_eq!(peer.frame().await.cmd, Command::Fin);
    let _next = open(&handler, wrapped_transport()).await;
    peer.opened(2).await;
    assert_eq!(*order.lock(), [1, 2]);
    assert_eq!(dialer.calls.load(Ordering::Relaxed), 1);
}

async fn open(
    handler: &AnyTlsClientHandler,
    transport: ClientTransport<'_>,
) -> crate::tcp::tcp_handler::TcpClientSetupResult {
    handler
        .connect_client_tcp(transport, target())
        .await
        .unwrap()
}
fn wrapped<'a>(
    dialer: &Arc<Dialer>,
    order: &'a parking_lot::Mutex<Vec<u8>>,
) -> ClientTransport<'a> {
    let transport: ClientTransport<'a> = transport(dialer);
    transport
        .wrap(move |stream| async move {
            order.lock().push(1);
            Ok(stream)
        })
        .wrap(move |stream| async move {
            order.lock().push(2);
            Ok(stream)
        })
}
pub(super) async fn invalid() {
    let handler = handler(PoolOptions::default());
    let (dialer, mut peers) = dialer(1);
    let stream = connect(&handler, &dialer).await;
    let mut peer = Peer::new(peers.recv().await.unwrap()).await;
    peer.opened(1).await;
    drop(stream);
    assert_eq!(peer.frame().await.cmd, Command::Fin);
    check_invalid(&handler, &dialer).await;
    let _next = connect(&handler, &dialer).await;
    peer.opened(2).await;
    assert_eq!(dialer.calls.load(Ordering::Relaxed), 1);
}

async fn check_invalid(handler: &AnyTlsClientHandler, dialer: &Arc<Dialer>) {
    let invalid: ResolvedLocation =
        NetLocation::new(crate::address::Address::Hostname("x".repeat(256)), 443).into();
    let tcp_error = handler
        .connect_client_tcp(transport(dialer), invalid.clone())
        .await
        .err()
        .unwrap();
    let udp_error = handler
        .connect_client_udp(transport(dialer), invalid)
        .await
        .err()
        .unwrap();
    for error in [tcp_error, udp_error] {
        assert_invalid_destination(error);
    }
}
fn assert_invalid_destination(error: io::Error) {
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(
        error.to_string(),
        "AnyTLS destination hostname exceeds 255 bytes"
    );
}
