use super::*;
pub(super) async fn cancellation() {
    let (client, transport) = tokio::io::duplex(8192);
    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(accept(transport, tx));
    let mut session = H2ClientSession::new(Box::new(client)).await.unwrap();
    let (_, client) = session.open(connect("example.com:443")).await.unwrap();
    let (upstream, _stalled) = tokio::io::duplex(1);
    let relay = tokio::spawn(relay(
        rx.await.unwrap(),
        crate::tcp::tcp_handler::TcpClientSetupResult {
            client_stream: Box::new(upstream),
            early_data: None,
        },
    ));
    reset(client, relay).await;
    assert!(session.is_ready());
    server.abort();
    let _ = server.await;
}
async fn accept(
    transport: tokio::io::DuplexStream,
    tx: tokio::sync::oneshot::Sender<H2MultiStream>,
) {
    let mut connection = h2::server::handshake(transport).await.unwrap();
    let (request, mut respond) = connection.accept().await.unwrap().unwrap();
    let send = respond.send_response(Response::new(()), false).unwrap();
    tx.send(H2MultiStream::new(send, request.into_body()))
        .ok()
        .unwrap();
    while connection.accept().await.is_some() {}
}
async fn reset(mut client: H2MultiStream, relay: tokio::task::JoinHandle<io::Result<()>>) {
    assert!(
        tokio::time::timeout(
            Duration::from_millis(20),
            client.write_all(&vec![0; 1024 * 1024])
        )
        .await
        .is_err()
    );
    drop(client);
    tokio::time::timeout(Duration::from_secs(1), relay)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
pub(super) async fn unread() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let resolver = pending_resolver();
    let (client, server) = start(resolver.clone(), resources);
    let (sender, connection) = h2::client::handshake(client).await.unwrap();
    let driver = tokio::spawn(connection);
    consume(sender, &resolver).await;
    server.abort();
    driver.abort();
    let _ = tokio::join!(server, driver);
}
fn start(
    resolver: Arc<PendingResolver>,
    resources: Arc<ResourceScope>,
) -> (
    tokio::io::DuplexStream,
    tokio::task::JoinHandle<io::Result<()>>,
) {
    let selector = Arc::new(
        create_test_selector(
            vec![crate::config::ResolvedRuleConfig::default()],
            resolver.clone(),
            &resources,
        )
        .unwrap(),
    );
    let (client, transport) = tokio::io::duplex(8192);
    let server = tokio::spawn(serve_fixture(
        Box::new(transport),
        None,
        selector,
        resolver.clone(),
        resources,
    ));
    (client, server)
}
async fn consume(mut sender: h2::client::SendRequest<Bytes>, resolver: &PendingResolver) {
    let (first_response, first_send) = sender
        .send_request(connect("pending.test:443"), false)
        .unwrap();
    resolver.started.notified().await;
    let mut first_send = first_send;
    fill(&mut first_send).await;
    sender = sender.ready().await.unwrap();
    let (second_response, mut second_send) = sender
        .send_request(connect("pending.test:443"), false)
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), write(&mut second_send, 1))
        .await
        .unwrap();
    drop((first_response, first_send, second_response, second_send));
}
async fn fill(first_send: &mut h2::SendStream<Bytes>) {
    tokio::time::timeout(
        Duration::from_secs(1),
        write(first_send, super::super::super::STREAM_WINDOW as usize),
    )
    .await
    .unwrap();
}
// Consume one full stream window without reading it on the server.
async fn write(send: &mut h2::SendStream<Bytes>, mut bytes: usize) {
    while bytes > 0 {
        send.reserve_capacity(bytes);
        let count = std::future::poll_fn(|cx| send.poll_capacity(cx))
            .await
            .unwrap()
            .unwrap()
            .min(bytes);
        send.send_data(Bytes::from(vec![0; count]), false).unwrap();
        bytes -= count;
    }
}
