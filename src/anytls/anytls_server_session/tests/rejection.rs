use super::*;
pub(super) async fn unknown() {
    for udp in [false, true] {
        timeout(Duration::from_secs(5), async {
            let (session, mut peer) = fake_session();
            let server = start(&session);
            for id in [2, 3] {
                send_fake(&mut peer, id, udp).await;
                check_message(status(&mut peer, id).await, udp);
                fin(&mut peer, id).await;
                assert!(!session.is_closed.load(Ordering::Relaxed));
            }
            finish(session, server, peer).await;
        })
        .await
        .unwrap();
    }
}

fn fake_session() -> (Arc<AnyTlsSession>, DuplexStream) {
    let (resolver, selector) = fake_routes();
    let (server, peer) = duplex(8192);
    let session = forwarding_session(
        server,
        resolver,
        Arc::new(selector),
        true,
        &crate::resources::test_support::new_scope(Default::default()),
    );
    (session, peer)
}
fn check_message(message: Vec<u8>, udp: bool) {
    let message = String::from_utf8(message).unwrap();
    assert!(
        message.starts_with(if udp {
            "UDP connect failed:"
        } else {
            "connect failed:"
        }),
        "{message}"
    );
}
fn fake_routes() -> (Arc<dyn Resolver>, ClientProxySelector) {
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let context =
        Arc::new(crate::dns::DnsContext::new(Default::default(), resolver.clone()).unwrap());
    let selector = ClientProxySelector::new(vec![crate::client_proxy_selector::ConnectRule::new(
        vec![crate::address::NetLocationMask::from("sniff.example").unwrap()],
        crate::client_proxy_selector::ConnectAction::Block,
    )])
    .with_sniff(true)
    .with_fake_dns_context(Some(context))
    .unwrap();
    (resolver, selector)
}
fn start(session: &Arc<AnyTlsSession>) -> JoinHandle<io::Result<()>> {
    session
        .received_client_settings
        .store(true, Ordering::Relaxed);
    session.peer_version.store(2, Ordering::Relaxed);
    let runner = session.clone();
    tokio::spawn(async move { runner.run().await })
}
async fn send_fake(peer: &mut DuplexStream, id: u32, udp: bool) {
    peer.write_all(&Frame::control(Command::Syn, id).encode())
        .await
        .unwrap();
    let mut payload = Vec::new();
    if udp {
        payload.extend_from_slice(&[3, UOT_V2_MAGIC_ADDRESS.len() as u8]);
        payload.extend_from_slice(UOT_V2_MAGIC_ADDRESS.as_bytes());
        payload.extend_from_slice(&[0, 0, 1]);
    }
    payload.extend_from_slice(&[1, 198, 18, 0, 5, 1, 187]);
    peer.write_all(&Frame::data(id, Bytes::from(payload)).encode())
        .await
        .unwrap();
}
async fn status(peer: &mut DuplexStream, id: u32) -> Vec<u8> {
    let mut header = [0; 7];
    peer.read_exact(&mut header).await.unwrap();
    assert_eq!(
        &header[..5],
        &Frame::control(Command::SynAck, id).encode()[..5]
    );
    let mut message = vec![0; u16::from_be_bytes([header[5], header[6]]) as usize];
    peer.read_exact(&mut message).await.unwrap();
    message
}
async fn fin(peer: &mut DuplexStream, id: u32) {
    let mut header = [0; 7];
    peer.read_exact(&mut header).await.unwrap();
    assert_eq!(&header, &Frame::control(Command::Fin, id).encode()[..]);
}
async fn finish(
    session: Arc<AnyTlsSession>,
    server: JoinHandle<io::Result<()>>,
    mut peer: DuplexStream,
) {
    while !session.stream_tasks.lock().is_empty() {
        tokio::task::yield_now().await;
    }
    session.close().await;
    server.await.unwrap().unwrap();
    let mut extra = Vec::new();
    peer.read_to_end(&mut extra).await.unwrap();
    assert!(
        extra.is_empty(),
        "duplicate status or FIN after stream completion"
    );
}
pub(super) async fn sniff() {
    for sniff in [false, true] {
        for blocked in [false, true] {
            let dial_error = (!blocked).then_some(io::ErrorKind::ConnectionRefused);
            timeout(Duration::from_secs(5), check_sniff(sniff, dial_error))
                .await
                .unwrap();
        }
    }
}

async fn check_sniff(sniff: bool, dial_error: Option<io::ErrorKind>) {
    let (server, mut peer) = duplex(8192);
    let session = sniff_session(server, sniff, dial_error);
    let server = start(&session);
    send_target(&mut peer).await;
    let error = status(&mut peer, 1).await;
    if sniff {
        send_hello(&mut peer, error).await;
    } else {
        check_error(error, dial_error.is_none());
    }
    fin(&mut peer, 1).await;
    finish(session, server, peer).await;
}
fn sniff_session(
    server: DuplexStream,
    sniff: bool,
    dial_error: Option<io::ErrorKind>,
) -> Arc<AnyTlsSession> {
    forwarding_session(
        server,
        Arc::new(crate::resolver::NativeResolver::new()),
        crate::tcp::ingress::tests::failure_selector(sniff, dial_error),
        false,
        &crate::resources::test_support::new_scope(Default::default()),
    )
}
async fn send_target(peer: &mut DuplexStream) {
    peer.write_all(&Frame::control(Command::Syn, 1).encode())
        .await
        .unwrap();
    peer.write_all(&Frame::data(1, Bytes::from_static(&[1, 203, 0, 113, 1, 1, 187])).encode())
        .await
        .unwrap();
}
async fn send_hello(peer: &mut DuplexStream, error: Vec<u8>) {
    assert!(error.is_empty());
    let hello = crate::sniff::tests::hello(&rustls::version::TLS13, true);
    peer.write_all(&Frame::data(1, Bytes::from(hello)).encode())
        .await
        .unwrap();
}
fn check_error(error: Vec<u8>, blocked: bool) {
    let error = String::from_utf8(error).unwrap();
    assert!(error.starts_with(if blocked {
        "blocked by rules:"
    } else {
        "connect failed:"
    }));
}
