use super::*;
pub(super) async fn early() {
    for version in [1, 2] {
        timeout(Duration::from_secs(5), async {
            check(version).await;
        })
        .await
        .unwrap();
    }
}
async fn check(version: u8) {
    let mut tasks = tokio::task::JoinSet::new();
    let hello = crate::sniff::tests::hello(&rustls::version::TLS13, true);
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (selector, resolver) =
        crate::tcp::ingress::tests::socks_target(hello.clone(), &mut tasks, &resources).await;
    let (server, mut peer) = duplex(8192);
    let session = forwarding_session(server, resolver, selector, false, &resources);
    let server = start(&session, version);
    send(&mut peer, version, hello).await;
    check_response(&mut peer).await;
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
    session.close().await;
    server.await.unwrap().unwrap();
}
fn start(session: &Arc<AnyTlsSession>, version: u8) -> JoinHandle<io::Result<()>> {
    session
        .received_client_settings
        .store(true, Ordering::Relaxed);
    session.peer_version.store(version, Ordering::Relaxed);
    let runner = session.clone();
    tokio::spawn(async move { runner.run().await })
}
async fn send(peer: &mut DuplexStream, version: u8, hello: Vec<u8>) {
    peer.write_all(&Frame::control(Command::Syn, 1).encode())
        .await
        .unwrap();
    peer.write_all(&Frame::data(1, Bytes::from_static(&[1, 203, 0, 113, 1, 1, 187])).encode())
        .await
        .unwrap();
    if version == 2 {
        let mut reply = [0; 7];
        peer.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, &Frame::control(Command::SynAck, 1).encode()[..]);
    }
    peer.write_all(&Frame::data(1, Bytes::from(hello)).encode())
        .await
        .unwrap();
    peer.write_all(&Frame::control(Command::Fin, 1).encode())
        .await
        .unwrap();
}
async fn check_response(peer: &mut DuplexStream) {
    let mut response = Vec::new();
    loop {
        let mut header = [0; 7];
        peer.read_exact(&mut header).await.unwrap();
        let len = u16::from_be_bytes([header[5], header[6]]) as usize;
        let mut data = vec![0; len];
        peer.read_exact(&mut data).await.unwrap();
        if header[0] == Command::Fin as u8 {
            break;
        }
        assert_eq!(header[0], Command::Psh as u8);
        response.extend(data);
    }
    assert_eq!(response, b"greetinglater");
}
