use super::*;
use crate::rules::Expression;
pub(super) async fn policy() {
    for (condition, kind, message) in [
        (
            Expression::Never,
            io::ErrorKind::ConnectionRefused,
            "UDP blocked by rules",
        ),
        (
            Expression::AnyDestination(true),
            io::ErrorKind::PermissionDenied,
            "UDP connect failed: test UDP dial failure",
        ),
    ] {
        check_policy(condition, kind, message).await;
    }
}
async fn check_policy(condition: Expression, kind: io::ErrorKind, message: &str) {
    let (transport, peer) = duplex(8192);
    let denied = io::ErrorKind::PermissionDenied;
    let selector = crate::routing::ingress::tests::udp_failure_selector(condition, denied);
    let resolver = Arc::new(crate::resolver::NativeResolver);
    let resources = crate::resources::test_support::new_scope(Default::default());
    let session = forwarding_session(transport, resolver, selector, true, &resources);
    session.peer_version.store(2, Ordering::Relaxed);
    let (_sender, stream) = open(&session);
    let error = timeout(Duration::from_secs(5), connect(session.clone(), stream))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), kind);
    check_status(session, peer, message).await;
}
fn open(session: &AnyTlsSession) -> (mpsc::Sender<Bytes>, AnyTlsStream) {
    let (sender, receiver) = mpsc::channel(1);
    let stream = AnyTlsStream::new(
        1,
        receiver,
        session.io.outgoing_tx.clone(),
        session.is_closed.clone(),
    );
    (sender, stream)
}
async fn connect(handler: Arc<AnyTlsSession>, stream: AnyTlsStream) -> io::Result<()> {
    handler
        .handle_uot_v2_connect(
            stream,
            NetLocation::from_str("192.0.2.1:443", None).unwrap(),
        )
        .await
}
async fn check_status(session: Arc<AnyTlsSession>, mut peer: DuplexStream, message: &str) {
    let status = read_frame(&mut peer).await;
    assert_eq!(status.cmd, Command::SynAck);
    assert_eq!(status.stream_id, 1);
    assert_eq!(status.data.as_ref(), message.as_bytes());
    assert_eq!(
        session.io.outgoing_rx.lock().await.try_recv().unwrap(),
        (1, Bytes::new())
    );
    assert!(!session.is_closed());
    drop(session);
    let mut extra = Vec::new();
    peer.read_to_end(&mut extra).await.unwrap();
    assert!(extra.is_empty(), "second status after failure SYNACK");
}
pub(super) async fn optimistic() {
    for (failure, kind) in [
        ("block", io::ErrorKind::ConnectionRefused),
        ("dial", io::ErrorKind::PermissionDenied),
        ("read", io::ErrorKind::UnexpectedEof),
    ] {
        for drain in [true, false] {
            check_optimistic(failure, kind, drain).await;
        }
    }
}

fn saturated(transport: DuplexStream, failure: &str) -> Arc<AnyTlsSession> {
    let session = forwarding_session(
        transport,
        Arc::new(crate::resolver::NativeResolver),
        crate::routing::ingress::tests::protocol_failure_selector(failure == "block"),
        true,
        &crate::resources::test_support::new_scope(Default::default()),
    );
    session.peer_version.store(2, Ordering::Relaxed);
    while session.io.outgoing_tx.capacity() > 0 {
        session
            .io
            .outgoing_tx
            .try_send((2, Bytes::from_static(b"sibling")))
            .unwrap();
    }
    session
}
async fn check_optimistic(failure: &str, kind: io::ErrorKind, drain: bool) {
    let (transport, mut peer) = duplex(8192);
    let session = saturated(transport, failure);
    let (sender, stream) = open(&session);
    let forwarding = tokio::spawn(connect(session.clone(), stream));
    let status = read_frame(&mut peer).await;
    assert_eq!(status.encode(), Frame::control(Command::SynAck, 1).encode());
    send_packet(&sender, failure).await;
    tokio::task::yield_now().await;
    assert!(
        !forwarding.is_finished(),
        "FIN must wait for capacity: {failure}"
    );
    finish(forwarding, &session, failure, kind, drain).await;
    if drain {
        check_fin(&session, &mut peer).await;
    }
    drop(session);
    assert_no_response(peer).await;
}
async fn assert_no_response(mut peer: DuplexStream) {
    let mut extra = Vec::new();
    peer.read_to_end(&mut extra).await.unwrap();
    assert!(extra.is_empty(), "second response after optimistic success");
}

async fn send_packet(sender: &mpsc::Sender<Bytes>, failure: &str) {
    let payload = if failure == "read" {
        vec![0, 20, 0]
    } else {
        crate::routing::ingress::tests::PacketMode::Fixed.packet(
            &NetLocation::from_str("192.0.2.1:443", None).unwrap(),
            &crate::sniff::udp::tests::stun_packet(),
        )
    };
    sender.send(Bytes::from(payload)).await.unwrap();
    if failure == "read" {
        sender.send(Bytes::new()).await.unwrap();
    }
    sender.closed().await;
}
async fn finish(
    forwarding: JoinHandle<io::Result<()>>,
    session: &AnyTlsSession,
    failure: &str,
    kind: io::ErrorKind,
    drain: bool,
) {
    let finishing = tokio::time::Instant::now();
    if drain {
        assert_eq!(session.io.outgoing_rx.lock().await.try_recv().unwrap().0, 2);
    }
    let error = forwarding.await.unwrap().unwrap_err();
    assert_eq!(error.kind(), kind, "{failure}: {error}");
    assert_eq!(session.is_closed(), !drain);
    assert_eq!(
        finishing.elapsed(),
        if drain {
            Duration::ZERO
        } else {
            Duration::from_secs(5)
        }
    );
}
async fn check_fin(session: &AnyTlsSession, peer: &mut DuplexStream) {
    let mut outgoing = session.io.outgoing_rx.lock().await;
    loop {
        let (id, data) = outgoing.try_recv().unwrap();
        if id == 1 {
            assert!(data.is_empty());
            break;
        }
        assert_eq!(id, 2);
    }
    assert!(outgoing.try_recv().is_err(), "duplicate FIN");
    drop(outgoing);
    session.send_synack(2, None).await.unwrap();
    assert_eq!(
        read_frame(peer).await.encode(),
        Frame::control(Command::SynAck, 2).encode()
    );
}
