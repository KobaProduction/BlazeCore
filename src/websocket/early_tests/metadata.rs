use super::*;
pub(super) async fn verify() {
    let guard = crate::control::flows::test_guard();
    let flow = Arc::clone(&guard.entry);
    let check = |stream: &dyn AsyncStream| {
        assert_eq!(stream.local_addr(), Some("127.0.0.1:4321".parse().unwrap()));
        assert_eq!(stream.peer_addr(), Some("127.0.0.1:1234".parse().unwrap()));
        assert!(Arc::ptr_eq(stream.flow().unwrap(), &flow));
        #[cfg(target_os = "linux")]
        assert!(stream.plain_tcp().is_none());
    };

    check_early(flow.clone(), check).await;
    check_plain(flow.clone(), check);
}
type Flow = Arc<crate::control::flows::FlowEntry>;
async fn check_early(flow: Flow, check: impl Fn(&dyn AsyncStream)) {
    let (inner, peer) = tokio::io::duplex(8192);
    let mut stream = EarlyWebsocketStream::new(
        Box::new(TaggedStream { inner, flow }),
        handshake_options(32, None),
    );
    check(&stream);
    stream.write_all(b"early").await.unwrap();
    check(&stream);
    let task = tokio::spawn(async move { accept(Box::new(peer), 32, None, b"early").await });
    stream.flush().await.unwrap();
    check(&stream);
    check(&PrependStream::new(
        stream,
        Some(Box::from(b"prefix".as_slice())),
    ));
    task.await.unwrap();
}
fn check_plain(flow: Flow, check: impl Fn(&dyn AsyncStream)) {
    let (inner, _peer) = tokio::io::duplex(8192);
    let ws = WebsocketStream::new(
        Box::new(TaggedStream { inner, flow }),
        false,
        WebsocketPingType::Disabled,
        &[],
    );
    check(&PrependStream::new(
        ws,
        Some(Box::from(b"prefix".as_slice())),
    ));
}
