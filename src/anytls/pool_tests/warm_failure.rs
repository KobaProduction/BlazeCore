use super::*;
pub(super) async fn check(cancel: bool) {
    let handler = super::negotiation::long_padding();
    let (dialer, mut peers) = dialer(1);
    let mut stream = connect(&handler, &dialer).await;
    let mut peer = Peer::new(peers.recv().await.unwrap()).await;
    peer.opened(1).await;
    block_warm_writer(&mut peer, &mut *stream).await;
    // Retain the terminal handle so last-owner Drop cannot substitute for retirement.
    let mut opening = Box::pin(handler.connect_client_udp(transport(&dialer), target()));
    assert_warm_open_waits_for_flush(&mut peer, opening.as_mut()).await;
    if !cancel {
        peer.io.shutdown().await.unwrap();
        assert!(opening.as_mut().await.is_err());
    }
    drop(opening);
    assert_eq!(dialer.calls.load(Ordering::Relaxed), 1);
    peer.io.read_to_end(&mut Vec::new()).await.unwrap();
    let _next = connect(&handler, &dialer).await;
    assert_eq!(dialer.calls.load(Ordering::Relaxed), 2);
    drop(stream);
}

async fn block_warm_writer(peer: &mut Peer, stream: &mut dyn AsyncStream) {
    // Force the warm writer to block before its flush barrier completes.
    peer.send(
        Command::UpdatePaddingScheme,
        0,
        b"stop=100\n0=0-0\n2=1048576-1048576\n3=1048576-1048576\n4=1048576-1048576",
    )
    .await;
    peer.send(Command::Fin, 1, b"").await;
    assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
}

async fn assert_warm_open_waits_for_flush<T>(
    peer: &mut Peer,
    opening: std::pin::Pin<&mut impl std::future::Future<Output = io::Result<T>>>,
) {
    tokio::select! {
        _result = opening => {
            panic!("warm UoT open completed before its blocked flush: {:?}", _result.err());
        }
        _frame = peer.frame() => {
            assert_eq!((_frame.cmd, _frame.stream_id), (Command::Syn, 2));
        }
    }
}
