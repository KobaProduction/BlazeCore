use super::*;
pub(super) async fn live() {
    tokio::time::timeout(Duration::from_secs(3), check())
        .await
        .unwrap();
}
async fn check() {
    let handler = long_padding();
    let (dialer, mut peers) = dialer(1);
    let mut first = connect(&handler, &dialer).await;
    let mut a = Peer::new(peers.recv().await.unwrap()).await;
    a.opened(1).await;
    let mut second = connect(&handler, &dialer).await;
    let mut b = Peer::new(peers.recv().await.unwrap()).await;
    b.opened(1).await;
    check_pair(&mut *first, &mut a, &mut *second, &mut b).await;
}
async fn check_pair(
    first: &mut dyn AsyncStream,
    a: &mut Peer,
    second: &mut dyn AsyncStream,
    b: &mut Peer,
) {
    second.write_all(b"packet two").await.unwrap();
    second.flush().await.unwrap();
    assert_eq!(b.frame().await.data.as_ref(), b"packet two");
    update(first, a).await;
    check_live(first, a, 128).await;
    check_live(second, b, 256).await;
    stop(first, a).await;
    check_stopped(first, a).await;
    check_padded(second, b).await;
}
pub(super) fn long_padding() -> AnyTlsClientHandler {
    AnyTlsClientHandler::with_options(
        "test".into(),
        Arc::new(PaddingFactory::new(b"stop=100\n0=0-0").unwrap()),
        true,
        PoolOptions::default(),
    )
}
async fn update(first: &mut dyn AsyncStream, a: &mut Peer) {
    a.send(
        Command::UpdatePaddingScheme,
        0,
        b"stop=100\n2=128-128\n3=256-256\n4=512-512",
    )
    .await;
    a.send(Command::Psh, 1, b"ready").await;
    first.read_exact(&mut [0; 5]).await.unwrap();
}
async fn check_live(stream: &mut dyn AsyncStream, peer: &mut Peer, wire_size: usize) {
    stream.write_all(b"live").await.unwrap();
    stream.flush().await.unwrap();
    let data = peer.frame().await;
    assert_eq!((data.cmd, data.data.as_ref()), (Command::Psh, &b"live"[..]));
    let waste = peer.frame().await;
    assert_eq!(waste.cmd, Command::Waste);
    assert_eq!(
        data.data.len() + waste.data.len() + 2 * FRAME_HEADER_SIZE,
        wire_size
    );
}

async fn stop(first: &mut dyn AsyncStream, a: &mut Peer) {
    a.send(Command::UpdatePaddingScheme, 0, b"stop=2").await;
    a.send(Command::Psh, 1, b"ready").await;
    first.read_exact(&mut [0; 5]).await.unwrap();
    first.write_all(b"stop").await.unwrap();
    first.flush().await.unwrap();
    assert_eq!(a.frame().await.data.as_ref(), b"stop");
    a.send(
        Command::UpdatePaddingScheme,
        0,
        b"stop=100\n3=256-256\n4=512-512\n5=1024-1024",
    )
    .await;
    a.send(Command::Psh, 1, b"ready").await;
    first.read_exact(&mut [0; 5]).await.unwrap();
}
async fn check_stopped(first: &mut dyn AsyncStream, a: &mut Peer) {
    for payload in [b"stopped one", b"stopped two"] {
        first.write_all(payload).await.unwrap();
        first.flush().await.unwrap();
        let frame = a.frame().await;
        assert_eq!(
            (frame.cmd, frame.data.as_ref()),
            (Command::Psh, &payload[..])
        );
    }
    first.shutdown().await.unwrap();
    assert_eq!(a.frame().await.cmd, Command::Fin);
}
async fn check_padded(second: &mut dyn AsyncStream, b: &mut Peer) {
    second.write_all(b"still padded").await.unwrap();
    second.flush().await.unwrap();
    assert_eq!(b.frame().await.data.as_ref(), b"still padded");
    let waste = b.frame().await;
    assert_eq!(waste.cmd, Command::Waste);
    assert_eq!(waste.data.len() + 12 + 2 * FRAME_HEADER_SIZE, 512);
}
