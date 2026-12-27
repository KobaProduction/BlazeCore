use super::*;
use tokio::io::DuplexStream;
pub(super) async fn payload() {
    for masked in [false, true] {
        let ping_payload = b"ping-data";
        let payload = b"application data";
        let mut frames = [0; 128];
        let ping_len = pack_frame(0x09, masked, ping_payload, &mut frames);
        let binary_len = pack_frame(0x02, masked, payload, &mut frames[ping_len..]);
        let frames = &frames[..ping_len + binary_len];
        for split in (0..=ping_len).chain(std::iter::once(frames.len())) {
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                check_payload(frames, split, payload, ping_payload),
            )
            .await
            .unwrap_or_else(|_| panic!("masked={masked}, split={split}"));
        }
    }
}
async fn check_payload(frames: &[u8], split: usize, payload: &[u8], ping_payload: &[u8]) {
    let (io, mut peer) = tokio::io::duplex(1024);
    let mut stream = WebsocketStream::new(
        Box::new(io),
        false,
        WebsocketPingType::PingFrame,
        &frames[..split],
    );
    if split < frames.len() {
        assert_waiting(&mut stream);
        peer.write_all(&frames[split..]).await.unwrap();
    }
    peer.shutdown().await.unwrap();
    for expected in payload {
        assert_eq!(stream.read_u8().await.unwrap(), *expected);
    }
    assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
    check_pong(stream, peer, ping_payload).await;
}
fn assert_waiting(stream: &mut WebsocketStream) {
    let mut cx = Context::from_waker(noop_waker_ref());
    let mut bytes = [0; 1];
    let mut buf = ReadBuf::new(&mut bytes);
    assert!(Pin::new(stream).poll_read(&mut cx, &mut buf).is_pending());
    assert!(buf.filled().is_empty());
}
async fn check_pong(mut stream: WebsocketStream, mut peer: DuplexStream, ping_payload: &[u8]) {
    let wrote_pong = futures::future::poll_fn(|cx| Pin::new(&mut stream).poll_write_ping(cx))
        .await
        .unwrap();
    assert!(wrote_pong);
    stream.flush().await.unwrap();
    let mut pong = vec![0; 2 + ping_payload.len()];
    peer.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong[..2], &[0x8a, ping_payload.len() as u8]);
    assert_eq!(&pong[2..], ping_payload);
}
pub(super) async fn tls() {
    for framed in [false, true] {
        for pong in [false, true] {
            check_tls(framed.then(TlsDeframer::new), pong).await;
        }
    }
}
async fn check_tls(deframer: Option<TlsDeframer>, pong: bool) {
    let (io, mut peer) = tokio::io::duplex(4096);
    let websocket = WebsocketStream::new(
        Box::new(io),
        false,
        WebsocketPingType::PingFrame,
        if pong { &[0x89, 0] } else { &[] },
    );
    let session = crate::reality::established_pair().1;
    let mut tls = CryptoTlsStream::new(websocket, session, deframer);
    tls.write_all(b"prior TLS traffic").await.unwrap();
    tls.flush().await.unwrap();
    drain_prior(&mut peer);
    verify_heartbeat(&mut tls, &mut peer, pong).await;
}
fn drain_prior(mut peer: &mut DuplexStream) {
    let mut cx = Context::from_waker(noop_waker_ref());
    let mut bytes = [0; 4096];
    let mut buf = ReadBuf::new(&mut bytes);
    assert!(matches!(
        Pin::new(&mut peer).poll_read(&mut cx, &mut buf),
        Poll::Ready(Ok(()))
    ));
    assert!(!buf.filled().is_empty());
    buf.clear();
    assert!(
        Pin::new(&mut peer)
            .poll_read(&mut cx, &mut buf)
            .is_pending()
    );
}
async fn verify_heartbeat(
    tls: &mut (impl AsyncRead + AsyncWrite + AsyncPing + Unpin),
    mut peer: &mut DuplexStream,
    pong: bool,
) {
    let mut cx = Context::from_waker(noop_waker_ref());
    let mut bytes = [0; 4096];
    let mut buf = ReadBuf::new(&mut bytes);
    if pong {
        check_incoming(tls, &mut cx, &mut buf);
    }

    assert!(matches!(
        Pin::new(&mut *tls).poll_write_ping(&mut cx),
        Poll::Ready(Ok(true))
    ));
    tls.flush().await.unwrap();
    assert!(matches!(
        Pin::new(&mut peer).poll_read(&mut cx, &mut buf),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(buf.filled(), &[if pong { 0x8a } else { 0x89 }, 0]);
}
fn check_incoming(tls: &mut (impl AsyncRead + Unpin), cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) {
    assert!(Pin::new(tls).poll_read(cx, buf).is_pending());
    assert!(buf.filled().is_empty());
}
pub(super) async fn limit() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        for masked in [false, true] {
            check_limit(masked).await;
        }
    })
    .await
    .unwrap();
}
async fn check_limit(masked: bool) {
    let ping = [0x5a; MAX_CONTROL_PAYLOAD_LEN];
    let mut frames = frame(0x89, masked, &ping);
    frames.extend(frame(0x8a, masked, &[0xa5; MAX_CONTROL_PAYLOAD_LEN]));
    frames.extend(frame(0x82, masked, b"data"));
    let (io, mut peer) = tokio::io::duplex(1024);
    peer.write_all(&frames).await.unwrap();
    peer.shutdown().await.unwrap();
    let mut stream = WebsocketStream::new(Box::new(io), false, WebsocketPingType::PingFrame, &[]);
    let mut received = Vec::new();
    stream.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, b"data", "masked={masked}");
    verify_limit(stream, peer, &ping, masked).await;
}
async fn verify_limit(
    mut stream: WebsocketStream,
    mut peer: DuplexStream,
    ping: &[u8],
    masked: bool,
) {
    let wrote_pong = futures::future::poll_fn(|cx| Pin::new(&mut stream).poll_write_ping(cx))
        .await
        .unwrap();
    assert!(wrote_pong, "masked={masked}");
    stream.flush().await.unwrap();
    let mut pong = vec![0; 2 + ping.len()];
    peer.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong[..2], &[0x8a, 125], "masked={masked}");
    assert_eq!(&pong[2..], ping, "masked={masked}");
}
