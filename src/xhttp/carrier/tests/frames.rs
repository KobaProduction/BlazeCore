use super::*;
use tokio::io::DuplexStream;
fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Bytes {
    use bytes::{BufMut, BytesMut};

    let mut frame = BytesMut::new();
    frame.put_uint(payload.len() as u64, 3);
    frame.put_u8(kind);
    frame.put_u8(flags);
    frame.put_u32(stream);
    frame.extend_from_slice(payload);
    frame.freeze()
}
pub(super) async fn idle() {
    let (client, peer) = tokio::io::duplex(4096);
    let server = Tasks::new();
    let (stalled, waiting) = tokio::sync::oneshot::channel();
    server.spawn(silent_peer(peer, stalled));
    let carrier = idle_carrier(client).await;
    tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .unwrap()
        .unwrap();
    let error = tokio::time::timeout(Duration::from_secs(20), carrier.failed())
        .await
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(carrier.closed());
    server.wait().await;
}
async fn idle_carrier(client: DuplexStream) -> Arc<Carrier> {
    Carrier::tcp_with_keep_alive(
        Box::new(client),
        XhttpVersion::H2,
        8192,
        crate::config::xhttp::XhttpLimits::default().h2_windows(),
        Some(Duration::from_secs(1)),
    )
    .await
    .unwrap()
}
async fn read_frame(peer: &mut DuplexStream) -> ([u8; 9], Vec<u8>) {
    let mut header = [0; 9];
    peer.read_exact(&mut header).await.unwrap();
    let len = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
    let mut payload = vec![0; len];
    peer.read_exact(&mut payload).await.unwrap();
    (header, payload)
}
async fn handshake(peer: &mut DuplexStream) {
    let mut preface = [0; 24];
    peer.read_exact(&mut preface).await.unwrap();
    peer.write_all(&frame(4, 0, 0, &[])).await.unwrap();
}
async fn silent_peer(mut peer: DuplexStream, stalled: tokio::sync::oneshot::Sender<()>) {
    handshake(&mut peer).await;
    let mut readiness_acknowledged = false;
    loop {
        let (header, payload) = read_frame(&mut peer).await;
        match (header[3], header[4] & 1) {
            (4, 0) => peer.write_all(&frame(4, 1, 0, &[])).await.unwrap(),
            (6, 0) if readiness_acknowledged => {
                let _ = stalled.send(());
                peer.read_to_end(&mut Vec::new()).await.unwrap();
                return;
            }
            (6, 0) => {
                peer.write_all(&frame(6, 1, 0, &payload)).await.unwrap();
                readiness_acknowledged = true;
            }
            _ => {}
        }
    }
}
pub(super) async fn goaway() {
    let (client, peer) = tokio::io::duplex(4096);
    let server = Tasks::new();
    let shutdown = CancellationToken::new();
    let release_peer = CancellationToken::new();
    server.spawn(truncate(peer, shutdown.clone(), release_peer.clone()));
    let carrier = Carrier::tcp(Box::new(client), XhttpVersion::H2, 8192)
        .await
        .unwrap();
    let tasks = Tasks::new();
    let memory = Memory::new(Arc::new(Budget::new(Some(16 * 1024))), Some(16 * 1024));
    let (upload, body) = pipe(memory.clone());
    let response = post(&carrier, body, memory, &tasks).await;
    verify_goaway(response, shutdown).await;
    upload.closed().await;
    tasks.wait().await;
    assert!(!tasks.cancel.is_cancelled());
    release_peer.cancel();
    server.wait().await;
}
async fn truncate(mut peer: DuplexStream, stop: CancellationToken, release: CancellationToken) {
    let mut preface = [0; 24];
    peer.read_exact(&mut preface).await.unwrap();
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    peer.write_all(&frame(4, 0, 0, &[])).await.unwrap();
    read_headers(&mut peer).await;
    // HEADERS (:status 200) and DATA without END_STREAM.
    peer.write_all(&frame(1, 4, 1, &[0x88])).await.unwrap();
    peer.write_all(&frame(0, 0, 1, b"prefix")).await.unwrap();
    stop.cancelled().await;
    // Exclude stream 1 from GOAWAY so it receives NO_ERROR, not transport EOF.
    peer.write_all(&frame(7, 0, 0, &[0; 8])).await.unwrap();
    release.cancelled().await;
    drop(peer);
}
async fn read_headers(peer: &mut DuplexStream) {
    loop {
        let (header, payload) = read_frame(peer).await;
        match (header[3], header[4] & 1) {
            // Acknowledge SETTINGS and the carrier's readiness PING.
            (4, 0) => peer.write_all(&frame(4, 1, 0, &[])).await.unwrap(),
            (6, 0) => peer.write_all(&frame(6, 1, 0, &payload)).await.unwrap(),
            (1, _) => {
                assert_eq!(&header[5..], &1_u32.to_be_bytes());
                break;
            }
            _ => {}
        }
    }
}
async fn post(carrier: &Arc<Carrier>, body: Reader, memory: Memory, tasks: &Tasks) -> Reader {
    carrier
        .request(
            Request::post("http://localhost/stream-one")
                .body(Body::stream(body))
                .unwrap(),
            memory,
            tasks,
            Duration::from_secs(1),
        )
        .await
        .unwrap()
        .into_body()
}
async fn verify_goaway(mut response: Reader, shutdown: CancellationToken) {
    let mut prefix = [0; 6];
    response.read_exact(&mut prefix).await.unwrap();
    assert_eq!(&prefix, b"prefix");
    shutdown.cancel();
    let error = response.read(&mut [0; 1]).await.unwrap_err();
    let error = error
        .get_ref()
        .unwrap()
        .downcast_ref::<h2::Error>()
        .unwrap();
    assert!(error.is_go_away());
    assert_eq!(error.reason(), Some(h2::Reason::NO_ERROR));
}
