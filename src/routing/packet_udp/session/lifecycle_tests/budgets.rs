use super::*;
use tokio::net::UdpSocket;
#[test]
fn rejected_queue_packets_release_their_payload_permits() {
    let budget = Arc::new(Budget::new(Some(64)));
    let packet =
        || QueuedPacket::reserve(PacketBuffer::copy_from_slice(b"packet"), &budget, true).unwrap();
    let (tx, mut rx) = mpsc::channel(1);
    assert!(tx.try_send(packet()).is_ok());
    assert!(tx.try_send(packet()).is_err());
    assert_eq!(budget.available_permits(), 58);
    rx.close();
    assert!(tx.try_send(packet()).is_err());
    assert_eq!(budget.available_permits(), 58);
    drop(rx);
    assert_eq!(budget.available_permits(), 64);
}

const BURST: usize = 128;
#[tokio::test]
async fn burst_packets_share_a_byte_budget_across_both_queue_stages() {
    let budget = Arc::new(Budget::new(Some(BURST * 10)));
    let (session_tx, mut session_rx) = mpsc::channel(CHANNEL_SIZE);
    let (destination_tx, destination_rx) = mpsc::channel(CHANNEL_SIZE);
    for _ in 0..BURST {
        let packet =
            QueuedPacket::reserve(PacketBuffer::copy_from_slice(&[0; 10]), &budget, true).unwrap();
        assert!(session_tx.try_send(packet).is_ok());
    }
    assert_eq!(budget.available_permits(), 0);
    assert!(QueuedPacket::reserve(PacketBuffer::copy_from_slice(&[0]), &budget, true).is_none());
    transfer(&mut session_rx, &destination_tx).await;
    assert_eq!(budget.available_permits(), 0);
    drop(destination_rx);
    assert_eq!(budget.available_permits(), BURST * 10);
    check_bounds(&budget);
}
async fn transfer(
    session_rx: &mut mpsc::Receiver<QueuedPacket>,
    destination_tx: &mpsc::Sender<QueuedPacket>,
) {
    for _ in 0..BURST {
        assert!(
            destination_tx
                .try_send(session_rx.recv().await.unwrap())
                .is_ok()
        );
    }
}
fn check_bounds(budget: &Arc<Budget>) {
    assert!(
        QueuedPacket::reserve(
            PacketBuffer::copy_from_slice(&[0; BURST * 10 + 1]),
            budget,
            true
        )
        .is_none()
    );
    let empty = QueuedPacket::reserve(PacketBuffer::copy_from_slice(&[]), budget, true).unwrap();
    assert_eq!(budget.available_permits(), BURST * 10 - 1);
    drop(empty);
    assert_eq!(budget.available_permits(), BURST * 10);
}

async fn sockets() -> (UdpSocket, UdpSocket, SocketAddr) {
    let remote = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let source = SocketAddr::from(([127, 0, 0, 1], remote.local_addr().unwrap().port()));
    socket.connect(source).await.unwrap();
    (remote, socket, source)
}
#[tokio::test]
async fn empty_udp_reply_does_not_close_destination() {
    let (remote, socket, source) = sockets().await;
    let budget = Arc::new(Budget::new(Some(64)));
    let (write_tx, write_rx) = mpsc::channel(CHANNEL_SIZE);
    let (response_tx, mut response_rx) = mpsc::channel(RESPONSE_CHANNEL_SIZE);
    let mut tasks = tokio::task::JoinSet::new();
    let endpoints = Endpoints::new("127.0.0.1:1234".parse().unwrap(), source);
    let permit = one_slot().acquire(1).unwrap();
    tasks.spawn(destination_task(
        endpoints,
        Box::new(socket),
        write_rx,
        response_tx,
        permit,
    ));
    for payload in [b"".as_slice(), b"still open".as_slice()] {
        send(&write_tx, payload, &budget);
        echo(&remote).await;
        assert_payload(&mut response_rx, payload).await;
    }
}
fn send(write_tx: &mpsc::Sender<QueuedPacket>, payload: &[u8], budget: &Arc<Budget>) {
    assert!(
        write_tx
            .try_send(
                QueuedPacket::reserve(PacketBuffer::copy_from_slice(payload), budget, true)
                    .unwrap()
            )
            .is_ok()
    );
}
async fn echo(remote: &UdpSocket) {
    let mut bytes = [0; 64];
    let (length, peer) = tokio::time::timeout(Duration::from_secs(1), remote.recv_from(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    remote.send_to(&bytes[..length], peer).await.unwrap();
}
async fn assert_payload(response_rx: &mut mpsc::Receiver<DestinationResponse>, payload: &[u8]) {
    let (response, _, _) = tokio::time::timeout(Duration::from_secs(1), response_rx.recv())
        .await
        .unwrap()
        .unwrap()
        .message;
    assert_eq!(&*response, payload);
}
