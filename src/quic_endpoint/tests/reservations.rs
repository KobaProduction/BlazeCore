use super::*;
async fn connect(
    client: &QuicEndpoint,
    server: &QuicEndpoint,
    client_budget: &Arc<Budget>,
    server_budget: &Arc<Budget>,
) -> (quinn::Connection, quinn::Connection) {
    let connecting = client
        .connect_with_memory(
            loopback(server),
            "localhost",
            client_budget.acquire(1).unwrap(),
        )
        .unwrap();
    timeout(Duration::from_secs(5), async {
        let (connected, peer) = tokio::join!(connecting, accept_early(server, server_budget));
        (connected.unwrap(), peer)
    })
    .await
    .unwrap()
}
async fn accept_early(server: &QuicEndpoint, server_budget: &Arc<Budget>) -> quinn::Connection {
    let incoming = server.accept().await.unwrap();
    let connecting = incoming
        .accept_with_memory(server_budget.acquire(1).unwrap())
        .unwrap();
    // Exercise TUIC's incoming 0.5-RTT path as well as ordinary clients.
    connecting.into_0rtt().unwrap().0
}
struct Payload {
    bytes: Vec<u8>,
    live: Arc<AtomicUsize>,
    budget: Arc<Budget>,
}

impl AsRef<[u8]> for Payload {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for Payload {
    fn drop(&mut self) {
        assert_eq!(
            self.budget.available_permits(),
            0,
            "payload outlived reservation"
        );
        self.live.fetch_sub(1, Ordering::SeqCst);
    }
}

fn payload(live: &Arc<AtomicUsize>, budget: &Arc<Budget>) -> Bytes {
    live.fetch_add(1, Ordering::SeqCst);
    Bytes::from_owner(Payload {
        bytes: vec![0; 1 << 20],
        live: live.clone(),
        budget: budget.clone(),
    })
}

#[tokio::test]
async fn churn_reservations_cover_draining_without_waiting_for_other_connections() {
    let (client, server) = endpoints();
    let client_budget = Arc::new(Budget::new(Some(2)));
    let server_budget = Arc::new(Budget::new(Some(2)));
    let live = Arc::new(AtomicUsize::new(0));
    let (keeper, keeper_peer) = connect(&client, &server, &client_budget, &server_budget).await;
    for _ in 0..4 {
        let pair = connect(&client, &server, &client_budget, &server_budget).await;
        drain(pair, &live, &client_budget, &server_budget).await;
        keep_alive(&keeper, &keeper_peer).await;
    }
    drop((keeper, keeper_peer));
    await_drivers(&client, &server).await;
    assert_eq!(client_budget.available_permits(), 2);
    assert_eq!(server_budget.available_permits(), 2);
}
async fn drain(
    (connection, peer): Connections,
    live: &Arc<AtomicUsize>,
    client_budget: &Arc<Budget>,
    server_budget: &Arc<Budget>,
) {
    let (mut send, recv) = connection.open_bi().await.unwrap();
    send.write_all(b"open").await.unwrap();
    let (mut peer_send, peer_recv) = peer.accept_bi().await.unwrap();
    send.write_chunk(payload(live, client_budget))
        .await
        .unwrap();
    peer_send
        .write_chunk(payload(live, server_budget))
        .await
        .unwrap();
    drop((connection, peer, send, recv, peer_send, peer_recv));
    assert_eq!(live.load(Ordering::SeqCst), 2);
    assert!(client_budget.acquire(1).is_none());
    assert!(server_budget.acquire(1).is_none());
    await_release(live, client_budget, server_budget).await;
}
async fn await_release(
    live: &AtomicUsize,
    client_budget: &Arc<Budget>,
    server_budget: &Arc<Budget>,
) {
    let client_slot = timeout(Duration::from_secs(5), wait_for_slot(client_budget))
        .await
        .unwrap();
    let server_slot = timeout(Duration::from_secs(5), wait_for_slot(server_budget))
        .await
        .unwrap();
    assert_eq!(live.load(Ordering::SeqCst), 0);
    drop((client_slot, server_slot));
}
async fn keep_alive(keeper: &quinn::Connection, keeper_peer: &quinn::Connection) {
    keeper
        .send_datagram(Bytes::from_static(b"still active"))
        .unwrap();
    assert_eq!(
        timeout(Duration::from_secs(1), keeper_peer.read_datagram())
            .await
            .unwrap()
            .unwrap(),
        b"still active"[..],
    );
}
async fn await_drivers(client: &QuicEndpoint, server: &QuicEndpoint) {
    timeout(Duration::from_secs(5), client.wait_idle())
        .await
        .unwrap();
    timeout(Duration::from_secs(5), server.wait_idle())
        .await
        .unwrap();
}
#[tokio::test]
async fn reservations_survive_driver_completion_until_last_stream_handle_drops() {
    let (client, server) = endpoints();
    let client_budget = Arc::new(Budget::new(Some(1)));
    let server_budget = Arc::new(Budget::new(Some(1)));
    let live = Arc::new(AtomicUsize::new(0));
    let (connection, peer) = connect(&client, &server, &client_budget, &server_budget).await;
    let (send, recv) = send_payload(&connection, &live, &client_budget).await;
    connection.close(0u32.into(), b"closed with handles alive");
    await_drivers(&client, &server).await;
    assert_eq!(client_budget.available_permits(), 0);
    assert_eq!(server_budget.available_permits(), 0);
    assert_eq!(live.load(Ordering::SeqCst), 1);
    drop((connection, send));
    assert_eq!(client_budget.available_permits(), 0);
    drop(recv);
    assert_eq!(live.load(Ordering::SeqCst), 0);
    assert_eq!(client_budget.available_permits(), 1);
    drop(peer);
    assert_eq!(server_budget.available_permits(), 1);
}

#[tokio::test]
async fn socket_reservation_survives_draining_and_retained_streams() {
    let budget = Arc::new(Budget::new(Some(1)));
    let (client, server) = reserved(&budget);
    let server_budget = Arc::new(Budget::new(Some(1)));
    let (connection, peer) = timeout(
        Duration::from_secs(5),
        with_reservation(&client, &server, &server_budget),
    )
    .await
    .unwrap();
    retain_socket(client, connection, &budget).await;
    drop(peer);
    timeout(Duration::from_secs(5), server.wait_idle())
        .await
        .unwrap();
    assert_eq!(server_budget.available_permits(), 1);
}
fn reserved(budget: &Arc<Budget>) -> (quinn::Endpoint, QuicEndpoint) {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (client_config, server_config) = configs();
    let client = reserved_client(client_config, budget);
    let server = QuicEndpoint::new(
        Some(server_config),
        std::net::UdpSocket::bind("0.0.0.0:0").unwrap(),
        1,
        resources.clone(),
    )
    .unwrap();
    (client, server)
}
fn reserved_client(client_config: quinn::ClientConfig, budget: &Arc<Budget>) -> quinn::Endpoint {
    let socket = socket_with_memory(
        std::net::UdpSocket::bind("0.0.0.0:0").unwrap(),
        budget.acquire(1).unwrap(),
    )
    .unwrap();
    let mut client = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    client.set_default_client_config(client_config);
    client
}
async fn retain_socket(
    client: quinn::Endpoint,
    connection: quinn::Connection,
    budget: &Arc<Budget>,
) {
    let live = Arc::new(AtomicUsize::new(0));
    let (mut send, recv) = connection.open_bi().await.unwrap();
    send.write_chunk(payload(&live, budget)).await.unwrap();
    connection.close(0u32.into(), b"closed with handles alive");
    assert_eq!(budget.available_permits(), 0);
    assert_eq!(live.load(Ordering::SeqCst), 1);
    timeout(Duration::from_secs(5), client.wait_idle())
        .await
        .unwrap();
    drop((client, connection, send));
    assert_eq!(budget.available_permits(), 0);
    assert_eq!(live.load(Ordering::SeqCst), 1);
    drop(recv);
    let _returned = timeout(Duration::from_secs(5), wait_for_slot(budget))
        .await
        .unwrap();
    assert_eq!(live.load(Ordering::SeqCst), 0);
}
#[tokio::test]
async fn failed_and_cancelled_handshakes_return_reservations() {
    let (client, _server) = endpoints();
    let budget = Arc::new(Budget::new(Some(1)));
    assert_invalid_address(&client, &budget);
    assert_eq!(budget.available_permits(), 1);
    let unreachable = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let address = SocketAddr::from(([127, 0, 0, 1], unreachable.local_addr().unwrap().port()));
    let connecting = client
        .connect_with_memory(address, "localhost", budget.acquire(1).unwrap())
        .unwrap();
    drop(connecting);
    assert_eq!(budget.available_permits(), 0);
    timeout(Duration::from_secs(5), client.wait_idle())
        .await
        .unwrap();
    assert_eq!(budget.available_permits(), 1);
}
fn assert_invalid_address(client: &QuicEndpoint, budget: &Arc<Budget>) {
    assert!(
        client
            .connect_with_memory(
                "127.0.0.1:0".parse().unwrap(),
                "localhost",
                budget.acquire(1).unwrap(),
            )
            .is_err()
    );
}

async fn send_payload(
    connection: &quinn::Connection,
    live: &Arc<AtomicUsize>,
    budget: &Arc<Budget>,
) -> (quinn::SendStream, quinn::RecvStream) {
    let (mut send, recv) = connection.open_bi().await.unwrap();
    send.write_chunk(payload(live, budget)).await.unwrap();
    (send, recv)
}
