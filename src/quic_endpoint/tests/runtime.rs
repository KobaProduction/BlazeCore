use super::*;
#[tokio::test(start_paused = true)]
async fn listener_runtime_cancels_only_the_endpoint_driver_after_grace() {
    let retired = CancellationToken::new();
    let runtime = ListenerRuntime {
        endpoint_started: AtomicBool::new(false),
        retired: retired.clone(),
    };
    let endpoint = spawn_driver(&runtime);
    let (connection, finish) = spawn_connection(&runtime);
    retire(retired, &endpoint).await;
    assert_eq!(Arc::strong_count(&connection), 2);
    finish.send(()).unwrap();
    tokio::task::yield_now().await;
    assert_eq!(Arc::strong_count(&connection), 1);
}
fn spawn_driver(runtime: &ListenerRuntime) -> Arc<()> {
    let endpoint = Arc::new(());
    let owned_endpoint = endpoint.clone();
    runtime.spawn(Box::pin(async move {
        let _owned = owned_endpoint;
        std::future::pending::<()>().await;
    }));
    endpoint
}
fn spawn_connection(runtime: &ListenerRuntime) -> (Arc<()>, oneshot::Sender<()>) {
    let connection = Arc::new(());
    let owned_connection = connection.clone();
    let (finish, finished) = oneshot::channel();
    runtime.spawn(Box::pin(async move {
        let _owned = owned_connection;
        let _ = finished.await;
    }));
    (connection, finish)
}
async fn retire(retired: CancellationToken, endpoint: &Arc<()>) {
    tokio::task::yield_now().await;
    retired.cancel();
    tokio::task::yield_now().await;
    tokio::time::advance(LISTENER_CLOSE_GRACE - Duration::from_millis(1)).await;
    assert_eq!(Arc::strong_count(endpoint), 2);
    tokio::time::advance(Duration::from_millis(2)).await;
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert_eq!(Arc::strong_count(endpoint), 1);
}
#[tokio::test]
async fn listener_runtime_reaps_a_completed_driver_and_its_watcher() {
    let metrics = tokio::runtime::Handle::current().metrics();
    let baseline = metrics.num_alive_tasks();
    let runtime = ListenerRuntime {
        endpoint_started: AtomicBool::new(false),
        retired: CancellationToken::new(),
    };
    runtime.spawn(Box::pin(async {}));
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert_eq!(metrics.num_alive_tasks(), baseline);
}

#[tokio::test]
async fn endpoint_cancellation_wakes_retained_handles_before_releasing_memory() {
    let (client, server, mut released) = listening();
    let address = server.local_addr().unwrap();
    let budget = Arc::new(Budget::new(Some(1)));
    let (client_conn, server_conn) = with_reservation(&client, &server, &budget).await;
    let (mut client_send, _client_recv) = client_conn.open_bi().await.unwrap();
    client_send.write_all(b"x").await.unwrap();
    let (mut server_send, mut server_recv) = server_conn.accept_bi().await.unwrap();
    server_recv.read_exact(&mut [0]).await.unwrap();
    // No close() here: channel termination must wake handles on its own.
    drop(server);
    check_closed(&server_conn, &mut server_send, &mut server_recv).await;
    assert_retained(&mut released);
    assert_eq!(budget.snapshot().active, 1);
    drop((server_conn, server_send, server_recv));
    check_release(released).await;
    assert_eq!(budget.snapshot().active, 0);
    drop(std::net::UdpSocket::bind(address).unwrap());
    client.close(0u32.into(), b"done");
}
fn listening() -> (quinn::Endpoint, QuicEndpoint, oneshot::Receiver<()>) {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (client_config, server_config) = configs();
    let (server, released) = QuicEndpoint::listen(
        quinn::EndpointConfig::default(),
        server_config,
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
        1,
        resources.clone(),
    )
    .unwrap();
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(client_config);
    (client, server, released)
}
async fn check_closed(
    server_conn: &quinn::Connection,
    server_send: &mut quinn::SendStream,
    server_recv: &mut quinn::RecvStream,
) {
    timeout(Duration::from_secs(3), server_conn.closed())
        .await
        .unwrap();
    assert!(server_send.write_all(b"x").await.is_err());
    assert!(server_recv.read(&mut [0]).await.is_err());
}
async fn check_release(released: oneshot::Receiver<()>) {
    assert!(
        timeout(Duration::from_secs(1), released)
            .await
            .unwrap()
            .is_err()
    );
}
#[tokio::test]
async fn socket_release_waits_for_delegated_poller() {
    let (address, socket, mut released) = memory_socket();
    let budget = Arc::new(Budget::new(Some(1)));
    let poller = CONNECTION_MEMORY.sync_scope(RefCell::new(budget.acquire(1)), || {
        socket.clone().create_io_poller()
    });
    drop(socket);
    assert_retained(&mut released);
    assert!(std::net::UdpSocket::bind(address).is_err());
    drop(poller);
    assert!(released.await.is_err());
    assert_eq!(budget.available_permits(), 1);
    drop(std::net::UdpSocket::bind(address).unwrap());
}
fn memory_socket() -> (SocketAddr, Arc<MemorySocket>, oneshot::Receiver<()>) {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let (release, released) = oneshot::channel();
    let socket = Arc::new(MemorySocket {
        inner: quinn::TokioRuntime.wrap_udp_socket(socket).unwrap(),
        endpoint_memory: None,
        _release: Some(release),
    });
    (address, socket, released)
}

fn assert_retained(released: &mut oneshot::Receiver<()>) {
    assert_eq!(
        released.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    );
}
