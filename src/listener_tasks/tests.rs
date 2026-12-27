use super::*;

#[tokio::test(start_paused = true)]
async fn activation_retirement_timeout_retains_pending_socket_releases() {
    let retirements = QuicRetirements::default();
    let (socket, released) = oneshot::channel();
    retirements.0.lock().push(released);
    assert_eq!(
        retirements.wait().await.unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(retirements.0.lock().len(), 1);
    drop(socket);
    retirements.wait().await.unwrap();
    assert!(retirements.0.lock().is_empty());
}

#[tokio::test]
async fn retirement_does_not_wait_for_a_slow_peer_close_timer() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (mut config, roots) = credentials();
    Arc::get_mut(&mut config.transport)
        .unwrap()
        .initial_rtt(Duration::from_secs(2));
    let retirements = QuicRetirements::default();
    let listener = retirements.track(slow_listener(config, &resources)).await;
    let address = listener.local_addr().unwrap();
    abandon(&listener, roots, address).await;
    drop(listener);
    tokio::time::timeout(Duration::from_secs(3), retirements.wait())
        .await
        .unwrap()
        .unwrap();
    drop(std::net::UdpSocket::bind(address).unwrap());
}

fn credentials() -> (quinn::ServerConfig, rustls::RootCertStore) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let config = quinn::ServerConfig::with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
    )
    .unwrap();
    (config, roots)
}
async fn abandon(
    listener: &QuicListener,
    roots: rustls::RootCertStore,
    address: std::net::SocketAddr,
) {
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(
        quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap(),
    );
    let connecting = client.connect(address, "localhost").unwrap();
    let incoming = tokio::time::timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    client.close(0u32.into(), b"abandon handshake");
    drop((connecting, client));
    let pending = incoming.accept().unwrap();
    drop(pending);
}
#[tokio::test(start_paused = true)]
async fn reload_preserves_active_work_then_cancels_stalled_connections() {
    let marker = Arc::new(());
    let owned = marker.clone();
    let mut tasks = ListenerTasks::with_grace(Duration::from_secs(300));
    let (tx, rx) = oneshot::channel();
    spawn_work(&mut tasks, owned, tx);
    tokio::task::yield_now().await;
    drop(tasks);
    tokio::time::advance(Duration::from_secs(61)).await;
    rx.await.unwrap();
    assert_eq!(Arc::strong_count(&marker), 2);
    tokio::time::advance(Duration::from_secs(240)).await;
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert_eq!(Arc::strong_count(&marker), 1);
}

fn spawn_work(tasks: &mut ListenerTasks, owned: Arc<()>, tx: oneshot::Sender<()>) {
    tasks.spawn(async move {
        tokio::time::sleep(Duration::from_secs(60)).await;
        tx.send(()).unwrap();
    });
    tasks.spawn(async move {
        let _owned = owned;
        std::future::pending::<()>().await;
    });
}
#[tokio::test]
async fn zero_grace_cancels_immediately() {
    let marker = Arc::new(());
    let owned = marker.clone();
    let mut tasks = ListenerTasks::with_grace(Duration::ZERO);
    tasks.spawn(async move {
        let _owned = owned;
        std::future::pending::<()>().await;
    });
    drop(tasks);
    tokio::task::yield_now().await;
    assert_eq!(Arc::strong_count(&marker), 1);
}

#[tokio::test]
async fn quic_reload_disconnects_connections_and_accepts_new_peers() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    // Concurrent harness forks can retain even CLOEXEC sockets until exec completes.
    if std::env::var_os("BLAZECORE_QUIC_RETIREMENT_TEST_CHILD").is_none() {
        blazecore_test_support::isolated::run_isolated(
            "listener_tasks::tests::quic_reload_disconnects_connections_and_accepts_new_peers",
            "BLAZECORE_QUIC_RETIREMENT_TEST_CHILD",
            "1",
        );
        return;
    }
    let fixture = Fixture::new(resources);
    fixture.check_binding();
    fixture.reload().await;
}
struct Fixture {
    resources: Arc<crate::resources::ResourceScope>,
    client_config: quinn::ClientConfig,
    server_config: quinn::ServerConfig,
    memory_bytes: usize,
}
impl Fixture {
    fn new(resources: Arc<crate::resources::ResourceScope>) -> Self {
        let (mut server_config, roots) = credentials();
        let memory_bytes = crate::resources::configure_quic_with_limits(
            &mut server_config,
            100,
            0,
            resources.limits(),
        );
        let client_config = quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
        Self {
            resources,
            client_config,
            server_config,
            memory_bytes,
        }
    }
    fn bind(&self, address: std::net::SocketAddr, count: usize) -> io::Result<Vec<QuicListener>> {
        QuicListener::bind_all(
            address,
            self.server_config.clone(),
            count,
            self.memory_bytes,
            &self.resources,
        )
    }
    fn listener(&self, address: std::net::SocketAddr) -> QuicListener {
        self.bind(address, 1).unwrap().pop().unwrap()
    }
    fn check_binding(&self) {
        #[cfg(windows)]
        assert_eq!(self.bind("0.0.0.0:0".parse().unwrap(), 4).unwrap().len(), 1);
        let occupied = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        assert!(self.bind(occupied.local_addr().unwrap(), 1).is_err());
    }
    fn client(&self) -> quinn::Endpoint {
        let mut client = quinn::Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
        client.set_default_client_config(self.client_config.clone());
        client
    }
    async fn reload(&self) {
        let retirements = QuicRetirements::default();
        let bind_address = reserve();
        let listener = retirements
            .track(async { self.listener(bind_address) })
            .await;
        let bind_address = listener.local_addr().unwrap();
        let target = std::net::SocketAddr::from(([127, 0, 0, 1], bind_address.port()));
        let client = self.client();
        let (client_conn, server_conn) = connect(&client, target, &listener).await;
        drop(listener);
        closed(client_conn, server_conn).await;
        retirements.wait().await.unwrap();
        // A non-reuse socket proves retirement released the kernel port, not just Quinn state.
        drop(std::net::UdpSocket::bind(bind_address).unwrap());
        let listener = self.listener(bind_address);
        self.accept_new(&listener, target).await;
    }
    async fn accept_new(&self, listener: &QuicListener, target: std::net::SocketAddr) {
        for _ in 0..12 {
            let client = self.client();
            let (connected, accepted) = tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(
                    async { client.connect(target, "localhost").unwrap().await },
                    async { listener.accept().await.unwrap().accept().unwrap().await },
                )
            })
            .await
            .expect("reload lost a new QUIC handshake");
            connected.unwrap().close(0u32.into(), b"done");
            accepted.unwrap();
        }
    }
}

fn reserve() -> std::net::SocketAddr {
    // Keeps the released port out of the OS ephemeral pool used by parallel tests.
    let start = rand::random::<u16>() % 10000;
    let reservation = (0..10000)
        .map(|offset| 10000 + (start + offset) % 10000)
        .find_map(|port| std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, port)).ok())
        .expect("no non-ephemeral UDP test port available");
    let bind_address = reservation.local_addr().unwrap();
    drop(reservation);
    bind_address
}
async fn connect(
    client: &quinn::Endpoint,
    target: std::net::SocketAddr,
    listener: &QuicListener,
) -> (quinn::Connection, quinn::Connection) {
    let (client_conn, server_conn) = tokio::join!(
        async { client.connect(target, "localhost").unwrap().await.unwrap() },
        async {
            listener
                .accept()
                .await
                .unwrap()
                .accept()
                .unwrap()
                .await
                .unwrap()
        },
    );
    client_conn
        .send_datagram(bytes::Bytes::from_static(b"before"))
        .unwrap();
    assert_eq!(server_conn.read_datagram().await.unwrap(), b"before"[..]);
    (client_conn, server_conn)
}
async fn closed(client_conn: quinn::Connection, server_conn: quinn::Connection) {
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), server_conn.closed())
            .await
            .unwrap(),
        quinn::ConnectionError::LocallyClosed,
    ));
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), client_conn.closed())
            .await
            .unwrap(),
        quinn::ConnectionError::ApplicationClosed(_),
    ));
    drop(server_conn);
    drop(client_conn);
}

async fn slow_listener(
    config: quinn::ServerConfig,
    resources: &Arc<crate::resources::ResourceScope>,
) -> QuicListener {
    QuicListener::bind_all("127.0.0.1:0".parse().unwrap(), config, 1, 1, resources)
        .unwrap()
        .pop()
        .unwrap()
}
