use super::*;
use crate::{
    address::ResolvedLocation,
    async_stream::AsyncMessageStream,
    client_proxy_chain::{ClientProxyChain, InitialHopEntry},
    control::url_test::{AutomaticGroups, BACKGROUND},
    resolver::{NativeResolver, Resolver},
    tcp::{proxy_connector_impl::ProxyConnectorImpl, socket_connector::SocketConnector},
};

#[derive(Debug)]
struct ActivitySocket {
    address: SocketAddr,
    opens: AtomicUsize,
    groups: AutomaticGroups,
}

#[async_trait]
impl SocketConnector for ActivitySocket {
    fn record_demand(&self) {
        self.groups.touch("carrier", false);
    }

    async fn connect(
        &self,
        _: &Arc<dyn Resolver>,
        _: &ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncStream>> {
        self.record_demand();
        self.opens.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(
            tokio::net::TcpStream::connect(self.address).await?,
        ))
    }

    async fn connect_udp_bidirectional(
        &self,
        _: &Arc<dyn Resolver>,
        _: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        unreachable!("XHTTP uses the TCP carrier")
    }

    fn bind_interface(&self) -> Option<&str> {
        None
    }
}
pub(super) async fn pooled() {
    for udp in [false, true] {
        tokio::time::timeout(Duration::from_secs(60), session_case(udp))
            .await
            .unwrap();
    }
}
fn proxy(address: SocketAddr, resolver: &Arc<dyn Resolver>) -> ProxyConnectorImpl {
    let config = crate::config::test_support::from_json(serde_json::json!({
        "address": address.to_string(),
        "protocol": {
            "type": "xhttp", "http_version": "h2", "mode": "stream-one",
            "pool": {"idle_timeout_secs": 600}, "xmux": {"maxConnections": 1},
            "protocol": {"type": "vless", "user_id": "550e8400-e29b-41d4-a716-446655440000"}
        }
    }))
    .unwrap();
    ProxyConnectorImpl::from_config(
        config,
        resolver.clone(),
        &crate::resources::test_support::new_scope(Default::default()),
    )
    .unwrap()
    .unwrap()
}
fn groups() -> AutomaticGroups {
    let mut groups = AutomaticGroups::default();
    groups
        .insert(
            "carrier".into(),
            crate::config::UrlTestConfig {
                strategy: Default::default(),
                expected_status: None,
                fallback: None,
                url: "http://probe.invalid/".into(),
                interval: 10,
                timeout: 1000,
                tolerance: 50,
                lazy: true,
            },
            vec!["peer".into()],
        )
        .unwrap();
    groups
}
struct Session {
    resolver: Arc<dyn Resolver>,
    target: ResolvedLocation,
    chain: ClientProxyChain,
    socket: Arc<ActivitySocket>,
}
impl Session {
    fn new(address: SocketAddr) -> Self {
        let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
        let proxy = proxy(address, &resolver);
        let groups = groups();
        let socket = Arc::new(ActivitySocket {
            address,
            opens: AtomicUsize::new(0),
            groups,
        });
        let chain = ClientProxyChain::new(
            vec![InitialHopEntry::Wireguard(socket.clone())],
            vec![vec![Box::new(proxy)]],
        );
        let target: ResolvedLocation = NetLocation::from_str("192.0.2.1:443", None).unwrap().into();
        Self {
            resolver,
            target,
            chain,
            socket,
        }
    }
    async fn reconnect(&self, udp: bool) {
        let Self {
            chain,
            target,
            resolver,
            ..
        } = self;
        if udp {
            drop(
                chain
                    .connect_udp_bidirectional(resolver, target.clone())
                    .await
                    .unwrap(),
            );
        } else {
            drop(chain.connect_tcp(target.clone(), resolver).await.unwrap());
        }
    }
    async fn check(&self, udp: bool) {
        let socket = &self.socket;
        let group = &socket.groups.0["carrier"];
        for background in [true, false] {
            let session = self.reconnect(udp);
            if background {
                BACKGROUND.scope((), session).await;
            } else {
                session.await;
            }
            let opens = socket.opens.load(Ordering::Relaxed);
            assert_eq!(opens, 1, "carrier was redialed");
            assert_eq!(
                group.due_members(tokio::time::Instant::now()).is_some(),
                !background,
                "udp={udp}, background={background}",
            );
        }
    }
}
async fn session_case(udp: bool) {
    let (address, _server) = echo_peer(XhttpVersion::H2, false).await;
    let session = Session::new(address);
    let socket = &session.socket;
    let first = session
        .chain
        .connect_tcp(session.target.clone(), &session.resolver)
        .await
        .unwrap();
    let group = &socket.groups.0["carrier"];
    assert_eq!(socket.opens.load(Ordering::Relaxed), 1);
    assert!(group.due_members(tokio::time::Instant::now()).is_some());
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(11)).await;
    assert!(group.due_members(tokio::time::Instant::now()).is_none());
    session.check(udp).await;
    tokio::time::resume();
    drop(first);
}
#[derive(Debug)]
struct ActivityDialer {
    inner: Dialer,
    groups: crate::control::url_test::AutomaticGroups,
}

#[async_trait]
impl CarrierDialer for ActivityDialer {
    fn route_key(&self) -> &RouteKey {
        self.inner.route_key()
    }

    async fn open_stream(&self) -> io::Result<Box<dyn AsyncStream>> {
        self.groups.touch("carrier", false);
        self.inner.open_stream().await
    }
}
type Packets = Arc<parking_lot::Mutex<Vec<(String, Bytes)>>>;
pub(super) async fn redials() {
    for background in [false, true] {
        tokio::time::timeout(Duration::from_secs(5), redial_case(background))
            .await
            .unwrap();
    }
}
async fn redial_case(background: bool) {
    let (listener, address) = listen().await;
    let received = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let packets = received.clone();
    let tasks = Tasks::new();
    tasks.spawn(listen_packets(listener, packets));
    let config = serde_json::from_value(serde_json::json!({"protocol":{"type":"socks"}})).unwrap();
    let client = configured_client(config, XhttpVersion::H1, XhttpMode::PacketUp);
    let dialer = activity_dialer(address);
    let session = send_packets(&client, &dialer, &received);
    if background {
        crate::control::url_test::BACKGROUND
            .scope((), session)
            .await;
    } else {
        session.await;
    }
    verify(&dialer, &received, background);
}
fn activity_dialer(address: SocketAddr) -> Arc<ActivityDialer> {
    let groups = groups();
    assert!(
        groups.0["carrier"]
            .due_members(tokio::time::Instant::now() - Duration::from_secs(11))
            .is_some()
    );
    Arc::new(ActivityDialer {
        groups,
        inner: Dialer {
            address,
            key: RouteKey(vec![1]),
            opens: AtomicUsize::new(0),
        },
    })
}
async fn send_packets(client: &Arc<Client>, dialer: &Arc<ActivityDialer>, received: &Packets) {
    let mut stream = client.open(dialer.clone()).await.unwrap();
    for byte in 0..3 {
        stream.write_all(&[byte]).await.unwrap();
        stream.flush().await.unwrap();
        while received.lock().len() <= byte as usize {
            tokio::task::yield_now().await;
        }
    }
    stream.shutdown().await.unwrap();
}
fn verify(dialer: &ActivityDialer, received: &Packets, background: bool) {
    assert_eq!(dialer.inner.opens.load(Ordering::Relaxed), 4);
    assert_eq!(
        dialer.groups.0["carrier"]
            .due_members(tokio::time::Instant::now())
            .is_some(),
        !background
    );
    let received = received.lock();
    assert_eq!(received.len(), 3);
    for (sequence, (path, bytes)) in received.iter().enumerate() {
        assert!(path.ends_with(&format!("/{sequence}")));
        assert_eq!(bytes.as_ref(), &[sequence as u8]);
    }
}
async fn listen_packets(listener: Listener, packets: Packets) {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        let (socket, _) = tokio::select! {
            _accepted = listener.accept() => _accepted.unwrap(),
            _ = connections.join_next(), if !connections.is_empty() => continue,
        };
        let packets = packets.clone();
        connections.spawn(async move {
            let service =
                hyper::service::service_fn(move |request| answer(request, packets.clone()));
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(socket), service)
                .await;
        });
    }
}
async fn answer(
    request: Request<hyper::body::Incoming>,
    packets: Packets,
) -> io::Result<Response<Body>> {
    if request.method() == http::Method::GET {
        let memory = Memory::new(Arc::new(Budget::new(Some(1024))), Some(1024));
        let (writer, reader) = pipe(memory);
        return Ok::<_, io::Error>(Response::new(Body::stream(reader).with_guard(writer)));
    }
    let path = request.uri().path().to_owned();
    let data = request.into_body().collect().await.unwrap().to_bytes();
    packets.lock().push((path, data));
    tokio::time::sleep(Duration::from_millis(100)).await;
    Ok(Response::builder()
        .header("connection", "close")
        .body(Body::Empty)
        .unwrap())
}
