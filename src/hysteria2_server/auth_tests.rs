use super::*;

#[tokio::test]
async fn refused_udp_association_can_be_retried() {
    timeout(Duration::from_secs(10), async {
        let (server, client) = crate::quic_endpoint::test_endpoints();
        let (peer, connection) = connect(&server, &client).await;
        let source = connection.remote_address();
        let (attempts, mut observed) = tokio::sync::mpsc::channel(2);
        let token = CancellationToken::new();
        let task = tokio::spawn(refuse(connection, attempts, token.clone()));
        let packet = query();
        for _ in 0..2 {
            peer.send_datagram(packet.clone()).unwrap();
            assert_eq!(observed.recv().await, Some(source));
        }
        token.cancel();
        task.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}
async fn connect(
    server: &quinn::Endpoint,
    client: &quinn::Endpoint,
) -> (quinn::Connection, quinn::Connection) {
    let (peer, connection) = tokio::join!(
        client
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap(),
        async { server.accept().await.unwrap().await },
    );
    (peer.unwrap(), connection.unwrap())
}
async fn refuse(
    connection: quinn::Connection,
    attempts: tokio::sync::mpsc::Sender<std::net::SocketAddr>,
    session_cancel: CancellationToken,
) -> io::Result<()> {
    let open_udp: OpenUdpAssociation = Arc::new(move |address| {
        attempts.try_send(address).unwrap();
        Err(crate::resources::exhausted())
    });
    let resources = crate::resources::test_support::new_scope(Default::default());
    run_udp_local_to_remote_loop(connection, open_udp, session_cancel, &resources).await
}
fn query() -> bytes::Bytes {
    let target = b"127.0.0.1:53";
    let mut packet = vec![0, 0, 0, 1, 0, 0, 0, 1, target.len() as u8];
    packet.extend_from_slice(target);
    packet.extend_from_slice(b"query");
    bytes::Bytes::from(packet)
}
#[derive(Debug)]
struct LocalResolver;
impl Resolver for LocalResolver {
    fn resolve_location(&self, location: &NetLocation) -> crate::resolver::ResolveFuture {
        let port = location.port();
        Box::pin(async move { Ok(vec![std::net::SocketAddr::from(([127, 0, 0, 1], port))]) })
    }
}
#[tokio::test]
async fn hostname_first_association_routes_each_datagram_and_preserves_reply_sources() {
    tokio::time::timeout(Duration::from_secs(10), hostname_first())
        .await
        .unwrap();
}
use super::udp::parse_udp_packet;
use tokio::net::UdpSocket;
async fn hostname_first() {
    let first = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (server, client) = crate::quic_endpoint::test_endpoints();
    let address = server.local_addr().unwrap();
    let token = CancellationToken::new();
    let task = tokio::spawn(relay(server, second.local_addr().unwrap(), token.clone()));
    let connection = client.connect(address, "localhost").unwrap().await.unwrap();
    check_destinations(&connection, &first, &second).await;
    check_block(&connection, &first, &second).await;
    token.cancel();
    task.await.unwrap();
    connection.close(0u32.into(), b"done");
}
async fn relay(server: quinn::Endpoint, rewrite: std::net::SocketAddr, cancel: CancellationToken) {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let resolver: Arc<dyn Resolver> = Arc::new(LocalResolver);
    let rules = rules(rewrite);
    let selector = Arc::new(
        crate::tcp::tcp_client_handler_factory::create_test_selector(
            rules,
            resolver.clone(),
            &resources,
        )
        .unwrap(),
    );
    let connection = server.accept().await.unwrap().await.unwrap();
    let open_udp = routed_association_opener(selector, resolver, &resources);
    run_udp_local_to_remote_loop(connection, open_udp, cancel, &resources)
        .await
        .unwrap();
}
async fn check_destinations(connection: &quinn::Connection, first: &UdpSocket, second: &UdpSocket) {
    let targets = [
        format!("first.test:{}", first.local_addr().unwrap().port()),
        second.local_addr().unwrap().to_string(),
        "rewrite.test:123".to_owned(),
    ];
    for id in [1u32, 2] {
        for (index, target) in targets.iter().enumerate() {
            let socket = if index == 0 { first } else { second };
            exchange(connection, socket, id, index, target).await;
        }
    }
}
async fn exchange(
    connection: &quinn::Connection,
    socket: &UdpSocket,
    id: u32,
    index: usize,
    target: &str,
) {
    let mut packet = id.to_be_bytes().to_vec();
    packet.extend_from_slice(&[0, index as u8, 0, 1, target.len() as u8]);
    packet.extend_from_slice(target.as_bytes());
    packet.extend_from_slice(b"query");
    connection.send_datagram(packet.into()).unwrap();
    let mut buf = [0; 64];
    let (count, source) = socket.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..count], b"query");
    socket.send_to(b"reply", source).await.unwrap();
    let reply = connection.read_datagram().await.unwrap();
    let reply = parse_udp_packet(&reply).unwrap();
    assert_eq!(reply.session_id, id);
    assert_eq!(reply.payload, b"reply");
    assert_eq!(
        reply.location.to_string(),
        socket.local_addr().unwrap().to_string()
    );
}
async fn check_block(connection: &quinn::Connection, first: &UdpSocket, second: &UdpSocket) {
    let target = format!("blocked.test:{}", first.local_addr().unwrap().port());
    let mut packet = vec![0, 0, 0, 1, 0, 99, 0, 1, target.len() as u8];
    packet.extend_from_slice(target.as_bytes());
    packet.extend_from_slice(b"blocked");
    connection.send_datagram(packet.into()).unwrap();
    let mut buf = [0; 32];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), first.recv(&mut buf))
            .await
            .is_err()
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(100), second.recv(&mut buf))
            .await
            .is_err()
    );
}
fn auth_request(uri: &str, method: &str, auth: Option<&[u8]>) -> http::Request<()> {
    let mut request = http::Request::builder().uri(uri).method(method);
    if let Some(auth) = auth {
        request = request.header(
            "hysteria-auth",
            http::HeaderValue::from_bytes(auth).unwrap(),
        );
    }
    request.body(()).unwrap()
}

#[test]
fn auth_requires_the_auth_endpoint_post_and_the_exact_password() {
    let authentication = Authentication::from_config(Some("secret"), false).unwrap();
    let access = InboundAccess::default();
    let validate = |request| {
        auth_password(&request).and_then(|password| authentication.authenticate(password, &access))
    };
    let valid = auth_request("https://hysteria/auth", "POST", Some(b"secret"));
    assert!(validate(valid).unwrap().is_none());
    for (uri, method, auth) in invalid_requests() {
        let request = auth_request(uri, method, auth);
        assert!(validate(request).is_err(), "{method} {uri} {auth:?}");
    }
}
type Request = (&'static str, &'static str, Option<&'static [u8]>);
fn invalid_requests() -> [Request; 9] {
    [
        ("https://hysteria/auth", "POST", Some(&b"wrong"[..])),
        ("https://hysteria/auth", "POST", Some(b"secre")),
        ("https://hysteria/auth", "POST", Some(b"secret2")),
        ("https://hysteria/auth", "POST", Some(b"")),
        ("https://hysteria/auth", "POST", Some(b"secr\xc3\xa9t")),
        ("https://hysteria/auth", "POST", None),
        ("https://hysteria/auth", "GET", Some(b"secret")),
        ("https://hysteria/other", "POST", Some(b"secret")),
        ("https://example.com/auth", "POST", Some(b"secret")),
    ]
}

#[tokio::test]
async fn rejected_auth_gets_404_and_a_corrected_retry_is_accepted() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    tokio::time::timeout(Duration::from_secs(10), async {
        let (server, client) = crate::quic_endpoint::test_endpoints();
        let address = server.local_addr().unwrap();
        let serving = tokio::spawn(serve(server, resources));
        let connection = client.connect(address, "localhost").unwrap().await.unwrap();
        request_again(connection, &serving).await;
    })
    .await
    .unwrap();
}
async fn serve(server: quinn::Endpoint, resources: Arc<ResourceScope>) -> io::Result<()> {
    let incoming = server.accept().await.unwrap();
    let selector = Arc::new(ClientProxySelector::new(Vec::new()));
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let open_udp = routed_association_opener(selector.clone(), resolver.clone(), &resources);
    process_connection(
        native_quic::Routes {
            tcp_ingress: IngressCapability::from(selector).bind(resolver),
            open_udp,
        },
        Authentication::from_config(Some("secret"), false).unwrap(),
        incoming.accept().unwrap(),
        true,
        &resources,
    )
    .await
}
async fn request_again(connection: quinn::Connection, serving: &JoinHandle<io::Result<()>>) {
    let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(connection))
        .await
        .unwrap();
    let driving = tokio::spawn(async move {
        let _ = futures::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    for (password, status) in [("wrong", 404), ("secret", 233)] {
        let request = auth_request("https://hysteria/auth", "POST", Some(password.as_bytes()));
        let mut stream = sender.send_request(request).await.unwrap();
        stream.finish().await.unwrap();
        let response = stream.recv_response().await.unwrap();
        assert_eq!(response.status().as_u16(), status, "{password}");
        if status == 233 {
            assert_eq!(response.headers()["hysteria-udp"], "true");
        }
    }
    assert!(!serving.is_finished());
    driving.abort();
}

fn rules(rewrite: std::net::SocketAddr) -> Vec<crate::config::ResolvedRuleConfig> {
    crate::config::test_support::from_json(serde_json::json!([
        {"mask":"blocked.test","action":"block"},
        {"mask":"rewrite.test","action":"allow","override_address":rewrite},
        {"mask":"0.0.0.0/0","action":"allow"}
    ]))
    .unwrap()
}
