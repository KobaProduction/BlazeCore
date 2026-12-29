use super::*;

mod roles;

fn quic_generation() -> Generation {
    let mut catalog = catalog();
    catalog.nodes.insert(
        "quic".into(),
        CatalogNode::Leaf(Box::new(
            crate::config::test_support::from_json(json!({
                "address": "127.0.0.1:443", "transport": "quic",
                "quic_settings": {"verify": false}, "protocol": {"type": "socks"}
            }))
            .unwrap(),
        )),
    );
    let mut generation = generation(catalog, Arc::new(Answers(Vec::new())));
    generation
        .probes
        .forbidden
        .push("100.64.0.0/10".parse().unwrap());
    generation
}
pub(super) async fn literal_policy() {
    let generation = quic_generation();
    for url in [
        "http://127.0.0.1/",
        "http://100.64.0.1/",
        "http://[::ffff:127.0.0.1]/",
    ] {
        let mut query = query();
        query.url = url::Url::parse(url).unwrap();
        let error = request(&generation, "quic", &query).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(local_failure(&error));
        assert!(generation.probes.connectors.lock().is_empty(), "{url}");
        check_missing_connector(&generation, &query).await;
    }
}

async fn check_missing_connector(generation: &Generation, query: &ProbeQuery) {
    let error = request(generation, "missing", query).await.unwrap_err();
    assert_eq!(
        error.kind(),
        io::ErrorKind::PermissionDenied,
        "policy must precede connector lookup"
    );
}
fn cached_generation(local: SocketAddr) -> Generation {
    let resolver: Arc<dyn Resolver> =
        Arc::new(Answers(vec!["192.0.2.1:80".parse().unwrap(), local]));
    let mut catalog = catalog();
    catalog.nodes.insert(
        "http".into(),
        CatalogNode::Leaf(Box::new(
            crate::config::test_support::from_json(json!({
                "address":local.to_string(),
                "protocol":{"type":"http","resolve_hostname":true},
            }))
            .unwrap(),
        )),
    );
    generation(catalog, resolver)
}
pub(super) async fn cached_policy() {
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let local = SocketAddr::from(([127, 0, 0, 1], listener.local_addr().unwrap().port()));
    let generation = cached_generation(local);
    for name in ["DIRECT", "http"] {
        assert_cached_policy(&generation, name).await;
    }
    assert_no_connections(listener).await;
}
async fn assert_cached_policy(generation: &Generation, name: &str) {
    let connector = || {
        generation
            .probes
            .connector(&generation.catalog, name)
            .unwrap()
    };
    let cached = connector();
    for _ in 0..2 {
        let query = query();
        let probe = request(generation, name, &query);
        let result = tokio::time::timeout(Duration::from_secs(1), probe)
            .await
            .unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        let current = connector();
        assert!(Arc::ptr_eq(&cached, &current));
    }
}
async fn assert_no_connections(listener: tokio::net::TcpListener) {
    assert!(
        tokio::time::timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err()
    );
}
pub(super) async fn carrier_policy() {
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let local = SocketAddr::from(([127, 0, 0, 1], listener.local_addr().unwrap().port()));
    let config = json!([
        {"client_group":"outbound","type":"selector","default":"http","client_chains":[
            {"chain": [{"name":"http","address":local.to_string(),"protocol":{"type":"http","resolve_hostname":true}}]},
            {"chain": [{"name":"xhttp","address":local.to_string(),"protocol":{"type":"xhttp","protocol":{"type":"socks"}}}]}
        ]}
    ]);
    let mut validated =
        crate::config::create_server_configs(serde_json::from_value(config).unwrap()).unwrap();
    let generation = generation(
        validated.catalog.take().unwrap(),
        Arc::new(Answers(vec!["192.0.2.1:80".parse().unwrap(), local])),
    );
    assert_cached_policy(&generation, "outbound").await;
    assert_no_connections(listener).await;
}
#[derive(Debug)]
struct ChangingAnswers(Arc<Mutex<Vec<SocketAddr>>>);
impl Resolver for ChangingAnswers {
    fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
        let addresses = self.0.lock().clone();
        Box::pin(async move { Ok(addresses) })
    }
}
type Counter = Arc<std::sync::atomic::AtomicUsize>;
async fn serve_h2(listener: tokio::net::TcpListener, count: Counter) {
    let (stream, _) = listener.accept().await.unwrap();
    let mut connection = h2::server::handshake(stream).await.unwrap();
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
                                _incoming = connection.accept() => {
                                    let Some(Ok((request, mut respond))) = _incoming else { break };
                                    count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    assert_eq!(request.uri().authority().unwrap(), "192.0.2.1:80");
                                    let send = respond.send_response(http::Response::new(()), false).unwrap();
        tasks.spawn(async move{
        let stream=crate::http2::stream::H2MultiStream::new(send,request.into_body());
        serve_head(stream).await;
        });
                                }
                                _ = tasks.join_next(), if !tasks.is_empty() => {}
                            }
    }
}
async fn serve_head(mut stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin) {
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        header.push(stream.read_u8().await.unwrap());
    }
    assert!(header.starts_with(b"HEAD / HTTP/1.1\r\n"));
    stream
        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    stream.shutdown().await.unwrap();
}
fn changing_generation(local: SocketAddr, answers: Arc<Mutex<Vec<SocketAddr>>>) -> Generation {
    let mut catalog = catalog();
    // Cleartext transport isolates HTTP/2 reuse from the TLS handshake in this fixture.
    catalog.nodes.insert(
        "http".into(),
        CatalogNode::Leaf(Box::new(
            crate::config::test_support::from_json(json!({
                "address":local.to_string(),
                "protocol":{"type":"http","resolve_hostname":true,"http_version":"h2"},
            }))
            .unwrap(),
        )),
    );
    generation(catalog, Arc::new(ChangingAnswers(answers)))
}
pub(super) async fn http2_policy() {
    tokio::time::timeout(Duration::from_secs(3), reuse_connection())
        .await
        .unwrap();
}
async fn reuse_connection() {
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let local = SocketAddr::from(([127, 0, 0, 1], listener.local_addr().unwrap().port()));
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(serve_h2(
        listener,
        accepted.clone(),
    )));
    let answers = Arc::new(Mutex::new(vec!["192.0.2.1:80".parse().unwrap()]));
    let generation = changing_generation(local, answers.clone());
    for _ in 0..2 {
        assert!(request(&generation, "http", &query()).await.unwrap().delay > 0);
    }
    assert_eq!(accepted.load(std::sync::atomic::Ordering::Relaxed), 2);
    answers.lock().push("127.0.0.1:80".parse().unwrap());
    check_denial(&generation).await;
    assert_eq!(accepted.load(std::sync::atomic::Ordering::Relaxed), 2);
    server.abort();
}

async fn check_denial(generation: &Generation) {
    assert_eq!(
        request(generation, "http", &query())
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}
pub(super) async fn fallback() {
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let live = SocketAddr::from(([127, 0, 0, 1], listener.local_addr().unwrap().port()));
    let closed = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let refused = SocketAddr::from(([127, 0, 0, 1], closed.local_addr().unwrap().port()));
    drop(closed);
    let target = NetLocation::from_str("probe.invalid:80", None).unwrap();
    let base: Arc<dyn Resolver> = Arc::new(Answers(vec![refused, live]));
    let mut setup = connect_fallback(base, target).await;
    let (mut accepted, _) = listener.accept().await.unwrap();
    setup.client_stream.write_all(b"ok").await.unwrap();
    let mut response = [0; 2];
    accepted.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"ok");
}
async fn connect_fallback(
    base: Arc<dyn Resolver>,
    target: NetLocation,
) -> crate::tcp::tcp_handler::TcpClientSetupResult {
    let resolver = guarded(base.clone(), target.clone());
    let resources = crate::resources::test_support::new_scope(Default::default());
    let chain = crate::tcp::chain_builder::try_build_client_proxy_chain(
        OneOrSome::One(crate::config::ResolvedClientHop::Single(
            crate::config::ResolvedClientConfig::default(),
        )),
        base,
        &resources,
    )
    .unwrap();
    tokio::time::timeout(
        Duration::from_secs(2),
        chain.connect_tcp(target.into(), &resolver),
    )
    .await
    .unwrap()
    .unwrap()
}

fn guarded(base: Arc<dyn Resolver>, target: NetLocation) -> Arc<dyn Resolver> {
    Arc::new(ProbeResolver {
        inner: base,
        target,
        forbidden_ranges: Vec::new(),
        denied: |_| false,
    })
}
