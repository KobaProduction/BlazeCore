use super::*;
#[derive(Debug)]
struct Echo;
#[async_trait]
impl TcpServerHandler for Echo {
    async fn setup_server_stream(
        &self,
        mut stream: Box<dyn AsyncStream>,
    ) -> io::Result<TcpServerSetupResult> {
        Ok(TcpServerSetupResult::Session(Box::pin(async move {
            let mut buffer = [0; 1024];
            while let Ok(size) = stream.read(&mut buffer).await {
                if size == 0 {
                    let _ = stream.shutdown().await;
                    break;
                }
                if stream.write_all(&buffer[..size]).await.is_err() {
                    break;
                }
            }
        })))
    }
}

pub(super) fn protected() -> Arc<State> {
    let mut state = service();
    Arc::get_mut(&mut state).unwrap().config.matching_headers =
        [("x-token".into(), "secret".into())].into();
    state
}
pub(super) fn service() -> Arc<State> {
    service_with_limits(XhttpLimits {
        max_sessions: Some(2),
        max_pending_sessions: Some(2),
        max_requests: Some(4096),
        max_buffered_bytes: Some(1024),
        ..XhttpLimits::default()
    })
}

pub(super) fn service_with_limits(limits: XhttpLimits) -> Arc<State> {
    let config: ResolvedXhttpServerConfig = crate::config::test_support::from_json(json!({
        "path": "/t", "sc_max_buffered_posts": 2, "sc_max_each_post_bytes": 16,
        "limits": limits, "protocol": {"type": "socks"}
    }))
    .unwrap();
    Arc::new(State {
        resources: crate::resources::test_support::new_scope(crate::config::GlobalLimits::default()),
        path: Path::new(&config.path, config.metadata().uses_path()).unwrap(),
        inner: Arc::new(Echo),
        resolver: Arc::new(crate::resolver::NativeResolver::new()),
        memory: Arc::new(Budget::new(config.limits.max_buffered_bytes)),
        admission: Arc::new(Budget::new(config.limits.max_sessions)),
        pending: Arc::new(Budget::new(config.limits.max_pending_sessions)),
        requests: Arc::new(Budget::new(config.limits.max_requests)),
        sessions: parking_lot::Mutex::new(HashMap::new()),
        tasks: Tasks::new(),
        config,
    })
}
pub(super) async fn streaming_carrier(
    state: Arc<State>,
    version: XhttpVersion,
) -> (Arc<carrier::Carrier>, Tasks, Option<quinn::Endpoint>) {
    streaming_carrier_with_h3_limit(state, version, 1).await
}

pub(super) async fn streaming_carrier_with_h3_limit(
    state: Arc<State>,
    version: XhttpVersion,
    h3_limit: u32,
) -> (Arc<carrier::Carrier>, Tasks, Option<quinn::Endpoint>) {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let tasks = Tasks::new();
    if version != XhttpVersion::H3 {
        return tcp(state, version, tasks).await;
    }
    let (server, roots) = quic_endpoint(h3_limit);
    let client = quic_client(resources, roots);
    connect(state, tasks, server, client).await
}
type Peer = (Arc<carrier::Carrier>, Tasks, Option<quinn::Endpoint>);
async fn tcp(state: Arc<State>, version: XhttpVersion, tasks: Tasks) -> Peer {
    let (client, server) = tokio::io::duplex(8192);
    tasks.spawn(async move {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        let _ = if version == XhttpVersion::H1 {
            state.serve_h1(Box::new(server), deadline).await
        } else {
            state.serve_h2(Box::new(server), deadline).await
        };
    });
    let carrier = carrier::Carrier::tcp(Box::new(client), version, 8192)
        .await
        .unwrap();
    (carrier, tasks, None)
}
fn quic_endpoint(h3_limit: u32) -> (quinn::Endpoint, rustls::RootCertStore) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut config = quinn::ServerConfig::with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
    )
    .unwrap();
    Arc::get_mut(&mut config.transport)
        .unwrap()
        .max_concurrent_bidi_streams(h3_limit.into());
    let server = quinn::Endpoint::server(config, "0.0.0.0:0".parse().unwrap()).unwrap();
    (server, roots)
}
type Endpoint = Arc<crate::quic_endpoint::QuicEndpoint>;
fn quic_client(resources: Arc<ResourceScope>, roots: rustls::RootCertStore) -> Endpoint {
    let mut client = crate::quic_endpoint::QuicEndpoint::new(
        None,
        std::net::UdpSocket::bind("0.0.0.0:0").unwrap(),
        0,
        resources.clone(),
    )
    .unwrap();
    client.set_default_client_config(
        quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap(),
    );
    Arc::new(client)
}
async fn connect(
    state: Arc<State>,
    tasks: Tasks,
    server: quinn::Endpoint,
    client: Endpoint,
) -> Peer {
    let address = ([127, 0, 0, 1], server.local_addr().unwrap().port()).into();
    let (outgoing, incoming) = tokio::join!(client.connect(address, "localhost").unwrap(), async {
        server.accept().await.unwrap().await.unwrap()
    });
    tasks.spawn(async move {
        let _ = XhttpServer { state }.serve_h3(incoming).await;
    });
    let carrier = carrier::Carrier::quic(
        crate::tcp::carrier_dialer::QuicCarrier {
            connection: outgoing.unwrap(),
            _endpoint: client,
        },
        8192,
    )
    .await
    .unwrap();
    (carrier, tasks, Some(server))
}
pub(super) async fn request(
    state: &Arc<State>,
    method: &str,
    suffix: &str,
    data: &[u8],
) -> Response<Body> {
    let request = Request::builder()
        .method(method)
        .uri(format!("http://localhost/t/{suffix}"))
        .header(
            "referer",
            format!("https://localhost/t/?x_padding={}", "X".repeat(100)),
        )
        .header("content-length", data.len())
        .body(())
        .unwrap();
    let (mut writer, body) = pipe(Memory::new(state.memory.clone(), Some(1024)));
    writer.write_all(data).await.unwrap();
    writer.shutdown().await.unwrap();
    state.handle(request, body).await
}

pub(super) fn inactivity_service(budget: usize) -> Arc<State> {
    let mut state = service();
    let config = &mut Arc::get_mut(&mut state).unwrap().config;
    config.limits.packet_timeout_secs = 10;
    config.limits.max_session_buffered_bytes = Some(budget);
    config.sc_max_buffered_posts = 8;
    state
}

pub(super) fn attached_reader(state: &Arc<State>, id: &str) -> Reader {
    let session = state.session(id).unwrap();
    session.claim_download().unwrap().0
}

pub(super) fn open_post(
    state: &Arc<State>,
    suffix: &str,
) -> (Writer, tokio::task::JoinHandle<StatusCode>) {
    let post = Request::post(format!("http://localhost/t/{suffix}"))
        .header("referer", format!("/?x_padding={}", "X".repeat(100)))
        .body(())
        .unwrap();
    let (writer, body) = pipe(Memory::new(state.memory.clone(), Some(1024)));
    let state = state.clone();
    (
        writer,
        tokio::spawn(async move { state.handle(post, body).await.status() }),
    )
}
pub(super) const XHTTP_SUCCESS_HEADERS: [&str; 7] = [
    "access-control-allow-origin",
    "access-control-allow-methods",
    "access-control-allow-headers",
    "cache-control",
    "content-type",
    "x-accel-buffering",
    "x-padding",
];
