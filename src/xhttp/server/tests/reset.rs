use super::*;
type H2Sender = h2::client::SendRequest<Bytes>;
async fn h2_channel(state: Arc<State>, tasks: &Tasks) -> H2Sender {
    let (client, server) = tokio::io::duplex(8192);
    tasks.spawn(async move {
        let _ = state
            .serve_h2(
                Box::new(server),
                tokio::time::Instant::now() + Duration::from_secs(4),
            )
            .await;
    });
    let (sender, connection) = h2::client::handshake(client).await.unwrap();
    tasks.spawn(async move {
        let _ = connection.await;
    });
    sender
}
async fn wait_data(state: &State) {
    while state.memory.snapshot().active == 0 {
        tokio::task::yield_now().await;
    }
}
async fn released(state: &State) {
    while state.requests.snapshot().active != 0 {
        tokio::task::yield_now().await;
    }
}
fn check_empty(state: &State) {
    assert_eq!(state.admission.snapshot().active, 0);
    assert_eq!(state.memory.snapshot().active, 0);
}
pub(super) async fn parked() {
    tokio::time::timeout(Duration::from_secs(5), cancel_parked())
        .await
        .unwrap();
}
async fn cancel_parked() {
    let state = service();
    let _reader = attached_reader(&state, "a");
    let session = state.session("a").unwrap();
    let tasks = Tasks::new();
    let sender = h2_channel(state.clone(), &tasks).await;
    let mut sender = sender.ready().await.unwrap();
    let packet = parked_request();
    let (_response, mut body) = sender.send_request(packet, false).unwrap();
    body.send_data(Bytes::from_static(b"buffered"), false)
        .unwrap();
    while session.packet_requests.snapshot().active == 0 {
        tokio::task::yield_now().await;
    }
    assert_eq!(state.memory.snapshot().active, 0);
    body.send_reset(h2::Reason::CANCEL);
    released(&state).await;
    check_recovered(&state, &session).await;
}
async fn check_recovered(state: &Arc<State>, session: &Session) {
    assert_eq!(session.packet_requests.snapshot().active, 0);
    assert!(session.state.lock().receiving.is_empty());
    assert!(!session.cancel.is_cancelled());
    assert_eq!(
        request(state, "POST", "a/0", b"head").await.status(),
        StatusCode::OK
    );
}
fn parked_request() -> Request<()> {
    Request::post("http://localhost/t/a/100")
        .header("referer", format!("/?x_padding={}", "X".repeat(100)))
        .header("content-length", 8)
        .body(())
        .unwrap()
}
pub(super) async fn h3_upload() {
    reset_upload_releases_resources_and_keeps_carrier_usable(XhttpVersion::H3).await;
}

pub(super) async fn h2_upload() {
    reset_upload_releases_resources_and_keeps_carrier_usable(XhttpVersion::H2).await;
}

async fn reset_upload_releases_resources_and_keeps_carrier_usable(version: XhttpVersion) {
    tokio::time::timeout(Duration::from_secs(10), async {
        let state = service();
        let (carrier, _server, _endpoint) = streaming_carrier(state.clone(), version).await;
        let memory = Memory::new(Arc::new(Budget::new(Some(1024))), Some(1024));
        for sequence in 0..2 {
            let tasks = Tasks::new();
            let (mut writer, reader) = pipe(memory.clone());
            writer.write_all(b"partial").await.unwrap();
            let packet = partial(sequence, reader);
            let request = carrier.request(packet, memory.clone(), &tasks, Duration::from_secs(2));
            cancel(&state, request, &tasks).await;
            probe(&carrier, &memory, version, sequence).await;
            check_empty(&state);
        }
    })
    .await
    .unwrap();
}
fn partial(sequence: i32, reader: Reader) -> Request<Body> {
    Request::post(format!("https://localhost/t/session{sequence}/0"))
        .header("referer", format!("/?x_padding={}", "X".repeat(100)))
        .header("content-length", "16")
        .body(Body::stream(reader))
        .unwrap()
}
async fn cancel(
    state: &State,
    request: impl std::future::Future<Output = io::Result<Response<Reader>>>,
    tasks: &Tasks,
) {
    tokio::pin!(request);
    tokio::select! {
                    _ = &mut request => panic!("partial packet completed before cancellation"),
    _ = wait_data(state) => {},
                }
    tasks.cancel.cancel();
    assert!(request.await.is_err());
    released(state).await;
}
async fn probe(
    carrier: &Arc<carrier::Carrier>,
    memory: &Memory,
    version: XhttpVersion,
    sequence: i32,
) {
    let tasks = Tasks::new();
    let probe = Request::builder()
        .method("OPTIONS")
        .uri("https://localhost/t/")
        .body(Body::Empty)
        .unwrap();
    let response = carrier
        .request(probe, memory.clone(), &tasks, Duration::from_secs(2))
        .await
        .unwrap_or_else(|error| panic!("{version:?} reset {sequence}: {error}"));
    assert_eq!(response.status(), StatusCode::OK);
    response
        .into_body()
        .read_to_end(&mut Vec::new())
        .await
        .unwrap();
}
pub(super) async fn unread() {
    tokio::time::timeout(Duration::from_secs(30), reset_unread())
        .await
        .unwrap();
}
fn make_server() -> (quinn::Endpoint, rustls::RootCertStore) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut config = quinn::ServerConfig::with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
    )
    .unwrap();
    // Without idle timeouts, a regression holds the request until the deadline
    // instead of being released when the connection idles out.
    Arc::get_mut(&mut config.transport)
        .unwrap()
        .max_idle_timeout(None);
    let server = quinn::Endpoint::server(config, "0.0.0.0:0".parse().unwrap()).unwrap();
    (server, roots)
}
fn make_client(roots: rustls::RootCertStore) -> quinn::Endpoint {
    let mut client = quinn::Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
    let mut config = quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
    let mut transport = quinn::TransportConfig::default();
    transport
        .stream_receive_window(1u32.into())
        .max_idle_timeout(None);
    config.transport_config(Arc::new(transport));
    client.set_default_client_config(config);
    client
}
async fn h3_channel(
    server: &quinn::Endpoint,
    client: &quinn::Endpoint,
    state: &Arc<State>,
    tasks: &Tasks,
) -> h3::client::SendRequest<h3_quinn::OpenStreams, Bytes> {
    let address = ([127, 0, 0, 1], server.local_addr().unwrap().port()).into();
    let (outgoing, incoming) = tokio::join!(client.connect(address, "localhost").unwrap(), async {
        server.accept().await.unwrap().await.unwrap()
    });
    let serving = state.clone();
    tasks.spawn(async move {
        let _ = XhttpServer { state: serving }.serve_h3(incoming).await;
    });
    let (mut driver, sender) = h3::client::new(h3_quinn::Connection::new(outgoing.unwrap()))
        .await
        .unwrap();
    tasks.spawn(async move {
        let _ = futures::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    sender
}
async fn reset_unread() {
    let state = service();
    let (server, roots) = make_server();
    let client = make_client(roots);
    let tasks = Tasks::new();
    let mut sender = h3_channel(&server, &client, &state, &tasks).await;
    let packet = unread_packet();
    // Keep the unread receive half: dropping it would send STOP_SENDING.
    let (mut send, _receive) = sender.send_request(packet).await.unwrap().split();
    send.send_data(Bytes::from_static(b"partial"))
        .await
        .unwrap();
    wait_data(&state).await;
    send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
    released(&state).await;
    check_empty(&state);
}
fn unread_packet() -> Request<()> {
    Request::post("https://localhost/t/session/0")
        .header("referer", format!("/?x_padding={}", "X".repeat(100)))
        .header("content-length", "16")
        .body(())
        .unwrap()
}
pub(super) async fn local() {
    tokio::time::timeout(Duration::from_secs(5), reset_local())
        .await
        .unwrap();
}
async fn reset_local() {
    let state = service();
    let tasks = Tasks::new();
    let sender = h2_channel(state.clone(), &tasks).await;
    let mut sender = sender.ready().await.unwrap();
    let packet = Request::post("http://localhost/t/session/0")
        .header("referer", format!("/?x_padding={}", "X".repeat(100)))
        .header("content-length", "16")
        .body(())
        .unwrap();
    let (response, mut body) = sender.send_request(packet, false).unwrap();
    body.send_data(Bytes::from_static(b"partial"), false)
        .unwrap();
    wait_data(&state).await;
    body.send_data(Bytes::new(), true).unwrap();
    let error = response.await.unwrap_err();
    assert_eq!(error.reason(), Some(h2::Reason::PROTOCOL_ERROR));
    released(&state).await;
    check_local(sender, &state).await;
}
async fn check_local(mut sender: H2Sender, state: &State) {
    sender = sender.ready().await.unwrap();
    let probe = Request::builder()
        .method("OPTIONS")
        .uri("http://localhost/t/")
        .body(())
        .unwrap();
    let (response, _) = sender.send_request(probe, true).unwrap();
    assert_eq!(response.await.unwrap().status(), StatusCode::OK);
    assert_eq!(state.admission.snapshot().active, 0);
    assert_eq!(state.memory.snapshot().active, 0);
}
pub(super) async fn completed() {
    let mut state = service();
    Arc::get_mut(&mut state)
        .unwrap()
        .config
        .limits
        .max_requests_per_connection = 1;
    let tasks = Tasks::new();
    let mut sender = h2_channel(state, &tasks).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        for _ in 0..128 {
            sender = sender.ready().await.unwrap();
            probe_stream(&mut sender).await;
        }
    })
    .await
    .unwrap();
}
async fn probe_stream(sender: &mut H2Sender) {
    let request = Request::builder()
        .method("OPTIONS")
        .uri("http://localhost/t/")
        .body(())
        .unwrap();
    let (response, _) = sender.send_request(request, true).unwrap();
    let response = response.await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body();
    while let Some(data) = body.data().await {
        assert!(data.unwrap().is_empty());
    }
}
