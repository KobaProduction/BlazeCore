use super::*;
use crate::{
    config::GlobalLimits,
    http_router::{HttpConfig, HttpRouter},
};
use tokio::{io::DuplexStream, time::timeout};

fn routes(state: Arc<State>, lifetime: &CancellationToken) -> HttpConfig {
    let mut config: HttpConfig = serde_json::from_value(json!({"routes":[
        {"host":"one.test", "action":{"type":"forward", "inbound":"shared"}},
        {"host":"alias.test", "action":{"type":"forward", "inbound":"shared"}},
        {"host":"two.test", "action":{"type":"forward", "inbound":"private"}}
    ]}))
    .unwrap();
    let mut private = protected();
    Arc::get_mut(&mut private).unwrap().config.http_version = XhttpVersion::H2;
    Arc::get_mut(&mut private).unwrap().resources = state.resources.clone();
    for target in config.targets_mut() {
        let state = match target.inbound.as_str() {
            "private" => private.clone(),
            _ => state.clone(),
        };
        target.bind_http(XhttpServer { state });
        target.lifetime = lifetime.clone();
    }
    config
}

fn limited() -> Arc<State> {
    let mut state = service();
    Arc::get_mut(&mut state)
        .unwrap()
        .config
        .limits
        .max_requests_per_connection = 1;
    let resources = state.resources.clone();
    resources
        .configure(GlobalLimits {
            max_streams: Some(1),
            ..Default::default()
        })
        .unwrap();
    state
}

fn fixture(tasks: &Tasks, lifetime: &CancellationToken) -> DuplexStream {
    let state = limited();
    let (client, server) = tokio::io::duplex(8192);
    serve(tasks, state, lifetime, server);
    client
}

fn serve(
    tasks: &Tasks,
    state: Arc<State>,
    lifetime: &CancellationToken,
    server: impl AsyncStream + 'static,
) {
    let resources = state.resources.clone();
    let router = HttpRouter::new(routes(state, lifetime), resources).unwrap();
    tasks.spawn(async move {
        let setup = router.setup_server_stream(Box::new(server)).await.unwrap();
        let TcpServerSetupResult::Session(run) = setup else {
            panic!("expected HTTP session")
        };
        run.await;
    });
}

#[tokio::test]
async fn h1_routes_to_xhttp_with_one_stream_permit_and_checks_version() {
    timeout(Duration::from_secs(5), h1()).await.unwrap();
}

async fn h1() {
    let tasks = Tasks::new();
    let mut client = h1_client(&tasks).await;
    let cases = [
        ("one.test", StatusCode::OK),
        ("two.test", StatusCode::HTTP_VERSION_NOT_SUPPORTED),
    ];
    for (host, status) in cases {
        let request = post(host);
        client.ready().await.unwrap();
        let response = client.send_request(request).await.unwrap();
        assert_eq!(response.status(), status);
        if status == StatusCode::OK {
            assert_eq!(response.collect().await.unwrap().to_bytes(), "single");
        }
    }
}

async fn h1_client(
    tasks: &Tasks,
) -> hyper::client::conn::http1::SendRequest<http_body_util::Full<Bytes>> {
    let io = hyper_util::rt::TokioIo::new(fixture(tasks, &CancellationToken::new()));
    let (client, connection) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tasks.spawn(async move {
        let _ = connection.await;
    });
    client
}

fn post(host: &str) -> Request<http_body_util::Full<Bytes>> {
    Request::post("/t/")
        .header("host", host)
        .header("referer", format!("/?x_padding={}", "X".repeat(100)))
        .body(http_body_util::Full::new(Bytes::from_static(b"single")))
        .unwrap()
}

type Sender = h2::client::SendRequest<Bytes>;

#[tokio::test]
async fn routed_h2_streams_share_inbound_caps_and_preserve_inflight_requests() {
    timeout(Duration::from_secs(5), h2_run()).await.unwrap();
}

async fn h2_run() {
    let tasks = Tasks::new();
    let lifetime = CancellationToken::new();
    let (mut client, connection) = h2::client::handshake(fixture(&tasks, &lifetime))
        .await
        .unwrap();
    tasks.spawn(async move {
        let _ = connection.await;
    });
    let (mut tx, mut rx) = open(&mut client).await;
    tx.send_data(Bytes::from_static(b"before"), false).unwrap();
    assert_eq!(rx.data().await.unwrap().unwrap(), "before");
    check_scopes(&mut client).await;
    lifetime.cancel();
    let result = probe(&mut client, "two.test", "secret").await.unwrap();
    assert_eq!(result, StatusCode::SERVICE_UNAVAILABLE);
    tx.send_data(Bytes::from_static(b"after"), true).unwrap();
    assert_eq!(rx.data().await.unwrap().unwrap(), "after");
}

async fn open(client: &mut Sender) -> (h2::SendStream<Bytes>, h2::RecvStream) {
    let request = Request::post("https://one.test/t/")
        .version(http::Version::HTTP_2)
        .header("referer", format!("/?x_padding={}", "X".repeat(100)))
        .body(())
        .unwrap();
    let (response, tx) = client.send_request(request, false).unwrap();
    let response = response.await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    (tx, response.into_body())
}

async fn probe(client: &mut Sender, host: &str, token: &str) -> Result<StatusCode, h2::Error> {
    let request = Request::builder()
        .method("OPTIONS")
        .uri(format!("https://{host}/t/"))
        .version(http::Version::HTTP_2)
        .header("x-token", token)
        .body(())
        .unwrap();
    let (response, _) = client.send_request(request, true)?;
    Ok(response.await?.status())
}

async fn check_scopes(client: &mut Sender) {
    let rejected = probe(client, "alias.test", "").await.unwrap_err();
    assert_eq!(rejected.reason(), Some(h2::Reason::REFUSED_STREAM));
    let large = probe(client, "two.test", &"X".repeat(9000)).await.unwrap();
    assert_eq!(large, StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    let refused = probe(client, "two.test", "invalid").await.unwrap();
    assert_eq!(refused, StatusCode::NOT_FOUND);
    let allowed = probe(client, "two.test", "secret").await.unwrap();
    assert_eq!(allowed, StatusCode::OK);
}

#[tokio::test]
async fn internal_socks_udp_uses_accepted_ipv6_address() {
    timeout(Duration::from_secs(5), ipv6_associate())
        .await
        .unwrap();
}

fn socks() -> Arc<State> {
    let mut state = service();
    let inner = crate::socks_handler::SocksTcpServerHandler::new(
        None,
        Some(std::net::Ipv4Addr::UNSPECIFIED.into()),
        Arc::new(ClientProxySelector::new(vec![])),
        state.resolver.clone(),
        &state.resources,
    );
    Arc::get_mut(&mut state).unwrap().inner = Arc::new(inner);
    state
}

async fn ipv6_associate() {
    use tokio::net::{TcpListener, TcpStream};
    let tasks = Tasks::new();
    let listener = TcpListener::bind("[::]:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let client = TcpStream::connect((std::net::Ipv6Addr::LOCALHOST, port))
        .await
        .unwrap();
    let (server, _) = listener.accept().await.unwrap();
    serve(&tasks, socks(), &CancellationToken::new(), server);
    let (mut client, connection) = h2::client::handshake(client).await.unwrap();
    tasks.spawn(async move {
        let _ = connection.await;
    });
    let (mut tx, mut rx) = open(&mut client).await;
    let associate = Bytes::from_static(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
    tx.send_data(associate, false).unwrap();
    check_ipv6_relay(&mut rx).await;
}

async fn check_ipv6_relay(rx: &mut h2::RecvStream) {
    let mut response = Vec::new();
    while response.len() < 24 {
        let data = rx.data().await.unwrap().unwrap();
        response.extend_from_slice(&data);
    }
    assert_eq!(&response[..6], &[5, 0, 5, 0, 0, 4]);
    assert_eq!(&response[6..22], &std::net::Ipv6Addr::LOCALHOST.octets());
    assert_ne!(&response[22..24], &[0, 0]);
}
