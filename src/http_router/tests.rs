use super::*;
use bytes::Bytes;
use http::Version;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioExecutor;
use serde_json::json;
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
};

const TIMEOUT: Duration = Duration::from_secs(8);
const REDIRECT: &str = "https://example.net/welcome";
const PACKET: &str = "/one/session/13?tag=x%2fy&x=3";
const UPLOAD: &str = "/two/seg-2?x_padding=123";

#[test]
fn tls_preface_must_match_negotiated_protocol() {
    assert!(check_alpn(true, Some(b"h2")).is_ok());
    assert!(check_alpn(true, Some(b"http/1.1")).is_err());
    assert!(check_alpn(true, None).is_err());
    assert!(check_alpn(false, Some(b"h2")).is_err());
    assert!(check_alpn(false, Some(b"http/1.1")).is_ok());
    assert!(check_alpn(false, None).is_ok());
}

#[test]
fn shared_port_example_compiles_with_a_generated_certificate() {
    let source = include_str!("../../examples/shared_port.json");
    let mut example: serde_json::Value = serde_json::from_str(source).unwrap();
    let certificate = rcgen::generate_simple_self_signed(vec!["site.test".into()]).unwrap();
    let entry = &mut example["inbounds"]["entry"]["protocol"];
    for path in ["/tls_targets/site.test", "/default_tls_target"] {
        let target = entry.pointer_mut(path).unwrap();
        target["cert"] = json!(certificate.cert.pem());
        target["key"] = json!(certificate.signing_key.serialize_pem());
    }
    let configs = crate::config::load_config_str(&example.to_string()).unwrap();
    crate::config::create_server_configs(configs).unwrap();
}

fn config() -> HttpConfig {
    let forward = |name| json!({"type":"forward", "inbound":name, "send_proxy_protocol":"v1"});
    serde_json::from_value(json!({
        "routes":[
            {"host":"edge.test","path":"/one/local","action":{"type":"error","status":403}},
            {"host":"edge.test","path_prefix":"/one","action":forward("one")},
            {"path_prefix":"/two/","action":forward("two")},
            {"host":"site.test","action":{"type":"redirect","status":307,"location":REDIRECT}}
        ]
    }))
    .unwrap()
}

fn h1(path: &str, host: &str) -> Request<()> {
    Request::get(path).header("host", host).body(()).unwrap()
}

#[test]
fn first_match_counts_path_segments_and_keeps_query_out_of_routing() {
    let config = config();
    for path in ["/one", "/one/", "/one/session", "/o%6Ee/session", PACKET] {
        let request = h1(path, "EDGE.test:443");
        let Some(Action::Forward(target)) = headers::select(&config, &request) else {
            panic!("expected forward for {path}");
        };
        assert_eq!(target.inbound, "one");
        assert_eq!(request.uri().path_and_query().unwrap().as_str(), path);
    }
    assert!(matches!(
        config.route("edge.test", "/one/local"),
        Action::Error { status: 403 }
    ));
}

#[test]
fn prefix_requires_matching_host_and_segment_boundary() {
    let config = config();
    for (host, path) in [
        ("edge.test", "/ones"),
        ("other.test", "/one"),
        ("edge.test", "/two"),
    ] {
        assert!(matches!(
            config.route(host, path),
            Action::Error { status: 404 }
        ));
    }
}

#[test]
fn ambiguous_targets_never_use_a_default_rule() {
    let config = config();
    for path in [
        "/one/../two",
        "/one/%2e%2e",
        "/one%2Ftwo",
        "/one//two",
        "/%25",
        "/%zz",
        "http://edge.test/one",
    ] {
        assert!(
            headers::select(&config, &h1(path, "edge.test")).is_none(),
            "{path}"
        );
    }
}

#[test]
fn invalid_hosts_do_not_route() {
    let config = config();
    for host in [
        "a@a:80",
        "edge.test:abc",
        "edge.test:",
        "a, b",
        "edge.test:65536",
    ] {
        assert!(
            headers::select(&config, &h1("/one", host)).is_none(),
            "{host}"
        );
    }
}

#[test]
fn duplicate_and_conflicting_hosts_are_rejected() {
    let config = config();
    let mut request = h1("/one", "edge.test");
    request
        .headers_mut()
        .append("host", "other.test".parse().unwrap());
    assert!(headers::select(&config, &request).is_none());
    let mut h2_request = h1("https://site.test/one", "edge.test");
    *h2_request.version_mut() = Version::HTTP_2;
    assert!(headers::select(&config, &h2_request).is_none());
}

#[test]
fn invalid_actions_and_unresolved_targets_are_rejected() {
    let location = |url| json!({"type":"redirect","status":302,"location":url});
    for default in [
        location("//elsewhere"),
        location("https://a@b.test/"),
        location("https://x/\r\nInjected: y"),
        json!({"type":"error","status":200}),
        json!({"type":"forward","inbound":"foo"}),
    ] {
        let config: HttpConfig = serde_json::from_value(json!({"default":default})).unwrap();
        assert!(config.validate().is_err());
    }
    let mut config = config();
    assert!(config.validate().is_err());
    for target in config.targets_mut() {
        target.address = Some("192.0.2.1:8080".parse().unwrap());
    }
    assert!(config.validate().is_err());
}

#[test]
fn connection_options_cannot_remove_authority_or_framing() {
    for name in ["Host", "content-length", "transfer-encoding"] {
        let mut request = h1("/", "edge.test");
        request
            .headers_mut()
            .insert("connection", name.parse().unwrap());
        assert!(headers::request(request.headers_mut()).is_none());
    }
}

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

fn router(config: HttpConfig, streams: usize) -> HttpRouter {
    let limits = crate::config::GlobalLimits {
        max_streams_per_connection: Some(streams),
        ..Default::default()
    };
    let scope = crate::resources::test_support::new_scope(limits);
    HttpRouter::new(config, scope).unwrap()
}

async fn fixture(
    tasks: &mut JoinSet<()>,
    version: Version,
    streams: usize,
) -> (TcpStream, CancellationToken) {
    let edge = listener().await;
    let client = TcpStream::connect(edge.local_addr().unwrap())
        .await
        .unwrap();
    let (server, peer) = edge.accept().await.unwrap();
    let port = edge.local_addr().unwrap().port();
    let header = format!("PROXY TCP4 127.0.0.1 127.0.0.1 {} {port}\r\n", peer.port());
    let mut config = backends(tasks, version, header).await;
    let lifetime = config.targets_mut().next().unwrap().lifetime.clone();
    tasks.spawn(serve(router(config, streams), server));
    (client, lifetime)
}

async fn backends(tasks: &mut JoinSet<()>, version: Version, header: String) -> HttpConfig {
    let mut config = config();
    for target in config.targets_mut() {
        let backend = listener().await;
        target.address = Some(backend.local_addr().unwrap());
        tasks.spawn(echo(
            backend,
            version,
            header.clone(),
            target.inbound.clone(),
        ));
    }
    config
}

async fn serve(router: HttpRouter, server: TcpStream) {
    let result = router.setup_server_stream(Box::new(server)).await.unwrap();
    let TcpServerSetupResult::Session(run) = result else {
        panic!("expected HTTP session");
    };
    run.await;
}

async fn echo(listener: TcpListener, version: Version, header: String, name: String) {
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut prefix = vec![0; header.len()];
    socket.read_exact(&mut prefix).await.unwrap();
    assert_eq!(prefix, header.as_bytes());
    let io = TokioIo::new(socket);
    let service = service_fn(move |request| echo_request(request, name.clone()));
    if version == Version::HTTP_2 {
        let _ = http2::Builder::new(TokioExecutor::new())
            .serve_connection(io, service)
            .await;
    } else {
        let _ = http1::Builder::new().serve_connection(io, service).await;
    }
}

async fn echo_request(request: Request<Incoming>, name: String) -> io::Result<Response<Incoming>> {
    assert!(!request.headers().contains_key("x-forwarded-for"));
    assert!(!request.headers().contains_key("x-private"));
    let path = request.uri().path_and_query().unwrap().as_str();
    let mut response = Response::builder()
        .header("x-origin", name)
        .header("x-path", path);
    if request.version() == Version::HTTP_11 {
        assert_eq!(request.headers()["host"], "edge.test");
        response = response
            .header("connection", "x-internal")
            .header("x-internal", "remove");
    } else {
        assert_eq!(request.uri().host(), Some("edge.test"));
    }
    Ok(response.body(request.into_body()).unwrap())
}

#[tokio::test]
async fn h1_routes_per_request_and_rejects_new_dials_after_retirement() {
    timeout(TIMEOUT, h1_run()).await.unwrap();
}

async fn h1_run() {
    let mut tasks = JoinSet::new();
    let (client, lifetime) = fixture(&mut tasks, Version::HTTP_11, 3).await;
    let io = TokioIo::new(client);
    let (mut sender, connection) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tasks.spawn(async move {
        let _ = connection.await;
    });
    check_post(&mut sender).await;
    check_local(&mut sender).await;
    lifetime.cancel();
    let request = h1(PACKET, "edge.test").map(|_| Full::new(Bytes::new()));
    sender.ready().await.unwrap();
    let response = sender.send_request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

async fn check_local(sender: &mut hyper::client::conn::http1::SendRequest<Full<Bytes>>) {
    for (host, path, status) in [
        ("edge.test", "/one/local", 403),
        ("site.test", "/", 307),
        ("unknown.test", "/", 404),
    ] {
        let request = h1(path, host).map(|_| Full::new(Bytes::new()));
        sender.ready().await.unwrap();
        let response = sender.send_request(request).await.unwrap();
        assert_eq!(response.status(), status);
        if status == 307 {
            assert_eq!(response.headers()["location"], REDIRECT);
        }
        assert!(response.collect().await.unwrap().to_bytes().is_empty());
    }
}

async fn check_post(sender: &mut hyper::client::conn::http1::SendRequest<Full<Bytes>>) {
    let request = Request::post(PACKET)
        .header("host", "edge.test")
        .header("connection", "x-private")
        .header("x-private", "remove")
        .header("x-forwarded-for", "203.0.113.1")
        .body(Full::new(Bytes::from_static(b"payload")))
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["x-origin"], "one");
    assert_eq!(response.headers()["x-path"], PACKET);
    assert!(!response.headers().contains_key("x-internal"));
    assert_eq!(response.collect().await.unwrap().to_bytes(), "payload");
}

#[tokio::test]
async fn h2_routes_concurrent_streams_without_waiting_for_upload_eof() {
    timeout(TIMEOUT, h2_run()).await.unwrap();
}

async fn h2_sender(tasks: &mut JoinSet<()>, limit: usize) -> h2::client::SendRequest<Bytes> {
    let (client, _) = fixture(tasks, Version::HTTP_2, limit).await;
    let (sender, connection) = h2::client::handshake(client).await.unwrap();
    tasks.spawn(async move {
        let _ = connection.await;
    });
    sender.ready().await.unwrap()
}

#[tokio::test]
async fn h2_advertises_one_stream_and_queues_the_next_until_eof() {
    timeout(TIMEOUT, h2_single_stream()).await.unwrap();
}

async fn h2_single_stream() {
    let mut tasks = JoinSet::new();
    let mut sender = h2_sender(&mut tasks, 1).await;
    let (mut upload, mut body) = open(&mut sender, PACKET, "one").await;
    assert_eq!(sender.current_max_send_streams(), 1);
    let next = Request::get("https://edge.test/one/local")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let (response, _) = sender.send_request(next, true).unwrap();
    let mut ready = std::pin::pin!(sender.ready());
    assert!(futures::poll!(&mut ready).is_pending());
    upload.send_data(Bytes::from_static(b"end"), true).unwrap();
    assert_eq!(body.data().await.unwrap().unwrap(), "end");
    assert_eq!(response.await.unwrap().status(), 403);
}

async fn h2_run() {
    let mut tasks = JoinSet::new();
    let mut sender = h2_sender(&mut tasks, 3).await;
    let (mut one, mut first) = open(&mut sender, PACKET, "one").await;
    assert_eq!(sender.current_max_send_streams(), 3);
    let (mut two, mut second) = open(&mut sender, UPLOAD, "two").await;
    one.send_data(Bytes::from_static(b"alpha"), true).unwrap();
    two.send_data(Bytes::from_static(b"beta"), true).unwrap();
    assert_eq!(first.data().await.unwrap().unwrap(), "alpha");
    assert_eq!(second.data().await.unwrap().unwrap(), "beta");
}

async fn open(
    sender: &mut h2::client::SendRequest<Bytes>,
    path: &str,
    name: &str,
) -> (h2::SendStream<Bytes>, h2::RecvStream) {
    let request = Request::post(format!("https://edge.test{path}"))
        .version(Version::HTTP_2)
        .header("x-forwarded-for", "203.0.113.1")
        .body(())
        .unwrap();
    let (response, mut send) = sender.send_request(request, false).unwrap();
    send.send_data(Bytes::from_static(b"first"), false).unwrap();
    let response = response.await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["x-origin"], name);
    assert_eq!(response.headers()["x-path"], path);
    let mut body = response.into_body();
    assert_eq!(body.data().await.unwrap().unwrap(), "first");
    (send, body)
}
