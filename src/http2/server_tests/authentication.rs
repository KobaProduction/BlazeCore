use super::*;
pub(super) async fn preface() {
    let (mut client, server) = tokio::io::duplex(256);
    client
        .write_all(b"PRI http://a.ab:80/ HTTP/1.1\r\n\r\nbody")
        .await
        .unwrap();
    let result = dispatch(server).await;
    let TcpServerSetupResult::TcpForward {
        initial_remote_data,
        ..
    } = result
    else {
        panic!("H1 method dispatched as H2")
    };
    let data = initial_remote_data.unwrap();
    assert!(data.starts_with(b"PRI / HTTP/1.1\r\n"));
    assert!(data.ends_with(b"body"));
}
async fn dispatch(server: tokio::io::DuplexStream) -> TcpServerSetupResult {
    let handler = crate::http_handler::HttpTcpServerHandler::new(
        None,
        Arc::new(ClientProxySelector::new(vec![])),
        Arc::new(NativeResolver::new()),
        &crate::resources::test_support::new_scope(crate::config::GlobalLimits::default()),
    );
    handler.setup_server_stream(Box::new(server)).await.unwrap()
}
pub(super) async fn missing() {
    let mut peer = peer(
        PeerMode::AuthenticatedBlocked,
        Arc::new(NativeResolver::new()),
    )
    .await;
    let (response, _) = peer.session.open(connect("example.com:443")).await.unwrap();
    assert_eq!(response.status, StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    assert!(response.headers.contains_key(header::PROXY_AUTHENTICATE));
    let mut request = connect("example.com:443");
    request.headers_mut().insert(
        header::PROXY_AUTHORIZATION,
        "bAsIc dXNlcjpwYXNz".parse().unwrap(),
    );
    let (response, _) = peer.session.open(request).await.unwrap();
    assert_eq!(response.status, StatusCode::FORBIDDEN);
    let (response, _) = peer.session.open(connect("example.com:443")).await.unwrap();
    assert_eq!(response.status, StatusCode::PROXY_AUTHENTICATION_REQUIRED);
}

pub(super) async fn wrong() {
    for headers in [
        vec!["Basic wrong"],
        vec!["Basic dXNlcjpwYXNz", "Basic dXNlcjpwYXNz"],
    ] {
        let mut peer = peer(
            PeerMode::AuthenticatedBlocked,
            Arc::new(NativeResolver::new()),
        )
        .await;
        reject(&mut peer, headers).await;
        retry(&mut peer).await;
        tokio::time::timeout(Duration::from_secs(1), &mut peer.server)
            .await
            .unwrap()
            .unwrap();
    }
}
async fn reject(peer: &mut Peer, headers: Vec<&str>) {
    let mut request = connect("example.com:443");
    for value in headers {
        request
            .headers_mut()
            .append(header::PROXY_AUTHORIZATION, value.parse().unwrap());
    }
    let (response, stream) = peer.session.open(request).await.unwrap();
    assert_eq!(response.status, StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    drop(stream);
}
async fn retry(peer: &mut Peer) {
    let mut request = connect("example.com:443");
    request.headers_mut().insert(
        header::PROXY_AUTHORIZATION,
        "Basic dXNlcjpwYXNz".parse().unwrap(),
    );
    if let Ok((response, stream)) = peer.session.open(request).await {
        assert_eq!(response.status, StatusCode::PROXY_AUTHENTICATION_REQUIRED);
        drop(stream);
    }
}
pub(super) async fn idle() {
    let mut peer = peer(
        PeerMode::AuthenticatedBlocked,
        Arc::new(NativeResolver::new()),
    )
    .await;
    // Complete SETTINGS and establish the idle clock.
    drop(peer.session.open(connect("example.com:443")).await.unwrap());
    let start = tokio::time::Instant::now();
    tokio::time::sleep(Duration::from_secs(59)).await;
    drop(peer.session.open(connect("example.com:443")).await.unwrap());
    // The shared client sends PINGs at 30 s, which must not keep this carrier alive.
    tokio::time::timeout(Duration::from_secs(7), &mut peer.server)
        .await
        .unwrap()
        .unwrap();
    assert!(start.elapsed() >= Duration::from_secs(60));
    assert!(start.elapsed() <= Duration::from_secs(65));
}

pub(super) fn authority() {
    for target in [
        "example.com",
        "example.com:0",
        "example.com:+443",
        "user@example.com:443",
        "[localhost]:443",
    ] {
        assert_eq!(
            validate(&connect(target), None),
            Err(StatusCode::BAD_REQUEST),
            "{target}"
        );
    }
    for target in ["localhost:443", "127.0.0.1:443", "[::1]:443"] {
        assert!(validate(&connect(target), None).is_ok(), "{target}");
    }
    check_method();
}
fn check_method() {
    let get = Request::builder()
        .uri("https://example.com/")
        .body(())
        .unwrap();
    assert_eq!(validate(&get, None), Err(StatusCode::METHOD_NOT_ALLOWED));
    let mut extended = connect("example.com:443");
    extended
        .extensions_mut()
        .insert(h2::ext::Protocol::from_static("websocket"));
    assert_eq!(validate(&extended, None), Err(StatusCode::BAD_REQUEST));
}
