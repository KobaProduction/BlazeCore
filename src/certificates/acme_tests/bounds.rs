use super::*;
pub(super) async fn response_limits() {
    for mode in ["body", "headers", "retry-after", "stall"] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let mut serving = JoinSet::new();
        let (ready, received) = tokio::sync::oneshot::channel();
        serving.spawn(serve(listener, ready, mode));
        let client = HttpClient {
            runtime: test_runtime(),
            tls: client_tls(None).unwrap(),
            directory: format!("{base}/directory"),
            terms: None,
            last: Arc::new(Mutex::new(None)),
        };
        let failure = exercise(&client, &base, mode, received).await;
        let response = check_failure(failure, mode);
        serving.shutdown().await;
        ensure_isolated(&client, &base, response).await;
    }
}
async fn serve(listener: TcpListener, ready: tokio::sync::oneshot::Sender<()>, mode: &str) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut request = [0; 8192];
    let _ = stream.read(&mut request).await;
    ready.send(()).unwrap();
    match mode {
        "body" => oversized_body(&mut stream).await,
        "headers" => oversized_header(&mut stream).await,
        "retry-after" => {
            let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nRetry-After: \t18446744073709551615 \t\r\nContent-Length: 0\r\n\r\n",
                    ).await;
        }
        _ => std::future::pending::<()>().await,
    }
}
async fn oversized_body(stream: &mut TcpStream) {
    let header = format!(
        "HTTP/1.1 200 OK\r\nRetry-After: 900\r\nContent-Length: {}\r\n\r\n",
        MAX_RESPONSE + 1
    );
    let _ = stream.write_all(header.as_bytes()).await;
    let _ = stream.write_all(&vec![b'x'; MAX_RESPONSE + 1]).await;
}
async fn oversized_header(stream: &mut TcpStream) {
    let _ = stream
        .write_all(
            format!(
                "HTTP/1.1 200 OK\r\nX-Large: {}\r\nContent-Length: 0\r\n\r\n",
                "x".repeat(40 * 1024)
            )
            .as_bytes(),
        )
        .await;
}
async fn exercise(
    client: &HttpClient,
    base: &str,
    mode: &str,
    received: tokio::sync::oneshot::Receiver<()>,
) -> Failure {
    let request = http::Request::get(format!("{base}/response"))
        .body(instant_acme::BodyWrapper::default())
        .unwrap();
    let (result, ()) = tokio::join!(
        client.perform(
            tokio::time::Instant::now() + ORDER_TIMEOUT,
            instant_acme::HttpClient::request(client, request)
        ),
        wait_for_response(mode, received)
    );
    result.err().expect("bounded response must fail")
}
async fn wait_for_response(mode: &str, received: tokio::sync::oneshot::Receiver<()>) {
    tokio::time::timeout(Duration::from_secs(5), received)
        .await
        .unwrap()
        .unwrap();
    if mode == "stall" {
        tokio::time::pause();
        tokio::time::advance(REQUEST_TIMEOUT).await;
    }
}
fn check_failure(failure: Failure, mode: &str) -> Option<ResponseMetadata> {
    if mode == "body" {
        assert!(
            response_deadline(&failure.response) >= now() + 890,
            "headers must survive a failed body"
        );
    }
    let error = *failure.error;
    if mode == "retry-after" {
        assert!(failure_message(&error).contains("Retry-After exceeds supported range"));
    }
    assert_eq!(
        matches!(error, instant_acme::Error::Timeout(_)),
        mode == "stall"
    );
    failure.response
}
async fn ensure_isolated(client: &HttpClient, base: &str, response: Option<ResponseMetadata>) {
    // A no-request operation and a connection failure must not inherit headers.
    *client.last.lock() = response;
    let failure = client
        .perform(tokio::time::Instant::now() + ORDER_TIMEOUT, async {
            Err::<(), _>(instant_acme::Error::Unsupported("fixture"))
        })
        .await
        .unwrap_err();
    assert!(failure.response.is_none());
    connection_failure(client, base).await
}
async fn connection_failure(client: &HttpClient, base: &str) {
    let request = http::Request::get(format!("{base}/response"))
        .body(instant_acme::BodyWrapper::default())
        .unwrap();
    let failure = client
        .perform(
            tokio::time::Instant::now() + ORDER_TIMEOUT,
            instant_acme::HttpClient::request(client, request),
        )
        .await
        .err()
        .unwrap();
    assert!(failure.response.is_none());
}
