use super::super::fallback_file::FileBody;
use super::*;
use crate::client_proxy_selector::ClientProxySelector;
use crate::config::GlobalLimits;
use crate::resources::{Budget, test_support::new_scope};
use tokio::sync::oneshot;
use tokio_util::task::AbortOnDropHandle;

fn test_config(max_streams_per_connection: Option<usize>) -> Arc<NaiveServiceConfig> {
    Arc::new(NaiveServiceConfig {
        peer: None,
        users: super::super::fixture_users(),
        fallback_path: None,
        resolver: Arc::new(crate::resolver::NativeResolver::new()),
        proxy_selector: Arc::new(ClientProxySelector::new(Vec::new())),
        udp_enabled: false,
        padding_enabled: false,
        slots: Arc::new(Budget::new(max_streams_per_connection)),
        resources: new_scope(GlobalLimits {
            max_streams_per_connection,
            ..Default::default()
        }),
    })
}

#[tokio::test(start_paused = true)]
async fn handshake_without_client_preface_times_out() {
    let (_client, server) = tokio::io::duplex(8192);
    let start = tokio::time::Instant::now();
    let error = serve(server, test_config(None)).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(start.elapsed() >= crate::util::STREAM_SETUP_TIMEOUT);
}

#[tokio::test]
async fn advertises_default_and_configured_concurrent_stream_limits() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for (limit, expected) in [(None, 1024), (Some(2), 2), (Some(2048), 2048)] {
            let (client, server) = tokio::io::duplex(8192);
            let _server = AbortOnDropHandle::new(tokio::spawn(serve(server, test_config(limit))));
            let (requests, driver) = h2::client::handshake(client).await.unwrap();
            let _client = AbortOnDropHandle::new(tokio::spawn(driver));
            let mut requests = requests.ready().await.unwrap();
            let (response, _) = requests
                .send_request(
                    Request::options("https://localhost/").body(()).unwrap(),
                    true,
                )
                .unwrap();
            assert_eq!(response.await.unwrap().status(), StatusCode::OK);
            assert_eq!(requests.current_max_send_streams(), expected);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn truncated_fallback_body_resets_h2_with_internal_error() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let resources = crate::resources::test_support::new_scope(Default::default());
        // Make the file's captured size larger than its contents without racing a truncate.
        let file = tempfile::tempfile().unwrap();
        let length = 4;
        let body = FileBody::from_file(file, length, resources.try_stream().unwrap()).boxed();
        let (client, server) = tokio::io::duplex(8192);
        let (send_tx, send_rx) = oneshot::channel();
        let _server =
            AbortOnDropHandle::new(tokio::spawn(truncated_server(server, send_tx, length)));
        let (requests, driver) = h2::client::handshake(client).await.unwrap();
        let _client = AbortOnDropHandle::new(tokio::spawn(driver));
        let (response, _upload) = request_file(requests).await;
        assert_eq!(response.status(), StatusCode::OK);
        let error = send_body(send_rx.await.unwrap(), body).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        expect_reset(response).await;
    })
    .await
    .expect("Naive H2 fallback reset did not reach the client");
}
async fn truncated_server(
    server: tokio::io::DuplexStream,
    send_tx: oneshot::Sender<SendStream<Bytes>>,
    length: u64,
) {
    let mut connection = h2::server::handshake(server).await.unwrap();
    let (_, mut respond) = connection.accept().await.unwrap().unwrap();
    let headers = Response::builder()
        .header(CONTENT_LENGTH, length)
        .body(())
        .unwrap();
    let send = respond.send_response(headers, false).unwrap();
    assert!(send_tx.send(send).is_ok());
    let _ = connection.accept().await;
}
async fn request_file(
    requests: h2::client::SendRequest<Bytes>,
) -> (Response<RecvStream>, SendStream<Bytes>) {
    let request = Request::builder()
        .uri("https://localhost/file.txt")
        .body(())
        .unwrap();
    let (response, upload) = requests
        .ready()
        .await
        .unwrap()
        .send_request(request, true)
        .unwrap();
    (response.await.unwrap(), upload)
}
async fn expect_reset(response: Response<RecvStream>) {
    let frame = response
        .into_body()
        .data()
        .await
        .expect("expected RST_STREAM");
    assert_eq!(frame.unwrap_err().reason(), Some(Reason::INTERNAL_ERROR));
}
