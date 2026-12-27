use super::*;
pub(super) async fn failures() {
    for sniff in [false, true] {
        for blocked in [false, true] {
            tokio::time::timeout(Duration::from_secs(5), async {
                let status = if blocked {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::BAD_GATEWAY
                };
                let (mut session, server) = start(sniff, status).await;
                check(&mut session, sniff, status).await;
                server.abort();
                let _ = server.await;
            })
            .await
            .unwrap();
        }
    }
}
async fn start(
    sniff: bool,
    status: StatusCode,
) -> (H2ClientSession, tokio::task::JoinHandle<io::Result<()>>) {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (client, transport) = tokio::io::duplex(8192);
    let server = tokio::spawn(serve_fixture(
        Box::new(transport),
        None,
        crate::tcp::ingress::tests::failure_selector(
            sniff,
            (status == StatusCode::BAD_GATEWAY).then_some(std::io::ErrorKind::ConnectionRefused),
        ),
        Arc::new(NativeResolver::new()),
        resources,
    ));
    let session = H2ClientSession::new(Box::new(client)).await.unwrap();
    (session, server)
}
async fn check(session: &mut H2ClientSession, sniff: bool, status: StatusCode) {
    let (response, mut stream) = session
        .open(connect(crate::tcp::ingress::tests::TARGET))
        .await
        .unwrap();
    let mut reply = Vec::new();
    if sniff {
        assert_eq!(response.status, StatusCode::OK);
        check_reset(&mut stream, &mut reply).await;
    } else {
        assert_eq!(response.status, status);
        stream.read_to_end(&mut reply).await.unwrap();
    }
    assert!(reply.is_empty());
}
async fn check_reset(stream: &mut H2MultiStream, reply: &mut Vec<u8>) {
    stream
        .write_all(&crate::sniff::tests::hello(&rustls::version::TLS13, true))
        .await
        .unwrap();
    let error = stream.read_to_end(reply).await.unwrap_err();
    let reset = error
        .get_ref()
        .unwrap()
        .downcast_ref::<h2::Error>()
        .unwrap();
    assert_eq!(reset.reason(), Some(h2::Reason::CANCEL));
}
