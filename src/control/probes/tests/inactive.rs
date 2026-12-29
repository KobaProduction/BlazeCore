use super::*;

fn source(peer: &tokio::net::UdpSocket, proxy: String) -> crate::config::ValidatedConfigs {
    let config = json!([
        crate::wireguard::test_support::client(peer.local_addr().unwrap().port()),
        {"client_group":"outbound","type":"selector","default":"http","client_chains":[
            {"chain": ["wg"]}, {"chain": [{"name":"http","address":proxy,"protocol":{"type":"http"}}]}
        ]},
        {"address":"127.0.0.1:0","protocol":{"type":"socks"},"rules":"allow-all-direct"}
    ]);

    crate::config::create_server_configs(serde_json::from_value(config).unwrap()).unwrap()
}
async fn serve(listener: tokio::net::TcpListener) {
    for _ in 0..2 {
        let (mut stream, _) = listener.accept().await.unwrap();
        serve_request(&mut stream).await;
    }
}
async fn serve_request(stream: &mut tokio::net::TcpStream) {
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        header.push(stream.read_u8().await.unwrap());
    }
    assert!(header.starts_with(b"CONNECT probe.invalid:80 HTTP/1.1\r\n"));
    stream
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await
        .unwrap();
    header.clear();
    while !header.ends_with(b"\r\n\r\n") {
        header.push(stream.read_u8().await.unwrap());
    }
    assert!(header.starts_with(b"HEAD / HTTP/1.1\r\n"));
    stream
        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
}
async fn assert_success(generation: &Generation) {
    let observation = request(generation, "outbound", &query()).await.unwrap();
    assert!(observation.delay > 0);
}

async fn check_member(generation: Generation, listener: tokio::net::TcpListener) {
    let mut owner = crate::control::selection::SelectionOwner::new(None).unwrap();
    owner
        .activate(generation.catalog.selection.clone())
        .unwrap();
    let server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(serve(listener)));
    assert_success(&generation).await;
    owner.select("outbound", "wg").unwrap();
    let error = request(&generation, "outbound", &query())
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotConnected);
    assert!(error.to_string().contains("not active"));
    owner.select("outbound", "http").unwrap();
    assert_success(&generation).await;
    server.await.unwrap();
}
pub(super) async fn probe_selected() {
    tokio::time::timeout(Duration::from_secs(3), run())
        .await
        .unwrap();
}
async fn run() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let proxy = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    let peer = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let mut validated = source(&peer, proxy);
    assert!(validated.wireguard_endpoints.is_empty());
    let _prepared = crate::wireguard::Prepared::new(&mut validated, &resources)
        .await
        .unwrap();
    assert!(validated.wireguard_endpoints.is_empty());
    let generation = generation_with_resources(
        validated.catalog.take().unwrap(),
        Arc::new(Answers(Vec::new())),
        &resources,
    );
    check_member(generation, listener).await;
    assert_unused(&peer).await;
}
async fn assert_unused(peer: &tokio::net::UdpSocket) {
    assert!(
        tokio::time::timeout(Duration::from_millis(20), peer.recv(&mut [0; 2048]))
            .await
            .is_err()
    );
}
