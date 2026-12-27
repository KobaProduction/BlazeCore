use super::*;
pub(super) async fn rollback() {
    let (address, _server) = echo_peer(XhttpVersion::H2, false).await;
    let client = limited();
    let dialer = dial(address, 1);
    let (first, second) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(client.open(dialer.clone()), client.open(dialer.clone()))
    })
    .await
    .unwrap();
    assert_ne!(first.is_ok(), second.is_ok());
    assert_eq!(dialer.opens.load(Ordering::Relaxed), 2);
    drop(first);
    drop(second);
    tokio::time::sleep(Duration::from_millis(10)).await;
    let next = client.open(dialer.clone()).await.unwrap();
    assert_eq!(dialer.opens.load(Ordering::Relaxed), 2);
    drop(next);
}
fn limited() -> Arc<Client> {
    let config = serde_json::from_value(serde_json::json!({
        "pool":{"max_connections":2},"limits":{"max_requests_per_connection":1},
        "protocol":{"type":"socks"}
    }))
    .unwrap();
    configured_client(config, XhttpVersion::H2, XhttpMode::StreamUp)
}
#[derive(Debug)]
struct Stalled {
    key: RouteKey,
    opened: tokio::sync::Notify,
}
#[async_trait]
impl CarrierDialer for Stalled {
    fn route_key(&self) -> &RouteKey {
        &self.key
    }
    async fn open_stream(&self) -> io::Result<Box<dyn AsyncStream>> {
        self.opened.notify_one();
        std::future::pending().await
    }
}
pub(super) async fn stalled() {
    let (address, _server) = echo_peer(XhttpVersion::H2, false).await;
    let config = serde_json::from_value(serde_json::json!({
        "pool":{"max_connections":2},"protocol":{"type":"socks"}
    }))
    .unwrap();
    let client = configured_client(config, XhttpVersion::H2, XhttpMode::StreamUp);
    exercise(client, address).await;
}
async fn exercise(client: Arc<Client>, address: SocketAddr) {
    let stalled = Arc::new(Stalled {
        key: RouteKey(vec![0]),
        opened: tokio::sync::Notify::new(),
    });
    let bad = {
        let client = client.clone();
        let stalled = stalled.clone();
        tokio::spawn(async move { client.open(stalled).await })
    };
    stalled.opened.notified().await;
    let good = open(&client, dial(address, 1)).await;
    bad.abort();
    let _ = bad.await;
    let next = open(&client, dial(address, 2)).await;
    drop(good);
    drop(next);
}
async fn open(client: &Arc<Client>, dialer: Arc<Dialer>) -> crate::xhttp::stream::Stream {
    tokio::time::timeout(Duration::from_secs(1), client.open(dialer))
        .await
        .unwrap()
        .unwrap()
}
