use super::*;
use crate::{tcp::carrier_dialer::QuicCarrier, xhttp::lifecycle_tests::quic_pair};
type Outgoing = std::collections::VecDeque<QuicCarrier>;
type Seen = (usize, String, Vec<u8>);
type Driver = h3::server::Connection<h3_quinn::Connection, bytes::Bytes>;
fn dialer(carriers: Outgoing) -> Arc<QuicDialer> {
    Arc::new(QuicDialer {
        carriers: parking_lot::Mutex::new(carriers),
        key: RouteKey(vec![1]),
        opens: std::sync::atomic::AtomicUsize::new(0),
    })
}

struct QuicDialer {
    carriers: parking_lot::Mutex<Outgoing>,
    key: RouteKey,
    opens: std::sync::atomic::AtomicUsize,
}
impl std::fmt::Debug for QuicDialer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicDialer").finish_non_exhaustive()
    }
}
#[async_trait::async_trait]
impl CarrierDialer for QuicDialer {
    fn route_key(&self) -> &RouteKey {
        &self.key
    }
    async fn open_stream(&self) -> io::Result<Box<dyn crate::async_stream::AsyncStream>> {
        unreachable!()
    }
    async fn open_quic(&self) -> io::Result<crate::tcp::carrier_dialer::QuicCarrier> {
        self.opens
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(self
            .carriers
            .lock()
            .pop_front()
            .expect("unexpected additional dial"))
    }
}
async fn driver(server: quinn::Connection) -> Driver {
    h3::server::builder()
        .build(h3_quinn::Connection::new(server))
        .await
        .unwrap()
}
async fn drain(server: quinn::Connection) {
    let mut driver = driver(server).await;
    while let Ok(Some(_)) = driver.accept().await {}
}
fn saturation_client() -> Client {
    let config = crate::config::test_support::from_json(json!({
        "xmux": {"maxConnections": 1, "cMaxReuseTimes": 1},
        "protocol": {"type": "socks"}
    }))
    .unwrap();
    local_client(config, XhttpVersion::H3, XhttpMode::PacketUp)
}
pub(super) async fn saturation() {
    let peers = Tasks::new();
    let mut outgoing = std::collections::VecDeque::new();
    let mut endpoints = Vec::new();
    for _ in 0..3 {
        let (client, server, endpoint) = quic_pair(1).await;
        outgoing.push_back(client);
        endpoints.push(endpoint);
        peers.spawn(drain(server));
    }
    let client = saturation_client();
    let route: Arc<dyn CarrierDialer> = dialer(outgoing);
    tokio::time::timeout(Duration::from_secs(5), saturated(client, route))
        .await
        .unwrap();
}
async fn acquire(client: &Client, route: &Arc<dyn CarrierDialer>, marker: &Arc<()>) -> Lease {
    client
        .lease_leg(route, Leg::default(), LogicalClient::Initial(Some(marker)))
        .await
        .unwrap()
}
async fn saturated(client: Client, route: Arc<dyn CarrierDialer>) {
    let marker = Arc::new(());
    let receive = acquire(&client, &route, &marker).await;
    let send = acquire(&client, &route, &marker).await;
    assert!(Arc::ptr_eq(&receive.logical, &send.logical));
    assert!(!Arc::ptr_eq(&receive.carrier, &send.carrier));
    let replacement = acquire(&client, &route, &Arc::new(())).await;
    assert!(!Arc::ptr_eq(&receive.logical, &replacement.logical));
    assert!(!receive.carrier.closed());
    assert!(!send.carrier.closed());
}
pub(super) async fn reservation(exhausted: bool) {
    let (outgoing, incoming, _endpoint) = quic_pair(1).await;
    let occupied = if exhausted {
        Some(outgoing.connection.open_bi().await.unwrap())
    } else {
        None
    };
    let peer = Tasks::new();
    peer.spawn(drain(incoming));
    let config = crate::config::test_support::from_json(json!({
        "pool":{"max_connections":1},"protocol":{"type":"socks"}
    }))
    .unwrap();
    let client = local_client(config, XhttpVersion::H3, XhttpMode::StreamOne);
    let route = dialer([outgoing].into());
    assert_reservation(client, route, exhausted).await;
    drop(occupied);
}
async fn assert_reservation(client: Client, dialer: Arc<dyn CarrierDialer>, exhausted: bool) {
    let initialized = client.lease(&dialer, true).await;
    if exhausted {
        assert!(initialized.is_err());
        assert!(client.slots.lock().is_empty());
    } else {
        let lane = initialized.unwrap();
        assert!(lane.reservation.is_some());
        assert!(client.lease(&dialer, true).await.is_err());
        let slots = client.slots.lock();
        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0].active(), 1);
        assert!(Arc::ptr_eq(slots[0].carrier.get().unwrap(), &lane.carrier));
    }
}
async fn packet_peer(
    incoming: quinn::Connection,
    index: usize,
    seen: tokio::sync::mpsc::Sender<Seen>,
) {
    let mut driver = driver(incoming).await;
    while let Ok(Some(resolver)) = driver.accept().await {
        let (request, mut stream) = resolver.resolve_request().await.unwrap();
        let mut body = Vec::new();
        while let Some(data) = stream.recv_data().await.unwrap() {
            append(data, &mut body);
        }
        stream.send_response(http::Response::new(())).await.unwrap();
        stream.finish().await.unwrap();
        drop(stream);
        seen.send((index, request.uri().path().to_owned(), body))
            .await
            .unwrap();
        if index == 1 {
            driver.shutdown(0).await.unwrap();
        }
    }
    std::future::pending::<()>().await;
}
fn append(mut data: impl bytes::Buf, body: &mut Vec<u8>) {
    while data.has_remaining() {
        body.extend_from_slice(data.chunk());
        let len = data.chunk().len();
        data.advance(len);
    }
}
pub(super) async fn replacement() {
    let mut endpoints = Vec::new();
    let mut carriers = std::collections::VecDeque::new();
    let peer = Tasks::new();
    let (seen, received) = tokio::sync::mpsc::channel(2);
    for index in 0..3 {
        let (outgoing, incoming, endpoint) = quic_pair(1).await;
        carriers.push_back(outgoing);
        endpoints.push(endpoint);
        peer.spawn(packet_peer(incoming, index, seen.clone()));
    }
    check_replacement(dialer(carriers), received).await;
}
fn rotating_client() -> Client {
    let config = crate::config::test_support::from_json(json!({
        "sc_max_each_post_bytes":1,"sc_min_posts_interval_ms":1,
        "pool":{"max_connections":2},"protocol":{"type":"socks"}
    }))
    .unwrap();
    local_client(config, XhttpVersion::H3, XhttpMode::PacketUp)
}
async fn check_replacement(dialer: Arc<QuicDialer>, received: tokio::sync::mpsc::Receiver<Seen>) {
    let client = rotating_client();
    let route: Arc<dyn CarrierDialer> = dialer.clone();
    let download = client.lease(&route, true).await.unwrap();
    let upload = client.lease(&route, false).await.unwrap();
    exchange(&client, upload, route, received).await;
    assert_eq!(dialer.opens.load(std::sync::atomic::Ordering::Relaxed), 3);
    assert_eq!(client.slots.lock().len(), 2);
    assert!(!download.carrier.closed());
}
fn upload_session() -> Session {
    Session {
        id: "session".into(),
        marker: Arc::new(()),
    }
}
async fn exchange(
    client: &Client,
    upload: Lease,
    route: Arc<dyn CarrierDialer>,
    received: tokio::sync::mpsc::Receiver<Seen>,
) {
    let retired = Arc::downgrade(&upload.carrier);
    let memory = Memory::new(client.budgets.memory.clone(), Some(65536));
    let (writer, reader) = pipe(memory.clone());
    let tasks = Tasks::new();
    let session = upload_session();
    let leg = UploadLeg {
        lane: upload,
        dialer: route,
        reader,
        session,
        memory,
    };
    let (result, ()) = tokio::join!(
        client.packets(leg, &tasks),
        write_packets(writer, received, retired)
    );
    result.unwrap();
}
async fn write_packets(
    mut writer: Writer,
    mut received: tokio::sync::mpsc::Receiver<Seen>,
    retired: std::sync::Weak<Carrier>,
) {
    writer.write_all(b"a").await.unwrap();
    assert_eq!(
        received.recv().await.unwrap(),
        (1, "/session/0".into(), b"a".to_vec())
    );
    while retired.upgrade().is_some_and(|carrier| !carrier.closed()) {
        tokio::task::yield_now().await;
    }
    writer.write_all(b"b").await.unwrap();
    writer.shutdown().await.unwrap();
    assert_eq!(
        received.recv().await.unwrap(),
        (2, "/session/1".into(), b"b".to_vec())
    );
}
