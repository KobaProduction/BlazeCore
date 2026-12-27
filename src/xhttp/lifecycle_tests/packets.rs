use super::*;
type PacketMap = std::collections::BTreeMap<usize, Vec<u8>>;
type Packets = Arc<parking_lot::Mutex<PacketMap>>;
type Sizes = Arc<parking_lot::Mutex<Vec<usize>>>;
use crate::tcp::tcp_handler::TcpServerHandler;
use crate::xhttp::carrier::Carrier;
use crate::{
    client_proxy_selector::ClientProxySelector,
    config::ServerProxyConfig,
    resolver::{NativeResolver, Resolver},
    tcp::{
        tcp_handler::TcpServerSetupResult,
        tcp_server_handler_factory::{HandlerServices, create_tcp_server_handler_shared},
    },
};
pub(super) async fn tiny() {
    tokio::time::timeout(Duration::from_secs(5), tiny_case())
        .await
        .unwrap();
}
async fn tiny_case() {
    let (listener, address) = listen().await;
    let tasks = Tasks::new();
    let packets = Arc::new(parking_lot::Mutex::new(std::collections::BTreeMap::new()));
    let received = packets.clone();
    tasks.spawn(tiny_peer(listener, received));
    let config = serde_json::from_value(serde_json::json!({
        "sc_min_posts_interval_ms":100, "protocol":{"type":"socks"}
    }))
    .unwrap();
    let client = configured_client(config, XhttpVersion::H2, XhttpMode::PacketUp);
    let mut stream = client.open(dial(address, 1)).await.unwrap();
    let payload: Vec<u8> = (0..2048).map(|index| (index % 251) as u8).collect();
    for byte in &payload {
        stream.write_u8(*byte).await.unwrap();
    }
    stream.shutdown().await.unwrap();
    check_payload(&packets, &payload);
}
fn check_payload(packets: &Packets, payload: &[u8]) {
    let packets = packets.lock();
    assert!(packets.values().any(|packet| packet.len() > 64));
    assert_eq!(
        packets.values().flatten().copied().collect::<Vec<_>>(),
        payload
    );
}
async fn tiny_peer(listener: Listener, received: Packets) {
    let (socket, _) = listener.accept().await.unwrap();
    let mut connection = h2::server::handshake(socket).await.unwrap();
    let mut downloads = Vec::new();
    let mut uploads = tokio::task::JoinSet::new();
    while let Some(Ok((request, mut respond))) = connection.accept().await {
        if request.method() == http::Method::GET {
            downloads.push(respond.send_response(Response::new(()), false).unwrap());
            continue;
        }
        let sequence = number(&request);
        uploads.spawn(fragment(request, respond, received.clone(), sequence));
    }
}
fn number(request: &Request<h2::RecvStream>) -> usize {
    request
        .uri()
        .path()
        .rsplit('/')
        .next()
        .unwrap()
        .parse()
        .unwrap()
}
async fn fragment(
    request: Request<h2::RecvStream>,
    mut respond: Respond,
    received: Packets,
    sequence: usize,
) {
    let mut body = request.into_body();
    let mut bytes = Vec::new();
    let mut fragments = 0;
    while let Some(data) = body.data().await {
        let data = data.unwrap();
        fragments += 1;
        bytes.extend_from_slice(&data);
        body.flow_control().release_capacity(data.len()).unwrap();
    }
    assert!(
        fragments <= 2 * bytes.len().div_ceil(crate::xhttp::stream::CHUNK),
        "uncoalesced packet: {fragments} fragments for {} bytes",
        bytes.len()
    );
    received.lock().insert(sequence, bytes);
    respond.send_response(Response::new(()), true).unwrap();
}
pub(super) async fn pacing() {
    tokio::time::timeout(Duration::from_secs(8), async {
        for (size, count) in [(16 * 1024, 64), (1200, 256)] {
            pace(size, count).await;
        }
    })
    .await
    .unwrap();
}
async fn pace(size: usize, count: usize) {
    let (listener, address) = listen().await;
    let packets = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let received = packets.clone();
    let tasks = Tasks::new();
    tasks.spawn(paced_peer(listener, received));
    let client = paced_client(size);
    let mut stream = client.open(dial(address, 1)).await.unwrap();
    let data = vec![42; size];
    for _ in 0..count {
        stream.write_all(&data).await.unwrap();
        stream.flush().await.unwrap();
    }
    stream.shutdown().await.unwrap();
    let packets = packets.lock();
    assert_eq!(packets.iter().sum::<usize>(), size * count);
    let threshold = if size == 1200 { 64 * size } else { 64 * 1024 };
    assert!(packets.iter().any(|size| *size > threshold), "{packets:?}");
    assert!(packets.len() < 10, "{packets:?}");
}
fn paced_client(size: usize) -> Arc<Client> {
    let config = serde_json::from_value(serde_json::json!({
        "sc_min_posts_interval_ms":if size == 1200 { 1000 } else { 100 },
        "limits":{"max_session_buffered_bytes": 1200000},
        "protocol":{"type":"socks"}
    }))
    .unwrap();
    configured_client(config, XhttpVersion::H2, XhttpMode::PacketUp)
}
async fn paced_peer(listener: Listener, received: Sizes) {
    let (socket, _) = listener.accept().await.unwrap();
    let mut connection = h2::server::handshake(socket).await.unwrap();
    let mut downloads = Vec::new();
    let mut requests = tokio::task::JoinSet::new();
    while let Some(Ok((request, mut respond))) = connection.accept().await {
        if request.method() == http::Method::GET {
            downloads.push(respond.send_response(Response::new(()), false).unwrap());
            continue;
        }
        requests.spawn(paced_request(request, respond, received.clone()));
    }
}
async fn paced_request(request: Request<h2::RecvStream>, mut respond: Respond, received: Sizes) {
    let mut body = request.into_body();
    let mut size = 0;
    while let Some(data) = body.data().await {
        let data = data.unwrap();
        assert!(data.iter().all(|byte| *byte == 42));
        size += data.len();
        body.flow_control().release_capacity(data.len()).unwrap();
    }
    received.lock().push(size);
    tokio::time::sleep(Duration::from_millis(100)).await;
    respond.send_response(Response::new(()), true).unwrap();
}
pub(super) async fn shared() {
    let selector = Arc::new(ClientProxySelector::new(vec![]));
    let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    let config: ServerProxyConfig =
        serde_json::from_value(serde_json::json!({"type":"xhttp","protocol":{"type":"socks"}}))
            .unwrap();
    let resources = crate::resources::test_support::new_scope(Default::default());
    let mut services = HandlerServices::new(&resources);
    let tasks = Tasks::new();
    let mut carriers = Vec::new();
    for ip in ["0.0.0.0", "::"] {
        let handler = handler(&config, &selector, &resolver, ip, &mut services);
        carriers.push(connect(handler, &tasks).await);
    }
    let memory = Memory::new(Arc::new(Budget::new(Some(1024 * 1024))), Some(1024 * 1024));
    let mut ack = upload(&carriers[0], &memory, &tasks).await;
    assert_eq!(ack.read(&mut [0; 1]).await.unwrap(), 0);
    download(&carriers[1], memory, &tasks).await;
}
fn handler(
    config: &ServerProxyConfig,
    selector: &Arc<ClientProxySelector>,
    resolver: &Arc<dyn Resolver>,
    ip: &str,
    services: &mut HandlerServices,
) -> Box<dyn TcpServerHandler> {
    create_tcp_server_handler_shared(
        crate::config::test_support::Inline::inline(config.clone()),
        selector,
        resolver,
        Some(ip.parse().unwrap()),
        services,
    )
    .unwrap()
}
async fn connect(handler: Box<dyn TcpServerHandler>, tasks: &Tasks) -> Arc<Carrier> {
    let (client, server) = tokio::io::duplex(64 * 1024);
    tasks.spawn(async move {
        let TcpServerSetupResult::Session(run) =
            handler.setup_server_stream(Box::new(server)).await.unwrap()
        else {
            panic!("expected XHTTP session");
        };
        run.await;
    });
    crate::xhttp::carrier::Carrier::tcp(Box::new(client), XhttpVersion::H1, 8192)
        .await
        .unwrap()
}
fn request(method: &str, path: &str, body: Body) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(format!("http://localhost/{path}"))
        .header(
            "referer",
            format!("https://localhost/?x_padding={}", "X".repeat(100)),
        )
        .body(body)
        .unwrap()
}
async fn upload(
    carrier: &Arc<Carrier>,
    memory: &Memory,
    tasks: &Tasks,
) -> crate::xhttp::stream::Reader {
    carrier
        .request(
            request(
                "POST",
                "shared/0",
                Body::Chunks([Bytes::from_static(&[5, 1, 0])].into()),
            ),
            memory.clone(),
            tasks,
            Duration::from_secs(1),
        )
        .await
        .unwrap()
        .into_body()
}
async fn download(carrier: &Arc<Carrier>, memory: Memory, tasks: &Tasks) {
    let mut down = carrier
        .request(
            request("GET", "shared", Body::Empty),
            memory,
            tasks,
            Duration::from_secs(1),
        )
        .await
        .unwrap()
        .into_body();
    let mut greeting = [0; 2];
    tokio::time::timeout(Duration::from_secs(1), down.read_exact(&mut greeting))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(greeting, [5, 0]);
}
