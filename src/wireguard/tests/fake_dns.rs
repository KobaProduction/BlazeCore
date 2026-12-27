use super::*;
use hickory_resolver::proto::{
    op::{Message, Query},
    rr::{Name, RData, RecordType},
};
use serde_json::{Value, json};

fn documents(reservation: &std::net::UdpSocket) -> Vec<Value> {
    serde_json::from_str(&pair_config(reservation.local_addr().unwrap().port())).unwrap()
}

fn restore_config(reservation: &std::net::UdpSocket) -> Vec<Value> {
    let mut docs = documents(reservation);
    docs[0]["dns"] = json!({"servers":"udp://127.0.0.1:9","fake_ip":{"ipv6_range":"fd18::/64"}});
    docs[0]["rules"] = json!([
    {"mask":"wireguard.example","action":"allow","override_address":"127.0.0.1:0"},
    {"masks":["0.0.0.0/0","::/0"],"action":"block"}
    ]);
    docs
}

async fn start(
    reservation: std::net::UdpSocket,
    documents: Vec<Value>,
    resources: &Arc<ResourceScope>,
) -> (Prepared, Running) {
    let mut configs = validate(&serde_json::to_string(&documents).unwrap()).unwrap();
    let prepared = Prepared::new(&mut configs, resources).await.unwrap();
    let mut dns = crate::dns::build_dns_registry(configs.dns_groups.clone(), resources)
        .await
        .unwrap();
    drop(reservation);
    let mut running = Running::default();
    prepared.start(&mut dns, &mut running).await.unwrap();
    (prepared, running)
}

fn query(id: u16, name: &str, kind: RecordType) -> Vec<u8> {
    let mut query = Message::query();
    query.metadata.id = id;
    query.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
    query.to_vec().unwrap()
}

async fn udp_query(
    connector: &dyn SocketConnector,
    location: ResolvedLocation,
    query: &[u8],
) -> Message {
    let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    let mut stream = connector
        .connect_udp_bidirectional(&resolver, location)
        .await
        .unwrap();
    futures::future::poll_fn(|cx| Pin::new(&mut stream).poll_write_message(cx, query))
        .await
        .unwrap();
    let mut bytes = [0; 512];
    let mut buf = ReadBuf::new(&mut bytes);
    futures::future::poll_fn(|cx| Pin::new(&mut stream).poll_read_message(cx, &mut buf))
        .await
        .unwrap();
    Message::from_vec(buf.filled()).unwrap()
}
async fn tcp_query(
    connector: &dyn SocketConnector,
    location: ResolvedLocation,
    query: &[u8],
) -> Message {
    let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    let mut stream = connector.connect(&resolver, &location).await.unwrap();
    stream.write_u16(query.len() as u16).await.unwrap();
    stream.write_all(query).await.unwrap();
    let length = stream.read_u16().await.unwrap();
    let mut bytes = vec![0; length as usize];
    stream.read_exact(&mut bytes).await.unwrap();
    Message::from_vec(&bytes).unwrap()
}

async fn synthetic(connector: &dyn SocketConnector, target: &str, kind: RecordType) -> IpAddr {
    let location = NetLocation::from_str(target, None).unwrap().into();
    let query = query(73, "wireguard.example.", kind);
    let response = if kind == RecordType::A {
        udp_query(connector, location, &query).await
    } else {
        tcp_query(connector, location, &query).await
    };
    assert_eq!(response.metadata.id, 73);
    match response.answers[0].data {
        RData::A(ip) => IpAddr::V4(ip.0),
        RData::AAAA(ip) => IpAddr::V6(ip.0),
        _ => panic!("missing synthetic address"),
    }
}
#[tokio::test]
async fn wireguard_fake_dns_restores_tcp_and_udp_in_both_families() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    tokio::time::timeout(Duration::from_secs(10), async {
        let reservation = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let docs = restore_config(&reservation);
        let (prepared, mut running) = start(reservation, docs, &resources).await;
        let connector = prepared.endpoints[CLIENT].connector.as_ref();
        check_addresses(connector).await;
        running.stop().await;
    })
    .await
    .unwrap();
}

fn sniff_config(reservation: &std::net::UdpSocket, exit: &TcpListener) -> Vec<Value> {
    let mut documents = documents(reservation);
    documents[0]["sniff"] = json!(true);
    documents[0]["dns"] = json!({"servers":"udp://127.0.0.1:9", "fake_ip":true});
    documents[0]["rules"] = json!([{"mask":"sniff.example", "client_chain":"exit"}]);
    documents.push(json!({"client_group":"exit", "client_chains":[{
            "address":format!("127.0.0.1:{}", exit.local_addr().unwrap().port()), "protocol":{"type":"socks"}
        }]}));
    documents
}
async fn restored_address(connector: &dyn SocketConnector) -> IpAddr {
    let location = NetLocation::from_str("198.18.0.1:53", None).unwrap().into();
    let query = query(93, "restored.example.", RecordType::A);
    let response = tcp_query(connector, location, &query).await;
    assert_eq!(response.metadata.id, 93);
    let RData::A(ip) = response.answers[0].data else {
        panic!("missing synthetic address")
    };
    ip.0.into()
}
async fn check_addresses(connector: &dyn SocketConnector) {
    let (tcp, udp, _echoes) = echo_servers(false).await;
    for (target, kind) in [
        ("198.18.0.1:53", RecordType::A),
        ("[fd18::1]:53", RecordType::AAAA),
    ] {
        let ip = synthetic(connector, target, kind).await;
        check_echo(
            connector,
            SocketAddr::new(ip, tcp.port()),
            SocketAddr::new(ip, udp.port()),
        )
        .await;
    }
}
async fn accept_socks(exit: &TcpListener, expected: &NetLocation) -> tokio::net::TcpStream {
    let (mut stream, _) = exit.accept().await.unwrap();
    let mut greeting = [0; 3];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    stream.write_all(&[5, 0]).await.unwrap();
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    assert_eq!(
        &crate::socks_handler::read_location_direct(&mut stream)
            .await
            .unwrap(),
        expected
    );
    stream
        .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    stream
}
async fn upstream(exit: &TcpListener, expected: &NetLocation, payload: &[u8]) {
    let mut stream = accept_socks(exit, expected).await;
    let mut bytes = vec![0; payload.len()];
    stream.read_exact(&mut bytes).await.unwrap();
    assert_eq!(bytes, payload);
    stream.write_all(b"sniffed").await.unwrap();
}
async fn send(connector: &dyn SocketConnector, target: &NetLocation, payload: &[u8]) {
    let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    let mut stream = connector
        .connect(&resolver, &target.clone().into())
        .await
        .unwrap();
    stream.write_all(payload).await.unwrap();
    let mut response = [0; 7];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"sniffed");
}

async fn check_target(
    connector: &dyn SocketConnector,
    exit: &TcpListener,
    target: NetLocation,
    expected: NetLocation,
) {
    for payload in [
        crate::sniff::tests::hello(&rustls::version::TLS13, true),
        crate::sniff::tests::http_request(),
    ] {
        tokio::join!(
            upstream(exit, &expected, &payload),
            send(connector, &target, &payload)
        );
    }
}
#[tokio::test]
async fn wireguard_config_sniffs_literal_and_restored_targets_without_rewriting() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    tokio::time::timeout(Duration::from_secs(15), sniff_targets(&resources))
        .await
        .unwrap();
}
async fn sniff_targets(resources: &Arc<ResourceScope>) {
    let reservation = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let exit = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let docs = sniff_config(&reservation, &exit);
    let (prepared, mut running) = start(reservation, docs, resources).await;
    let connector = prepared.endpoints[CLIENT].connector.as_ref();
    let ip = restored_address(connector).await;
    let literal = NetLocation::from_str("192.0.2.9:443", None).unwrap();
    check_target(connector, &exit, literal.clone(), literal).await;
    let restored = NetLocation::from_str("restored.example:443", None).unwrap();
    check_target(
        connector,
        &exit,
        NetLocation::from_ip_addr(ip, 443),
        restored,
    )
    .await;
    running.stop().await;
}
