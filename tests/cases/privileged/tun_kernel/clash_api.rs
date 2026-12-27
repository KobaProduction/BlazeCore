use super::*;
use blazecore_test_support::test_servers::TestServer;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use serde_json::{Value, json};
use tokio_util::task::AbortOnDropHandle;

async fn request(address: SocketAddr, method: &str, path: &str) -> Value {
    request_with_body(address, method, path, Value::Null).await
}

async fn request_with_body(address: SocketAddr, method: &str, path: &str, body: Value) -> Value {
    timeout(Duration::from_secs(5), async {
        let stream = TcpStream::connect(address).await.unwrap();
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .unwrap();
        let _driver = AbortOnDropHandle::new(tokio::spawn(connection));
        let response = sender
            .send_request(api_request(method, path, body))
            .await
            .unwrap();
        api_response(response).await
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn whole_path_selector_pins_kernel_tcp_and_udp_flows() {
    timeout(TEST_TIMEOUT, async {
        for ipv6 in [false, true] {
            pin_flows(ipv6).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn clash_api_tun_counts_payload_and_cancels_destinations_independently() {
    let (controller, tun) = start_controller().await;
    let baseline = request(controller, "GET", "/connections").await;
    let (tcp_peer, udp_peer, sibling_peer) = echo_servers().await;
    let mut tcp = send_tcp(&tun, &tcp_peer).await;
    let targets = send_udp(&tun, &udp_peer, &sibling_peer).await;
    cancel_destinations(
        controller,
        tun.source,
        tcp_peer.local_addr().port(),
        &targets,
        baseline,
    )
    .await;
    assert!(matches!(
        timeout(Duration::from_secs(3), tcp.read_u8()).await,
        Ok(Err(_))
    ));
}

async fn pin_flows(ipv6: bool) {
    let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let prefix_port = listener.local_addr().unwrap().port();
    let mut ports = blazecore_test_support::port_helper::PortHelper::new();
    let (_, api_port) = ports.get_localhost_listener_port();
    let (_, socks_port) = ports.get_localhost_listener_port();
    let (_, exit_port) = ports.get_localhost_listener_port();
    let controller = SocketAddr::from(([127, 0, 0, 1], api_port));
    let count = Arc::new(AtomicUsize::new(0));
    let _prefix = prefix_task(listener, socks_port, &count);
    // Keeps the UDP port distinct from the TUN readiness destination.
    let bind = if ipv6 { "::" } else { "0.0.0.0" };
    let udp_peer = start_udp_echo_server_with_suffix(bind, 0, b"")
        .await
        .unwrap();
    let tun = selector_tun(ipv6, api_port, prefix_port, socks_port, exit_port).await;
    let tcp_peer = start_tcp_stream_echo_server(bind, 0).await.unwrap();
    let destination = SocketAddr::new(tun.target, udp_peer.local_addr().port());
    let tcp_port = tcp_peer.local_addr().port();
    verify_pins(&tun, controller, destination, tcp_port, &count).await;
}

fn api_request(method: &str, path: &str, body: Value) -> hyper::Request<Full<Bytes>> {
    hyper::Request::builder()
        .method(method)
        .uri(path)
        .header("Host", "localhost")
        .header("Authorization", "Bearer tun-controller-test")
        .body(Full::new(Bytes::from(if body.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(&body).unwrap()
        })))
        .unwrap()
}

async fn proxy_prefix(listener: TcpListener, observed: Arc<AtomicUsize>, socks_port: u16) -> () {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _accepted = listener.accept() => {
                let (mut client, _) = _accepted.unwrap();
                observed.fetch_add(1, Ordering::SeqCst);
                connections.spawn(async move {
                    let mut upstream = TcpStream::connect(("127.0.0.1", socks_port)).await.unwrap();
                    tokio::io::copy_bidirectional(&mut client, &mut upstream).await
                });
            }
            _result = connections.join_next(), if !connections.is_empty() => {
                _result.expect("prefix connection task missing")
                    .expect("prefix connection task panicked")
                    .expect("prefix forwarding failed");
            }
        }
    }
}

async fn selector_tun(
    ipv6: bool,
    api_port: u16,
    prefix_port: u16,
    socks_port: u16,
    exit_port: u16,
) -> KernelTun {
    let protocol = json!({"type":"vless", "user_id":"550e8400-e29b-41d4-a716-446655440000", "udp_enabled":true});
    KernelTun::start_with(ipv6, Some(false), 1500, 32768, |config| {
                let mut config: Value = serde_json::from_str(config).unwrap();
                config[0]["rules"][0]["client_chain"] = json!("outbound");
                config.as_array_mut().unwrap().extend([
                    json!({"clash_api_address":format!("0.0.0.0:{api_port}"), "secret":"tun-controller-test"}),
                    selector_config(prefix_port,exit_port,&protocol),
                    json!({"address":format!("0.0.0.0:{socks_port}"), "protocol":{"type":"socks"}}),
                    json!({"address":format!("0.0.0.0:{exit_port}"), "protocol":protocol}),
                ]);
                start_blazecore_server_with_sudo(&serde_json::to_string(&config).unwrap())
            }).await.unwrap()
}

async fn verify_pins(
    tun: &KernelTun,
    controller: SocketAddr,
    destination: SocketAddr,
    tcp_port: u16,
    count: &AtomicUsize,
) {
    let (mut old, mut long) = establish_pins(tun, controller, destination, tcp_port, count).await;
    select_route(controller, "tcp-only").await;
    let _rejected = reject_udp(tun, destination).await;
    pinned_exchanges(&mut long, &mut old, destination).await;
    select_route(controller, "short").await;
    let _fresh = fresh_flows(tun, destination, tcp_port).await;
    assert_eq!(count.load(Ordering::SeqCst), 2);
    check_pinned_chains(controller, tun, &long, destination, tcp_port).await;
}

async fn establish_pins(
    tun: &KernelTun,
    controller: SocketAddr,
    destination: SocketAddr,
    tcp_port: u16,
    count: &AtomicUsize,
) -> (Flows, Flows) {
    let mut old = connected(tun, tcp_port).await;
    both(&mut old, destination, b"short").await;
    assert_eq!(count.load(Ordering::SeqCst), 0);
    select_route(controller, "long").await;
    let mut long = connected(tun, tcp_port).await;
    both(&mut long, destination, b"long").await;
    both(&mut old, destination, b"short retained").await;
    assert_eq!(count.load(Ordering::SeqCst), 2);
    (old, long)
}

fn selector_config(prefix_port: u16, exit_port: u16, protocol: &Value) -> Value {
    json!({"client_group":"outbound", "type":"selector", "default":"short", "client_chains":[
        {"name":"short", "protocol":{"type":"direct"}},
        {"name":"long", "chain":[
            {"name":"prefix", "address":format!("127.0.0.1:{prefix_port}"), "protocol":{"type":"socks"}},
            {"name":"exit", "address":format!("127.0.0.1:{exit_port}"), "protocol":protocol}
        ]},
        {"name":"tcp-only", "address":"192.0.2.1:80", "protocol":{"type":"http"}}
    ]})
}

struct Flows {
    udp: UdpSocket,
    tcp: TcpStream,
}
async fn connected(tun: &KernelTun, tcp_port: u16) -> Flows {
    let udp = UdpSocket::bind(SocketAddr::new(tun.source, 0))
        .await
        .unwrap();
    let tcp = tun.connect_tcp(tcp_port).await.unwrap();
    Flows { udp, tcp }
}
async fn both(flows: &mut Flows, destination: SocketAddr, data: &[u8]) {
    tcp_exchange(&mut flows.tcp, data).await.unwrap();
    udp_exchange(&flows.udp, destination, data).await.unwrap();
}
async fn select_route(controller: SocketAddr, name: &str) {
    request_with_body(controller, "PUT", "/proxies/outbound", json!({"name":name})).await;
}

async fn reject_udp(tun: &KernelTun, destination: SocketAddr) -> UdpSocket {
    let rejected = UdpSocket::bind(SocketAddr::new(tun.source, 0))
        .await
        .unwrap();
    rejected.send_to(b"rejected", destination).await.unwrap();
    assert!(
        timeout(Duration::from_millis(200), rejected.recv(&mut [0; 32]))
            .await
            .is_err()
    );
    rejected
}

async fn pinned_exchanges(long: &mut Flows, old: &mut Flows, destination: SocketAddr) {
    for stream in [&mut long.tcp, &mut old.tcp] {
        tcp_exchange(stream, b"still pinned").await.unwrap();
    }
    for socket in [&long.udp, &old.udp] {
        udp_exchange(socket, destination, b"still pinned")
            .await
            .unwrap();
    }
}

async fn fresh_flows(tun: &KernelTun, destination: SocketAddr, tcp_port: u16) -> Flows {
    let fresh_udp = UdpSocket::bind(SocketAddr::new(tun.source, 0))
        .await
        .unwrap();
    udp_exchange(&fresh_udp, destination, b"short again")
        .await
        .unwrap();
    let mut fresh_tcp = tun.connect_tcp(tcp_port).await.unwrap();
    tcp_exchange(&mut fresh_tcp, b"short again").await.unwrap();
    Flows {
        tcp: fresh_tcp,
        udp: fresh_udp,
    }
}

async fn check_pinned_chains(
    controller: SocketAddr,
    tun: &KernelTun,
    long: &Flows,
    destination: SocketAddr,
    tcp_port: u16,
) {
    let snapshot = request(controller, "GET", "/connections").await;
    for (network, source, destination) in [
        ("tcp", long.tcp.local_addr().unwrap().port(), tcp_port),
        (
            "udp",
            long.udp.local_addr().unwrap().port(),
            destination.port(),
        ),
    ] {
        verify_chain(&snapshot, tun, network, source, destination);
    }
}

struct Destinations {
    udp: UdpSocket,
    destination: SocketAddr,
    sibling: SocketAddr,
}
fn destination_flow<'a>(snapshot: &'a Value, network: &str, port: u16) -> &'a Value {
    let port = port.to_string();
    snapshot["connections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|flow| {
            flow["metadata"]["network"] == network
                && flow["metadata"]["destinationPort"].as_str() == Some(port.as_str())
        })
        .unwrap()
}

async fn wait_missing(controller: SocketAddr, flow: &Value) -> () {
    loop {
        let current = request(controller, "GET", "/connections").await;
        if !current["connections"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["id"] == flow["id"])
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn delete_flow(controller: SocketAddr, flow: &Value) {
    request(
        controller,
        "DELETE",
        &format!("/connections/{}", flow["id"].as_str().unwrap()),
    )
    .await;
    timeout(Duration::from_secs(3), wait_missing(controller, flow))
        .await
        .unwrap();
}

async fn verify_sibling(controller: SocketAddr, targets: &Destinations, sibling_id: &Value) {
    udp_exchange(&targets.udp, targets.sibling, b"still alive")
        .await
        .unwrap();
    let current = request(controller, "GET", "/connections").await;
    assert!(
        current["connections"]
            .as_array()
            .unwrap()
            .iter()
            .any(|flow| flow["id"] == *sibling_id),
        "sibling flow must retain its identity"
    );
    udp_exchange(&targets.udp, targets.destination, b"again")
        .await
        .unwrap();
}

async fn start_controller() -> (SocketAddr, KernelTun) {
    let listener = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let controller = SocketAddr::from(([127, 0, 0, 1], listener.local_addr().unwrap().port()));
    drop(listener);
    let tun = KernelTun::start_with(false, Some(false), 1500, 32768, |config| {
        let mut records: Value = serde_json::from_str(config).map_err(io::Error::other)?;
        records.as_array_mut().unwrap().push(json!({
            "clash_api_address": format!("0.0.0.0:{}", controller.port()),
            "secret": "tun-controller-test",
        }));
        start_blazecore_server_with_sudo(&blazecore_test_support::config::to_string(&records)?)
    })
    .await
    .unwrap();
    (controller, tun)
}

async fn echo_servers() -> (TestServer, TestServer, TestServer) {
    let tcp_peer = start_tcp_stream_echo_server("0.0.0.0", 0).await.unwrap();
    let udp_peer = start_udp_echo_server_with_suffix("0.0.0.0", 0, b"")
        .await
        .unwrap();
    let sibling_peer = start_udp_echo_server_with_suffix("0.0.0.0", 0, b"")
        .await
        .unwrap();
    (tcp_peer, udp_peer, sibling_peer)
}

async fn send_tcp(tun: &KernelTun, tcp_peer: &TestServer) -> TcpStream {
    let mut tcp = tun.connect_tcp(tcp_peer.local_addr().port()).await.unwrap();
    tcp.write_all(b"tcp-payload").await.unwrap();
    let mut received = [0; 11];
    timeout(Duration::from_secs(5), tcp.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&received, b"tcp-payload");
    tcp
}

async fn send_udp(
    tun: &KernelTun,
    udp_peer: &TestServer,
    sibling_peer: &TestServer,
) -> Destinations {
    let udp = UdpSocket::bind(SocketAddr::new(tun.source, 0))
        .await
        .unwrap();
    let destination = SocketAddr::new(tun.target, udp_peer.local_addr().port());
    udp_exchange(&udp, destination, b"udp-payload")
        .await
        .unwrap();
    let sibling = SocketAddr::new(tun.target, sibling_peer.local_addr().port());
    udp_exchange(&udp, sibling, b"udp-sibling").await.unwrap();
    Destinations {
        udp,
        destination,
        sibling,
    }
}

fn verify_totals(snapshot: &Value, baseline: Value) {
    assert_eq!(
        snapshot["uploadTotal"].as_u64().unwrap() - baseline["uploadTotal"].as_u64().unwrap(),
        33
    );
    assert_eq!(
        snapshot["downloadTotal"].as_u64().unwrap() - baseline["downloadTotal"].as_u64().unwrap(),
        33
    );
}

async fn cancel_destinations(
    controller: SocketAddr,
    source: IpAddr,
    tcp_port: u16,
    targets: &Destinations,
    baseline: Value,
) {
    let snapshot = request(controller, "GET", "/connections").await;
    let sibling_id = &destination_flow(&snapshot, "udp", targets.sibling.port())["id"];
    verify_totals(&snapshot, baseline);
    for (network, port) in [("tcp", tcp_port), ("udp", targets.destination.port())] {
        let flow = destination_flow(&snapshot, network, port);
        assert_eq!(flow["metadata"]["sourceIP"], source.to_string());
        assert_eq!(flow["upload"], 11);
        assert_eq!(flow["download"], 11);
        delete_flow(controller, flow).await;
        verify_sibling(controller, targets, sibling_id).await;
        if network == "udp" {
            let current = request(controller, "GET", "/connections").await;
            let reopened = destination_flow(&current, "udp", targets.destination.port());
            assert_ne!(reopened["id"], flow["id"]);
        }
    }
}

async fn api_response(response: hyper::Response<hyper::body::Incoming>) -> Value {
    assert!(response.status().is_success());
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    }
}

fn prefix_task(
    listener: TcpListener,
    socks_port: u16,
    count: &Arc<AtomicUsize>,
) -> AbortOnDropHandle<()> {
    AbortOnDropHandle::new(tokio::spawn(proxy_prefix(
        listener,
        count.clone(),
        socks_port,
    )))
}

fn verify_chain(snapshot: &Value, tun: &KernelTun, network: &str, source: u16, destination: u16) {
    let source = source.to_string();
    let destination = destination.to_string();
    let flow = snapshot["connections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|flow| {
            flow["metadata"]["network"] == network
                && flow["metadata"]["sourceIP"] == tun.source.to_string()
                && flow["metadata"]["sourcePort"] == source
                && flow["metadata"]["destinationPort"] == destination
        })
        .unwrap();
    assert_eq!(flow["chains"], json!(["exit", "prefix", "outbound"]));
}
