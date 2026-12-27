use super::*;

pub(super) async fn run() {
    let binary = std::env::var_os("BLAZECORE_TEST_MIHOMO_BIN")
        .expect("set BLAZECORE_TEST_MIHOMO_BIN to pinned Mihomo");
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let (targets, _echoes) = start_echoes().await;
    let pem = (
        certificate.cert.pem(),
        certificate.signing_key.serialize_pem(),
    );
    for protocol in ["tuic", "hysteria2"] {
        check_protocol(protocol, &binary, &pem, targets).await;
    }
}

async fn start_echoes() -> (Targets, [TestServer; 3]) {
    let tcp = start_tcp_stream_echo_server("0.0.0.0", 0).await.unwrap();
    let readiness = start_tcp_stream_echo_server("0.0.0.0", 0).await.unwrap();
    let readiness_target = SocketAddr::from(([127, 0, 0, 1], readiness.local_addr().port()));
    let udp = start_udp_echo_server_with_suffix("0.0.0.0", 0, b"")
        .await
        .unwrap();
    let tcp_target = SocketAddr::from(([127, 0, 0, 1], tcp.local_addr().port()));
    let udp_target = SocketAddr::from(([127, 0, 0, 1], udp.local_addr().port()));
    (
        Targets {
            tcp_target,
            udp_target,
            readiness_target,
        },
        [tcp, readiness, udp],
    )
}

use blazecore_test_support::socks5::Socks5UdpAssociation;

async fn open_stream(
    protocol: &str,
    socks: std::net::SocketAddr,
    tcp_target: std::net::SocketAddr,
) -> tokio::net::TcpStream {
    let mut stream = tokio::time::timeout(
        Duration::from_secs(10),
        blazecore_test_support::wireguard::connect(socks.port(), tcp_target),
    )
    .await
    .unwrap()
    .unwrap();
    stream.write_all(b"payload").await.unwrap();
    let mut reply = [0; 7];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"payload", "{protocol}");
    stream
}

async fn assert_accounting(protocol: &str, controller: std::net::SocketAddr) {
    let (_, snapshot) = request(controller, "GET", "/connections", Value::Null, true).await;
    assert_eq!(snapshot["uploadTotal"], 22, "{protocol}: {snapshot}");
    assert_eq!(snapshot["downloadTotal"], 22, "{protocol}: {snapshot}");
    let flows = snapshot["connections"].as_array().unwrap();
    assert_eq!(flows.len(), 3, "{protocol}: {snapshot}");
    assert!(
        flows
            .iter()
            .all(|flow| flow["metadata"]["sourceIP"] == "127.0.0.1"),
        "{protocol}: {snapshot}"
    );
}

async fn connect_streams(
    protocol: &str,
    controller: std::net::SocketAddr,
    socks: std::net::SocketAddr,
    tcp_target: std::net::SocketAddr,
) -> (Vec<tokio::net::TcpStream>, String) {
    let mut streams = Vec::new();
    let mut first_id = None;
    for _ in 0..2 {
        let stream = open_stream(protocol, socks, tcp_target).await;
        streams.push(stream);
        if first_id.is_none() {
            let (_, snapshot) = request(controller, "GET", "/connections", Value::Null, true).await;
            let flows = snapshot["connections"].as_array().unwrap();
            assert_eq!(flows.len(), 1, "{protocol}: {snapshot}");
            first_id = Some(flows[0]["id"].as_str().unwrap().to_owned());
        }
    }
    (streams, first_id.unwrap())
}

async fn connect_udp(
    protocol: &str,
    socks: std::net::SocketAddr,
    udp_target: std::net::SocketAddr,
) -> Socks5UdpAssociation {
    let association = Socks5UdpAssociation::connect("127.0.0.1", socks.port())
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(
            Duration::from_secs(10),
            association.send_to(udp_target, b"datagram")
        )
        .await
        .unwrap()
        .unwrap(),
        b"datagram",
        "{protocol}"
    );
    association
}

async fn cancel(controller: std::net::SocketAddr, id: &str) {
    assert_eq!(
        request(
            controller,
            "DELETE",
            &format!("/connections/{id}"),
            Value::Null,
            true
        )
        .await
        .0,
        204
    );
}

async fn check_close(protocol: &str, streams: &mut [tokio::net::TcpStream]) {
    assert!(
        tokio::time::timeout(Duration::from_secs(3), streams[0].read_u8())
            .await
            .unwrap_or_else(|_| panic!("{protocol}: cancelled stream did not close"))
            .is_err(),
        "{protocol}: cancelled stream delivered unexpected data"
    );
}

async fn wait_remaining(protocol: &str, controller: std::net::SocketAddr, id: &str) -> Value {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let (_, snapshot) = request(controller, "GET", "/connections", Value::Null, true).await;
            if snapshot["connections"]
                .as_array()
                .unwrap()
                .iter()
                .all(|flow| flow["id"] != id)
            {
                break snapshot;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{protocol}: cancelled flow remained registered"))
}

async fn assert_remaining(
    protocol: &str,
    remaining: Value,
    mut streams: Vec<tokio::net::TcpStream>,
    association: Socks5UdpAssociation,
    udp_target: std::net::SocketAddr,
) {
    assert_eq!(
        remaining["connections"].as_array().unwrap().len(),
        2,
        "{protocol}"
    );
    tokio::time::timeout(Duration::from_secs(3), async {
        streams[1].write_all(b"payload").await.unwrap();
        let mut reply = [0; 7];
        streams[1].read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"payload", "{protocol}: sibling payload");
    })
    .await
    .unwrap_or_else(|_| panic!("{protocol}: sibling stopped relaying"));
    assert_eq!(
        association.send_to(udp_target, b"survivor").await.unwrap(),
        b"survivor"
    );
}

async fn verify(
    protocol: &str,
    controller: std::net::SocketAddr,
    socks: std::net::SocketAddr,
    targets: Targets,
) {
    let (mut streams, id) = connect_streams(protocol, controller, socks, targets.tcp_target).await;
    let association = connect_udp(protocol, socks, targets.udp_target).await;
    assert_accounting(protocol, controller).await;
    cancel(controller, &id).await;
    check_close(protocol, &mut streams).await;
    let remaining = wait_remaining(protocol, controller, &id).await;
    assert_remaining(
        protocol,
        remaining,
        streams,
        association,
        targets.udp_target,
    )
    .await;
}

fn settings(protocol: &str, remote: std::net::SocketAddr) -> (Value, Value) {
    let mut server = json!({"type":protocol, "password":"quic-test-password"});
    let mut proxy = json!({"name":"quic-out", "type":protocol, "server":"127.0.0.1", "port":remote.port(), "password":"quic-test-password", "sni":"localhost", "skip-cert-verify":true, "alpn":["h3"], "udp":true});
    if protocol == "tuic" {
        server["uuid"] = json!(blazecore_test_support::test_fixture::TEST_UUID);
        proxy["uuid"] = json!(blazecore_test_support::test_fixture::TEST_UUID);
        proxy["congestion-controller"] = json!("bbr");
    }
    (server, proxy)
}

fn write_core(
    blazecore_path: &std::path::Path,
    protocol: &str,
    endpoints: (SocketAddr, SocketAddr),
    server: serde_json::Value,
    pem: &(String, String),
) {
    let (controller, remote) = endpoints;
    std::fs::write(blazecore_path, blazecore_test_support::config::to_string(&json!([
            {"clash_api_address":format!("0.0.0.0:{}", controller.port()), "secret":SECRET},
            {"name":protocol, "address":format!("0.0.0.0:{}", remote.port()), "transport":"quic", "quic_settings":{"cert":pem.0, "key":pem.1, "alpn_protocols":["h3"], "num_endpoints":1}, "protocol":server, "rules":"allow-all-direct"}
        ])).unwrap()).unwrap();
}

fn write_client(
    mihomo_path: &std::path::Path,
    proxy: serde_json::Value,
    mihomo_api: std::net::SocketAddr,
    socks: std::net::SocketAddr,
    readiness_target: std::net::SocketAddr,
) {
    std::fs::write(mihomo_path, serde_yaml::to_string(&json!({"external-controller":format!("0.0.0.0:{}",mihomo_api.port()), "secret":SECRET, "socks-port":socks.port(), "allow-lan":true, "bind-address":"*", "log-level":"error", "proxies":[proxy], "rules":[format!("AND,((NETWORK,TCP),(DST-PORT,{})),DIRECT",readiness_target.port()),"MATCH,quic-out"]})).unwrap()).unwrap();
}

fn start_client(
    binary: &std::ffi::OsStr,
    directory: &tempfile::TempDir,
    mihomo_path: &std::path::Path,
) -> ProcessGuard {
    ProcessGuard::new(
        Command::new(binary)
            .arg("-d")
            .arg(directory.path())
            .arg("-f")
            .arg(mihomo_path)
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
        "Mihomo QUIC client",
    )
}

async fn check_protocol(
    protocol: &str,
    binary: &std::ffi::OsStr,
    pem: &(String, String),
    targets: Targets,
) {
    let readiness = targets.readiness_target;
    let directory = tempfile::tempdir().unwrap();
    let controller = address();
    let remote = address();
    let socks = address();
    let mihomo_api = address();
    let blazecore_path = directory.path().join("blazecore.json");
    let mihomo_path = directory.path().join("mihomo.yaml");
    let (server, proxy) = settings(protocol, remote);
    write_core(&blazecore_path, protocol, (controller, remote), server, pem);
    write_client(&mihomo_path, proxy, mihomo_api, socks, readiness);
    let mut blazecore = start_blazecore(&blazecore_path).await;
    let mut client = start_client(binary, &directory, &mihomo_path);
    ready(controller, &mut blazecore).await;
    client_ready(&mut client, socks, mihomo_api, readiness).await;
    verify(protocol, controller, socks, targets).await;
}
async fn client_ready(
    client: &mut ProcessGuard,
    socks: SocketAddr,
    api: SocketAddr,
    target: SocketAddr,
) {
    ready(socks, client).await;
    ready(api, client).await;
    proxy_ready(api, "quic-out").await;
    forwarding_ready(socks, target, client).await;
}

#[derive(Clone, Copy)]
struct Targets {
    tcp_target: SocketAddr,
    udp_target: SocketAddr,
    readiness_target: SocketAddr,
}

use blazecore_test_support::test_servers::{
    TestServer, start_tcp_stream_echo_server, start_udp_echo_server_with_suffix,
};
