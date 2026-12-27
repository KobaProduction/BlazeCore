use super::*;

pub(super) async fn cancel_stream() {
    let echo = blazecore_test_support::test_servers::start_tcp_stream_echo_server("0.0.0.0", 0)
        .await
        .unwrap();
    let destination = SocketAddr::from(([127, 0, 0, 1], echo.local_addr().port()));
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    for case in cases() {
        run_case(case, destination, &certificate).await;
    }
}

struct ProtocolCase {
    name: &'static str,
    server: Value,
    client: Value,
    tls_alpn: Option<&'static str>,
    quic: bool,
    exercise_udp: bool,
}
type Pair = rcgen::CertifiedKey<rcgen::KeyPair>;

async fn run_case(case: ProtocolCase, destination: SocketAddr, certificate: &Pair) {
    let name = case.name;
    let exercise_udp = case.exercise_udp;
    let mut running = start_case(case, certificate).await;
    let (controller, entry) = (running.controller, running.entry);
    let (mut streams, id, payload) = open_pair(controller, entry, destination, name).await;
    check_tcp(controller, name).await;

    cancel(controller, name, &id, &mut streams).await;
    check_remaining(controller, name, id).await;
    check_sibling(controller, name, &mut streams, payload).await;
    if exercise_udp {
        check_udp(controller, entry, name).await;
    }
    running.client.signal(libc::SIGTERM);
    running.server.signal(libc::SIGTERM);
    assert!(running.client.exit().await.success());
    assert!(running.server.exit().await.success());
}

fn configure_pair(
    name: &str,
    (controller, remote, entry): (SocketAddr, SocketAddr, SocketAddr),
    (server, client): (Value, Value),
    quic: bool,
    certificate: &Pair,
) -> (Value, Value) {
    let mut server_config = json!([
        {"clash_api_address":format!("0.0.0.0:{}", controller.port()), "secret":SECRET},
        {"name":name, "address":format!("0.0.0.0:{}", remote.port()), "protocol":server, "rules":"allow-all-direct"}
    ]);
    let mut client_config = json!([
        {"address":format!("0.0.0.0:{}", entry.port()), "protocol":{"type":"socks"}, "rules":[{"mask":"0.0.0.0/0", "action":"allow", "client_chain":[{"address":remote.to_string(), "protocol":client}]}]}
    ]);
    if quic {
        server_config[1]["transport"] = json!("quic");
        server_config[1]["quic_settings"] = json!({"cert":certificate.cert.pem(), "key":certificate.signing_key.serialize_pem(), "alpn_protocols":["h3"], "num_endpoints":1});
        let outbound = &mut client_config[0]["rules"][0]["client_chain"][0];
        outbound["transport"] = json!("quic");
        outbound["quic_settings"] = json!({"verify":false, "sni_hostname":"localhost", "alpn_protocols":["h3"], "num_endpoints":1});
    }
    (server_config, client_config)
}

fn write_config(
    server_path: &std::path::Path,
    client_path: &std::path::Path,
    server_config: Value,
    client_config: Value,
) {
    std::fs::write(
        server_path,
        blazecore_test_support::config::to_string(&server_config).unwrap(),
    )
    .unwrap();
    std::fs::write(
        client_path,
        blazecore_test_support::config::to_string(&client_config).unwrap(),
    )
    .unwrap();
}

async fn start_pair(
    server_path: &std::path::Path,
    client_path: &std::path::Path,
    [controller_listener, remote_listener, entry_listener]: [std::net::TcpListener; 3],
) -> (Process, Process) {
    drop(controller_listener);
    drop(remote_listener);
    let mut server = Process::start(server_path, &["--no-reload"]);
    server.wait_for("Servers ready").await;
    drop(entry_listener);
    let mut client = Process::start(client_path, &["--no-reload"]);
    client.wait_for("Servers ready").await;
    (server, client)
}

async fn open_pair(
    controller: std::net::SocketAddr,
    entry: std::net::SocketAddr,
    destination: std::net::SocketAddr,
    name: &str,
) -> (Vec<TcpStream>, String, Vec<u8>) {
    let payload = vec![b'x'; 4096];
    let mut streams = Vec::new();
    let mut first_id = None;
    for _ in 0..2 {
        let stream = open_stream(entry, destination, name, &payload).await;
        streams.push(stream);
        if first_id.is_none() {
            let snapshot = api(controller, "GET", "/connections", Value::Null).await.1;
            let connections = snapshot["connections"].as_array().unwrap();
            assert_eq!(connections.len(), 1, "{name}: {snapshot}");
            first_id = Some(connections[0]["id"].as_str().unwrap().to_owned());
        }
    }
    (streams, first_id.unwrap(), payload)
}

async fn check_tcp(controller: std::net::SocketAddr, name: &str) {
    let snapshot = api(controller, "GET", "/connections", Value::Null).await.1;
    let connections = snapshot["connections"].as_array().unwrap();
    assert_eq!(connections.len(), 2, "{name}: {snapshot}");
    assert_eq!(snapshot["uploadTotal"], 8192, "{name}: {snapshot}");
    assert_eq!(snapshot["downloadTotal"], 8192, "{name}: {snapshot}");
    assert!(
        connections
            .iter()
            .all(|flow| flow["metadata"]["sourceIP"] == "127.0.0.1"),
        "{name}: {snapshot}"
    );
}

async fn cancel(controller: std::net::SocketAddr, name: &str, id: &str, streams: &mut [TcpStream]) {
    assert_eq!(
        api(
            controller,
            "DELETE",
            &format!("/connections/{id}"),
            Value::Null
        )
        .await
        .0,
        204
    );
    assert!(
        timeout(Duration::from_secs(3), streams[0].read_u8())
            .await
            .unwrap_or_else(|_| panic!("{name}: cancelled stream did not close"))
            .is_err(),
        "{name}: cancelled stream delivered unexpected data"
    );
}

async fn check_remaining(controller: std::net::SocketAddr, name: &str, id: String) {
    let remaining = timeout(Duration::from_secs(3), wait_for_removal(controller, id))
        .await
        .unwrap_or_else(|_| panic!("{name}: cancelled flow remained registered"));
    assert_eq!(
        remaining["connections"].as_array().unwrap().len(),
        1,
        "{name}"
    );
}

async fn check_sibling(
    controller: std::net::SocketAddr,
    name: &str,
    streams: &mut [TcpStream],
    payload: Vec<u8>,
) {
    timeout(Duration::from_secs(3), async {
        streams[1].write_all(&payload).await.unwrap();
        let mut bytes = vec![0; payload.len()];
        streams[1].read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, payload, "{name}: sibling payload");
    })
    .await
    .unwrap_or_else(|_| panic!("{name}: sibling stopped relaying"));
    assert_eq!(
        api(controller, "DELETE", "/connections", Value::Null)
            .await
            .0,
        204
    );
}

async fn open_stream(
    entry: SocketAddr,
    destination: SocketAddr,
    name: &str,
    payload: &[u8],
) -> TcpStream {
    let mut stream = timeout(
        Duration::from_secs(5),
        blazecore_test_support::wireguard::connect(entry.port(), destination),
    )
    .await
    .unwrap()
    .unwrap();
    stream.write_all(payload).await.unwrap();
    let mut bytes = vec![0; payload.len()];
    timeout(Duration::from_secs(5), stream.read_exact(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bytes, payload, "{name}");
    stream
}

async fn check_udp(controller: SocketAddr, entry: SocketAddr, name: &str) {
    wait_empty(controller).await;
    let baseline = api(controller, "GET", "/connections", Value::Null).await.1;
    let udp_peer =
        blazecore_test_support::test_servers::start_udp_echo_server_with_suffix("0.0.0.0", 0, b"")
            .await
            .unwrap();
    let destination = SocketAddr::from(([127, 0, 0, 1], udp_peer.local_addr().port()));
    let udp =
        blazecore_test_support::socks5::Socks5UdpAssociation::connect("127.0.0.1", entry.port())
            .await
            .unwrap();
    send_udp(name, &udp, destination).await;
    let snapshot = api(controller, "GET", "/connections", Value::Null).await.1;
    check_totals(name, &snapshot, &baseline);
    check_udp_source(name, &snapshot);
}
async fn wait_empty(controller: SocketAddr) {
    timeout(Duration::from_secs(3), async {
        while !api(controller, "GET", "/connections", Value::Null).await.1["connections"]
            .as_array()
            .unwrap()
            .is_empty()
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
}
async fn send_udp(
    name: &str,
    udp: &blazecore_test_support::socks5::Socks5UdpAssociation,
    destination: SocketAddr,
) {
    assert_eq!(
        timeout(
            Duration::from_secs(5),
            udp.send_to(destination, b"datagram")
        )
        .await
        .unwrap_or_else(|_| panic!("{name} UDP receive timed out"))
        .unwrap(),
        b"datagram",
        "{name}"
    );
}
fn check_totals(name: &str, snapshot: &Value, baseline: &Value) {
    assert_eq!(
        snapshot["uploadTotal"].as_u64().unwrap() - baseline["uploadTotal"].as_u64().unwrap(),
        8,
        "{name}: {snapshot}"
    );
    assert_eq!(
        snapshot["downloadTotal"].as_u64().unwrap() - baseline["downloadTotal"].as_u64().unwrap(),
        8,
        "{name}: {snapshot}"
    );
}
fn check_udp_source(name: &str, snapshot: &Value) {
    assert_eq!(
        snapshot["connections"].as_array().unwrap().len(),
        1,
        "{name}: {snapshot}"
    );
    assert_eq!(
        snapshot["connections"][0]["metadata"]["network"], "udp",
        "{name}"
    );
    assert_eq!(
        snapshot["connections"][0]["metadata"]["sourceIP"], "127.0.0.1",
        "{name}"
    );
}

async fn wait_for_removal(controller: std::net::SocketAddr, id: String) -> serde_json::Value {
    loop {
        let snapshot = api(controller, "GET", "/connections", Value::Null).await.1;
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
}

struct Running {
    server: Process,
    client: Process,
    _directory: tempfile::TempDir,
    controller: SocketAddr,
    entry: SocketAddr,
}
async fn start_case(case: ProtocolCase, certificate: &Pair) -> Running {
    let directory = tempfile::tempdir().unwrap();
    let (controller_listener, controller) = reserve_address();
    let (remote_listener, remote) = reserve_address();
    let (entry_listener, entry) = reserve_address();
    let server_path = directory.path().join("server.json");
    let client_path = directory.path().join("client.json");
    let configs = prepared(case, certificate, (controller, remote, entry));
    write_config(&server_path, &client_path, configs.0, configs.1);
    let listeners = [controller_listener, remote_listener, entry_listener];
    let (server, client) = start_pair(&server_path, &client_path, listeners).await;
    Running {
        server,
        client,
        _directory: directory,
        controller,
        entry,
    }
}

fn prepared(
    ProtocolCase {
        name,
        mut server,
        mut client,
        tls_alpn,
        quic,
        ..
    }: ProtocolCase,
    certificate: &Pair,
    (controller, remote, entry): (SocketAddr, SocketAddr, SocketAddr),
) -> (Value, Value) {
    if let Some(alpn) = tls_alpn {
        server = json!({"type":"tls", "default_tls_target":{"cert":certificate.cert.pem(), "key":certificate.signing_key.serialize_pem(), "alpn_protocols":[alpn], "protocol":server}});
        client = json!({"type":"tls", "sni_hostname":"localhost", "verify":false, "alpn_protocols":[alpn], "protocol":client});
    }
    configure_pair(
        name,
        (controller, remote, entry),
        (server, client),
        quic,
        certificate,
    )
}

#[path = "layers/protocols.rs"]
mod protocols;
use protocols::cases;
