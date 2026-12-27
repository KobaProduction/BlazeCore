use super::*;
use blazecore_test_support::wireguard::connect;
use serde_json::{Value, json};

pub(super) fn check_outer_udp() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let occupied = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let server = wireguard_support::server(occupied.local_addr().unwrap().port());
    let mut endpoint = wireguard_support::client(51820);
    endpoint["client_chains"][0]["address"] = json!("unresolvable.invalid:51820");
    for mode in ["check", "--dry-run"] {
        for (protocol, valid) in outer_protocols() {
            set_outer(&mut endpoint, protocol);
            let config = json!([server, endpoint]);
            check_outer(&path, mode, config, valid);
        }
        check_address(&path, mode);
    }
}

pub(super) async fn retain_shared_client() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    let mut ports = blazecore_test_support::port_helper::PortHelper::new();
    let (_, entry) = ports.get_localhost_listener_port();
    let mut configs = shared_configs(port, entry, &path);
    drop(socket);
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;
    let (echo, mut tcp, udp) = open_flows(entry).await;
    reject_conflict(&mut configs, &path, &mut process).await;
    roundtrip(&mut tcp).await;
    assert_eq!(udp.send_to(echo.udp(), b"after").await.unwrap(), b"after");
    echo.check(entry, None).await.unwrap();
    stop_and_rebind(&mut process, port, entry).await;
}

fn shared_configs(port: u16, entry: u16, path: &std::path::Path) -> Value {
    let first = wireguard_support::client(port);
    let mut second = first.clone();
    second["client_group"] = json!("copy");
    let mut socks = wireguard_support::socks(entry);
    socks["rules"][0]["client_chain"] = json!([{"pool": ["wg", "copy"]}]);
    let configs = json!([wireguard_support::server(port), first, second, socks]);
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(&configs).unwrap(),
    )
    .unwrap();
    configs
}

async fn open_flows(entry: u16) -> (EchoTargets, TcpStream, Socks5UdpAssociation) {
    let echo = EchoTargets::new(false).await.unwrap();
    let mut tcp = connect(entry, echo.tcp()).await.unwrap();
    let udp = Socks5UdpAssociation::connect("127.0.0.1", entry)
        .await
        .unwrap();
    roundtrip(&mut tcp).await;
    assert_eq!(udp.send_to(echo.udp(), b"before").await.unwrap(), b"before");
    (echo, tcp, udp)
}

async fn reject_conflict(configs: &mut Value, path: &std::path::Path, process: &mut Process) {
    configs[2]["client_chains"][0]["protocol"]["pre_shared_key"] =
        json!(wireguard_support::key(44));
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(configs).unwrap(),
    )
    .unwrap();
    process.signal(libc::SIGHUP);
    process
        .wait_for("conflicting WireGuard client settings")
        .await;
}

async fn stop_and_rebind(process: &mut Process, port: u16, entry: u16) {
    process.signal(libc::SIGTERM);
    assert!(process.exit().await.success());
    std::net::UdpSocket::bind(("0.0.0.0", port)).unwrap();
    std::net::TcpListener::bind(("0.0.0.0", entry)).unwrap();
}

fn set_outer(endpoint: &mut Value, protocol: Value) {
    endpoint["client_chains"][0]["protocol"]["peer_client_chain"] = json!([{
        "address": "unresolvable.invalid:443", "protocol": protocol,
        "transport": "quic",
    }]);
    if cfg!(any(
        target_os = "android",
        target_os = "fuchsia",
        target_os = "linux"
    )) {
        endpoint["client_chains"][0]["protocol"]["peer_client_chain"][0]["bind_interface"] =
            json!("blazecore-missing-interface");
    }
}

fn check_outer(path: &Path, mode: &str, config: Value, valid: bool) {
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(&config).unwrap(),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .args([mode, "-t", "1"])
        .arg(path)
        .output()
        .unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.success(), valid, "{error}");
    if !valid {
        assert!(error.contains("does not support UDP"), "{error}");
    }
}

fn check_address(path: &Path, mode: &str) {
    let mut invalid = wireguard_support::server(51820);
    invalid["protocol"]["addresses"] = json!(["255.255.255.255/32"]);
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(&json!([invalid])).unwrap(),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .args([mode, "-t", "1"])
        .arg(path)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("unicast local address"));
}

fn outer_protocols() -> [(Value, bool); 4] {
    [
        (json!({"type": "socks"}), false),
        (json!({"type": "trojan", "password": "test"}), false),
        (
            json!({"type": "vless", "user_id": blazecore_test_support::test_fixture::TEST_UUID, "udp_enabled": false}),
            false,
        ),
        (vless_protocol(), true),
    ]
}
