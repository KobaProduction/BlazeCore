use crate::{Process, available_address};
use blazecore_test_support::socks5::Socks5UdpAssociation;
use blazecore_test_support::test_servers::start_tcp_stream_echo_server;
use hickory_resolver::proto::{
    op::{Message, Query, ResponseCode},
    rr::{Name, RData, RecordType},
};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn static_hosts_check_and_dry_run_reject_tun_collisions_without_fake_dns() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    for (ip, valid) in [("192.0.2.1", true), ("10.233.0.1", false)] {
        let config = json!([
            {"device_name": "hostscheck0", "address": "10.233.0.1",
             "netmask": "255.255.255.0", "dns_hijack": true,
             "dns": {"servers": "udp://192.0.2.53", "hosts": {"proxy.test": ip}}}
        ]);
        std::fs::write(
            &path,
            blazecore_test_support::config::to_string(&config).unwrap(),
        )
        .unwrap();
        for mode in ["check", "--dry-run"] {
            check_collision(&path, mode, valid).await;
        }
    }
}

#[tokio::test]
async fn static_hosts_preserve_proxy_sni_credentials_and_remote_destination_resolution() {
    tokio::time::timeout(Duration::from_secs(30), proxy_resolution())
        .await
        .unwrap();
}

#[tokio::test]
async fn static_hosts_drive_ip_routing_without_upstream_queries() {
    tokio::time::timeout(Duration::from_secs(30), ip_routing())
        .await
        .unwrap();
}

async fn query(port: u16, kind: RecordType) -> Message {
    let association = Socks5UdpAssociation::connect("127.0.0.1", port)
        .await
        .unwrap();
    let mut request = Message::query();
    request.metadata.id = 92;
    request.add_query(Query::query(
        Name::from_ascii("STATIC.invalid.").unwrap(),
        kind,
    ));
    let reply = association
        .send_to("198.18.0.1:53".parse().unwrap(), &request.to_vec().unwrap())
        .await
        .unwrap();
    let response = Message::from_vec(&reply).unwrap();
    assert_eq!(response.metadata.id, 92);
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    response
}

#[tokio::test]
async fn static_hosts_dns_reload_replaces_answers_and_rejects_invalid_candidates() {
    tokio::time::timeout(Duration::from_secs(30), reload_dns())
        .await
        .unwrap();
}

async fn proxy_resolution() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let identity = write_identity(&directory);
    let trap = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let dns = format!("udp://127.0.0.1:{}", trap.local_addr().unwrap().port());
    let target = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let front = available_address();
    let proxy = available_address();
    let config = proxy_config(front, proxy, &target, dns, identity);
    save(&path, &config);
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;
    check_destination(front, &target, &trap).await;
    process.signal(libc::SIGTERM);
    assert!(process.exit().await.success());
}

fn write_identity(
    directory: &tempfile::TempDir,
) -> (String, std::path::PathBuf, std::path::PathBuf) {
    let cert = rcgen::generate_simple_self_signed(vec!["proxy.invalid".into()]).unwrap();
    let fingerprint: String =
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, cert.cert.der())
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
    let cert_path = directory.path().join("cert.pem");
    let key_path = directory.path().join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
    (fingerprint, cert_path, key_path)
}

async fn check_destination(
    front: std::net::SocketAddr,
    target: &tokio::net::TcpListener,
    trap: &tokio::net::UdpSocket,
) {
    let mut stream = tokio::net::TcpStream::connect(front).await.unwrap();
    stream.write_all(b"mapped").await.unwrap();
    let (mut destination, _) = target.accept().await.unwrap();
    let mut bytes = [0; 6];
    destination.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"mapped");
    destination.write_all(b"intact").await.unwrap();
    stream.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"intact");
    assert_eq!(
        trap.try_recv(&mut [0; 512]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    drop(stream);
    drop(destination);
}

async fn ip_routing() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let echo = start_tcp_stream_echo_server("0.0.0.0", 0).await.unwrap();
    let trap = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let front = available_address();
    let config = ip_config(front, &trap, echo.local_addr());
    save(&path, &config);
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;
    check_denied(front).await;
    change_destination(config, &path, &mut process, front).await;
    assert_eq!(
        trap.try_recv(&mut [0; 512]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    process.signal(libc::SIGTERM);
    assert!(process.exit().await.success());
}

async fn check_denied(front: std::net::SocketAddr) {
    let mut stream = tokio::net::TcpStream::connect(front).await.unwrap();
    let _ = stream.write_all(b"denied").await;
    assert!(stream.read_u8().await.is_err());
    drop(stream);
}

async fn change_destination(
    mut config: serde_json::Value,
    path: &std::path::Path,
    process: &mut Process,
    front: std::net::SocketAddr,
) {
    config["inbounds"]["front"]["dns"]["hosts"]["destination.invalid"] = json!("198.51.100.1");
    save(path, &config);
    process.signal(libc::SIGHUP);
    process.wait_for("Servers ready").await;
    let mut stream = tokio::net::TcpStream::connect(front).await.unwrap();
    crate::roundtrip(&mut stream).await;
    drop(stream);
}

async fn reload_dns() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let port = available_address().port();
    let trap = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let mut config = dns_config(&trap, port);
    save(&path, &config);
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;
    assert_eq!(query(port, RecordType::A).await.answers.len(), 2);
    assert!(query(port, RecordType::AAAA).await.answers.is_empty());
    let updated = update_host(&mut config, &path, &mut process, port).await;
    reject_host(config, &path, &mut process, port, updated).await;
    assert_eq!(
        trap.try_recv(&mut [0; 512]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    process.signal(libc::SIGTERM);
    assert!(process.exit().await.success());
}

async fn update_host(
    config: &mut serde_json::Value,
    path: &std::path::Path,
    process: &mut Process,
    port: u16,
) -> Message {
    config[0]["hosts"]["static.invalid"] = json!("192.0.2.3");
    save(path, config);
    process.signal(libc::SIGHUP);
    process.wait_for("Servers ready").await;
    let updated = query(port, RecordType::A).await;
    assert_eq!(updated.answers.len(), 1);
    let RData::A(ip) = updated.answers[0].data else {
        panic!()
    };
    assert_eq!(ip.0.to_string(), "192.0.2.3");
    updated
}

async fn reject_host(
    mut config: serde_json::Value,
    path: &std::path::Path,
    process: &mut Process,
    port: u16,
    updated: Message,
) {
    config[0]["hosts"]["static.invalid"] = json!("198.18.0.5");
    save(path, &config);
    process.signal(libc::SIGHUP);
    process.wait_for("Reload rejected").await;
    assert_eq!(query(port, RecordType::A).await.answers, updated.answers);
}

async fn check_collision(path: &std::path::Path, mode: &str, valid: bool) {
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .args([mode, "-t", "1"])
        .arg(path)
        .output()
        .await
        .unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.success(), valid, "{mode}: {error}");
    if !valid {
        assert!(
            error.contains("static hosts address overlaps an active fake IP range or TUN endpoint"),
            "{mode}: {error}"
        );
    }
}

fn proxy_config(
    front: std::net::SocketAddr,
    proxy: std::net::SocketAddr,
    target: &tokio::net::TcpListener,
    dns: String,
    (fingerprint, cert_path, key_path): (String, std::path::PathBuf, std::path::PathBuf),
) -> Value {
    let records = json!([
        {"address": format!("0.0.0.0:{}", front.port()),
         "protocol": {"type": "forward", "target": format!("destination.invalid:{}", target.local_addr().unwrap().port())},
         "dns": {"servers": dns, "hosts": {"destination.invalid": "192.0.2.99"}},
         "rules": [{"mask": "0.0.0.0/0", "client_chain": {
             "address": format!("proxy.invalid:{}", proxy.port()),
             "protocol": {"type": "tls", "verify": false, "server_fingerprints": [fingerprint],
                 "protocol": {"type": "socks", "username": "static-user", "password": "static-secret"}}
         }}]},
        {"address": format!("0.0.0.0:{}", proxy.port()),
         "protocol": {"type": "tls", "tls_targets": {"proxy.invalid": {
             "cert": cert_path, "key": key_path,
             "protocol": {"type": "socks", "username": "static-user", "password": "static-secret"}
         }}},
         "dns": {"servers": dns, "hosts": {"destination.invalid": "127.0.0.1"}}}
    ]);
    with_proxy_bootstrap(&records, dns)
}

fn with_proxy_bootstrap(records: &Value, dns: String) -> Value {
    let mut config = blazecore_test_support::config::document(records);
    config["dns"] = json!({
        "proxy_bootstrap": "startup",
        "groups": {"startup": {"servers": dns, "hosts": {"proxy.invalid": ["::1", "127.0.0.1"]}}}
    });
    config
}

fn ip_config(
    front: std::net::SocketAddr,
    trap: &tokio::net::UdpSocket,
    target: std::net::SocketAddr,
) -> Value {
    let records = json!([
        {"name": "front", "address": format!("0.0.0.0:{}", front.port()),
         "protocol": {"type": "forward", "target": "destination.invalid:443"},
         "dns": {"servers": format!("udp://127.0.0.1:{}", trap.local_addr().unwrap().port()),
                 "hosts": {"destination.invalid": "192.0.2.1"}},
         "rules": [
             {"mask": "192.0.2.0/24", "action": "block"},
             {"mask": "0.0.0.0/0", "override_address": format!("127.0.0.1:{}", target.port())}
         ]}
    ]);
    let mut config = blazecore_test_support::config::document(&records);
    let policy = config["inbounds"]["front"]["routing"]
        .as_str()
        .unwrap()
        .to_owned();
    config["routing"][policy]["domain_strategy"] = json!("IPOnDemand");
    config
}

fn save(path: &std::path::Path, config: &Value) {
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(config).unwrap(),
    )
    .unwrap();
}

fn dns_config(trap: &tokio::net::UdpSocket, port: u16) -> Value {
    json!([
        {"dns_group": "shared", "dns_servers": format!("udp://127.0.0.1:{}", trap.local_addr().unwrap().port()),
         "fake_ip": true, "hosts": {"static.invalid": ["192.0.2.1", "192.0.2.2"]}},
        {"address": format!("0.0.0.0:{port}"), "protocol": {"type": "socks", "udp_enabled": true}, "dns": {"servers": "shared"}}
    ])
}
