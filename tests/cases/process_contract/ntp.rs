use super::*;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::UdpSocket;

struct TimeServer {
    address: SocketAddr,
    requests: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl TimeServer {
    async fn start(offset: Option<i64>) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let count = requests.clone();
        let task = tokio::spawn(serve_time(socket, count, offset));
        Self {
            address,
            requests,
            task,
        }
    }

    fn settings(&self) -> Value {
        json!({"server": self.address.to_string(), "interval_secs": 86400, "timeout_secs": 1})
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::Relaxed)
    }
}

impl Drop for TimeServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn protocol() -> Value {
    json!({"type": "shadowsocks", "cipher": "2022-blake3-aes-128-gcm",
        "password": "MzMzMzMzMzMzMzMzMzMzMw=="})
}

fn write(path: &Path, config: &Value) {
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(config).unwrap(),
    )
    .unwrap();
}

async fn accepts(address: SocketAddr) -> bool {
    let result = timeout(Duration::from_secs(2), async {
        let mut stream = TcpStream::connect(address).await?;
        stream.write_all(b"clock").await?;
        let mut response = [0; 5];
        stream.read_exact(&mut response).await?;
        Ok::<_, io::Error>(response == *b"clock")
    })
    .await;
    matches!(result, Ok(Ok(true)))
}

#[tokio::test]
async fn ntp_protocol_time_survives_reload_and_rollback_and_can_be_disabled() {
    let echo = blazecore_test_support::test_servers::start_tcp_stream_echo_server("127.0.0.1", 0)
        .await
        .unwrap();
    let mut clocks = Clocks::new(echo.local_addr()).await;
    let mut net = clocks.start().await;
    clocks.reload(&mut net).await;
    clocks.rollback(&mut net).await;
    let _unavailable = clocks.unavailable(&mut net).await;
    clocks.disable(&mut net).await;
    clocks.change(&mut net).await;
    net.stop().await;
}

#[tokio::test]
async fn ntp_check_dry_run_and_disabled_startup_do_not_query() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let ntp = TimeServer::start(Some(600)).await;
    let mut config = socks_config(&ntp);
    for endpoint in [ntp.address.to_string(), "unresolvable.invalid:123".into()] {
        config[0]["global_settings"]["ntp"]["server"] = endpoint.into();
        write(&path, &config);
        for mode in ["check", "--dry-run"] {
            assert_dry(&path, mode).await;
        }
    }
    for settings in [json!({}), json!({"ntp": null})] {
        config[0]["global_settings"] = settings;
        write(&path, &config);
        let mut child = Process::start(&path, &["--no-reload"]);
        child.wait_for("Servers ready").await;
        child.signal(libc::SIGTERM);
        assert!(child.exit().await.success());
    }
    assert_eq!(ntp.requests(), 0);
}

#[tokio::test]
async fn ntp_failure_is_bounded_and_shutdown_interrupts_startup_and_reload_sync() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let ntp = TimeServer::start(None).await;
    let mut config = socks_config(&ntp);
    bounded_startup(&path, &config, &ntp).await;

    config[0]["global_settings"]["ntp"]["timeout_secs"] = 30.into();
    write(&path, &config);
    let mut child = Process::start(&path, &["--no-reload"]);
    interrupt(&mut child, &ntp, 2).await;

    config[0]["global_settings"]["ntp"] = Value::Null;
    write(&path, &config);
    let mut child = Process::start(&path, &["--no-reload"]);
    child.wait_for("Servers ready").await;
    config[0]["global_settings"]["ntp"] = ntp.settings();
    config[0]["global_settings"]["ntp"]["timeout_secs"] = 30.into();
    write(&path, &config);
    child.signal(libc::SIGHUP);
    interrupt(&mut child, &ntp, 3).await;
}

async fn bounded_startup(path: &std::path::Path, config: &Value, ntp: &TimeServer) {
    write(path, config);
    let mut child = Process::start(path, &["--no-reload"]);
    child
        .wait_for_timeout("Servers ready", Duration::from_secs(4))
        .await;
    assert_eq!(ntp.requests(), 1);
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
}

async fn interrupt(child: &mut Process, ntp: &TimeServer, expected: usize) {
    timeout(Duration::from_secs(4), async {
        while ntp.requests() < expected {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    child.signal(libc::SIGTERM);
    assert!(
        timeout(Duration::from_secs(3), child.exit())
            .await
            .unwrap()
            .success()
    );
}

#[tokio::test]
async fn ntp_initial_query_does_not_consume_the_reload_bind_retry_window() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let address = available_address();
    let mut config = json!([
        {"global_settings": {}},
        {"address": address.to_string(), "protocol": {"type": "socks"}}
    ]);
    write(&path, &config);
    let mut child = Process::start(&path, &["--no-reload"]);
    child.wait_for("Servers ready").await;
    let silent = TimeServer::start(None).await;
    let (occupied, blocked) = configure_quic(&path, &silent, &mut config);
    retry_bind(&mut child, &silent, occupied, blocked).await;
}

fn configure_quic(
    path: &std::path::Path,
    silent: &TimeServer,
    config: &mut Value,
) -> (std::net::UdpSocket, SocketAddr) {
    config[0]["global_settings"]["ntp"] = silent.settings();
    config[0]["global_settings"]["ntp"]["timeout_secs"] = 4.into();
    let occupied = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let blocked = occupied.local_addr().unwrap();
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    config.as_array_mut().unwrap().push(json!({
        "address": blocked.to_string(), "transport": "quic",
        "quic_settings": {"cert": certificate.cert.pem(), "key": certificate.signing_key.serialize_pem(), "num_endpoints": 1},
        "protocol": {"type": "socks"}
    }));
    write(path, config);
    (occupied, blocked)
}

async fn retry_bind(
    child: &mut Process,
    silent: &TimeServer,
    occupied: std::net::UdpSocket,
    blocked: SocketAddr,
) {
    child.signal(libc::SIGHUP);
    child.wait_for(&format!("QUIC server at {blocked}")).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(occupied);
    child.wait_for("Servers ready").await;
    assert_eq!(
        silent.requests(),
        1,
        "bind retry repeated initial synchronization"
    );
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
}

async fn serve_time(socket: tokio::net::UdpSocket, count: Arc<AtomicUsize>, offset: Option<i64>) {
    let mut request = [0; 48];
    loop {
        let (length, peer) = socket.recv_from(&mut request).await.unwrap();
        assert_eq!(length, 48);
        count.fetch_add(1, Ordering::Relaxed);
        let Some(offset) = offset else { continue };
        let mut response = [0; 48];
        response[0] = 0x24;
        response[1] = 1;
        response[3] = (-20i8) as u8;
        response[24..32].copy_from_slice(&request[40..48]);
        let timestamp = u64::from_be_bytes(request[40..48].try_into().unwrap())
            .wrapping_add_signed(offset * (1i64 << 32))
            .to_be_bytes();
        response[32..40].copy_from_slice(&timestamp);
        response[40..48].copy_from_slice(&timestamp);
        socket.send_to(&response, peer).await.unwrap();
    }
}

struct Clocks {
    directory: tempfile::TempDir,
    ntp: TimeServer,
    changed: TimeServer,
    upstream: SocketAddr,
    entry: SocketAddr,
    raw_entry: SocketAddr,
    echo: SocketAddr,
    server_config: Value,
}
struct Network {
    server: Process,
    client: Process,
    raw: Process,
}
impl Clocks {
    async fn new(echo: SocketAddr) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let ntp = TimeServer::start(Some(600)).await;
        let changed = TimeServer::start(Some(1200)).await;
        let upstream = available_address();
        let entry = available_address();
        let raw_entry = available_address();
        let server_config = clock_server(&ntp, upstream);
        Self {
            directory,
            ntp,
            changed,
            upstream,
            entry,
            raw_entry,
            echo,
            server_config,
        }
    }
    fn client_config(&self, address: SocketAddr, time: Value) -> Value {
        json!([
            {"global_settings": {"ntp": time}},
            {"address": address.to_string(),
             "protocol": {"type": "forward", "target": self.echo.to_string()},
             "rules": [{"masks": "0.0.0.0/0", "action": "allow",
                 "client_chain": [{"address": self.upstream.to_string(), "protocol": protocol()}]}]}
        ])
    }
    async fn start(&self) -> Network {
        self.write_all();
        let mut server =
            Process::start(&self.directory.path().join("server.json"), &["--no-reload"]);
        let mut client =
            Process::start(&self.directory.path().join("client.json"), &["--no-reload"]);
        let mut raw = Process::start(&self.directory.path().join("raw.json"), &["--no-reload"]);
        server.wait_for("Servers ready").await;
        client.wait_for("Servers ready").await;
        raw.wait_for("Servers ready").await;
        assert_eq!(self.ntp.requests(), 2);
        assert!(accepts(self.entry).await);
        assert!(!accepts(self.raw_entry).await);
        Network {
            server,
            client,
            raw,
        }
    }

    fn write_all(&self) {
        write(
            &self.directory.path().join("server.json"),
            &self.server_config,
        );
        write(
            &self.directory.path().join("client.json"),
            &self.client_config(self.entry, self.ntp.settings()),
        );
        write(
            &self.directory.path().join("raw.json"),
            &self.client_config(self.raw_entry, Value::Null),
        );
    }
    async fn reload(&mut self, net: &mut Network) {
        net.server.signal(libc::SIGHUP);
        net.server.wait_for("Servers ready").await;
        assert_eq!(
            self.ntp.requests(),
            2,
            "unchanged reload repeated initial query"
        );
        assert!(accepts(self.entry).await);

        std::fs::write(self.directory.path().join("server.json"), "not: [valid").unwrap();
        net.server.signal(libc::SIGHUP);
        net.server.wait_for("Reload rejected").await;
        assert!(accepts(self.entry).await);
    }
    async fn rollback(&mut self, net: &mut Network) {
        let mut failed = self.server_config.clone();
        failed[0]["global_settings"]["ntp"] = self.changed.settings();
        failed.as_array_mut().unwrap().push(json!({
        "path": self.directory.path().join("missing/listener.sock"), "protocol": {"type": "http"}
    }));
        write(&self.directory.path().join("server.json"), &failed);
        net.server.signal(libc::SIGHUP);
        net.server
            .wait_for("Reload rejected; previous servers restored")
            .await;
        assert_eq!(self.changed.requests(), 1);
        assert_eq!(self.ntp.requests(), 2, "rollback repeated initial query");
        assert!(accepts(self.entry).await);
        assert!(!accepts(self.raw_entry).await);
    }
    async fn unavailable(&mut self, net: &mut Network) -> TimeServer {
        let unavailable = TimeServer::start(None).await;
        self.server_config[0]["global_settings"]["ntp"] = unavailable.settings();
        write(
            &self.directory.path().join("server.json"),
            &self.server_config,
        );
        net.server.signal(libc::SIGHUP);
        net.server.wait_for("Servers ready").await;
        assert_eq!(unavailable.requests(), 1);
        assert!(
            accepts(self.entry).await,
            "failed synchronization lost the last correction"
        );
        assert!(!accepts(self.raw_entry).await);
        unavailable
    }
    async fn disable(&mut self, net: &mut Network) {
        self.server_config[0]["global_settings"]["ntp"] = Value::Null;
        write(
            &self.directory.path().join("server.json"),
            &self.server_config,
        );
        net.server.signal(libc::SIGHUP);
        net.server.wait_for("Servers ready").await;
        assert!(accepts(self.raw_entry).await);
        assert!(!accepts(self.entry).await);
        assert_eq!(self.ntp.requests(), 2);
    }
    async fn change(&mut self, net: &mut Network) {
        self.server_config[0]["global_settings"]["ntp"] = self.changed.settings();
        write(
            &self.directory.path().join("server.json"),
            &self.server_config,
        );
        write(
            &self.directory.path().join("client.json"),
            &self.client_config(self.entry, self.changed.settings()),
        );
        net.server.signal(libc::SIGHUP);
        net.client.signal(libc::SIGHUP);
        net.server.wait_for("Servers ready").await;
        net.client.wait_for("Servers ready").await;
        assert_eq!(self.changed.requests(), 3);
        assert!(accepts(self.entry).await);
        assert!(!accepts(self.raw_entry).await);
    }
}
impl Network {
    async fn stop(&mut self) {
        for process in [&mut self.server, &mut self.client, &mut self.raw] {
            process.signal(libc::SIGTERM);
            assert!(process.exit().await.success());
        }
    }
}

async fn assert_dry(path: &std::path::Path, mode: &str) {
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .args([mode, "-t", "1"])
        .arg(path)
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn socks_config(ntp: &TimeServer) -> Value {
    json!([
        {"global_settings": {"ntp": ntp.settings()}},
        {"address": available_address().to_string(), "protocol": {"type": "socks"}}
    ])
}

fn clock_server(ntp: &TimeServer, upstream: SocketAddr) -> Value {
    json!([
        {"global_settings": {"ntp": ntp.settings()}},
        {"address": upstream.to_string(), "protocol": protocol(), "rules": "allow-all-direct"}
    ])
}
