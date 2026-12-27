use super::*;

pub(super) async fn inline() {
    let dir = directory();
    let path = dir.path().join("config.json");
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = available_address();
    write_proxy(&path, address, &origin, &proxy);
    let mut child = Process::start(&path, &["--no-reload"]);
    let mut stream = socks_greeting(&proxy).await;
    socks_request(&mut stream, &origin).await;
    assert!(TcpStream::connect(address).await.is_err());
    respond(stream, BLOCK).await;
    child.wait_for("Servers ready").await;
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
    std::fs::remove_file(dir.path().join("cache/rules.json")).unwrap();
    drop(proxy);
    no_direct(&path, &origin).await;
}

fn write_proxy(
    path: &std::path::Path,
    address: std::net::SocketAddr,
    origin: &tokio::net::TcpListener,
    proxy: &tokio::net::TcpListener,
) {
    let mut value = configure(path, address, address, origin, "7d");
    value[1]["rules"][0]["download"]["client_chain"] = serde_json::json!({
        "address": format!("localhost:{}", proxy.local_addr().unwrap().port()), "protocol": {"type": "socks"}
    });
    save(path, &value);
}

async fn socks_greeting(proxy: &tokio::net::TcpListener) -> TcpStream {
    let (mut stream, _) = timeout(Duration::from_secs(8), proxy.accept())
        .await
        .unwrap()
        .unwrap();
    let mut greeting = [0; 3];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    stream.write_all(&[5, 0]).await.unwrap();
    stream
}

async fn socks_request(stream: &mut tokio::net::TcpStream, origin: &tokio::net::TcpListener) {
    let mut connect = [0; 10];
    stream.read_exact(&mut connect).await.unwrap();
    assert_eq!(&connect[..8], &[5, 1, 0, 1, 127, 0, 0, 1]);
    assert_eq!(
        u16::from_be_bytes([connect[8], connect[9]]),
        origin.local_addr().unwrap().port()
    );
    stream
        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
        .await
        .unwrap();
    let mut headers = Vec::new();
    while !headers.ends_with(b"\r\n\r\n") {
        headers.push(stream.read_u8().await.unwrap());
    }
}

async fn no_direct(path: &std::path::Path, origin: &tokio::net::TcpListener) {
    let output = command(path, &[]).await;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("no direct fallback"));
    assert!(
        timeout(Duration::from_millis(100), origin.accept())
            .await
            .is_err()
    );
}

pub(super) async fn unsupported() {
    for route in ["round-robin", "selector", "url-test", "named-dns", "quic"] {
        unsupported_route(route).await;
    }
}

pub(super) async fn reload() {
    let dir = directory();
    let path = dir.path().join("config.json");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo = blazecore_test_support::test_servers::start_tcp_stream_echo_server("127.0.0.1", 0)
        .await
        .unwrap();
    let address = available_address();
    let mut value = configure(&path, address, echo.local_addr(), &listener, "7d");
    let (mut child, mut retained) = start_cached(&dir, &path, address).await;
    let cache = dir.path().join("cache/next.json");
    value[1]["rules"][0]["path"] = serde_json::json!("cache/next.json");
    // SIGHUP here would race the watched edit's delayed FSEvents notification.
    save(&path, &value);
    reject_download(&listener, &mut child, &mut retained, address, &cache).await;
    reload_blocked(&listener, &mut child, &mut retained, address).await;
    reject_cache_move(&mut value, &path, &mut child, &dir).await;
    remove_cache(&dir, &mut child, &mut retained, address).await;
}

async fn start_cached(
    dir: &tempfile::TempDir,
    path: &std::path::Path,
    address: std::net::SocketAddr,
) -> (Process, TcpStream) {
    let cache = dir.path().join("cache/rules.json");
    cached(&cache, MISS);
    let mut child = Process::start(path, &[]);
    child.wait_for("Servers ready").await;
    let mut retained = TcpStream::connect(address).await.unwrap();
    roundtrip(&mut retained).await;
    std::fs::remove_file(&cache).unwrap();
    (child, retained)
}

async fn reject_download(
    listener: &tokio::net::TcpListener,
    child: &mut Process,
    retained: &mut tokio::net::TcpStream,
    address: std::net::SocketAddr,
    cache: &std::path::Path,
) {
    let pending = request(listener).await;
    roundtrip(retained).await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    respond(pending, b"DOWNLOADED_SECRET").await;
    child
        .wait_for("Reload rejected; current servers retained")
        .await;
    assert!(!cache.exists());
    roundtrip(retained).await;
}

async fn reload_blocked(
    listener: &tokio::net::TcpListener,
    child: &mut Process,
    retained: &mut tokio::net::TcpStream,
    address: std::net::SocketAddr,
) {
    child.signal(libc::SIGHUP);
    respond(request(listener).await, BLOCK).await;
    child.wait_for("Servers ready").await;
    blocked(address).await;
    roundtrip(retained).await;
    quiet(child).await;
}

async fn reject_cache_move(
    value: &mut serde_json::Value,
    path: &std::path::Path,
    child: &mut Process,
    dir: &tempfile::TempDir,
) {
    value[0]["global_settings"]["rule_cache_dir"] = serde_json::json!("./other");
    value[1]["rules"][0]["path"] = serde_json::json!("other/rules.json");
    save(path, value);
    child.signal(libc::SIGHUP);
    child
        .wait_for("changing rule_cache_dir requires a restart")
        .await;
    assert!(!dir.path().join("other").exists());
    value[0]["global_settings"]["rule_cache_dir"] = serde_json::json!("./cache");
    value[1]["rules"][0]["path"] = serde_json::json!("cache/next.json");
    save(path, value);
}

async fn remove_cache(
    dir: &tempfile::TempDir,
    child: &mut Process,
    retained: &mut tokio::net::TcpStream,
    address: std::net::SocketAddr,
) {
    std::fs::remove_dir_all(dir.path().join("cache")).unwrap();
    child.signal(libc::SIGHUP);
    child.wait_for("Servers ready").await;
    assert!(!dir.path().join("cache").exists());
    blocked(address).await;
    roundtrip(retained).await;
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
}

async fn unsupported_route(route: &str) {
    let dir = directory();
    let path = dir.path().join("config.json");
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = available_address();
    let mut value = configure(&path, address, address, &origin, "7d");
    configure_route(&mut value, route);
    save(&path, &value);
    reject_route(&path, &dir, address, route).await;
    cached(&dir.path().join("cache/rules.json"), MISS);
    let mut child = Process::start(&path, &["--no-reload"]);
    child.wait_for("Servers ready").await;
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
    assert!(
        timeout(Duration::from_millis(100), origin.accept())
            .await
            .is_err()
    );
}

fn configure_route(value: &mut serde_json::Value, route: &str) {
    match route {
        "named-dns" => {
            value.as_array_mut().unwrap().push(
                serde_json::json!({"dns_group": "system", "dns_servers": "tcp://127.0.0.1:1"}),
            );
        }
        "quic" => {
            value[1]["rules"][0]["download"]["client_chain"] = serde_json::json!({"address": "127.0.0.1:1", "transport": "quic", "quic_settings": {"verify": false}, "protocol": {"type": "socks"}});
        }
        _ => {
            let mut group = serde_json::json!({"client_group": "outbound", "type": route, "client_proxies": ["direct"]});
            if route == "url-test" {
                group["url"] = serde_json::json!("http://probe.invalid/");
                group["lazy"] = serde_json::json!(true);
            }
            value.as_array_mut().unwrap().push(group);
            value[1]["rules"][0]["download"]["client_chain"] = serde_json::json!("outbound");
        }
    }
}

async fn reject_route(
    path: &std::path::Path,
    dir: &tempfile::TempDir,
    address: std::net::SocketAddr,
    route: &str,
) {
    let output = command(path, &[]).await;
    assert!(!output.status.success(), "{route}");
    let expected = if route == "named-dns" {
        "named DNS groups are not supported"
    } else {
        "missing-cache bootstrap supports only"
    };
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(expected),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(TcpStream::connect(address).await.is_err());
    assert!(!dir.path().join("cache/rules.json").exists());
}
