use super::*;

pub(super) async fn restore() {
    timeout(Duration::from_secs(20), reload_listeners())
        .await
        .unwrap();
}

async fn reload_listeners() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let (challenge_listener, challenge) = reserve_address();
    let (proxy_listener, proxy) = reserve_address();
    let mut config = port_config(&directory, challenge, proxy);
    write_config(&path, &config);
    drop(challenge_listener);
    drop(proxy_listener);
    let mut child = Process::start(&path, &[]);
    child.wait_for("Servers ready").await;
    reject_proxy(&mut config, challenge, &directory, &path, &mut child).await;
    let _restored = assert_restored(challenge).await;
    activate_proxy(&mut config, challenge, &path, &mut child).await;
    let _occupied = reject_occupied(&mut config, challenge, &path, &mut child).await;
    reject_missing(&mut config, challenge, &directory, &path, &mut child).await;
    let _stream = activate_challenge(&mut config, challenge, &path, &mut child).await;
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
}

async fn reject_proxy(
    config: &mut serde_json::Value,
    challenge: std::net::SocketAddr,
    directory: &tempfile::TempDir,
    path: &std::path::Path,
    child: &mut Process,
) {
    config[0]["challenge"] = json!({"type": "tls_alpn01"});
    config
        .as_array_mut()
        .unwrap()
        .push(json!({"address": challenge.to_string(), "protocol": {"type": "socks"}}));
    config.as_array_mut().unwrap().push(
        json!({"path":directory.path().join("missing/listener.sock"), "protocol":{"type":"socks"}}),
    );
    write_config(path, config);
    child.signal(libc::SIGHUP);
    child
        .wait_for("Reload rejected; previous servers restored")
        .await;
}

async fn assert_restored(challenge: std::net::SocketAddr) -> tokio::net::TcpStream {
    let mut restored = TcpStream::connect(challenge).await.unwrap();
    restored
        .write_all(b"GET / HTTP/1.1\r\nHost: proxy.test\r\n\r\n")
        .await
        .unwrap();
    let mut response = String::new();
    restored.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 404 "), "{response}");
    restored
}

async fn activate_proxy(
    config: &mut serde_json::Value,
    challenge: std::net::SocketAddr,
    path: &std::path::Path,
    child: &mut Process,
) {
    config.as_array_mut().unwrap().pop();
    write_config(path, config);
    child.signal(libc::SIGHUP);
    child.wait_for("Servers ready").await;
    let mut stream = TcpStream::connect(challenge).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0; 2];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0]);
    drop(stream);
}

async fn reject_occupied(
    config: &mut serde_json::Value,
    challenge: std::net::SocketAddr,
    path: &std::path::Path,
    child: &mut Process,
) -> tokio::net::TcpListener {
    let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    config[0]["challenge"] = json!({"type": "http01", "listen": [challenge.to_string(), occupied.local_addr().unwrap().to_string()]});
    config.as_array_mut().unwrap().pop();
    write_config(path, config);
    child.signal(libc::SIGHUP);
    child.wait_for("Reload rejected").await;
    assert_proxy_restored(
        challenge,
        "failed deferred preparation must retain the proxy",
    )
    .await;
    occupied
}

async fn reject_missing(
    config: &mut serde_json::Value,
    challenge: std::net::SocketAddr,
    directory: &tempfile::TempDir,
    path: &std::path::Path,
    child: &mut Process,
) {
    config[0]["challenge"]["listen"] = json!([challenge.to_string()]);
    config.as_array_mut().unwrap().push(
        json!({"path":directory.path().join("missing/listener.sock"), "protocol":{"type":"socks"}}),
    );
    write_config(path, config);
    child.signal(libc::SIGHUP);
    child
        .wait_for("Reload rejected; previous servers restored")
        .await;
    assert_proxy_restored(
        challenge,
        "failed HTTP-01 activation must restore the proxy",
    )
    .await;
}

async fn activate_challenge(
    config: &mut serde_json::Value,
    challenge: std::net::SocketAddr,
    path: &std::path::Path,
    child: &mut Process,
) -> tokio::net::TcpStream {
    config.as_array_mut().unwrap().pop();
    write_config(path, config);
    child.signal(libc::SIGHUP);
    child.wait_for("Servers ready").await;
    let mut stream = TcpStream::connect(challenge).await.unwrap();
    stream
        .write_all(b"GET /.well-known/acme-challenge/unknown HTTP/1.1\r\nHost: proxy.test\r\n\r\n")
        .await
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 404 "), "{response}");
    stream
}

fn port_config(
    directory: &tempfile::TempDir,
    challenge: std::net::SocketAddr,
    proxy: std::net::SocketAddr,
) -> Value {
    json!([
        {"certificate_source": "managed", "type": "acme", "domains": ["proxy.test"],
            "directory_url": "http://127.0.0.1:9/directory", "state_dir": directory.path().join("state"),
            "challenge": {"type": "http01", "listen": [challenge.to_string()]}},
        {"address": proxy.to_string(), "protocol": {"type": "tls", "default_tls_target": {
            "certificate_source": "managed", "protocol": {"type": "socks"}}}}
    ])
}

async fn assert_proxy_restored(challenge: std::net::SocketAddr, message: &str) {
    let mut stream = TcpStream::connect(challenge).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut reply = [0; 2];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0], "{message}");
}
