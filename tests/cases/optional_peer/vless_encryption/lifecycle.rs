use super::*;

#[cfg(unix)]
async fn reload(peer: &Peer, config: &Value) {
    let ready = peer.logs().matches("Servers ready").count();
    let path = peer.directory.path().join("config.json");
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(config).unwrap(),
    )
    .unwrap();
    assert_eq!(
        unsafe { libc::kill(peer.process.id() as i32, libc::SIGHUP) },
        0
    );
    timeout(LIMIT, async {
        while peer.logs().matches("Servers ready").count() == ready {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|e| panic!("reload: {e}\n{}", peer.logs()));
}

#[cfg(unix)]
async fn roundtrip(stream: &mut TcpStream, payload: &[u8]) {
    timeout(LIMIT, async {
        stream.write_all(payload).await.unwrap();
        let mut reply = vec![0; payload.len()];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, payload);
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn live_reload_resets_tickets_preserves_active_streams_and_rotates_keys() {
    for peer in [Kind::Xray, Kind::Mihomo] {
        for mode in ["native", "xorpub", "random"] {
            reload_case(peer, mode).await;
        }
    }
}

#[tokio::test]
async fn expired_tickets_use_a_fresh_handshake_without_losing_the_request() {
    for peer in [Kind::Xray, Kind::Mihomo] {
        for peer_client in [false, true] {
            expiry_case(peer, peer_client).await;
        }
    }
}

#[tokio::test]
async fn blazecore_client_rejects_stale_peer_ticket_without_replaying_application_data() {
    for peer in [Kind::Xray, Kind::Mihomo] {
        for mode in ["native", "xorpub", "random"] {
            stale_case(peer, mode).await;
        }
    }
}

#[tokio::test]
async fn live_chacha_peer_clients_complete_fresh_and_resumed_handshakes() {
    for peer in [Kind::Xray, Kind::Mihomo] {
        for mode in ["native", "random"] {
            chacha_case(peer, mode).await;
        }
    }
}

#[cfg(unix)]
async fn reload_case(peer: Kind, mode: &str) {
    let (encryption, decryption, _) = credentials(mode, &["x25519"]);
    let (target, count, mut target_task) = echo().await;
    let port = free_port().await;
    let mut config = server_config(Kind::BlazeCore, port, &decryption, false);
    let server = start(Kind::BlazeCore, port, config.clone()).await;
    let (client_port, client) = start_client(peer, port, &encryption, false).await;
    let mut active = warm_connection(client_port, target, &server).await;
    let probe = Probe::new(client_port, target, count);
    reset_tickets(&server, &mut config, &mut active, &probe, &decryption).await;
    let next_encryption = rotate_key(&server, &mut config, &mut active, &probe, mode).await;
    drop(client);
    let client = rotated_client(peer, client_port, port, &next_encryption).await;
    assert_rotated(client_port, target, &server).await;
    drop((active, client, server));
    target_task.stop().await;
}

#[cfg(unix)]
async fn warm_connection(client_port: u16, target: u16, server: &Peer) -> TcpStream {
    let mut active = socks_connect(client_port, target).await.unwrap();
    roundtrip(&mut active, b"old generation").await;
    exchange(client_port, target, b"warm").await.unwrap();
    server.assert_handshakes(&["fresh", "resumed"]);
    active
}

#[cfg(unix)]
async fn assert_rotated(client_port: u16, target: u16, server: &Peer) {
    for _ in 0..2 {
        exchange(client_port, target, b"new key").await.unwrap();
    }
    server.assert_handshakes(&["fresh", "resumed", "fresh", "fresh", "fresh", "resumed"]);
}

async fn expiry_case(peer: Kind, peer_client: bool) {
    let (server_kind, client_kind) = peer_roles(peer, peer_client);
    let (encryption, decryption, _) = credentials("random", &["x25519"]);
    let decryption = decryption.replace(".600s.", ".5-5s.");
    let (target, count, mut task) = echo().await;
    let (port, server) = start_server(server_kind, &decryption, false).await;
    let (proxy, client) = start_client(client_kind, port, &encryption, false).await;
    for _ in 0..2 {
        exchange(proxy, target, b"warm before expiry")
            .await
            .unwrap();
    }
    let blazecore = if peer_client { &server } else { &client };
    blazecore.assert_handshakes(&["fresh", "resumed"]);
    await_expiry(proxy, target, blazecore, &count).await;
    drop((client, server));
    task.stop().await;
}

async fn stale_case(peer: Kind, mode: &str) {
    let (encryption, decryption, _) = credentials(mode, &["x25519"]);
    let (target, count, mut task) = echo().await;
    let port = free_port().await;
    let config = server_config(peer, port, &decryption, false);
    let server = start(peer, port, config.clone()).await;
    let (proxy, client) = start_client(Kind::BlazeCore, port, &encryption, false).await;
    for _ in 0..2 {
        exchange(proxy, target, b"warm").await.unwrap();
    }
    client.assert_handshakes(&["fresh", "resumed"]);
    drop(server);
    let server = start(peer, port, config).await;
    check_recovery(proxy, target, &client, &count).await;
    drop((client, server));
    task.stop().await;
}

async fn chacha_case(peer: Kind, mode: &str) {
    let (encryption, decryption, _) = credentials(mode, &["mlkem768"]);
    let (target, _, mut task) = echo().await;
    let (port, server) = start_server(Kind::BlazeCore, &decryption, false).await;
    let proxy = free_port().await;
    let client = start_options(
        peer,
        proxy,
        client_config(peer, proxy, port, &encryption, false),
        peer.binary(),
        Some("cpu.aes=off,cpu.pclmulqdq=off"),
    )
    .await;
    for _ in 0..2 {
        exchange(proxy, target, &vec![42; 32768]).await.unwrap();
    }
    assert_chacha(&server);
    drop((client, server));
    task.stop().await;
}

async fn await_expiry(proxy: u16, target: u16, blazecore: &Peer, count: &AtomicUsize) {
    tokio::time::sleep(Duration::from_millis(5200)).await;
    exchange(proxy, target, b"fresh after expiry")
        .await
        .unwrap();
    blazecore.assert_handshakes(&["fresh", "resumed", "fresh"]);
    assert_eq!(count.load(Ordering::SeqCst), 3);
}

async fn check_recovery(proxy: u16, target: u16, client: &Peer, count: &AtomicUsize) {
    assert!(
        exchange(proxy, target, b"do not retry this request")
            .await
            .is_err()
    );
    assert_eq!(count.load(Ordering::SeqCst), 2);
    exchange(proxy, target, b"independent recovery")
        .await
        .unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 3);
    client.assert_handshakes(&["fresh", "resumed", "resumed", "fresh"]);
}

fn assert_chacha(server: &Peer) {
    server.assert_handshakes(&["fresh", "resumed"]);
    assert_eq!(
        server
            .logs()
            .matches("VLESS encryption server cipher: ChaCha20Poly1305")
            .count(),
        2,
        "{}",
        server.logs()
    );
}

#[cfg(unix)]
async fn reset_tickets(
    server: &Peer,
    config: &mut Value,
    active: &mut TcpStream,
    probe: &Probe,
    decryption: &str,
) {
    config[0]["protocol"]["decryption"] = json!(decryption.replace(".600s.", ".0s."));
    reload(server, config).await;
    roundtrip(active, b"still live after reload").await;
    assert!(
        exchange(probe.client_port, probe.target, b"stale must not arrive")
            .await
            .is_err()
    );
    assert_eq!(probe.count.load(Ordering::SeqCst), 2);
    for _ in 0..2 {
        exchange(probe.client_port, probe.target, b"fresh-only recovery")
            .await
            .unwrap();
    }
    server.assert_handshakes(&["fresh", "resumed", "fresh", "fresh"]);
}

#[cfg(unix)]
async fn rotate_key(
    server: &Peer,
    config: &mut Value,
    active: &mut TcpStream,
    probe: &Probe,
    mode: &str,
) -> String {
    let (next_encryption, next_decryption, _) = credentials(mode, &["x25519"]);
    config[0]["protocol"]["decryption"] = json!(next_decryption);
    reload(server, config).await;
    roundtrip(active, b"old stream survives key rotation").await;
    assert!(
        exchange(probe.client_port, probe.target, b"old key must fail")
            .await
            .is_err()
    );
    assert_eq!(probe.count.load(Ordering::SeqCst), 4);
    next_encryption
}

#[cfg(unix)]
async fn rotated_client(peer: Kind, client_port: u16, port: u16, next_encryption: &str) -> Peer {
    start(
        peer,
        client_port,
        client_config(peer, client_port, port, next_encryption, false),
    )
    .await
}

#[cfg(unix)]
struct Probe {
    client_port: u16,
    target: u16,
    count: Arc<AtomicUsize>,
}
#[cfg(unix)]
impl Probe {
    fn new(client_port: u16, target: u16, count: Arc<AtomicUsize>) -> Self {
        Self {
            client_port,
            target,
            count,
        }
    }
}
