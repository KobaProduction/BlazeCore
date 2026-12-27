use super::*;
pub(super) async fn minimum() {
    let handler = minimum_handler();
    let (dialer, mut peers) = dialer(1);
    let (mut peer_a, mut peer_b) = idle(&*handler, &dialer, &mut peers).await;
    expire(&mut peer_a).await;
    let mut active = connect(&*handler, &dialer).await;
    peer_b.opened(2).await;
    assert_eq!(dialer.calls.load(Ordering::Relaxed), 3);
    drop(handler);
    peer_b.send(Command::Psh, 2, b"drain").await;
    let mut response = [0; 5];
    active.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"drain");
    drop(active);
    drained(&mut peer_b).await;
}
fn minimum_handler() -> Box<dyn TcpClientHandler> {
    configured_handler(serde_json::json!({
        "type": "anytls",
        "password": "test",
        "padding_scheme": ["stop=1", "0=0-0"],
        "idle_session_check_interval_secs": 6,
        "idle_session_timeout_secs": 6,
        "min_idle_session": 1
    }))
}
async fn idle(
    handler: &dyn TcpClientHandler,
    dialer: &Arc<Dialer>,
    peers: &mut mpsc::UnboundedReceiver<tokio::io::DuplexStream>,
) -> (Peer, Peer) {
    let a = connect(handler, dialer).await;
    let mut peer_a = Peer::new(peers.recv().await.unwrap()).await;
    peer_a.opened(1).await;
    let b = connect(handler, dialer).await;
    let mut peer_b = Peer::new(peers.recv().await.unwrap()).await;
    peer_b.opened(1).await;
    let dead = connect(handler, dialer).await;
    let mut dead_peer = Peer::new(peers.recv().await.unwrap()).await;
    dead_peer.opened(1).await;
    drop(a);
    drop(b);
    drop(dead);
    drop(dead_peer);
    peer_a.frame().await;
    peer_b.frame().await;
    (peer_a, peer_b)
}
async fn expire(peer_a: &mut Peer) {
    settle().await;
    tokio::time::advance(Duration::from_secs(13)).await;
    settle().await;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), peer_a.io.read(&mut [0; 1]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
}
async fn drained(peer_b: &mut Peer) {
    let mut remaining = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(1),
        peer_b.io.read_to_end(&mut remaining),
    )
    .await
    .unwrap()
    .unwrap();
}
pub(super) async fn intervals() {
    let cases = [(5, 13, 29, 2), (6, 5, 29, 8), (6, 13, 14, 5)];
    for (check, idle, survives, expires_within) in cases {
        let handler = config(check, idle);
        let (dialer, mut peers) = dialer(1);
        for dials in 1..=2 {
            let stream = connect(&*handler, &dialer).await;
            let mut peer = Peer::new(peers.recv().await.unwrap()).await;
            peer.opened(1).await;
            drop(stream);
            assert_eq!(peer.frame().await.cmd, Command::Fin);
            check_expiry(&mut peer, survives, expires_within).await;
            assert_eq!(dialer.calls.load(Ordering::Relaxed), dials);
        }
    }
}

fn config(check: u64, idle: u64) -> Box<dyn TcpClientHandler> {
    configured_handler(serde_json::json!({
        "type": "anytls",
        "password": "test",
        "padding_scheme": ["stop=1", "0=0-0"],
        "idle_session_check_interval_secs": check,
        "idle_session_timeout_secs": idle,
        "min_idle_session": 0,
        "disable_reuse": false
    }))
}
async fn check_expiry(peer: &mut Peer, survives: u64, expires_within: u64) {
    assert!(
        tokio::time::timeout(Duration::from_secs(survives), peer.io.read(&mut [0; 1]))
            .await
            .is_err()
    );
    assert_eq!(
        tokio::time::timeout(
            Duration::from_secs(expires_within),
            peer.io.read(&mut [0; 1])
        )
        .await
        .unwrap()
        .unwrap(),
        0
    );
}
pub(super) async fn disabled() {
    for disabled in [false, true] {
        let handler = disable_reuse(disabled);
        let (dialer, mut peers) = dialer(1);
        let stream = connect(&*handler, &dialer).await;
        let mut peer = peers.recv().await.unwrap();
        drop(stream);
        if disabled {
            tokio::time::timeout(Duration::from_secs(1), peer.read_to_end(&mut Vec::new()))
                .await
                .expect("disabled reuse must close a live carrier")
                .unwrap();
        }
        drop(peer);
        settle().await;
        let _next = connect(&*handler, &dialer).await;
        assert_eq!(dialer.calls.load(Ordering::Relaxed), 2);
    }
}

fn disable_reuse(disabled: bool) -> Box<dyn TcpClientHandler> {
    configured_handler(serde_json::json!({
        "type": "anytls",
        "password": "test",
        "padding_scheme": ["stop=1", "0=0-0"],
        "disable_reuse": disabled
    }))
}
pub(super) fn defaults() {
    let crate::config::ClientProxyConfig::Anytls {
        idle_session_check_interval_secs,
        idle_session_timeout_secs,
        min_idle_session,
        disable_reuse,
        ..
    } = default_config()
    else {
        panic!()
    };
    assert_eq!(
        (
            idle_session_check_interval_secs,
            idle_session_timeout_secs,
            min_idle_session,
            disable_reuse
        ),
        (30, 30, 0, false)
    );
    drop(handler(PoolOptions::default()));
}

fn default_config() -> crate::config::ClientProxyConfig {
    serde_json::from_value(serde_json::json!({
        "type": "anytls",
        "password": "test"
    }))
    .unwrap()
}
