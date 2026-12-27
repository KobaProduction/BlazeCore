use super::*;

pub(super) async fn recover() {
    for peer in [Kind::Xray, Kind::Mihomo] {
        for mode in ["native", "random"] {
            recovery(peer, mode).await;
        }
    }
}

pub(super) async fn fresh_only() {
    for peer in [Kind::Xray, Kind::Mihomo] {
        for peer_client in [false, true] {
            for zero_lifetime in [false, true] {
                fresh_session(peer_roles(peer, peer_client), zero_lifetime).await;
            }
        }
    }
}

pub(super) async fn h2mux() {
    for mode in ["native", "xorpub", "random"] {
        let (encryption, decryption, _) = credentials(mode, &["mlkem768"]);
        let (target, connections, mut target_task) = echo().await;
        let (server_port, server) = start_server(Kind::BlazeCore, &decryption, false).await;
        let (tap_port, captures, mut tap_task) = tap(server_port).await;
        let client_port = free_port().await;
        let mut config = client_config(Kind::BlazeCore, client_port, tap_port, &encryption, false);
        config[0]["rules"][0]["client_chain"]["protocol"]["h2mux"] =
            json!({"max_connections": 1, "min_streams": 16, "padding": true});
        let client = start(Kind::BlazeCore, client_port, config).await;
        assert_concurrent(client_port, target, &client, &server).await;
        assert_eq!(connections.load(Ordering::SeqCst), 16);
        // BlazeCore intentionally creates one H2MUX session per supplied transport.
        assert_eq!(captures.lock().unwrap().len(), 16);
        drop((client, server));
        tap_task.stop().await;
        target_task.stop().await;
    }
}

pub(super) async fn wrong_credentials() {
    for peer in [Kind::Xray, Kind::Mihomo] {
        for peer_client in [false, true] {
            for wrong_uuid in [false, true] {
                assert_rejected(peer_roles(peer, peer_client), wrong_uuid).await;
            }
        }
    }
}

pub(super) async fn udp() {
    for peer in [Kind::Xray, Kind::Mihomo] {
        for peer_client in [false, true] {
            for vision in [false, true] {
                udp_case(
                    peer,
                    SessionOptions {
                        peer_client,
                        vision,
                    },
                )
                .await;
            }
        }
    }
}

async fn assert_capacity(
    client_port: u16,
    target: u16,
    connections: &AtomicUsize,
    captures: &Captures,
    fresh_min: usize,
) {
    for _ in 0..2 {
        exchange(client_port, target, b"warm").await.unwrap();
    }
    let rejected = exchange(client_port, target, b"capacity rejection").await;
    assert!(rejected.is_err());
    assert_eq!(connections.load(Ordering::SeqCst), 2);
    exchange(client_port, target, b"fresh recovery")
        .await
        .unwrap();
    assert_eq!(connections.load(Ordering::SeqCst), 3);
    let lengths: Vec<_> = captures.lock().unwrap().iter().map(Vec::len).collect();
    assert_eq!(
        lengths.iter().map(|n| *n < fresh_min).collect::<Vec<_>>(),
        [false, true, true, false],
        "{lengths:?}"
    );
}

async fn assert_restart(
    client_port: u16,
    target: u16,
    connections: &AtomicUsize,
    captures: &Captures,
    fresh_min: usize,
) {
    assert!(
        exchange(client_port, target, b"stale after restart")
            .await
            .is_err()
    );
    assert_eq!(connections.load(Ordering::SeqCst), 3);
    exchange(client_port, target, b"restart recovery")
        .await
        .unwrap();
    assert_eq!(connections.load(Ordering::SeqCst), 4);
    assert!(captures.lock().unwrap().last().unwrap().len() >= fresh_min);
}

async fn recovery(peer: Kind, mode: &str) {
    let (encryption, decryption, fresh_min) = credentials(mode, &["x25519"]);
    let (target, connections, mut target_task) = echo().await;
    let server_port = free_port().await;
    let mut config = server_config(Kind::BlazeCore, server_port, &decryption, false);
    config[0]["protocol"]["encryption_limits"] =
        json!({"max_sessions": 100, "max_replays": 100, "max_replays_per_session": 1});
    let mut server = start(Kind::BlazeCore, server_port, config.clone()).await;
    let (tap_port, captures, mut tap_task) = tap(server_port).await;
    let (client_port, client) = start_client(peer, tap_port, &encryption, false).await;
    assert_capacity(client_port, target, &connections, &captures, fresh_min).await;
    drop(server);
    server = start(Kind::BlazeCore, server_port, config).await;
    assert_restart(client_port, target, &connections, &captures, fresh_min).await;
    drop((client, server));
    tap_task.stop().await;
    target_task.stop().await;
}

async fn verify_fresh(client_port: u16, target: u16, captures: &Captures, fresh_min: usize) {
    for _ in 0..2 {
        exchange(client_port, target, b"fresh only").await.unwrap();
    }
    assert!(
        captures
            .lock()
            .unwrap()
            .iter()
            .all(|bytes| bytes.len() >= fresh_min)
    );
}

fn ticket_settings(zero_lifetime: bool) -> (String, String, usize) {
    let (mut encryption, mut decryption, fresh_min) = credentials("native", &["x25519"]);
    if zero_lifetime {
        decryption = decryption.replacen(".600s.", ".0s.", 1);
    } else {
        encryption = encryption.replacen(".0rtt.", ".1rtt.", 1);
    }
    (encryption, decryption, fresh_min)
}
async fn fresh_session((server_kind, client_kind): (Kind, Kind), zero_lifetime: bool) {
    let (encryption, decryption, fresh_min) = ticket_settings(zero_lifetime);
    let (target, _, mut target_task) = echo().await;
    let (server_port, server) = start_server(server_kind, &decryption, false).await;
    let (tap_port, captures, mut tap_task) = tap(server_port).await;
    let (client_port, client) = start_client(client_kind, tap_port, &encryption, false).await;
    verify_fresh(client_port, target, &captures, fresh_min).await;
    drop((client, server));
    tap_task.stop().await;
    target_task.stop().await;
}

async fn assert_concurrent(client_port: u16, target: u16, client: &Peer, server: &Peer) {
    let mut tasks = JoinSet::new();
    for _ in 0..16 {
        tasks.spawn(async move { exchange(client_port, target, &vec![42; 131072]).await });
    }
    timeout(LIMIT, async {
        while let Some(result) = tasks.join_next().await {
            result
                .unwrap()
                .unwrap_or_else(|error| panic!("{error}\n{}", pair_logs(client, server)));
        }
    })
    .await
    .unwrap();
}

fn replace_uuid(config: &mut Value, client_kind: Kind) {
    let user = match client_kind {
        Kind::BlazeCore => &mut blazecore_protocol_mut(config, false)["user_id"],
        Kind::Xray => {
            &mut xray_endpoint_mut(config, false)["settings"]["vnext"][0]["users"][0]["id"]
        }
        Kind::Mihomo => &mut config["proxies"][0]["uuid"],
        Kind::SingBox => {
            unreachable!("sing-box does not implement native encryption")
        }
    };
    *user = json!("c85798ef-e9dc-46a4-9a87-8da4499d36d0");
}
fn invalid_config(
    client_kind: Kind,
    client_port: u16,
    server_port: u16,
    encryption: &str,
    wrong_uuid: bool,
) -> Value {
    let mut config = client_config(client_kind, client_port, server_port, encryption, false);
    if wrong_uuid {
        replace_uuid(&mut config, client_kind);
    } else {
        let mut fields: Vec<_> = encryption.split('.').collect();
        fields.swap(4, 5);
        config = client_config(
            client_kind,
            client_port,
            server_port,
            &fields.join("."),
            false,
        );
    }
    config
}
async fn assert_rejected((server_kind, client_kind): (Kind, Kind), wrong_uuid: bool) {
    let (encryption, decryption, _) = credentials("native", &["x25519", "x25519"]);
    let (target, connections, mut target_task) = echo().await;
    let (server_port, server) = start_server(server_kind, &decryption, false).await;
    let client_port = free_port().await;
    let config = invalid_config(
        client_kind,
        client_port,
        server_port,
        &encryption,
        wrong_uuid,
    );
    let client = start(client_kind, client_port, config).await;
    let rejected = exchange(client_port, target, b"must not arrive").await;
    assert!(rejected.is_err());
    assert_eq!(connections.load(Ordering::SeqCst), 0);
    drop((client, server));
    target_task.stop().await;
}

async fn udp_case(
    peer: Kind,
    SessionOptions {
        peer_client,
        vision,
    }: SessionOptions,
) {
    let (encryption, decryption, _) = credentials("random", &["mlkem768"]);
    let (server_kind, client_kind) = peer_roles(peer, peer_client);
    let a = start_udp_echo_server_with_suffix("0.0.0.0", 0, b"")
        .await
        .unwrap();
    let b = start_udp_echo_server_with_suffix("0.0.0.0", 0, b"")
        .await
        .unwrap();
    let (server_port, server) = start_server(server_kind, &decryption, vision).await;
    let (client_port, client) = udp_client(client_kind, server_port, &encryption, vision).await;
    let case = format!("{peer:?}, peer_client={peer_client}, vision={vision}");
    check_datagrams(client_port, (&a, &b), (&client, &server), &case).await;
    drop((client, server));
}
async fn udp_client(
    client_kind: Kind,
    server_port: u16,
    encryption: &str,
    vision: bool,
) -> (u16, Peer) {
    let client_port = free_port().await;
    let mut config = client_config(client_kind, client_port, server_port, encryption, vision);
    if client_kind == Kind::Mihomo {
        config["proxies"][0]["packet-encoding"] = json!("xudp");
    }
    let client = start(client_kind, client_port, config).await;
    (client_port, client)
}
async fn check_datagrams(
    client_port: u16,
    (a, b): (&TestServer, &TestServer),
    (client, server): (&Peer, &Peer),
    case: &str,
) {
    for _ in 0..2 {
        let association = Socks5UdpAssociation::connect("127.0.0.1", client_port)
            .await
            .unwrap();
        for target in [a, b, a] {
            let target = (std::net::Ipv4Addr::LOCALHOST, target.local_addr().port()).into();
            // Xray's XUDP writer reserves 666 of its 8192-byte buffer.
            for payload in [b"UDP over encrypted VLESS".as_slice(), &[42; 7526][..]] {
                let response = association
                    .send_to(target, payload)
                    .await
                    .unwrap_or_else(|error| {
                        panic!("{error}: {case}\n{}", pair_logs(client, server))
                    });
                assert_eq!(response, payload);
            }
        }
    }
}

use blazecore_test_support::test_servers::TestServer;
use blazecore_test_support::{
    socks5::Socks5UdpAssociation, test_servers::start_udp_echo_server_with_suffix,
};
