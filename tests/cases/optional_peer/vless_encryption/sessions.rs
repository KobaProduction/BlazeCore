use super::*;

pub(super) async fn gapped() {
    for peer in [Kind::Xray, Kind::Mihomo] {
        for peer_client in [false, true] {
            for gap in [false, true] {
                padding_case(peer, peer_client, padding(gap)).await;
            }
        }
    }
}

pub(super) async fn run_case(
    peer: Kind,
    SessionOptions {
        peer_client,
        vision,
    }: SessionOptions,
    mode: &str,
    auth: &[&str],
) {
    eprintln!(
        "case: {peer:?}, peer_client={peer_client}, mode={mode}, auth={auth:?}, vision={vision}"
    );
    let (encryption, decryption, fresh_min) = credentials(mode, auth);
    let (server_kind, client_kind) = peer_roles(peer, peer_client);
    let (target, connections, mut target_task) = echo().await;
    let (server_port, server) = start_server(server_kind, &decryption, vision).await;
    let (tap_port, captures, mut tap_task) = tap(server_port).await;
    let (client_port, client) = start_client(client_kind, tap_port, &encryption, vision).await;
    let peers = (&client, &server);
    assert_fresh_and_resumed(client_port, target, fresh_min, &captures, peers).await;
    if server_kind == Kind::BlazeCore {
        assert_duplicate_replay_rejected(server_port, &captures, &connections).await;
    }

    bulk_transfer(client_port, target, peers, &connections).await;
    drop((client, server));
    tap_task.stop().await;
    target_task.stop().await;
}

async fn bulk_transfer(
    client_port: u16,
    target: u16,
    (client, server): (&Peer, &Peer),
    connections: &AtomicUsize,
) {
    let data: Vec<_> = (0..131072).map(|n| (n % 251) as u8).collect();
    exchange(client_port, target, &data)
        .await
        .unwrap_or_else(|error| panic!("{error}\n{}", pair_logs(client, server)));
    assert_eq!(connections.load(Ordering::SeqCst), 3);
}

pub(super) async fn session_modes(peer: Kind, peer_client: bool, mode: &str) {
    for auth in ["x25519", "mlkem768"] {
        for vision in [false, true] {
            run_case(
                peer,
                SessionOptions {
                    peer_client,
                    vision,
                },
                mode,
                &[auth],
            )
            .await;
        }
    }
}

fn padding(gap: bool) -> Padding {
    let (encryption, decryption, _) = credentials("random", &["mlkem768"]);
    let encryption = encryption.replace(".100-35-35", "");
    let decryption = decryption.replace(
        ".100-35-35",
        if gap {
            ".100-35-35.100-50-50.100-64-64.100-10-10"
        } else {
            ""
        },
    );
    Padding {
        encryption,
        decryption,
        gap,
    }
}

async fn padding_case(peer: Kind, peer_client: bool, settings: Padding) {
    let gap = settings.gap;
    let (server_kind, client_kind) = peer_roles(peer, peer_client);
    let (target, connections, mut target_task) = echo().await;
    let (server_port, server) = start_server(server_kind, &settings.decryption, true).await;
    let (client_port, client) =
        start_client(client_kind, server_port, &settings.encryption, true).await;
    let payload: Vec<_> = (0..131072).map(|n| (n % 251) as u8).collect();
    for _ in 0..3 {
        if let Err(error) = exchange(client_port, target, &payload).await {
            let logs = pair_logs(&client, &server);
            panic!("{peer:?} client={peer_client} gap={gap}: {error}\n{logs}");
        }
    }
    assert_eq!(connections.load(Ordering::SeqCst), 3);
    drop((client, server));
    target_task.stop().await;
}

async fn assert_fresh_and_resumed(
    client_port: u16,
    target: u16,
    fresh_min: usize,
    captures: &Captures,
    (client, server): (&Peer, &Peer),
) {
    for resumed in [false, true] {
        exchange(client_port, target, b"native VLESS encryption interop")
            .await
            .unwrap_or_else(|error| panic!("{error}\n{}", pair_logs(client, server)));
        let lengths: Vec<_> = captures.lock().unwrap().iter().map(Vec::len).collect();
        assert_eq!(lengths.len(), if resumed { 2 } else { 1 });
        assert_eq!(
            *lengths.last().unwrap() < fresh_min,
            resumed,
            "abbreviated wire proof: {lengths:?}, fresh minimum {fresh_min}"
        );
    }
}

async fn assert_duplicate_replay_rejected(
    server_port: u16,
    captures: &Captures,
    connections: &AtomicUsize,
) {
    let replay = captures.lock().unwrap()[1].clone();
    let mut attacker = TcpStream::connect(("127.0.0.1", server_port))
        .await
        .unwrap();
    attacker.write_all(&replay).await.unwrap();
    let mut byte = [0];
    let outcome = timeout(LIMIT, attacker.read(&mut byte))
        .await
        .expect("replay did not close");
    assert!(
        matches!(outcome, Ok(0) | Err(_)),
        "duplicate replay must close without a response"
    );
    assert_eq!(
        connections.load(Ordering::SeqCst),
        2,
        "replay reached destination"
    );
}
