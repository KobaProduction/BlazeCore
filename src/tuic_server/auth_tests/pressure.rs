use super::*;
async fn unauthenticated_staging_does_not_charge_streams(resources: &Arc<ResourceScope>) {
    let configured = resources.limits();
    resources
        .configure(crate::config::GlobalLimits {
            max_streams: Some(1),
            ..configured
        })
        .unwrap();
    let unauthenticated = direct_peer_with_scope(resources.limits(), resources).await;
    stage_dissociate(&unauthenticated, resources).await;
    let authenticated = direct_peer_with_scope(resources.limits(), resources).await;
    authenticate(&authenticated).await;
    tcp_roundtrip(&authenticated).await;
    close(authenticated).await;
    unauthenticated.server.abort();
    let _ = unauthenticated.server.await;
    assert_eq!(resources.snapshot().quic_buffer_bytes.active, 0);
    resources.configure(configured).unwrap();
}
async fn stage_dissociate(unauthenticated: &Peer, resources: &ResourceScope) {
    send_uni(
        &unauthenticated.connection,
        &[5, COMMAND_TYPE_DISSOCIATE, 0, 1],
    )
    .await;
    while resources.snapshot().quic_buffer_bytes.active == 0 {
        tokio::task::yield_now().await;
    }
    assert_eq!(resources.snapshot().streams.active, 0);
}
async fn staging_allowance_survives_window_reload(resources: &Arc<ResourceScope>) {
    let configured = resources.limits();
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = reload_window(resources).await;
    let payload = vec![42; 40000];
    for _ in 0..2 {
        send_early(&peer, &socket, &payload).await;
    }
    assert_eq!(resources.snapshot().quic_buffer_bytes.active, 80034);
    authenticate(&peer).await;
    let mut response = vec![0; 65535];
    for _ in 0..2 {
        let len = socket.recv(&mut response).await.unwrap();
        assert_eq!(&response[..len], &payload);
    }
    close(peer).await;
    assert_eq!(resources.snapshot().quic_buffer_bytes.active, 0);
    resources.configure(configured).unwrap();
}
async fn reload_window(resources: &Arc<ResourceScope>) -> Peer {
    let configured = resources.limits();
    let peer = direct_peer_with_scope(
        crate::config::GlobalLimits {
            quic_receive_window: 131072,
            ..configured
        },
        resources,
    )
    .await;
    resources
        .configure(crate::config::GlobalLimits {
            quic_receive_window: 65536,
            ..configured
        })
        .unwrap();
    peer
}
async fn send_early(peer: &Peer, socket: &UdpSocket, payload: &[u8]) {
    let mut stream = peer.connection.open_uni().await.unwrap();
    stream
        .write_all(&packet(socket.local_addr().unwrap(), payload))
        .await
        .unwrap();
    assert_eq!(stream.stopped().await.unwrap(), Some(0u32.into()));
}
async fn memory_rejection_preserves_authentication(resources: &Arc<ResourceScope>) {
    let configured = resources.limits();
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = direct_peer_with_scope(configured, resources).await;
    deny_packet(resources, &peer, &socket).await;
    authenticate(&peer).await;
    tcp_roundtrip(&peer).await;
    assert!(
        timeout(Duration::from_millis(20), socket.recv(&mut [0; 65535]))
            .await
            .is_err()
    );
    peer.connection.close(0u32.into(), b"done");
    let _ = peer.server.await;
    resources.configure(configured).unwrap();
}
async fn deny_packet(resources: &Arc<ResourceScope>, peer: &Peer, socket: &UdpSocket) {
    let configured = resources.limits();
    let rejected = resources.snapshot().quic_buffer_bytes.rejected;
    resources
        .configure(crate::config::GlobalLimits {
            quic_memory_bytes: Some(1),
            ..configured
        })
        .unwrap();
    send_early(peer, socket, b"denied").await;
    assert!(resources.snapshot().quic_buffer_bytes.rejected > rejected);
    assert_eq!(resources.snapshot().quic_buffer_bytes.active, 0);
}
async fn stage_partial_bodies(
    connection: &quinn::Connection,
    resources: &ResourceScope,
) -> (quinn::SendStream, quinn::SendStream, quinn::RecvStream) {
    let mut partial = connection.open_uni().await.unwrap();
    partial
        .write_all(&[5, 2, 0, 1, 0, 1, 1, 0, 255, 255, 0xff])
        .await
        .unwrap();
    let (mut send, recv) = connection.open_bi().await.unwrap();
    send.write_all(&[5, COMMAND_TYPE_CONNECT]).await.unwrap();
    while resources.snapshot().quic_buffer_bytes.active < 65546 + 4096 {
        tokio::task::yield_now().await;
    }
    (partial, send, recv)
}

async fn finish_pressure_case(peer: &Peer, case: &str) {
    match case {
        "success" | "invalid" => {
            let password = if case == "success" { PASSWORD } else { "wrong" };
            send_uni(
                &peer.connection,
                &authenticate_command(&peer.connection, password),
            )
            .await;
        }
        "cancel" => peer.server.abort(),
        "truncated" => send_uni(&peer.connection, &[5]).await,
        "peer_close" => peer.connection.close(0u32.into(), b"done"),
        _ => {}
    }
}

async fn pre_auth_cleanup_case(resources: &Arc<ResourceScope>, case: &str) {
    let peer = direct_peer_with_scope(resources.limits(), resources).await;
    let _stalled = stage_pre_auth_pressure(&peer.connection, resources).await;
    let bodies = if case != "success" {
        Some(stage_partial_bodies(&peer.connection, resources).await)
    } else {
        None
    };
    assert_eq!(resources.snapshot().streams.active, 0);
    finish_pressure_case(&peer, case).await;
    if case == "success" {
        finish_successful_pressure_case(&peer, resources).await;
    }
    let _ = peer.server.await;
    drop(bodies);
    assert_eq!(resources.snapshot().streams.active, 0, "{case}");
    assert_eq!(resources.snapshot().quic_buffer_bytes.active, 0, "{case}");
    assert!(resources.snapshot().streams.peak <= 3, "{case}");
    assert!(resources.try_stream().is_some());
}

async fn stage_pre_auth_pressure(
    connection: &quinn::Connection,
    resources: &ResourceScope,
) -> quinn::SendStream {
    let mut stalled = connection.open_uni().await.unwrap();
    stalled.write_all(&[5]).await.unwrap();
    for id in 0..8 {
        send_uni(connection, &[5, COMMAND_TYPE_DISSOCIATE, 0, id]).await;
    }
    timeout(Duration::from_secs(1), async {
        while resources.snapshot().quic_buffer_bytes.active == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    stalled
}

async fn finish_successful_pressure_case(peer: &Peer, resources: &Arc<ResourceScope>) {
    tcp_roundtrip(peer).await;
    timeout(Duration::from_secs(1), async {
        while resources.snapshot().streams.active != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(!peer.server.is_finished());
    peer.connection.close(0u32.into(), b"done");
}
pub(super) async fn run() {
    let resources = crate::resources::test_support::new_scope(crate::config::GlobalLimits {
        max_streams: Some(3),
        max_streams_per_connection: Some(4),
        ..Default::default()
    });
    timeout(Duration::from_secs(15), cases(&resources))
        .await
        .unwrap();
}
async fn cases(resources: &Arc<ResourceScope>) {
    unauthenticated_staging_does_not_charge_streams(resources).await;
    staging_allowance_survives_window_reload(resources).await;
    memory_rejection_preserves_authentication(resources).await;
    for case in [
        "success",
        "invalid",
        "timeout",
        "cancel",
        "truncated",
        "peer_close",
    ] {
        pre_auth_cleanup_case(resources, case).await;
    }
}
