use super::*;
async fn limited(limit: Option<usize>, stream_window: usize) -> Peer {
    direct_peer(crate::config::GlobalLimits {
        max_streams_per_connection: limit,
        quic_receive_window: 65536,
        quic_stream_window: stream_window,
        ..Default::default()
    })
    .await
}
#[tokio::test]
async fn largest_early_packets_release_receive_credit_without_fin() {
    timeout(Duration::from_secs(20), async {
        for stream_window in [16384, 65536] {
            for limit in [Some(1), Some(4), None] {
                large_packets(limit, stream_window).await;
            }
        }
    })
    .await
    .unwrap();
}
async fn large_packets(limit: Option<usize>, stream_window: usize) {
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        let socket = tokio::net::UdpSocket::bind(bind).await.unwrap();
        let peer = limited(limit, stream_window).await;
        let payload = vec![0x71; 65507];
        stage_packet(&peer, &socket, &payload).await;
        let mut received = vec![0; 65535];
        let mut auth = peer.connection.open_uni().await.unwrap();
        auth.write_all(&authenticate_command(&peer.connection, PASSWORD))
            .await
            .unwrap();
        let len = socket.recv(&mut received).await.unwrap();
        assert_eq!(&received[..len], &payload);
        tcp_roundtrip(&peer).await;
        close(peer).await;
    }
}
async fn stage_packet(peer: &Peer, socket: &UdpSocket, payload: &[u8]) {
    let command = packet(socket.local_addr().unwrap(), payload);
    let mut early = peer.connection.open_uni().await.unwrap();
    early.write_all(&command).await.unwrap();
    // Complete framed commands release credit without requiring a FIN.
    assert_eq!(early.stopped().await.unwrap(), Some(0u32.into()));
    let mut received = vec![0; 65535];
    assert!(
        timeout(Duration::from_millis(20), socket.recv(&mut received))
            .await
            .is_err()
    );
}
#[tokio::test]
async fn delayed_auth_is_not_evicted_by_higher_stream_ids() {
    timeout(Duration::from_secs(10), async {
        for limit in [1, 2] {
            for prefix_len in [0, 1] {
                delayed(limit, prefix_len).await;
            }
        }
    })
    .await
    .unwrap();
}
async fn delayed(limit: usize, prefix_len: usize) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = limited(Some(limit), 16384).await;
    let command = authenticate_command(&peer.connection, PASSWORD);
    let mut auth = peer.connection.open_uni().await.unwrap();
    auth.write_all(&command[..prefix_len]).await.unwrap();
    let mut partials = Vec::new();
    for _ in 1..limit {
        partials.push(peer.connection.open_uni().await.unwrap());
    }
    reorder(&peer, &socket).await;
    auth.write_all(&command[prefix_len..]).await.unwrap();
    let mut response = [0; 32];
    let len = socket.recv(&mut response).await.unwrap();
    assert_eq!(&response[..len], b"reordered");
    tcp_roundtrip(&peer).await;
    close(peer).await;
}
async fn reorder(peer: &Peer, socket: &UdpSocket) {
    let mut data = peer.connection.open_uni().await.unwrap();
    data.write_all(&packet(socket.local_addr().unwrap(), b"reordered"))
        .await
        .unwrap();
    // A higher stream ID implicitly opens earlier streams before their bytes arrive.
    assert_eq!(data.stopped().await.unwrap(), Some(0u32.into()));
}
#[tokio::test]
async fn stalled_headers_and_split_auth_keep_a_control_slot() {
    timeout(Duration::from_secs(15), async {
        for limit in [1, 4] {
            for auth_first in [false, true] {
                stalled_headers(limit, auth_first).await;
            }
        }
    })
    .await
    .unwrap();
}
async fn begin(peer: &Peer, prefix: &[u8]) -> quinn::SendStream {
    let mut stream = peer.connection.open_uni().await.unwrap();
    stream.write_all(prefix).await.unwrap();
    stream
}
async fn stalled_headers(limit: usize, auth_first: bool) {
    let peer = limited(Some(limit), 16384).await;
    let auth = if auth_first {
        Some(begin(&peer, &[5, COMMAND_TYPE_AUTHENTICATE]).await)
    } else {
        None
    };
    let mut stalled = if !auth_first || limit > 1 {
        Some(begin(&peer, &[5]).await)
    } else {
        None
    };
    finish_auth(&peer, auth).await;
    tcp_roundtrip(&peer).await;
    if let Some(stream) = &mut stalled {
        let _ = stream.reset(0u32.into());
    }
    close(peer).await;
}
async fn finish_auth(peer: &Peer, auth: Option<quinn::SendStream>) {
    let Some(mut auth) = auth else {
        return authenticate(peer).await;
    };
    for id in 0..8 {
        send_uni(&peer.connection, &[5, COMMAND_TYPE_DISSOCIATE, 0, id]).await;
    }
    auth.write_all(&authenticate_command(&peer.connection, PASSWORD)[2..])
        .await
        .unwrap();
}
#[derive(Clone, Copy, PartialEq)]
enum Early {
    Open,
    Finished,
    Overflow,
}
#[tokio::test]
async fn early_tcp_returns_credit_and_rejects_whole_streams_on_overflow() {
    timeout(Duration::from_secs(15), async {
        for mode in [Early::Open, Early::Finished, Early::Overflow] {
            early_tcp(mode).await;
        }
    })
    .await
    .unwrap();
}
async fn early_tcp(mode: Early) {
    let peer = limited(Some(1), 16384).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let (mut send, mut recv) = peer.connection.open_bi().await.unwrap();
    let payload = write_request(&mut send, target, mode).await;
    no_connection(&listener).await;
    authenticate(&peer).await;
    if mode == Early::Overflow {
        reset(&mut recv).await;
        no_connection(&listener).await;
    } else {
        accept(&listener, &mut send, &mut recv, mode, payload).await;
    }
    // STOP_SENDING returns data credit; the sender must reset to release its slot.
    drop(send);
    timeout(Duration::from_secs(2), tcp_roundtrip(&peer))
        .await
        .expect("subsequent TCP stream must work");
    close(peer).await;
}
async fn write_request(send: &mut quinn::SendStream, target: SocketAddr, mode: Early) -> Vec<u8> {
    let overflow = mode == Early::Overflow;
    let payload = vec![42; if overflow { 100000 } else { 65536 }];
    let mut request = vec![5, COMMAND_TYPE_CONNECT];
    let destination = NetLocation::from_ip_addr(target.ip(), target.port());
    request.extend_from_slice(&serialize_address(&destination));
    request.extend_from_slice(&payload);
    let write = send.write_all(&request).await;
    if overflow {
        let _ = write;
        assert_eq!(send.stopped().await.unwrap(), Some(0u32.into()));
    } else {
        write.unwrap();
        if mode == Early::Finished {
            send.finish().unwrap();
        }
    }
    payload
}
async fn no_connection(listener: &TcpListener) {
    assert!(
        timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err()
    );
}
async fn reset(recv: &mut quinn::RecvStream) {
    assert!(
        timeout(Duration::from_secs(1), recv.read_to_end(100))
            .await
            .expect("overflow stream must reset")
            .is_err()
    );
}
async fn accept(
    listener: &TcpListener,
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    mode: Early,
    payload: Vec<u8>,
) {
    let (mut socket, _) = listener.accept().await.unwrap();
    if mode != Early::Finished {
        send.finish().unwrap();
    }
    let echo = tokio::spawn(async move {
        let mut data = Vec::new();
        socket.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, payload);
        socket.write_all(&data).await.unwrap();
        socket.shutdown().await.unwrap();
    });
    assert_eq!(recv.read_to_end(100000).await.unwrap(), vec![42; 65536]);
    echo.await.unwrap();
}
