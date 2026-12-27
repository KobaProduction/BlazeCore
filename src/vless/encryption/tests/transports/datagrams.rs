use super::*;
use crate::{
    async_stream::AsyncMessageStream,
    tcp::tcp_handler::TcpClientHandler,
    vless::{encryption::EncryptionStream, vless_client_handler::VlessTcpClientHandler},
};
use blazecore_test_support::{
    test_servers::start_udp_echo_server_with_suffix,
    vless::{
        XUDP_OPTION_DATA, XUDP_STATUS_END, XUDP_STATUS_KEEPALIVE, XUDP_STATUS_NEW, XudpClient,
        XudpFrame,
    },
};
use std::{future::poll_fn, pin::Pin};
type Multiplexed = XudpClient<EncryptionStream<TcpStream>>;
pub(super) async fn exercise() {
    let (encryption, decryption) = fixture_settings("random", true, &[64]);
    let client = ClientEncryption::new(&encryption).unwrap();
    let port = port().await;
    let mut listeners = listen(json!({
        "address": format!("0.0.0.0:{port}"),
        "protocol": {"type": "vless", "user_id": UUID, "decryption": decryption, "vision": true},
    }))
    .await;
    let target = reply_server().await;
    let destination = SocketAddr::from(([127, 0, 0, 1], target.local_addr().port()));
    timeout(LIMIT, async {
        controls(&client, port, destination).await;
        vision(&encryption, port, destination).await;
        reject_flow(&client, port).await;
    })
    .await
    .unwrap();
    listeners.stop().await;
}

async fn reply_server() -> blazecore_test_support::test_servers::TestServer {
    start_udp_echo_server_with_suffix("0.0.0.0", 0, b"reply")
        .await
        .unwrap()
}
async fn controls(client: &ClientEncryption, port: u16, destination: SocketAddr) {
    for _ in 0..2 {
        let stream = client
            .handshake(TcpStream::connect(("127.0.0.1", port)).await.unwrap())
            .await
            .unwrap();
        let uuid = blazecore_test_support::vless::parse_uuid(UUID).unwrap();
        let mut xudp = XudpClient::connect(stream, uuid).await.unwrap();
        for session_id in [1, 2, 3] {
            for payload in [vec![], vec![42; 16384]] {
                send(&mut xudp, session_id, destination, payload).await;
                close(&mut xudp, session_id).await;
            }
        }
    }
}
async fn send(xudp: &mut Multiplexed, session_id: u16, destination: SocketAddr, payload: Vec<u8>) {
    xudp.send_frame(&XudpFrame {
        session_id,
        status: XUDP_STATUS_NEW,
        options: XUDP_OPTION_DATA,
        destination: Some(VlessDestination::Ip(destination)),
        payload: Some(payload.clone()),
    })
    .await
    .unwrap();
    check(xudp, session_id, payload).await;
}
async fn check(xudp: &mut Multiplexed, session_id: u16, payload: Vec<u8>) {
    if payload.is_empty() {
        // Shared XUDP semantics ignore empty DATA without treating it as EOF.
        assert!(xudp.recv_frame(Duration::from_millis(50)).await.is_err());
    } else {
        let reply = xudp.recv_frame(LIMIT).await.unwrap();
        assert_eq!(reply.session_id, session_id);
        assert_eq!(
            reply.payload.unwrap(),
            [payload, b"reply".to_vec()].concat()
        );
    }
}
async fn close(xudp: &mut Multiplexed, session_id: u16) {
    for status in [XUDP_STATUS_KEEPALIVE, XUDP_STATUS_END] {
        xudp.send_frame(&XudpFrame {
            session_id,
            status,
            options: 0,
            destination: None,
            payload: None,
        })
        .await
        .unwrap();
    }
}
async fn vision(encryption: &str, port: u16, destination: SocketAddr) {
    let vision = VlessTcpClientHandler::new(
        UUID,
        true,
        Some(ClientEncryption::new(encryption).unwrap()),
        true,
    )
    .unwrap();
    for _ in 0..2 {
        vision_exchange(&vision, port, destination).await;
    }
}
async fn vision_exchange(vision: &VlessTcpClientHandler, port: u16, destination: SocketAddr) {
    let mut stream = vision
        .setup_client_udp_bidirectional(
            Box::new(TcpStream::connect(("127.0.0.1", port)).await.unwrap()),
            crate::address::NetLocation::from_ip_addr(destination.ip(), destination.port()).into(),
        )
        .await
        .unwrap();
    for payload in [b"native\x16".as_slice(), b"native\x16\x03\x03"] {
        packet(stream.as_mut(), payload).await;
    }
    poll_fn(|cx| Pin::new(&mut *stream).poll_shutdown_message(cx))
        .await
        .unwrap();
}
async fn packet(stream: &mut dyn AsyncMessageStream, payload: &[u8]) {
    poll_fn(|cx| Pin::new(&mut *stream).poll_write_message(cx, payload))
        .await
        .unwrap();
    poll_fn(|cx| Pin::new(&mut *stream).poll_flush_message(cx))
        .await
        .unwrap();
    let mut bytes = [0; 1024];
    let mut buf = tokio::io::ReadBuf::new(&mut bytes);
    poll_fn(|cx| Pin::new(&mut *stream).poll_read_message(cx, &mut buf))
        .await
        .unwrap();
    assert_eq!(buf.filled(), [payload, b"reply"].concat());
}
async fn reject_flow(client: &ClientEncryption, port: u16) {
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let mut stream = client
        .handshake(TcpStream::connect(("127.0.0.1", port)).await.unwrap())
        .await
        .unwrap();
    let mut bytes = request(socket.local_addr().unwrap().port(), 2, true);
    bytes.extend_from_slice(b"\x00\x03bad");
    stream.write_all(&bytes).await.unwrap();
    stream.flush().await.unwrap();
    assert!(stream.read_exact(&mut [0; 2]).await.is_err());
    assert!(
        timeout(Duration::from_millis(50), socket.recv(&mut [0; 8]))
            .await
            .is_err()
    );
}
