use super::*;
type Stream = CryptoTlsStream<SingleWriteWaiter>;
type State = Arc<Mutex<WriteReadiness>>;
use crate::address::NetLocation;
use crate::tcp::tcp_client_handler_factory::create_tcp_client_handler;
use futures::future::poll_fn;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const UUID: [u8; 16] = [0, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, 0];
pub(super) fn assert_key_update_response_order(
    drain_first: bool,
    session: TlsConnection,
    mut peer: TlsConnection,
) {
    let state = Arc::new(Mutex::new(WriteReadiness {
        allowance: usize::MAX,
        ..Default::default()
    }));
    let mut stream = CryptoTlsStream::new(SingleWriteWaiter(state.clone()), session, None);
    let mut cx = Context::from_waker(noop_waker_ref());
    refresh(&mut stream, &mut peer, &state, &mut cx);
    if drain_first {
        drain(&mut stream, &state, &mut cx);
    }
    reply(stream, &mut cx);
    let mut deframer = TlsDeframer::new();
    deframer.feed(&state.lock().unwrap().output);
    assert_peer_receives_key_update_before_reply(&mut peer, deframer);
}
fn refresh(stream: &mut Stream, peer: &mut TlsConnection, state: &State, cx: &mut Context<'_>) {
    peer.refresh_traffic_keys().unwrap();
    peer.write_tls(&mut state.lock().unwrap().input).unwrap();
    assert!(
        Pin::new(&mut *stream)
            .poll_read(cx, &mut ReadBuf::new(&mut [0]))
            .is_pending()
    );
    peer.writer().write_all(b"new keys").unwrap();
    peer.write_tls(&mut state.lock().unwrap().input).unwrap();
    let mut bytes = [0; 8];
    let mut buf = ReadBuf::new(&mut bytes);
    assert!(matches!(
        Pin::new(&mut *stream).poll_read(cx, &mut buf),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(buf.filled(), b"new keys");
    {
        let state = state.lock().unwrap();
        assert_eq!((state.write_polls, state.flush_polls), (0, 0));
    }
}
fn drain(stream: &mut Stream, state: &State, cx: &mut Context<'_>) {
    state.lock().unwrap().allowance = 0;
    assert!(stream.poll_drain_tls(cx).is_pending());
    assert!(stream.session.wants_write());
    state.lock().unwrap().allowance = usize::MAX;
    assert!(matches!(stream.poll_drain_tls(cx), Poll::Ready(Ok(()))));
}
fn reply(mut stream: Stream, cx: &mut Context<'_>) {
    assert!(matches!(
        Pin::new(&mut stream).poll_write(cx, b"reply"),
        Poll::Ready(Ok(5))
    ));
    assert!(matches!(
        Pin::new(&mut stream).poll_flush(cx),
        Poll::Ready(Ok(()))
    ));
}
fn assert_peer_receives_key_update_before_reply(
    peer: &mut TlsConnection,
    mut deframer: TlsDeframer,
) {
    use std::io::Read;

    let records = deframer.next_records().unwrap();
    assert_eq!(records.len(), 2);
    peer.feed(&records[0]).unwrap();
    assert_eq!(
        peer.reader().read(&mut [0]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    peer.feed(&records[1]).unwrap();
    let mut reply = [0; 5];
    peer.reader().read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"reply");
}
fn handler(size: usize) -> Box<dyn crate::tcp::tcp_handler::TcpClientHandler> {
    let hop = NetLocation::from_str("localhost:443", None).unwrap();
    create_tcp_client_handler(
        crate::config::test_support::from_json(serde_json::json!({
            "type": "tls", "verify": false, "vision": true,
            "tls_buffer_size": size,
            "protocol": {
                "type": "vless", "udp_enabled": true,
                "user_id": "00000000-0000-4000-8000-000000000000"
            }
        }))
        .unwrap(),
        &hop,
        Arc::new(crate::resolver::NativeResolver::new()),
    )
    .unwrap()
}
type Client = Box<dyn crate::async_stream::AsyncMessageStream>;
type Server = CryptoTlsStream<tokio::io::DuplexStream>;
async fn connect(size: usize) -> (Client, Server) {
    let handler = handler(size);
    let (_, server) = ordinary_connections();
    let (left, right) = tokio::io::duplex(65536);
    let target = NetLocation::from_str("192.0.2.1:53", None).unwrap();
    let (client, server) = tokio::join!(
        handler.setup_client_udp_bidirectional(Box::new(left), target.into()),
        CryptoTlsStream::handshake(right, server, TlsReadMode::PreserveRecords, &[]),
    );
    (client.unwrap(), server.unwrap())
}
async fn refresh_server(server: &mut Server) {
    let mut request = [0; 37];
    server.read_exact(&mut request).await.unwrap();
    assert_eq!(request[0], 0);
    assert_eq!(&request[1..17], &UUID);
    assert_eq!(&request[17..], b"\x12\x0a\x10xtls-rprx-vision\x03");

    server.session.refresh_traffic_keys().unwrap();
    server.flush().await.unwrap();
}
pub(super) async fn prefix(size: usize) {
    let (mut client, mut server) = connect(size).await;
    refresh_server(&mut server).await;
    send(client.as_mut()).await;
    let mut record = [0; 8192];
    let n = server.read(&mut record).await.unwrap();
    assert!(n >= 21, "buffer {size}: first Vision record has {n} bytes");
    assert!(n <= size.max(21));
    assert_eq!(&record[..16], &UUID);
    assert_eq!(record[16], 0);
}
async fn send(client: &mut dyn crate::async_stream::AsyncMessageStream) {
    let mut cx = Context::from_waker(noop_waker_ref());
    assert!(
        Pin::new(&mut *client)
            .poll_read_message(&mut cx, &mut ReadBuf::new(&mut [0; 1024]))
            .is_pending()
    );

    poll_fn(|cx| Pin::new(&mut *client).poll_write_message(cx, b"key-update-datagram"))
        .await
        .unwrap();
    poll_fn(|cx| Pin::new(&mut *client).poll_flush_message(cx))
        .await
        .unwrap();
}
