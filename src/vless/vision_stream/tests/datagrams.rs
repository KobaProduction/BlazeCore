use super::*;
use crate::async_stream::{AsyncMessageStream, AsyncSessionMessageStream, AsyncShutdownMessageExt};
use crate::client_proxy_selector::ClientProxySelector;
use crate::resolver::{NativeResolver, Resolver};
use crate::tcp::tcp_client_handler_factory::create_tcp_client_handler;
use crate::tcp::tcp_handler::TcpServerSetupResult;
use crate::vless::vless_client_handler::setup_vision_vless_udp_bidirectional;
use crate::vless::vless_server_handler::setup_custom_tls_vision_vless_server_stream;
use crate::xudp::message_stream::XudpMessageStream;
use futures::future::poll_fn;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
const UUID: [u8; 16] = [0, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, 0];
type Client = Box<dyn AsyncMessageStream>;
type Server = Box<dyn AsyncSessionMessageStream>;
async fn accept<S: crate::vless::vision_transport::VisionTransport + 'static>(
    tls: S,
    fallback: Option<NetLocation>,
) -> TcpServerSetupResult {
    let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    setup_custom_tls_vision_vless_server_stream(
        tls,
        &[7; 16],
        true,
        Arc::new(ClientProxySelector::new(Vec::new())),
        &resolver,
        fallback,
    )
    .await
    .unwrap()
}
fn plain_stream(backend: Backend, addon: &[u8]) -> CryptoTlsStream<ScriptedIo> {
    let (mut client, server) = connection_pair(backend);
    let uuid = [7; 16];
    let mut request = vec![0];
    request.extend_from_slice(&uuid);
    request.push(addon.len() as u8);
    request.extend_from_slice(addon);
    request.extend_from_slice(&[2, 0, 53, 1, 127, 0, 0, 1]);
    request.extend_from_slice(&1000u16.to_be_bytes());
    request.extend_from_slice(&[42; 1000]);
    let mut first = encrypt(&mut client, &request);
    let second = encrypt(&mut client, b"\x00\x03two");
    first.extend_from_slice(&second[..3]);
    let io = ScriptedIo {
        reads: VecDeque::from([first.into(), second[3..].to_vec().into()]),
    };
    CryptoTlsStream::new(io, server, Some(TlsDeframer::new()))
}
pub(super) async fn plain(backend: Backend, addon: &[u8]) {
    let result = accept(plain_stream(backend, addon), None).await;
    let TcpServerSetupResult::FixedUdp {
        mut stream,
        need_initial_flush,
        ..
    } = result
    else {
        panic!("expected ordinary UDP on the Vision-enabled target");
    };
    assert!(!need_initial_flush);
    for expected in [vec![42; 1000], b"two".to_vec()] {
        let mut bytes = [0; 1024];
        let mut buf = ReadBuf::new(&mut bytes);
        futures::future::poll_fn(|cx| Pin::new(&mut *stream).poll_read_message(cx, &mut buf))
            .await
            .unwrap();
        assert_eq!(buf.filled(), expected);
    }
}
async fn connect(backend: Backend, target: &NetLocation) -> (Client, Server) {
    let (client, server) = connection_pair(backend);
    let (left, right) = tokio::io::duplex(65536);
    let (client, server) = tokio::join!(
        setup_vision_vless_udp_bidirectional(
            CryptoTlsStream::new(left, client, Some(TlsDeframer::new())),
            &[7; 16],
            target.clone(),
            VisionWriteErrorPolicy::Legacy
        ),
        accept(
            CryptoTlsStream::new(right, server, Some(TlsDeframer::new())),
            None
        )
    );
    let TcpServerSetupResult::SessionBasedUdp { stream, .. } = server else {
        panic!("Vision UDP must use MUX/XUDP, not command 2");
    };
    (client.unwrap(), stream)
}
async fn send(client: &mut dyn AsyncMessageStream, payload: &[u8]) {
    poll_fn(|cx| Pin::new(&mut *client).poll_write_message(cx, payload))
        .await
        .unwrap();
    poll_fn(|cx| Pin::new(&mut *client).poll_flush_message(cx))
        .await
        .unwrap();
}
async fn receive(client: &mut dyn AsyncMessageStream, buf: &mut ReadBuf<'_>, payload: &[u8]) {
    buf.clear();
    poll_fn(|cx| Pin::new(&mut *client).poll_read_message(cx, &mut *buf))
        .await
        .unwrap();
    assert_eq!(buf.filled(), payload);
}
async fn echo(
    stream: &mut dyn AsyncSessionMessageStream,
    buf: &mut ReadBuf<'_>,
    target: &NetLocation,
    payload: &[u8],
    check_host: bool,
) {
    let (id, received_target) =
        poll_fn(|cx| Pin::new(&mut *stream).poll_read_session_message(cx, &mut *buf))
            .await
            .unwrap();
    if check_host {
        assert_eq!(&received_target, target);
    } else {
        assert_eq!(received_target.port(), target.port());
    }
    assert_eq!(buf.filled(), payload);
    poll_fn(|cx| Pin::new(&mut *stream).poll_write_session_message(cx, id, payload, target))
        .await
        .unwrap();
    poll_fn(|cx| Pin::new(&mut *stream).poll_flush_message(cx))
        .await
        .unwrap();
}
async fn exchange(
    client: &mut dyn AsyncMessageStream,
    stream: &mut dyn AsyncSessionMessageStream,
    target: &NetLocation,
    payload: &[u8],
    check_host: bool,
) {
    let mut storage = [0; 1024];
    let mut buf = ReadBuf::new(&mut storage);
    echo(stream, &mut buf, target, payload, check_host).await;
    receive(client, &mut buf, payload).await;
}
pub(super) async fn arbitrary(backend: Backend, target: &str) {
    let target = NetLocation::from_str(target, None).unwrap();
    let (mut client, mut stream) = connect(backend, &target).await;
    for payload in [
        b"one\x16".as_slice(),
        b"two\x16\x03\x03",
        b"prefix\x16\x03\x01\x00\xff\x01tail",
    ]
    .into_iter()
    .cycle()
    .take(10)
    {
        send(client.as_mut(), payload).await;
        exchange(client.as_mut(), stream.as_mut(), &target, payload, false).await;
    }
    poll_fn(|cx| Pin::new(&mut *client).poll_shutdown_message(cx))
        .await
        .unwrap();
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
async fn connect_buffered(
    backend: Backend,
    size: usize,
    target: &NetLocation,
) -> (Client, CryptoTlsStream<DuplexStream>) {
    let handler = handler(size);
    let (_, server) = new_connections(backend);
    let (left, right) = tokio::io::duplex(65536);
    let (client, server) = tokio::join!(
        handler.setup_client_udp_bidirectional(Box::new(left), target.clone().into()),
        CryptoTlsStream::handshake(right, server, TlsReadMode::PreserveRecords, &[]),
    );
    (client.unwrap(), server.unwrap())
}
async fn request(server: &mut CryptoTlsStream<DuplexStream>) {
    let mut request = [0; 37];
    server.read_exact(&mut request).await.unwrap();
    assert_eq!(request[0], 0);
    assert_eq!(&request[1..17], &UUID);
    assert_eq!(&request[17..], b"\x12\x0a\x10xtls-rprx-vision\x03");
}
async fn first(
    backend: Backend,
    size: usize,
    mut server: CryptoTlsStream<DuplexStream>,
) -> XudpMessageStream {
    let mut first_record = [0; 8192];
    let n = server.read(&mut first_record).await.unwrap();
    assert!(
        n >= 21,
        "{backend:?}, buffer {size}: first record has {n} bytes"
    );
    assert!(n <= size.max(21));
    assert_eq!(&first_record[..16], &UUID);
    assert_eq!(first_record[16], 0);
    let vision = VisionStream::new_xudp_server(server, UUID, &first_record[..n]).unwrap();
    XudpMessageStream::new(Box::new(vision))
}
pub(super) async fn buffered(backend: Backend, size: usize) {
    let target = NetLocation::from_str("192.0.2.1:53", None).unwrap();
    let (mut client, mut server) = connect_buffered(backend, size, &target).await;
    request(&mut server).await;
    let payload = b"small-buffer-datagram";
    send(client.as_mut(), payload).await;
    let mut server = first(backend, size, server).await;
    exchange(client.as_mut(), &mut server, &target, payload, true).await;
    send(client.as_mut(), payload).await;
    exchange(client.as_mut(), &mut server, &target, payload, true).await;
    server.shutdown_message().await.unwrap();
}
fn failed_auth(backend: Backend, invalid_version: bool) -> (CryptoTlsStream<ScriptedIo>, Vec<u8>) {
    let (mut client, server) = connection_pair(backend);
    let mut expected = vec![u8::from(invalid_version)];
    expected.extend_from_slice(&[8; 16]);
    let mut first = encrypt(&mut client, &expected);
    let suffix = vec![42; 1000];
    let second = encrypt(&mut client, &suffix);
    expected.extend_from_slice(&suffix);
    first.extend_from_slice(&second[..3]);
    let mut remaining = second[3..].to_vec();
    client.send_close_notify();
    client.write_tls(&mut remaining).unwrap();
    let io = ScriptedIo {
        reads: VecDeque::from([first.into(), remaining.into()]),
    };
    let tls = CryptoTlsStream::new(io, server, Some(TlsDeframer::new()));
    (tls, expected)
}
pub(super) async fn fallback(backend: Backend, invalid_version: bool) {
    let (tls, expected) = failed_auth(backend, invalid_version);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fallback = NetLocation::new(
        Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
        listener.local_addr().unwrap().port(),
    );
    let result = accept(tls, Some(fallback)).await;
    let TcpServerSetupResult::Session(session) = result else {
        panic!("expected authentication fallback");
    };
    forward(session, listener, expected).await;
}
async fn forward(
    session: impl std::future::Future<Output = ()>,
    listener: tokio::net::TcpListener,
    expected: Vec<u8>,
) {
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        tokio::join!(session, async {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut received = Vec::new();
            socket.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, expected);
            socket.shutdown().await.unwrap();
        });
    })
    .await
    .unwrap();
}
