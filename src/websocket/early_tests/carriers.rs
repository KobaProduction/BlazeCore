use super::*;
pub(super) async fn split() {
    tokio::time::timeout(Duration::from_secs(15), async {
        for header in [None, Some("X-Early-Data"), Some("Sec-WebSocket-Protocol")] {
            for length in [1, 2, 31, 32, 33, 70_000] {
                check_split(header, length).await;
            }
        }
    })
    .await
    .unwrap();
}
async fn check_split(header: Option<&'static str>, length: usize) {
    let (client, peer) = tokio::io::duplex(37);
    let mut stream = EarlyWebsocketStream::new(
        Box::new(FlushGatedStream::new(client)),
        handshake_options(32, header),
    );
    let original: Vec<_> = (0..length).map(|i| (i * 131 + 255) as u8).collect();
    let mut caller_buffer = original.clone();
    let n = stream.write(&caller_buffer).await.unwrap();
    assert_eq!(n, length.min(32));
    caller_buffer.fill(0);
    let task = tokio::spawn(reply(peer, header, original.clone(), n));
    stream.write_all(&original[n..]).await.unwrap();
    stream.flush().await.unwrap();
    let mut reply = [0; 5];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"reply");
    task.await.unwrap();
}

async fn reply(peer: tokio::io::DuplexStream, header: Option<&str>, expected: Vec<u8>, n: usize) {
    let mut ws = accept(Box::new(peer), 32, header, &expected).await;
    let mut tail = vec![0; expected.len() - n];
    ws.read_exact(&mut tail).await.unwrap();
    assert_eq!(tail, expected[n..]);
    ws.write_all(b"reply").await.unwrap();
    ws.flush().await.unwrap();
}
pub(super) async fn largest() {
    for header in [None, Some("X-Early-Data"), Some("Sec-WebSocket-Protocol")] {
        tokio::time::timeout(Duration::from_secs(5), async {
            check_largest(header, largest_size(header)).await;
        })
        .await
        .unwrap_or_else(|_| panic!("carrier={header:?} timed out"));
    }
}
fn largest_size(header: Option<&str>) -> usize {
    let headers = HashMap::from_iter([("Host".into(), "example.test".into())]);
    let max = (2049..MAX_LINE)
        .rev()
        .find(|max| {
            crate::websocket::validate_early_data(Some("/ws"), Some(&headers), *max, header, false)
                .is_ok()
        })
        .unwrap();
    crate::websocket::validate_early_data(Some("/ws"), None, max, header, true).unwrap();
    max
}
async fn check_largest(header: Option<&str>, max: usize) {
    let (client, server) = tokio::io::duplex(65536);
    let mut client = EarlyWebsocketStream::new(Box::new(client), handshake_options(max, header));
    let payload: Vec<_> = (0..max + 1).map(|i| (i * 131 + 255) as u8).collect();
    assert_eq!(client.write(&payload).await.unwrap(), max);
    let handler = WebsocketTcpServerHandler::new(vec![target("/ws", max, header)]);
    let (result, sent) = tokio::join!(handler.setup_server_stream(Box::new(server)), async {
        client.write_all(&payload[max..]).await.unwrap();
        client.flush().await
    });
    sent.unwrap();
    let TcpServerSetupResult::TcpForward { mut stream, .. } = result.unwrap() else {
        panic!()
    };
    let mut received = vec![0; payload.len()];
    stream.read_exact(&mut received).await.unwrap();
    assert_eq!(received, payload);
    assert!(futures::poll!(Box::pin(stream.read_u8())).is_pending());
}
pub(super) async fn coalesced() {
    for (max, header) in [
        (32, None),
        (32, Some("X-Early-Data")),
        (32, Some("Sec-WebSocket-Protocol")),
        (0, Some("Sec-WebSocket-Protocol")),
    ] {
        for length in [0, 1, 2, 31, 32, 2048] {
            if max > 0 && length > max {
                continue;
            }
            check_coalesced(max, header, length).await;
        }
    }
}

async fn check_coalesced(max: usize, header: Option<&str>, length: usize) {
    let prefix: Vec<_> = (0..length).map(|i| (i * 131 + 255) as u8).collect();
    let encoded = URL_SAFE_NO_PAD.encode(&prefix);
    let mut wire = early_request(header, &encoded);
    // More than the old 16 KiB frame buffer, but within the HTTP reader's read-ahead.
    let tail = vec![0xa5; 24000];
    wire.extend(frame(&tail));
    let (mut peer, server) = tokio::io::duplex(65536);
    peer.write_all(&wire).await.unwrap();
    let mut stream = setup(server, max, header).await;
    // The last read must stay pending on a live peer after all coalesced bytes.
    let mut peer: Box<dyn AsyncStream> = Box::new(peer);
    check_response(&mut peer, max, header, length, encoded).await;
    check_data(&mut stream, max, header, length, [prefix, tail].concat()).await;
}
async fn setup(
    server: tokio::io::DuplexStream,
    max: usize,
    header: Option<&str>,
) -> Box<dyn AsyncStream> {
    let handler =
        WebsocketTcpServerHandler::new(vec![target("/ws", max, header.filter(|_| max > 0))]);
    let result = handler
        .setup_server_stream(Box::new(FlushGatedStream::new(server)))
        .await
        .unwrap();
    let TcpServerSetupResult::TcpForward {
        stream,
        need_initial_flush,
        ..
    } = result
    else {
        panic!()
    };
    assert!(need_initial_flush);
    stream
}
async fn check_response(
    peer: &mut Box<dyn AsyncStream>,
    max: usize,
    header: Option<&str>,
    length: usize,
    encoded: String,
) {
    let response = tokio::time::timeout(Duration::from_secs(5), ParsedHttpData::parse(peer))
        .await
        .unwrap_or_else(|_| {
            panic!("upgrade timed out: max={max}, header={header:?}, length={length}")
        })
        .unwrap();
    assert_eq!(
        response.headers.get("sec-websocket-protocol"),
        (header == Some("Sec-WebSocket-Protocol") && length > 0).then_some(&encoded)
    );
}
async fn check_data(
    stream: &mut Box<dyn AsyncStream>,
    max: usize,
    header: Option<&str>,
    length: usize,
    expected: Vec<u8>,
) {
    assert_eq!(stream.read(&mut []).await.unwrap(), 0);
    tokio::time::timeout(Duration::from_secs(5), async {
        for byte in expected {
            assert_eq!(stream.read_u8().await.unwrap(), byte);
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!("prefix read timed out: max={max}, header={header:?}, length={length}")
    });
    assert!(futures::poll!(Box::pin(stream.read_u8())).is_pending());
}
