use super::*;
use crate::xhttp::stream::Stream;
use tokio::sync::oneshot::{Receiver, Sender};
use tokio_util::sync::CancellationToken as Token;
fn download_client() -> Arc<Client> {
    let config = serde_json::from_value(serde_json::json!({
        "download_idle_timeout_secs": 1,
        "protocol":{"type":"socks"}
    }))
    .unwrap();
    configured_client(config, XhttpVersion::H2, XhttpMode::PacketUp)
}
pub(super) async fn tail() {
    tokio::time::timeout(Duration::from_secs(15), async {
        for slow_reader in [false, true] {
            tail_case(slow_reader).await;
        }
    })
    .await
    .unwrap();
}
async fn tail_case(slow_reader: bool) {
    let (listener, address) = listen().await;
    let tasks = Tasks::new();
    let uploaded = tokio_util::sync::CancellationToken::new();
    tasks.spawn(tail_peer(listener, uploaded, slow_reader));
    let client = download_client();
    let mut stream = client.open(dial(address, 1)).await.unwrap();
    stream.write_all(b"request").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut bytes = Vec::new();
    if slow_reader {
        slow(&mut stream).await;
    } else {
        stream.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes.len(), 8192);
        for (index, chunk) in bytes.chunks(1024).enumerate() {
            assert!(chunk.iter().all(|byte| *byte == index as u8));
        }
    }
}
async fn slow(stream: &mut Stream) {
    let mut bytes = Vec::new();
    let mut buffer = [0; 4096];
    loop {
        let size = stream.read(&mut buffer).await.unwrap();
        if size == 0 {
            break;
        }
        bytes.extend_from_slice(&buffer[..size]);
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    assert_eq!(bytes.len(), 96 * 1024);
    assert!(bytes.iter().all(|byte| *byte == 42));
}
async fn tail_peer(listener: Listener, uploaded: Token, slow_reader: bool) {
    let (socket, _) = listener.accept().await.unwrap();
    let mut connection = h2::server::handshake(socket).await.unwrap();
    let mut requests = tokio::task::JoinSet::new();
    while let Some(Ok((request, respond))) = connection.accept().await {
        requests.spawn(tail_request(
            request,
            respond,
            uploaded.clone(),
            slow_reader,
        ));
    }
}
async fn tail_request(
    request: Request<h2::RecvStream>,
    mut respond: Respond,
    uploaded: Token,
    slow_reader: bool,
) {
    if request.method() == http::Method::GET {
        send_tail(respond, uploaded, slow_reader).await;
    } else {
        let mut body = request.into_body();
        while let Some(data) = body.data().await {
            body.flow_control()
                .release_capacity(data.unwrap().len())
                .unwrap();
        }
        respond.send_response(Response::new(()), true).unwrap();
        uploaded.cancel();
    }
}
async fn send_tail(mut respond: Respond, uploaded: Token, slow_reader: bool) {
    let mut send = respond.send_response(Response::new(()), false).unwrap();
    uploaded.cancelled().await;
    if slow_reader {
        send.send_data(Bytes::from(vec![42; 96 * 1024]), true)
            .unwrap();
        return;
    }
    for index in 0..8 {
        tokio::time::sleep(Duration::from_millis(300)).await;
        if send
            .send_data(Bytes::from(vec![index; 1024]), index == 7)
            .is_err()
        {
            break;
        }
    }
}
pub(super) async fn idle() {
    tokio::time::timeout(Duration::from_secs(6), async {
        let (listener, address) = listen().await;
        let tasks = Tasks::new();
        let (download, ready) = tokio::sync::oneshot::channel();
        tasks.spawn(idle_peer(listener, download));
        let client = download_client();
        let mut stream = client.open(dial(address, 1)).await.unwrap();
        let mut download = ready.await.unwrap();
        start_idle(&mut stream).await;
        progress(&mut stream, &mut download).await;
        drop(stream);
    })
    .await
    .unwrap();
}
async fn idle_peer(listener: Listener, download: Sender<h2::SendStream<Bytes>>) {
    let (socket, _) = listener.accept().await.unwrap();
    let mut connection = h2::server::handshake(socket).await.unwrap();
    let mut download = Some(download);
    while let Some(Ok((request, mut respond))) = connection.accept().await {
        assert_eq!(request.method(), http::Method::GET);
        download
            .take()
            .unwrap()
            .send(respond.send_response(Response::new(()), false).unwrap())
            .unwrap();
    }
}
async fn start_idle(stream: &mut Stream) {
    assert!(
        tokio::time::timeout(Duration::from_millis(1200), stream.read_u8())
            .await
            .is_err(),
        "an open upload must not start the tail timer"
    );
    stream.shutdown().await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(600), stream.read_u8())
            .await
            .is_err()
    );
}
async fn progress(stream: &mut Stream, download: &mut h2::SendStream<Bytes>) {
    download.send_data(Bytes::from_static(b"x"), false).unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), b'x');
    assert!(
        tokio::time::timeout(Duration::from_millis(600), stream.read_u8())
            .await
            .is_err(),
        "download progress must extend the deadline"
    );
    assert_eq!(
        stream.read_u8().await.unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
}
pub(super) async fn ack() {
    tokio::time::timeout(Duration::from_secs(5), ack_case())
        .await
        .unwrap();
}
async fn ack_case() {
    let (listener, address) = listen().await;
    let tasks = Tasks::new();
    let (seen, received) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel();
    tasks.spawn(ack_peer(listener, seen, released));
    let client = ack_client();
    let dialer = dial(address, 1);
    let mut stream = client.open(dialer.clone()).await.unwrap();
    shutdown(&mut stream, received, release).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(1200), stream.read(&mut [0; 1]))
            .await
            .is_err()
    );
    drop(stream);
    reopen(client, dialer).await;
}
async fn reopen(client: Arc<Client>, dialer: Arc<Dialer>) {
    let next = loop {
        if let Ok(stream) = client.open(dialer.clone()).await {
            break stream;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    };
    drop(next);
}
async fn shutdown(stream: &mut Stream, received: Receiver<Vec<u8>>, release: Sender<()>) {
    stream.write_all(b"pending packet").await.unwrap();
    tokio::time::timeout(Duration::from_millis(100), stream.flush())
        .await
        .expect("flush must not wait for the remote acknowledgement")
        .unwrap();
    let mut shutdown = Box::pin(stream.shutdown());
    assert!(futures::poll!(&mut shutdown).is_pending());
    assert_eq!(received.await.unwrap(), b"pending packet");
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(futures::poll!(&mut shutdown).is_pending());
    release.send(()).unwrap();
    shutdown.as_mut().await.unwrap();
    drop(shutdown);
}
fn ack_client() -> Arc<Client> {
    let config = serde_json::from_value(serde_json::json!({
            "pool":{"max_connections":1},
            "limits":{"max_sessions":1, "packet_timeout_secs":1, "response_header_timeout_secs":1}, "protocol":{"type":"socks"}
        }))
        .unwrap();
    configured_client(config, XhttpVersion::H2, XhttpMode::PacketUp)
}
async fn ack_peer(listener: Listener, seen: Sender<Vec<u8>>, released: Receiver<()>) {
    let (stream, _) = listener.accept().await.unwrap();
    let mut connection = h2::server::handshake(stream).await.unwrap();
    let mut packet = Some((seen, released));
    let mut downloads = Vec::new();
    let mut uploads = tokio::task::JoinSet::new();
    while let Some(Ok((request, mut respond))) = connection.accept().await {
        if request.method() == http::Method::GET {
            downloads.push(respond.send_response(Response::new(()), false).unwrap());
            continue;
        }
        let (seen, released) = packet.take().unwrap();
        uploads.spawn(upload(request, respond, seen, released));
    }
}
async fn upload(
    request: Request<h2::RecvStream>,
    mut respond: Respond,
    seen: Sender<Vec<u8>>,
    released: Receiver<()>,
) {
    let mut body = request.into_body();
    let mut data = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        body.flow_control().release_capacity(chunk.len()).unwrap();
        data.extend_from_slice(&chunk);
    }
    seen.send(data).unwrap();
    released.await.unwrap();
    respond.send_response(Response::new(()), true).unwrap();
}
