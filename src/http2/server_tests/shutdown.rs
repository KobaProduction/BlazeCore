use super::*;
fn raw_frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(9 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..]);
    frame.extend_from_slice(&[kind, flags]);
    frame.extend_from_slice(&stream.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

async fn read_raw_frame(client: &mut tokio::io::DuplexStream) -> (u8, u8, u32, Vec<u8>) {
    let mut header = [0; 9];
    client.read_exact(&mut header).await.unwrap();
    let len = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
    let mut payload = vec![0; len];
    client.read_exact(&mut payload).await.unwrap();
    (
        header[3],
        header[4],
        u32::from_be_bytes(header[5..9].try_into().unwrap()),
        payload,
    )
}

fn connect_block(target: &str, auth: Option<&[u8]>) -> Vec<u8> {
    let mut headers = b"\x02\x07CONNECT\x01".to_vec();
    headers.push(target.len() as u8);
    headers.extend_from_slice(target.as_bytes());
    if let Some(auth) = auth {
        headers.extend_from_slice(b"\x0f\x22"); // Literal proxy-authorization (static index 49).
        headers.push(auth.len() as u8);
        headers.extend_from_slice(auth);
    }
    headers
}

async fn establish_raw_h2(client: &mut tokio::io::DuplexStream) {
    client
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    client.write_all(&raw_frame(4, 0, 0, &[])).await.unwrap();
    loop {
        let (kind, flags, _, _) = read_raw_frame(client).await;
        if kind == 4 && flags & 1 == 0 {
            client.write_all(&raw_frame(4, 1, 0, &[])).await.unwrap();
            break;
        }
    }
}
async fn wait_for_accepted_tunnel_and_goaway(
    client: &mut tokio::io::DuplexStream,
    target: &str,
    auth: bool,
) {
    let mut connected = false;
    let mut final_goaway = false;
    while !connected || !final_goaway {
        let frame = read_raw_frame(client).await;
        let (accepted, goaway) = process_shutdown_race_frame(client, target, auth, frame).await;
        connected |= accepted;
        final_goaway |= goaway;
    }
}
async fn process_shutdown_race_frame(
    client: &mut tokio::io::DuplexStream,
    target: &str,
    auth: bool,
    (kind, flags, stream, payload): (u8, u8, u32, Vec<u8>),
) -> (bool, bool) {
    match kind {
        1 if stream == 1 => {
            assert_eq!(payload[0], 0x88);
            if auth {
                reject_next(client, target).await;
            }
            (true, false)
        }
        6 if flags & 1 == 0 => {
            answer_shutdown_ping(client, target, auth, &payload).await;
            (false, false)
        }
        7 => (false, final_goaway(&payload)),
        3 if stream == 1 => panic!("accepted tunnel was reset"),
        _ => (false, false),
    }
}
async fn reject_next(client: &mut tokio::io::DuplexStream, target: &str) {
    client
        .write_all(&raw_frame(
            1,
            4,
            3,
            &connect_block(target, Some(b"Basic wrong")),
        ))
        .await
        .unwrap();
}
fn final_goaway(payload: &[u8]) -> bool {
    let last = u32::from_be_bytes(payload[..4].try_into().unwrap());
    if last != 0x7fffffff {
        assert!(last >= 1);
    }
    last != 0x7fffffff
}
async fn answer_shutdown_ping(
    client: &mut tokio::io::DuplexStream,
    target: &str,
    auth: bool,
    payload: &[u8],
) {
    if !auth {
        // This in-flight CONNECT precedes the shutdown PING ACK.
        client
            .write_all(&raw_frame(1, 4, 1, &connect_block(target, None)))
            .await
            .unwrap();
    }
    client
        .write_all(&raw_frame(6, 1, 0, payload))
        .await
        .unwrap();
}

async fn assert_tunnel_echo_after_shutdown(client: &mut tokio::io::DuplexStream) {
    client
        .write_all(&raw_frame(0, 0, 1, b"after"))
        .await
        .unwrap();
    loop {
        let (kind, _, stream, payload) = read_raw_frame(client).await;
        if kind == 0 && stream == 1 {
            assert_eq!(payload, b"after");
            break;
        }
    }
}

async fn finish_raw_tunnel(client: &mut tokio::io::DuplexStream) {
    client
        .write_all(&raw_frame(0, 1, 1, b"tail"))
        .await
        .unwrap();
    let mut tail = Vec::new();
    loop {
        let (kind, flags, stream, payload) = read_raw_frame(client).await;
        if kind == 0 && stream == 1 {
            tail.extend(payload);
            if flags & 1 != 0 {
                break;
            }
        }
    }
    assert_eq!(tail, b"tail");
}

async fn accepted_tunnel_survives_graceful_shutdown(auth: bool) {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let target = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    let upstream = tokio::spawn(echo_upstream(listener));
    let (mut client, server) = start(resources, auth);
    establish_raw_h2(&mut client).await;
    race(&mut client, &target, auth).await;
    wait_for_accepted_tunnel_and_goaway(&mut client, &target, auth).await;
    tokio::time::pause();
    tokio::time::advance(crate::util::SHUTDOWN_TIMEOUT + Duration::from_secs(1)).await;
    tokio::time::resume();
    assert_tunnel_echo_after_shutdown(&mut client).await;
    assert!(!server.is_finished());
    finish_raw_tunnel(&mut client).await;
    upstream.await.unwrap();
    server.await.unwrap().unwrap();
}
fn start(
    resources: Arc<ResourceScope>,
    auth: bool,
) -> (
    tokio::io::DuplexStream,
    tokio::task::JoinHandle<io::Result<()>>,
) {
    let (client, transport) = tokio::io::duplex(8192);
    let resolver = Arc::new(NativeResolver::new());
    let selector = Arc::new(
        create_test_selector(
            vec![crate::config::ResolvedRuleConfig::default()],
            resolver.clone(),
            &resources,
        )
        .unwrap(),
    );
    let server = tokio::spawn(serve_fixture(
        Box::new(transport),
        auth.then(|| "dXNlcjpwYXNz".into()),
        selector,
        resolver,
        resources,
    ));
    (client, server)
}
async fn race(client: &mut tokio::io::DuplexStream, target: &str, auth: bool) {
    if auth {
        client
            .write_all(&raw_frame(
                1,
                4,
                1,
                &connect_block(target, Some(b"Basic dXNlcjpwYXNz")),
            ))
            .await
            .unwrap();
    } else {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(60)).await;
        tokio::time::resume();
    }
}
pub(super) async fn racing() {
    tokio::time::timeout(
        Duration::from_secs(70),
        accepted_tunnel_survives_graceful_shutdown(false),
    )
    .await
    .unwrap();
}

pub(super) async fn authenticated() {
    tokio::time::timeout(
        Duration::from_secs(10),
        accepted_tunnel_survives_graceful_shutdown(true),
    )
    .await
    .unwrap();
}

pub(super) async fn final_upload() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    tokio::time::timeout(Duration::from_secs(3), async {
        let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
        let target = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        let upstream = tokio::spawn(upload(listener));
        let (mut client, server) = start(resources, false);
        send_connect(&mut client, &target).await;
        wait_end(&mut client).await;
        let mut end = raw_frame(0, 1, 1, b"tail");
        end.extend(raw_frame(7, 0, 0, &[0; 8]));
        client.write_all(&end).await.unwrap();
        assert_eq!(upstream.await.unwrap(), b"tail");
        server.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}
async fn upload(listener: tokio::net::TcpListener) -> Vec<u8> {
    let (mut stream, _) = listener.accept().await.unwrap();
    stream.shutdown().await.unwrap();
    let mut data = Vec::new();
    stream.read_to_end(&mut data).await.unwrap();
    data
}
async fn send_connect(client: &mut tokio::io::DuplexStream, target: &str) {
    // Literal HPACK :method CONNECT and :authority, followed by END_HEADERS.
    let mut headers = b"\x02\x07CONNECT\x01".to_vec();
    headers.push(target.len() as u8);
    headers.extend_from_slice(target.as_bytes());
    client
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    client.write_all(&raw_frame(4, 0, 0, &[])).await.unwrap();
    client
        .write_all(&raw_frame(1, 4, 1, &headers))
        .await
        .unwrap();
}
async fn wait_end(client: &mut tokio::io::DuplexStream) {
    loop {
        let mut header = [0; 9];
        client.read_exact(&mut header).await.unwrap();
        let len = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
        let mut payload = vec![0; len];
        client.read_exact(&mut payload).await.unwrap();
        if header[3] == 4 && header[4] & 1 == 0 {
            client.write_all(&raw_frame(4, 1, 0, &[])).await.unwrap();
        }
        if matches!(header[3], 0 | 1) && header[4] & 1 != 0 {
            break;
        }
    }
}

async fn echo_upstream(listener: tokio::net::TcpListener) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let (mut read, mut write) = stream.split();
    tokio::io::copy(&mut read, &mut write).await.unwrap();
}
