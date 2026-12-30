use super::*;
use tokio::io::DuplexStream;
fn serve(tasks: &Tasks, state: Arc<State>, server: DuplexStream, version: XhttpVersion) {
    tasks.spawn(async move {
        let end = tokio::time::Instant::now() + Duration::from_secs(4);
        if version == XhttpVersion::H1 {
            state.serve_h1(Box::new(server), end).await.unwrap()
        } else {
            state.serve_h2(Box::new(server), end).await.unwrap()
        }
    });
}
#[tokio::test]
async fn h2_cookie_upload_respects_inbound_header_limit() {
    let chunks = (0..8)
        .map(|index| format!("x_data_{index}={}", "_".repeat(1024)))
        .collect::<Vec<_>>()
        .join("; ");
    let packet = Request::get("https://localhost/t/a/0")
        .header("referer", format!("/?x_padding={}", "X".repeat(100)))
        .header("cookie", chunks)
        .body(())
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        let rejected = StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE;
        check_cookie_packet(packet.clone(), 8192, rejected).await;
        check_cookie_packet(packet, 16384, StatusCode::OK).await;
    })
    .await
    .unwrap();
}

fn cookie_server(limit: usize) -> Arc<State> {
    let mut state = service_with_limits(XhttpLimits::default());
    let config = &mut Arc::get_mut(&mut state).unwrap().config;
    config.server_max_header_bytes = limit;
    config.sc_max_each_post_bytes = crate::config::xhttp::XhttpRange::Number(6144);
    config.uplink.uplink_data_placement = UplinkPlacement::Cookie;
    config.uplink.uplink_http_method = Some("GET".into());
    state
}

async fn check_cookie_packet(packet: Request<()>, limit: usize, expected: StatusCode) {
    let state = cookie_server(limit);
    let tasks = Tasks::new();
    let (client, server) = tokio::io::duplex(32768);
    serve(&tasks, state.clone(), server, XhttpVersion::H2);
    let (mut sender, connection) = h2::client::handshake(client).await.unwrap();
    tasks.spawn(async move {
        let _ = connection.await;
    });
    let (response, _) = sender.send_request(packet, true).unwrap();
    assert_eq!(response.await.unwrap().status(), expected);
    if expected == StatusCode::OK {
        assert_cookie_payload(&state).await;
    } else {
        assert!(state.sessions.lock().is_empty());
        assert_eq!(state.memory.snapshot().peak, 0);
    }
}

async fn assert_cookie_payload(state: &Arc<State>) {
    let mut reader = attached_reader(state, "a");
    let mut bytes = vec![0; 6144];
    reader.read_exact(&mut bytes).await.unwrap();
    assert_eq!(bytes, vec![0xff; 6144]);
}

#[tokio::test]
async fn h1_invalid_cookie_does_not_acknowledge_an_empty_packet() {
    let state = cookie_server(8192);
    let tasks = Tasks::new();
    let (mut client, server) = tokio::io::duplex(4096);
    serve(&tasks, state.clone(), server, XhttpVersion::H1);
    let request = format!(
        "GET /t/a/0 HTTP/1.1\r\nHost: localhost\r\nReferer: /?x_padding={}\r\nCookie: x_data_0=YWJj; locale=тест\r\nConnection: close\r\n\r\n",
        "X".repeat(100)
    );
    client.write_all(request.as_bytes()).await.unwrap();
    let mut status = [0; 12];
    tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut status))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&status, b"HTTP/1.1 400");
    assert_eq!(state.memory.snapshot().peak, 0);
}

fn consume(tasks: &Tasks, mut reader: Reader) {
    tasks.spawn(async move {
        reader.read_exact(&mut [0; 5]).await.unwrap();
    });
}
pub(super) async fn slow_h1() {
    let state = inactivity_service(64);
    let reader = attached_reader(&state, "a");
    let (mut client, server) = tokio::io::duplex(8192);
    let tasks = Tasks::new();
    serve(&tasks, state, server, XhttpVersion::H1);
    consume(&tasks, reader);
    client.write_all(format!("POST /t/a/0 HTTP/1.1\r\nHost: localhost\r\nReferer: /?x_padding={}\r\nContent-Length: 5\r\n\r\n", "X".repeat(100)).as_bytes()).await.unwrap();
    for _ in 0..5 {
        client.write_all(b"x").await.unwrap();
        tokio::time::sleep(Duration::from_secs(9)).await;
    }
    let mut response = Vec::new();
    while !response.ends_with(b"\r\n\r\n") {
        response.push(client.read_u8().await.unwrap());
    }
    let response = String::from_utf8(response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200"));
}

pub(super) async fn slow_h2() {
    for stalled in [false, true] {
        slow_case(stalled).await;
    }
}
async fn slow_case(stalled: bool) {
    let state = inactivity_service(64);
    let reader = attached_reader(&state, "a");
    let (client, server) = tokio::io::duplex(8192);
    let tasks = Tasks::new();
    serve(&tasks, state, server, XhttpVersion::H2);
    if !stalled {
        consume(&tasks, reader);
    }
    let (mut sender, connection) = h2::client::handshake(client).await.unwrap();
    tasks.spawn(async move {
        connection.await.unwrap();
    });
    let post = post_request();
    let (response, mut send) = sender.send_request(post, false).unwrap();
    let mut response = Box::pin(response);
    send.send_data(Bytes::from_static(b"x"), false).unwrap();
    trickle(&mut send, &mut response, stalled).await;
    check_trickle(send, response, stalled).await;
}
fn post_request() -> Request<()> {
    Request::post("https://localhost/t/a/0")
        .header("referer", format!("/?x_padding={}", "X".repeat(100)))
        .body(())
        .unwrap()
}
type Pending = std::pin::Pin<Box<h2::client::ResponseFuture>>;
async fn trickle(send: &mut h2::SendStream<Bytes>, response: &mut Pending, stalled: bool) {
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_secs(if stalled { 2 } else { 9 })).await;
        assert!(futures::poll!(&mut *response).is_pending());
        send.send_data(
            if stalled {
                Bytes::new()
            } else {
                Bytes::from_static(b"x")
            },
            false,
        )
        .unwrap();
    }
}
async fn check_trickle(mut send: h2::SendStream<Bytes>, mut response: Pending, stalled: bool) {
    if stalled {
        tokio::time::sleep(Duration::from_millis(1999)).await;
        assert!(futures::poll!(&mut response).is_pending());
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(
            response.await.unwrap().status(),
            StatusCode::REQUEST_TIMEOUT
        );
    } else {
        send.send_data(Bytes::new(), true).unwrap();
        assert_eq!(response.await.unwrap().status(), StatusCode::OK);
    }
}
pub(super) async fn settings() {
    let state = configured();
    let (mut client, server) = tokio::io::duplex(4096);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let task = tokio::spawn(state.serve_h2(Box::new(server), deadline));
    client
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
        .await
        .unwrap();
    let settings = read_settings(&mut client, deadline).await;
    check_settings(settings);
    task.abort();
}
fn configured() -> Arc<State> {
    let mut state = service();
    Arc::get_mut(&mut state).unwrap().config.h2_params = Some(
        serde_json::from_value(json!({
            "MaxConcurrentStreams": 7,
            "MaxDecoderHeaderTableSize": 8192,
            "MaxReadFrameSize": 32768,
            "MaxReceiveBufferPerStream": 2048
        }))
        .unwrap(),
    );
    state
}
async fn read_settings(client: &mut DuplexStream, deadline: tokio::time::Instant) -> Vec<u8> {
    let mut header = [0; 9];
    tokio::time::timeout_at(deadline, client.read_exact(&mut header))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&header[3..], &[4, 0, 0, 0, 0, 0]);
    let size = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
    let mut settings = vec![0; size];
    tokio::time::timeout_at(deadline, client.read_exact(&mut settings))
        .await
        .unwrap()
        .unwrap();
    settings
}
fn check_settings(settings: Vec<u8>) {
    let values: HashMap<u16, u32> = settings
        .as_chunks::<6>()
        .0
        .iter()
        .map(|entry| {
            let setting = u16::from_be_bytes(entry[..2].try_into().unwrap());
            let value = u32::from_be_bytes(entry[2..].try_into().unwrap());
            (setting, value)
        })
        .collect();
    for (key, value) in [(1, 8192), (3, 7), (4, 1024), (5, 32768)] {
        assert_eq!(values.get(&key), Some(&value), "setting {key}");
    }
}
async fn raw_h2_frame(stream: &mut tokio::io::DuplexStream) -> (u8, Vec<u8>) {
    let mut header = [0; 9];
    stream.read_exact(&mut header).await.unwrap();
    let size = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
    let mut payload = vec![0; size];
    stream.read_exact(&mut payload).await.unwrap();
    (header[3], payload)
}

async fn check_encoder(client: &mut DuplexStream) {
    loop {
        let (kind, payload) = raw_h2_frame(client).await;
        if kind == 1 {
            assert!(payload.starts_with(&[0x3f, 0xe1, 0x03]), "{payload:02x?}");
            break;
        }
    }
}
pub(super) async fn encoder() {
    let mut state = service();
    Arc::get_mut(&mut state).unwrap().config.h2_params =
        Some(serde_json::from_value(json!({"MaxEncoderHeaderTableSize": 512})).unwrap());
    let (mut client, server) = tokio::io::duplex(4096);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let task = tokio::spawn(state.serve_h2(Box::new(server), deadline));
    write_preface(&mut client).await;
    tokio::time::timeout_at(deadline, check_encoder(&mut client))
        .await
        .unwrap();
    task.abort();
}
async fn write_preface(client: &mut DuplexStream) {
    client
        .write_all(
            concat!(
                "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
                "\0\0\x06\x04\0\0\0\0\0\0\x01\0\0\x20\0",
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    // GET / and :authority localhost, with END_STREAM and END_HEADERS.
    client
        .write_all(b"\0\0\x0e\x01\x05\0\0\0\x01\x82\x86\x84\x01\x09localhost")
        .await
        .unwrap();
}
pub(super) async fn idle_ping() {
    let state = ping_server();
    let (mut client, server) = tokio::io::duplex(4096);
    let started = tokio::time::Instant::now();
    let task = tokio::spawn(state.serve_h2(Box::new(server), started + Duration::from_secs(2)));
    client
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
        .await
        .unwrap();
    while raw_h2_frame(&mut client).await.0 != 6 {}
    assert_eq!(started.elapsed(), Duration::from_secs(1));
    assert_eq!(
        task.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(started.elapsed(), Duration::from_millis(1100));
}
fn ping_server() -> Arc<State> {
    let mut state = service();
    Arc::get_mut(&mut state).unwrap().config.h2_params = Some(
        serde_json::from_value(
            json!({"SendPingTimeout": 1_000_000_000i64, "PingTimeout": 100_000_000i64}),
        )
        .unwrap(),
    );
    state
}
pub(super) async fn incomplete() {
    for (method, path, expected) in [
        ("POST", "/t/id/0", "408"),
        ("POST", "/wrong", "404"),
        ("OPTIONS", "/t/", "200"),
    ] {
        reject(method, path, expected).await;
    }
}
async fn reject(method: &str, path: &str, expected: &str) {
    let mut state = service();
    let config = &mut Arc::get_mut(&mut state).unwrap().config;
    config.limits.packet_timeout_secs = 1;
    let (mut client, server) = tokio::io::duplex(8192);
    let task = tokio::spawn(state.serve_h1(
        Box::new(server),
        tokio::time::Instant::now() + Duration::from_secs(4),
    ));
    incomplete_request(&mut client, method, path).await;
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&response).starts_with(&format!("HTTP/1.1 {expected}")));
    task.await.unwrap().unwrap();
}
async fn incomplete_request(client: &mut DuplexStream, method: &str, path: &str) {
    let preflight = if method == "OPTIONS" {
        "Access-Control-Request-Method: POST\r\n"
    } else {
        ""
    };
    client.write_all(format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{preflight}Referer: /?x_padding={}\r\nContent-Length: 10\r\n\r\nx",
                "X".repeat(100),
            ).as_bytes()).await.unwrap();
}
pub(super) async fn bodiless() {
    let (client, server) = tokio::io::duplex(8192);
    let tasks = Tasks::new();
    serve(&tasks, service(), server, XhttpVersion::H1);
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(client))
            .await
            .unwrap();
    tasks.spawn(async move { connection.await.unwrap() });
    for method in ["OPTIONS", "GET"] {
        let request = wrong_path(method);
        let response = sender.send_request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert!(!response.headers().contains_key("connection"));
        response.into_body().collect().await.unwrap();
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}
fn wrong_path(method: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri("/wrong")
        .header("host", "localhost")
        .body(Body::Empty)
        .unwrap()
}

pub(super) async fn packets() {
    let (mut client, server) = tokio::io::duplex(8192);
    let task = tokio::spawn(service().serve_h1(
        Box::new(server),
        tokio::time::Instant::now() + Duration::from_secs(4),
    ));
    for sequence in 0..2 {
        post(&mut client, sequence).await;
        assert_ok(&mut client).await;
        if sequence == 0 {
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
    }
    drop(client);
    task.await.unwrap().unwrap();
}
async fn post(client: &mut DuplexStream, sequence: u64) {
    client
                .write_all(
                    format!(
                        "POST /t/a/{sequence} HTTP/1.1\r\nHost: localhost\r\nReferer: /?x_padding={}\r\nContent-Length: 1\r\n\r\nx",
                        "X".repeat(100),
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
}
async fn assert_ok(client: &mut DuplexStream) {
    let response = tokio::time::timeout(Duration::from_secs(1), async {
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            header.push(client.read_u8().await.unwrap());
        }
        String::from_utf8(header).unwrap()
    })
    .await
    .unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.to_ascii_lowercase().contains("content-length: 0"));
}
pub(super) async fn deadline() {
    for prefix in [b"GET", b"PRI"] {
        let server = XhttpServer { state: service() };
        let (mut client, stream) = tokio::io::duplex(8192);
        let setup = server.setup_server_stream(Box::new(stream));
        tokio::pin!(setup);
        assert!(futures::poll!(&mut setup).is_pending());
        tokio::time::advance(Duration::from_secs(3)).await;
        client.write_all(prefix).await.unwrap();
        let TcpServerSetupResult::Session(run) = setup.await.unwrap() else {
            panic!("expected HTTP session");
        };
        tokio::pin!(run);
        assert!(futures::poll!(&mut run).is_pending());
        tokio::time::advance(Duration::from_secs(1)).await;
        run.await;
        client.read_to_end(&mut Vec::new()).await.unwrap();
    }
}
