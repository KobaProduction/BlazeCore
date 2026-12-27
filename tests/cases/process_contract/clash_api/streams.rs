use super::*;
use hyper_tungstenite::tungstenite::Message;
type WebSocket = hyper_tungstenite::WebSocketStream<TcpStream>;

pub(super) async fn release_budget() {
    let mut fixture = Fixture::new().await;
    let mut process = fixture.start().await;
    let mut subscriptions = Vec::new();
    for _ in 0..16 {
        subscriptions.push(websocket(fixture.api).await);
    }
    let stalled = stall_headers(&fixture).await;
    let _excess = check_limits(&fixture, stalled).await;
    frame(&mut subscriptions[0]).await;
    drop(subscriptions);
    let _body = stall_body(&fixture).await;
    fixture.stop(&mut process).await;
}

async fn stall_headers(fixture: &Fixture) -> Vec<TcpStream> {
    let mut stalled = Vec::new();
    for _ in 0..48 {
        let mut socket = TcpStream::connect(fixture.api).await.unwrap();
        socket
            .write_all(b"GET /version HTTP/1.1\r\nHost: local")
            .await
            .unwrap();
        stalled.push(socket);
    }
    stalled
}

async fn check_limits(fixture: &Fixture, mut stalled: Vec<TcpStream>) -> TcpStream {
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut excess = TcpStream::connect(fixture.api).await.unwrap();
    assert!(matches!(
        timeout(Duration::from_secs(2), excess.read_u8()).await,
        Ok(Err(_))
    ));
    assert!(matches!(
        timeout(Duration::from_secs(17), stalled[0].read_u8()).await,
        Ok(Err(_))
    ));
    drop(stalled);
    assert_eq!(
        api(fixture.api, "GET", "/version", Value::Null).await.0,
        200
    );
    excess
}

async fn stall_body(fixture: &Fixture) -> TcpStream {
    let mut body = TcpStream::connect(fixture.api).await.unwrap();
    body.write_all(format!("PUT /proxies/outbound HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {SECRET}\r\nContent-Length: 100\r\n\r\n{{").as_bytes()).await.unwrap();
    let mut response = Vec::new();
    timeout(Duration::from_secs(12), body.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(
        response.starts_with(b"HTTP/1.1 408"),
        "{}",
        String::from_utf8_lossy(&response)
    );
    assert_eq!(
        api(fixture.api, "GET", "/version", Value::Null).await.0,
        200
    );
    body
}

pub(super) async fn preserve_snapshot() {
    let mut fixture = Fixture::new().await;
    let mut process = fixture.start().await;
    let mut ws = websocket_path(fixture.api, "/connections?interval=60000").await;
    ws.send(Message::Ping(b"before-first-frame".to_vec().into()))
        .await
        .unwrap();
    timeout(Duration::from_secs(2), receive_snapshot(&mut ws))
        .await
        .unwrap();
    fixture.stop(&mut process).await;
}

pub(super) async fn shared_rates() {
    let mut fixture = Fixture::new().await;
    let mut process = fixture.start().await;
    let mut live = flow(fixture.entry, b'E').await;
    let mut connections = websocket(fixture.api).await;
    assert_eq!(frame(&mut connections).await["connections"][0]["upload"], 4);
    let mut rates = websocket_path(fixture.api, "/traffic").await;
    let mut other_rates = websocket_path(fixture.api, "/traffic").await;
    let mut memory = websocket_path(fixture.api, "/memory").await;
    check_subscriptions(
        &mut live,
        &mut connections,
        &mut rates,
        &mut other_rates,
        &mut memory,
    )
    .await;
    check_traffic(&fixture, &mut process).await;
}

async fn check_subscriptions(
    live: &mut TcpStream,
    connections: &mut WebSocket,
    rates: &mut WebSocket,
    other_rates: &mut WebSocket,
    memory: &mut WebSocket,
) {
    check_flow(live, b'E').await;
    compare_samples(rates, other_rates).await;
    assert_eq!(frame(memory).await["inuse"], 0);
    assert!(frame(memory).await["inuse"].as_u64().unwrap() > 0);
    check_snapshot(connections).await;
}

async fn check_traffic(fixture: &Fixture, process: &mut Process) {
    let stream = TcpStream::connect(fixture.api).await.unwrap();
    let (mut sender, driver) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    let _driver = AbortOnDropHandle::new(tokio::spawn(driver));
    let response = sender.send_request(traffic_request()).await.unwrap();
    assert_eq!(response.status(), 200);
    let mut body = response.into_body();
    read_lines(&mut body).await;
    fixture.stop(process).await;
}

async fn traffic_sample(socket: &mut WebSocket) -> Value {
    timeout(Duration::from_secs(3), async {
        loop {
            let sample = frame(socket).await;
            if sample["upTotal"] == 8 {
                break sample;
            }
        }
    })
    .await
    .unwrap()
}

async fn compare_samples(rates: &mut WebSocket, other_rates: &mut WebSocket) {
    let rate = traffic_sample(rates).await;
    let other = traffic_sample(other_rates).await;
    assert_eq!(rate, other);
    assert_eq!(rate["upTotal"], 8);
    assert!(rate["up"].as_u64().unwrap() > 0);
}

async fn check_snapshot(connections: &mut WebSocket) {
    let snapshot = timeout(Duration::from_secs(3), async {
        loop {
            let snapshot = frame(connections).await;
            if snapshot["uploadTotal"] == 8 && snapshot["downloadTotal"] == 8 {
                break snapshot;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(snapshot["connections"][0]["upload"], 8);
    assert_eq!(snapshot["connections"][0]["download"], 8);
}

async fn read_lines(body: &mut hyper::body::Incoming) {
    for _ in 0..2 {
        let frame = timeout(Duration::from_secs(3), body.frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let bytes = frame.into_data().unwrap();
        assert_eq!(bytes.last(), Some(&b'\n'));
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["upTotal"], 8);
    }
}

pub(super) async fn save_failure() {
    let mut fixture = Fixture::new().await;
    let mut process = fixture.start().await;
    let mut logs = websocket_path(fixture.api, "/logs?level=warning").await;
    let mut structured = websocket_path(fixture.api, "/logs?level=error&format=structured").await;
    let cache_path = fixture.directory.path().join("cache.db");
    std::fs::create_dir(&cache_path).unwrap();
    check_failed_save(&fixture).await;
    verify_logs(&mut logs, &mut structured).await;
    assert_eq!(fixture.selected().await, "east");
    flow(fixture.entry, b'E').await;
    std::fs::remove_dir(cache_path).unwrap();
    fixture.select("west").await;
    flow(fixture.entry, b'W').await;
    fixture.stop(&mut process).await;
}

async fn check_failed_save(fixture: &Fixture) {
    let (status, _) = api(
        fixture.api,
        "PUT",
        "/proxies/outbound",
        json!({"name":"west"}),
    )
    .await;
    assert_eq!(status, 500);
}

async fn verify_logs(logs: &mut WebSocket, structured: &mut WebSocket) {
    let event = frame(logs).await;
    assert_eq!(event["type"], "error");
    assert!(
        event["payload"]
            .as_str()
            .unwrap()
            .contains("persist selector choice")
    );
    let event = frame(structured).await;
    assert_eq!(event["level"], "error");
    assert!(event["time"].is_string());
    assert_eq!(event["fields"], json!([]));
}

async fn receive_snapshot(ws: &mut WebSocket) {
    let mut pong = false;
    let mut snapshot = false;
    while !pong || !snapshot {
        match ws.next().await.unwrap().unwrap() {
            Message::Pong(bytes) => {
                assert_eq!(&bytes[..], b"before-first-frame");
                pong = true;
            }
            Message::Text(bytes) => {
                let frame: Value = serde_json::from_str(&bytes).unwrap();
                assert!(frame["connections"].is_array());
                snapshot = true;
            }
            message => panic!("unexpected frame: {message:?}"),
        }
    }
}

fn traffic_request() -> hyper::Request<Full<Bytes>> {
    hyper::Request::builder()
        .uri("/traffic")
        .header("Host", "localhost")
        .header("Authorization", format!("Bearer {SECRET}"))
        .body(Full::new(Bytes::new()))
        .unwrap()
}
