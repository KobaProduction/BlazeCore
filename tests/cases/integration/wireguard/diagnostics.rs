use super::*;

pub(super) struct Stream {
    body: hyper::body::Incoming,
    buffer: Vec<u8>,
    _connection: AbortOnDropHandle<Result<(), hyper::Error>>,
}

impl Stream {
    pub(super) async fn start(path: &Path, uri: &str) -> Self {
        let stream = control_stream(path).await;
        let (mut client, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        let task = AbortOnDropHandle::new(tokio::spawn(connection));
        let response = client
            .send_request(control_request(uri, None))
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        Self {
            body: response.into_body(),
            buffer: Vec::new(),
            _connection: task,
        }
    }

    pub(super) async fn read(&mut self) -> Value {
        loop {
            if let Some(end) = self.buffer.iter().position(|byte| *byte == b'\n') {
                let frame = self.buffer.drain(..=end).collect::<Vec<_>>();
                let event: Value = serde_json::from_slice(&frame).unwrap();
                assert!(!event.to_string().contains(SECRET));
                return event;
            }
            let frame = self.body.frame().await.unwrap().unwrap();
            self.buffer.extend(frame.into_data().unwrap());
            assert!(self.buffer.len() <= 65536);
        }
    }
}

pub(super) async fn access(path: &Path) {
    let uri = "/logs?channel=traffic";
    let mut missing = control_request(uri, None);
    missing.headers_mut().remove("Authorization");
    assert_eq!(send_control(path, missing).await.0, 401);
    let mut browser = control_request(uri, None);
    browser
        .headers_mut()
        .insert("Origin", "https://invalid.example".parse().unwrap());
    assert_eq!(send_control(path, browser).await.0, 403);
    for (param, status) in [("token=x", 403), ("devcie=x", 400)] {
        let endpoint = format!("{uri}&{param}");
        assert_eq!(request(path, &endpoint, None).await.0, status);
    }
    check_core(path).await;
}

async fn check_core(path: &Path) {
    assert_eq!(
        get(path, "/v1/runtime/capabilities").await["log_channels"],
        1
    );
    let mut core = Stream::start(path, "/logs?channel=core").await;
    let state = core.read().await;
    assert_eq!(state["event"], "runtime_state");
    assert_eq!(state["ready"], true);
}

pub(super) async fn proxy(stream: &mut Stream) {
    let route = stream.read().await;
    assert_eq!(route["identity"]["device_id"], "phone");
    assert_eq!(route["identity"]["subject_id"], "family");
    assert_eq!(route["data"]["event"], "route_selected");
    assert!(route["data"].get("destination").is_none());
    assert!(!route.to_string().contains(A));
    let end = stream.read().await;
    assert_eq!(end["trace_id"], route["trace_id"]);
    assert_eq!(end["data"]["event"], "flow_closed");
    assert_eq!(end["data"]["uplink_bytes"], 5);
    assert_eq!(end["data"]["downlink_bytes"], 3);
    assert_eq!(end["data"]["close_reason"], "access_revoked");
    assert_eq!(end["data"]["cancelled"], true);
}

pub(super) async fn subscribe(path: &Path, server: &Value, peer: &str, level: &str) -> Stream {
    let id = server["server_id"].as_str().unwrap();
    let uri = format!("/logs?channel=traffic&level={level}&peer_id={peer}&server_id={id}");
    Stream::start(path, &uri).await
}

fn identity(event: &Value, server: &Value, peer: &str, device: &str) {
    let key = &event["identity"];
    assert_eq!(key["server_id"], server["server_id"]);
    assert_eq!(key["protocol"], server["protocol"]);
    assert_eq!(key["inbound_tag"], server["tag"]);
    assert_eq!(key["subject_id"], "family");
    assert_eq!(key["device_id"], device);
    assert_eq!(key["peer_id"], peer);
}

pub(super) async fn tcp(stream: &mut Stream, server: &Value) {
    let route = stream.read().await;
    identity(&route, server, "p2", "tablet");
    assert_eq!(route["data"]["event"], "route_selected");
    assert_eq!(route["data"]["network"], "tcp");
}

pub(super) async fn peer(stream: &mut Stream, server: &Value) {
    let mut transfers = Vec::new();
    let mut routed = false;
    while !routed || transfers.len() < 2 {
        let event = stream.read().await;
        identity(&event, server, "p3", "phone");
        match event["data"]["event"].as_str().unwrap() {
            "peer_transfer" => transfers.push(event),
            "route_selected" => {
                assert_eq!(event["data"]["network"], "udp");
                routed = true;
            }
            _ => {}
        }
    }
    assert_eq!(transfers[0]["data"]["uplink_bytes"], 31);
    assert_eq!(transfers[1]["trace_id"], transfers[0]["trace_id"]);
    assert_eq!(transfers[1]["data"]["downlink_bytes"], 32);
}
