use super::*;

pub(super) async fn report_skipped() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_stand, proxy, controller) =
        start_case(|proxy, controller| skipped_config(proxy, controller, &origin)).await;

    timeout(TIMEOUT, observe_skipped(proxy, controller, &origin))
        .await
        .expect(
            "short TCP upload did not report the skipped boundary and complete the reverse path",
        );
}

pub(super) async fn report_boundaries() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_stand, proxy, controller) =
        start_case(|proxy, controller| boundaries_config(proxy, controller, &origin)).await;
    let finished = json!({"reached": 1, "skipped": 1});
    timeout(
        TIMEOUT,
        observe_boundaries(proxy, controller, &origin, &finished),
    )
    .await
    .expect("TCP half-close did not preserve the reverse response");

    let closed = connections_snapshot_after_close(controller).await;
    assert_eq!(closed[FIELD], finished);
}

const SHORT: &[u8] = b"short";
const REPLY: &[u8] = b"reply after upload EOF";
const SKIPPED: &str = "anti_dpi strategy=tcp_write_split event=write_skipped reason=stream_ended remaining_boundaries=1";
const FIELD: &str = "blazecoreTcpWriteBoundaries";

fn skipped_config(
    proxy: SocketAddr,
    controller: SocketAddr,
    origin: &tokio::net::TcpListener,
) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {
            "split": {"strategy": "tcp_write_split", "first_write_bytes": 32}
        }}},
        {"clash_api_address": controller, "secret": SECRET, "connection_notes": true},
        {"address": proxy, "protocol": {"type": "socks"}, "sniff": false, "rules": [{
            "conditions": {"domain": [PROTECTED]},
            "anti_dpi": "split",
            "override_address": origin.local_addr().unwrap()
        }]},
    ])
}

fn boundaries_config(
    proxy: SocketAddr,
    controller: SocketAddr,
    origin: &tokio::net::TcpListener,
) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {
            "split": {"strategy": "tcp_write_split", "first_write_bytes": 3,
                      "additional_write_boundaries": [32]}
        }}},
        {"clash_api_address": controller, "secret": SECRET},
        {"address": proxy, "protocol": {"type": "socks"}, "sniff": false, "rules": [{
            "conditions": {"domain": [PROTECTED]},
            "anti_dpi": "split",
            "override_address": origin.local_addr().unwrap()
        }]},
    ])
}

fn assert_live(snapshot: &Value, expected: Option<&Value>) {
    let [flow] = snapshot["connections"].as_array().unwrap().as_slice() else {
        panic!("expected one live stream: {snapshot}");
    };
    assert_eq!(flow["metadata"]["network"], "tcp");
    assert!(flow.get("notes").is_none());
    assert_eq!(snapshot.get(FIELD), expected);
    assert_eq!(flow.get(FIELD), expected);
}

async fn observe_skipped(
    proxy: SocketAddr,
    controller: SocketAddr,
    origin: &tokio::net::TcpListener,
) {
    let mut client = socks_connection(proxy, PROTECTED).await;
    let (mut upstream, _) = origin.accept().await.unwrap();
    client.write_all(SHORT).await.unwrap();
    client.shutdown().await.unwrap();
    let mut upload = Vec::new();
    upstream.read_to_end(&mut upload).await.unwrap();
    assert_eq!(upload, SHORT);
    let snapshot = wait_for_skipped(controller).await;
    assert_skipped_notes(&snapshot);
    send_reply(&mut upstream, &mut client).await;
}

async fn wait_for_skipped(controller: SocketAddr) -> Vec<Value> {
    // The origin keeps its write half open while the controller observes
    // shutdown of the other direction, before the final flow is removed.
    loop {
        let snapshot = connections(controller).await;
        if snapshot.iter().any(|flow| {
            flow["notes"]
                .as_array()
                .is_some_and(|notes| notes.iter().any(|note| note["text"] == SKIPPED))
        }) {
            break snapshot;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn send_reply(upstream: &mut tokio::net::TcpStream, client: &mut tokio::net::TcpStream) {
    upstream.write_all(REPLY).await.unwrap();
    upstream.shutdown().await.unwrap();
    let mut download = Vec::new();
    client.read_to_end(&mut download).await.unwrap();
    assert_eq!(download, REPLY);
}

async fn observe_boundaries(
    proxy: SocketAddr,
    controller: SocketAddr,
    origin: &tokio::net::TcpListener,
    finished: &Value,
) {
    let mut client = socks_connection(proxy, PROTECTED).await;
    let (mut upstream, _) = origin.accept().await.unwrap();
    assert_live(&connections_snapshot(controller).await, None);

    client.write_all(SHORT).await.unwrap();
    let mut upload = [0; SHORT.len()];
    upstream.read_exact(&mut upload).await.unwrap();
    assert_eq!(upload.as_slice(), SHORT);
    assert_live(
        &connections_snapshot(controller).await,
        Some(&json!({"reached": 1, "skipped": 0})),
    );
    check_shutdown(&mut client, &mut upstream, controller, finished).await;
    send_reply(&mut upstream, &mut client).await;
}

async fn check_shutdown(
    client: &mut tokio::net::TcpStream,
    upstream: &mut tokio::net::TcpStream,
    controller: SocketAddr,
    finished: &Value,
) {
    client.shutdown().await.unwrap();
    assert_eq!(upstream.read(&mut [0]).await.unwrap(), 0);
    let live = wait_for_connections_snapshot(controller, |snapshot| {
        snapshot[FIELD]["skipped"].as_u64().unwrap_or_default() > 0
    })
    .await
    .expect("the live stream did not report the skipped write boundary");
    assert_live(&live, Some(finished));
}

fn assert_skipped_notes(snapshot: &[Value]) {
    check_notes(
        snapshot,
        "tcp",
        true,
        &[
            "anti_dpi strategy=tcp_write_split event=selected",
            "anti_dpi strategy=tcp_write_split event=prepared write_boundaries=1",
            SKIPPED,
        ],
    );
}
