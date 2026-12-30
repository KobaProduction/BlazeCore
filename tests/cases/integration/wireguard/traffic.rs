use super::*;
#[path = "diagnostic_failures.rs"]
mod diagnostic_failures;
#[path = "diagnostics.rs"]
mod diagnostics;
#[path = "reassignment.rs"]
mod reassignment;
use std::time::{SystemTime, UNIX_EPOCH};

async fn bind_shared(path: &Path) {
    ready(path).await;
    let mut unauthorized = control_request(TRAFFIC, None);
    unauthorized.headers_mut().remove("Authorization");
    assert_eq!(send_control(path, unauthorized).await.0, 401);
    let mut browser = control_request(TRAFFIC, None);
    browser
        .headers_mut()
        .insert("Origin", "https://invalid.example".parse().unwrap());
    assert_eq!(send_control(path, browser).await.0, 403);
    let runtime = get(path, "/v1/runtime").await;
    let body =
        json!({"subject_id":"family","epoch":runtime["epoch"],"generation":runtime["generation"]});
    let mut req = control_request("/v1/inbound-access/shared/subject", Some(body));
    *req.method_mut() = hyper::Method::PUT;
    let (status, data) = send_control(path, req).await;
    assert_eq!(status, 200, "{data}");
}

async fn upload(endpoint: Value) -> io::Result<()> {
    let mut ports = PortHelper::new();
    let (_, entry) = ports.get_localhost_listener_port();
    let client = json!({"client_group":"wg","client_chains":[endpoint]});
    let _client = support::start(&json!([client, config::socks(entry)]))?;
    ports.wait_for_all_ports().await?;
    let (_source, _sink) = Flow::open_tcp(entry).await?;
    Ok(())
}

async fn shared(path: &Path, port: u16, protocol: Value) -> io::Result<()> {
    bind_shared(path).await;
    upload(json!({"address":format!("127.0.0.1:{port}"),"protocol":protocol})).await?;
    let page = post(
        path,
        TRAFFIC,
        json!({"group_by":"detail","filter":{"protocol":"shadowsocks"}}),
        200,
    )
    .await;
    let row = &page["rows"][0];
    assert_eq!(row["subject_id"], "family", "{page}");
    assert!(row["device_id"].is_null());
    assert_eq!(row["uplink_bytes"], "4");
    Ok(())
}

#[tokio::test]
async fn shared_shadowsocks_has_no_synthetic_device() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = control_path(directory.path());
    let socket = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = socket.local_addr()?.port();
    let protocol = json!({"type":"shadowsocks","cipher":"aes-256-gcm","password":"test-ss-only"});
    let mut endpoint = config::server(port);
    endpoint["name"] = json!("shared");
    endpoint["address"] = json!(format!("127.0.0.1:{port}"));
    endpoint["protocol"] = protocol.clone();
    let config = json!([{"clash_api_path":path,"secret":SECRET,"management_api":true}, endpoint]);
    drop(socket);
    let _server = support::start(&config)?;
    timeout(Duration::from_secs(30), shared(&path, port, protocol)).await?
}

#[path = "managed_protocols.rs"]
mod managed_protocols;

const TRAFFIC: &str = "/v1/traffic";
const ACCESS: &str = "/v1/inbound-access";
const SUBJECT: &str = "963aad48-3783-43c0-947a-a30c81733cfc";
const A: &str = "09099e39-6a7f-4ca6-9207-095bbbd17a09";
const B: &str = "3204c50f-d825-4483-acda-1a58805ab310";

pub(super) fn bytes(row: &Value, field: &str) -> u64 {
    row[field].as_str().unwrap().parse().unwrap()
}

fn labeled(n: u8, host: u8, device: &str, id: &str) -> Value {
    let mut entry = peer(n, host);
    entry["subject_id"] = json!("family");
    entry["device_id"] = json!(device);
    entry["peer_id"] = json!(id);
    entry
}

async fn read_peer(path: &Path, state: &Value) -> Value {
    let filter = json!({"server_id":state["server_id"],"peer_id":"p1"});
    let query = json!({"group_by":"detail","filter":filter});
    let page = post(path, TRAFFIC, query, 200).await;
    assert!(!page.to_string().contains(&config::public(42)));
    assert_eq!(page["rows"].as_array().unwrap().len(), 1, "{page}");
    let row = &page["rows"][0];
    assert_eq!(row["subject_id"], "family");
    assert_eq!(row["device_id"], "phone");
    assert_peer_metrics(row);
    row.clone()
}

fn assert_peer_metrics(row: &Value) {
    assert_eq!(row["byte_basis"], "inner_ip");
    assert!(row["active_connections"].is_null());
    assert!(row["last_activity_ms"].is_number());
    assert!(bytes(row, "uplink_bytes") > 5);
    assert!(bytes(row, "downlink_bytes") > 1);
}

async fn rotate(path: &Path, uri: &str, state: &Value, port: u16, awg: bool) -> io::Result<Value> {
    let first = read_peer(path, state).await;
    let add = json!([labeled(46, 2, "phone", "p1")]);
    let body = change(state, add, json!([config::public(42)]));
    let state = post(path, uri, body, 200).await;
    let mut rotated = Flow::start(port, awg, 46, 2).await?;
    rotated.round_trip(80).await?;
    let after = read_peer(path, &state).await;
    assert_eq!(first["id"], after["id"]);
    assert!(bytes(&after, "uplink_bytes") > bytes(&first, "uplink_bytes"));
    final_counts(path, uri, &state, rotated).await
}

async fn final_counts(
    path: &Path,
    uri: &str,
    state: &Value,
    mut rotated: Flow,
) -> io::Result<Value> {
    let revoke = change(
        state,
        json!([]),
        json!([config::public(46), config::public(44), config::public(48)]),
    );
    post(path, uri, revoke, 200).await;
    let final_row = read_peer(path, state).await;
    rotated.denied().await?;
    let again = read_peer(path, state).await;
    assert_eq!(final_row["uplink_bytes"], again["uplink_bytes"]);
    assert_eq!(final_row["downlink_bytes"], again["downlink_bytes"]);
    Ok(final_row)
}

async fn one_datagram(port: u16, awg: bool) -> io::Result<()> {
    let mut ports = PortHelper::new();
    let (_, entry) = ports.get_localhost_listener_port();
    let client = Flow::client_config(port, awg, 48, 8);
    let _process = support::start(&json!([client, config::socks(entry)]))?;
    ports.wait_for_all_ports().await?;
    let udp = Socks5UdpAssociation::connect("127.0.0.1", entry).await?;
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let target = support::target(false, sink.local_addr()?.port());
    let datagram = encode_udp_datagram(&SocksDestination::Ip(target), b"one")?;
    udp.socket().send_to(&datagram, udp.relay_addr()).await?;
    let mut bytes = [0; 64];
    let (size, origin) = sink.recv_from(&mut bytes).await?;
    assert_eq!(&bytes[..size], b"one");
    sink.send_to(b"echo", origin).await?;
    let (size, _) = udp.socket().recv_from(&mut bytes).await?;
    assert!(bytes[..size].ends_with(b"echo"));
    Ok(())
}

async fn check_datagram(path: &Path, state: &Value) {
    let filter = json!({"server_id":state["server_id"],"peer_id":"p3"});
    let page = post(
        path,
        TRAFFIC,
        json!({"group_by":"peer","filter":filter}),
        200,
    )
    .await;
    // Exactly one inner IPv4 header (20), UDP header (8) and payload each way.
    assert_eq!(page["rows"][0]["uplink_bytes"], "31", "{page}");
    assert_eq!(page["rows"][0]["downlink_bytes"], "32", "{page}");
}

async fn datagram_logs(path: &Path, server: &Value, port: u16, awg: bool) -> io::Result<()> {
    let mut logs = diagnostics::subscribe(path, server, "p3", "trace").await;
    one_datagram(port, awg).await?;
    diagnostics::peer(&mut logs, server).await;
    Ok(())
}

async fn check_server(path: &Path, server: &Value, port: u16) -> io::Result<()> {
    let awg = server["protocol"] == "amneziawg";
    let uri = format!("{ROOT}/{}", server["server_id"].as_str().unwrap());
    let state = provision_peers(path, &uri).await;
    datagram_logs(path, server, port, awg).await?;
    check_datagram(path, &state).await;
    let mut logs = diagnostics::subscribe(path, server, "p2", "info").await;
    let mut first = Flow::start(port, awg, 42, 2).await?;
    let mut second = Flow::start(port, awg, 44, 4).await?;
    first.round_trip(14).await?;
    second.round_trip(23).await?;
    diagnostics::tcp(&mut logs, server).await;
    drop(logs);
    let state = reload_live(path, &uri, &state, first, port, awg).await?;
    let row = rotate(path, &uri, &state, port, awg).await?;
    assert_eq!(row["inbound_tag"], server["tag"]);
    assert_eq!(row["protocol"], server["protocol"]);
    Ok(())
}

async fn provision_peers(path: &Path, uri: &str) -> Value {
    let state = get(path, uri).await;
    let add = json!([
        labeled(42, 2, "phone", "p1"),
        labeled(44, 4, "tablet", "p2"),
        labeled(48, 8, "phone", "p3")
    ]);
    post(path, uri, change(&state, add, json!([])), 200).await
}

async fn reload_live(
    path: &Path,
    uri: &str,
    state: &Value,
    flow: Flow,
    port: u16,
    awg: bool,
) -> io::Result<Value> {
    let before = read_peer(path, state).await;
    let version = json!({"epoch":state["epoch"],"generation":state["generation"]});
    post(path, "/v1/runtime/reload", version.clone(), 200).await;
    post(path, TRAFFIC, version, 409).await;
    let current = get(path, uri).await;
    assert_eq!(current["peers"], state["peers"]);
    // A file reload restarts the provider. Reconnect with the same logical peer and key.
    let retained = read_peer(path, &current).await;
    assert!(bytes(&retained, "uplink_bytes") >= bytes(&before, "uplink_bytes"));
    drop(flow);
    let mut reconnected = Flow::start(port, awg, 42, 2).await?;
    reconnected.round_trip(65).await?;
    let after = read_peer(path, &current).await;
    assert_eq!(before["id"], after["id"]);
    assert!(bytes(&after, "uplink_bytes") > bytes(&retained, "uplink_bytes"));
    Ok(current)
}

async fn check_totals(path: &Path) {
    let page = post(path, TRAFFIC, json!({"group_by":"detail"}), 200).await;
    let rows = page["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 12, "{page}");
    let total = get(path, TRAFFIC).await;
    let subjects = post(path, TRAFFIC, json!({"group_by":"subject"}), 200).await;
    assert_eq!(subjects["rows"].as_array().unwrap().len(), 1);
    for field in ["uplink_bytes", "downlink_bytes"] {
        let sum: u64 = rows.iter().map(|row| bytes(row, field)).sum();
        assert_eq!(sum, bytes(&total["rows"][0], field));
        assert_eq!(sum, bytes(&subjects["rows"][0], field));
    }
    let devices = post(path, TRAFFIC, json!({"group_by":"device"}), 200).await;
    assert_eq!(devices["rows"].as_array().unwrap().len(), 2);
    check_reload(path, &page, &total).await;
}

async fn check_reload(path: &Path, page: &Value, total: &Value) {
    let reload = json!({"epoch":page["epoch"],"generation":page["generation"]});
    post(path, "/v1/runtime/reload", reload.clone(), 200).await;
    post(path, TRAFFIC, reload, 409).await;
    assert_eq!(
        get(path, TRAFFIC).await["rows"][0]["uplink_bytes"],
        total["rows"][0]["uplink_bytes"]
    );
}

async fn tunnels(path: &Path, ports: [u16; 4]) -> io::Result<()> {
    let listing = discover(path).await;
    let servers = listing["servers"].as_array().unwrap();
    assert_eq!(servers.len(), 4);
    for server in servers {
        let index = server["tag"]
            .as_str()
            .unwrap()
            .strip_prefix("edge-")
            .unwrap();
        check_server(path, server, ports[index.parse::<usize>().unwrap()]).await?;
    }
    check_totals(path).await;
    Ok(())
}

#[tokio::test]
async fn four_servers_rotate_and_retain_totals() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = control_path(directory.path());
    let sockets: [_; 4] = std::array::from_fn(|_| UdpSocket::bind("127.0.0.1:0").unwrap());
    let ports = sockets.each_ref().map(|s| s.local_addr().unwrap().port());
    let mut config = vec![json!({"clash_api_path":path,"secret":SECRET,"management_api":true})];
    for (index, port) in ports.into_iter().enumerate() {
        let mut endpoint = server(port, index >= 2);
        endpoint["name"] = json!(format!("edge-{index}"));
        config.push(endpoint);
    }
    drop(sockets);
    let _server = support::start(&json!(config))?;
    timeout(Duration::from_secs(90), tunnels(&path, ports)).await?
}

async fn open(entry: u16, key: &str, payload: &[u8]) -> io::Result<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut source = TcpStream::connect(("127.0.0.1", entry)).await?;
    let mut request = vec![0];
    request.extend(uuid::Uuid::parse_str(key).unwrap().as_bytes());
    request.extend([0, 1]);
    request.extend(listener.local_addr()?.port().to_be_bytes());
    request.extend([1, 127, 0, 0, 1]);
    source.write_all(&request).await?;
    source.write_all(payload).await?;
    let (mut sink, _) = listener.accept().await?;
    let mut got = vec![0; payload.len()];
    sink.read_exact(&mut got).await?;
    assert_eq!(got, payload);
    sink.write_all(b"ack").await?;
    let mut reply = [0; 5];
    source.read_exact(&mut reply).await?;
    assert_eq!(&reply, b"\0\0ack");
    Ok((source, sink))
}

async fn ready(path: &Path) {
    while request(path, "/v1/runtime", None).await.0 == 503 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        get(path, "/v1/runtime/capabilities").await["traffic_stats"],
        1
    );
}

async fn grant(path: &Path) -> Value {
    ready(path).await;
    let state = get(path, ACCESS).await;
    let expires = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 180;
    let credentials =
        json!([{"protocol":"vless","uuid":A,"device_id":"phone"},{"protocol":"vless","uuid":B}]);
    let grant = json!({"subject":SUBJECT,"subject_id":"family","credentials":credentials,"expires_at":expires});
    let body = json!({"epoch":state["epoch"],"revision":0,"change":{"op":"upsert","grant":grant}});
    let mut leaked = body.clone();
    leaked["change"]["grant"]["credentials"][0]["device_id"] = json!(A);
    post(path, ACCESS, leaked, 400).await;
    post(path, ACCESS, body, 200).await;
    state
}

async fn proxy(path: &Path, port: u16) -> io::Result<()> {
    let state = grant(path).await;
    diagnostics::access(path).await;
    let mut logs = diagnostics::Stream::start(path, "/logs?channel=traffic&device_id=phone").await;
    let (mut a, _sink) = open(port, A, b"hello").await?;
    let _b = open(port, B, b"two").await?;
    check_proxy(path).await;
    let revoke =
        json!({"epoch":state["epoch"],"revision":1,"change":{"op":"revoke","subject":SUBJECT}});
    post(path, ACCESS, revoke, 200).await;
    assert_eq!(a.read(&mut [0]).await.unwrap_or_default(), 0);
    diagnostics::proxy(&mut logs).await;
    let total = get(path, TRAFFIC).await;
    assert_eq!(total["rows"][0]["uplink_bytes"], "8");
    Ok(())
}

async fn check_proxy(path: &Path) {
    assert_eq!(get(path, TRAFFIC).await["rows"][0]["active_connections"], 2);
    invalid_queries(path).await;
    check_pages(path).await;
}

async fn invalid_queries(path: &Path) {
    post(path, TRAFFIC, json!({"limit":1025}), 400).await;
    post(path, TRAFFIC, json!({"after":1}), 400).await;
    post(path, TRAFFIC, json!({"epoch":"another-instance"}), 409).await;
}

async fn check_pages(path: &Path) {
    let page = post(path, TRAFFIC, json!({"group_by":"detail","limit":1}), 200).await;
    assert!(!page.to_string().contains(A));
    let row = &page["rows"][0];
    assert_eq!(row["subject_id"], "family", "{page}");
    assert_eq!(row["device_id"], "phone");
    assert_eq!(row["protocol"], "vless");
    assert_eq!(row["byte_basis"], "relay_payload");
    assert_eq!(row["uplink_bytes"], "5");
    assert_eq!(row["downlink_bytes"], "3");
    shared_page(path, &page).await;
}

async fn shared_page(path: &Path, page: &Value) {
    let next = json!({"group_by":"detail","after":page["next_after"],"epoch":page["epoch"],"generation":page["generation"]});
    let page = post(path, TRAFFIC, next, 200).await;
    assert_eq!(page["rows"][0]["device_id"], Value::Null);
    assert_eq!(page["rows"][0]["uplink_bytes"], "3");
    assert!(page["next_after"].is_null());
}

#[tokio::test]
async fn grant_devices_and_shared_credential() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = control_path(directory.path());
    let socket = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = socket.local_addr()?.port();
    let config = json!([{"clash_api_path":path,"secret":SECRET,"management_api":true},
        {"name":"managed","address":format!("127.0.0.1:{port}"),"protocol":{"type":"vless","managed_users":true}}]);
    drop(socket);
    let _server = support::start(&config)?;
    timeout(Duration::from_secs(20), proxy(&path, port)).await?
}
