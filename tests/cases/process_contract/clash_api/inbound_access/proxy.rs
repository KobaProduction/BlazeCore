use super::*;

const TAGGED: &str = "/v1/inbound-access/edge";
const ALICE: (&str, &str) = ("alice", "secret-a");
const BOB: (&str, &str) = ("bob", "secret-b");

fn users() -> Value {
    json!([{"username":ALICE.0,"password":ALICE.1},{"username":BOB.0,"password":BOB.1}])
}

fn tagged() -> Fixture {
    let fixture = Fixture::new();
    fixture.write_entry(
        "edge",
        json!({"protocol":{"type":"mixed","managed_users":true}}),
    );
    let source = std::fs::read(&fixture.config).unwrap();
    let mut doc: Value = serde_json::from_slice(&source).unwrap();
    doc["managed_access"] = json!("tagged");
    doc["inbounds"] = json!({"edge":doc["inbounds"]["edge"]});
    std::fs::write(&fixture.config, doc.to_string()).unwrap();
    fixture
}

async fn socks(entry: SocketAddr, pair: (&str, &str), ok: bool) -> TcpStream {
    let mut io = TcpStream::connect(entry).await.unwrap();
    exchange(&mut io, &[5, 2, 0, 2], &[5, 2]).await;
    let (name, pass) = pair;
    let mut packet = vec![1, name.len() as u8];
    packet.extend(name.as_bytes());
    packet.push(pass.len() as u8);
    packet.extend(pass.as_bytes());
    exchange(&mut io, &packet, &[1, u8::from(!ok)]).await;
    io
}

fn address(port: u16) -> Vec<u8> {
    let mut dest = vec![1, 127, 0, 0, 1];
    dest.extend(port.to_be_bytes());
    dest
}

async fn connect(entry: SocketAddr, target: SocketAddr, pair: (&str, &str)) -> TcpStream {
    let mut io = socks(entry, pair, true).await;
    let mut packet = vec![5, 1, 0];
    packet.extend(address(target.port()));
    io.write_all(&packet).await.unwrap();
    let mut reply = [0; 10];
    timeout(Duration::from_secs(3), io.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply[..2], [5, 0]);
    io
}

fn basic((name, pass): (&str, &str)) -> String {
    format!("Basic {}", STANDARD.encode(format!("{name}:{pass}")))
}

async fn http(
    entry: SocketAddr,
    target: SocketAddr,
    pair: Option<(&str, &str)>,
    code: u16,
) -> TcpStream {
    let mut io = TcpStream::connect(entry).await.unwrap();
    let header = pair
        .map(|p| format!("Proxy-Authorization: {}\r\n", basic(p)))
        .unwrap_or_default();
    let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{header}\r\n");
    io.write_all(request.as_bytes()).await.unwrap();
    let mut reply = vec![];
    timeout(Duration::from_secs(3), async {
        while !reply.ends_with(b"\r\n\r\n") {
            reply.push(io.read_u8().await.unwrap());
            assert!(reply.len() < 4096);
        }
    })
    .await
    .unwrap();
    assert!(reply.starts_with(format!("HTTP/1.1 {code}").as_bytes()));
    io
}

async fn denied(entry: SocketAddr, tcp: SocketAddr, kind: &str, pair: (&str, &str)) {
    if kind != "http" {
        let mut io = TcpStream::connect(entry).await.unwrap();
        exchange(&mut io, &[5, 1, 0], &[5, 255]).await;
        closed(&mut socks(entry, pair, false).await).await;
    }
    if kind != "socks5" {
        http(entry, tcp, None, 407).await;
        http(entry, tcp, Some(pair), 407).await;
    }
}

async fn api(f: &Fixture, method: &str, path: &str, body: Value, code: u16) -> Value {
    let (status, response) = admin_at(&f.socket, method, path, body, &[AUTH]).await;
    assert_eq!(status, code, "{path} {response}");
    response
}

async fn traffic(f: &Fixture) -> Vec<Value> {
    let query = json!({"group_by":"detail","filter":{"inbound_tag":"edge"}});
    let result = api(f, "POST", "/v1/traffic", query, 200).await;
    assert!(!result.to_string().contains("secret-"));
    result["rows"].as_array().unwrap().clone()
}

async fn both_users(f: &Fixture, tcp: SocketAddr, kind: &str) {
    for pair in [ALICE, BOB] {
        if kind != "http" {
            let mut io = connect(f.entry, tcp, pair).await;
            exchange(&mut io, b"socks", b"socks").await;
        }
        if kind != "socks5" {
            let mut io = http(f.entry, tcp, Some(pair), 200).await;
            exchange(&mut io, b"http", b"http").await;
        }
    }
}

#[tokio::test]
async fn static_proxy_users_require_authentication_and_meter_each_method() {
    let (tcp, _, _echo) = echoes().await;
    for kind in ["socks5", "http", "mixed"] {
        let mut f = Fixture::new();
        f.write_entry("edge", json!({"protocol":{"type":kind,"users":users()}}));
        let _core = f.start().await;
        let caps = api(&f, "GET", "/v1/runtime/capabilities", Value::Null, 200).await;
        assert_eq!(caps["proxy_users"], 1);
        denied(f.entry, tcp, kind, (ALICE.0, BOB.1)).await;
        both_users(&f, tcp, kind).await;
        assert_static(&traffic(&f).await, kind);
    }
}

#[tokio::test]
async fn legacy_pair_and_intentionally_anonymous_mixed_still_work() {
    let (tcp, _, _echo) = echoes().await;
    {
        let mut f = Fixture::new();
        let protocol = json!({"type":"mixed","username":ALICE.0,"password":ALICE.1});
        f.write_entry("edge", json!({"protocol":protocol}));
        let _core = f.start().await;
        denied(f.entry, tcp, "mixed", BOB).await;
        exchange(&mut connect(f.entry, tcp, ALICE).await, b"a", b"a").await;
        exchange(&mut http(f.entry, tcp, Some(ALICE), 200).await, b"b", b"b").await;
    }
    let mut f = Fixture::new();
    f.write_entry("edge", json!({"protocol":{"type":"mixed"}}));
    let _core = f.start().await;
    exchange(&mut http(f.entry, tcp, None, 200).await, b"ok", b"ok").await;
    let mut io = TcpStream::connect(f.entry).await.unwrap();
    exchange(&mut io, &[5, 1, 0], &[5, 0]).await;
}

#[tokio::test]
async fn global_directory_accepts_standalone_proxy_grants() {
    let (tcp, _, _echo) = echoes().await;
    for kind in ["socks5", "http"] {
        let mut f = Fixture::new();
        let protocol = json!({"type":kind,"managed_users":true});
        f.write_entry("edge", json!({"protocol":protocol}));
        let _core = f.start().await;
        global_grant(&f, kind).await;
        let mut io = if kind == "http" {
            http(f.entry, tcp, Some(ALICE), 200).await
        } else {
            connect(f.entry, tcp, ALICE).await
        };
        exchange(&mut io, b"abc", b"abc").await;
        assert_eq!(traffic(&f).await[0]["subject_id"], "family");
        let clear = mutation(&f.get().await, json!({"op":"replace","grants":[]}));
        assert_eq!(f.post(clear).await.0, 200);
        closed(&mut io).await;
        denied(f.entry, tcp, kind, ALICE).await;
    }
}

async fn global_grant(f: &Fixture, kind: &str) {
    let mut grant = proxy_grant(FIRST, ALICE, "one");
    grant["credentials"][0]["protocol"] = json!(kind);
    grant["subject_id"] = json!("family");
    let body = mutation(&f.get().await, json!({"op":"upsert","grant":grant}));
    assert_eq!(f.post(body).await.0, 200);
}

#[tokio::test]
async fn static_http_forwards_without_credentials_and_rejects_duplicate_headers() {
    let (tcp, _, _echo) = echoes().await;
    let mut f = Fixture::new();
    f.write_entry("edge", json!({"protocol":{"type":"mixed","users":users()}}));
    let _core = f.start().await;
    let head = format!("GET http://{tcp}/test HTTP/1.1\r\nHost: {tcp}\r\n");
    let header = format!("Proxy-Authorization: {}\r\n", basic(ALICE));
    let request = format!("{head}{header}\r\n");
    let expected = format!("GET /test HTTP/1.1\r\nHost: {tcp}\r\nConnection: close\r\n\r\n");
    let mut io = TcpStream::connect(f.entry).await.unwrap();
    exchange(&mut io, request.as_bytes(), expected.as_bytes()).await;
    let duplicate = format!("{head}{header}{header}\r\n");
    let mut io = TcpStream::connect(f.entry).await.unwrap();
    exchange(&mut io, duplicate.as_bytes(), b"HTTP/1.1 407").await;
}

fn assert_static(rows: &[Value], kind: &str) {
    assert_eq!(rows.len(), if kind == "mixed" { 4 } else { 2 }, "{rows:?}");
    let mut subjects = std::collections::BTreeSet::new();
    for row in rows {
        let id = row["subject_id"].as_str().unwrap();
        assert!(id.starts_with("proxy-"));
        subjects.insert(id);
        let size = match row["protocol"].as_str().unwrap() {
            "socks5" => "5",
            "http" => "4",
            other => panic!("unexpected protocol {other}"),
        };
        assert_eq!(row["uplink_bytes"], size);
        assert_eq!(row["downlink_bytes"], size);
    }
    assert_eq!(subjects.len(), 2);
}

fn proxy_grant(subject: &str, pair: (&str, &str), device: &str) -> Value {
    grant_with_credentials(
        subject,
        json!([{"protocol":"mixed","username":pair.0,"password":pair.1,"device_id":device}]),
    )
}

async fn change(f: &Fixture, change: Value, code: u16) {
    let before = api(f, "GET", TAGGED, Value::Null, 200).await;
    let mut body = mutation(&before, change);
    body["generation"] = before["generation"].clone();
    let result = api(f, "POST", TAGGED, body, code).await;
    assert!(!result.to_string().contains("secret-"));
}

async fn provision(f: &Fixture) {
    let a = proxy_grant(FIRST, ALICE, "phone");
    let mut wrong = a.clone();
    wrong["credentials"][0]["protocol"] = json!("http");
    change(f, json!({"op":"upsert","grant":wrong}), 400).await;
    let b = proxy_grant(SECOND, BOB, "tablet");
    change(f, json!({"op":"replace","grants":[a,b]}), 200).await;
}

#[tokio::test]
async fn tagged_rotation_and_revocation_preserve_the_other_user() {
    let (tcp, _, _echo) = echoes().await;
    let mut f = tagged();
    let _core = f.start().await;
    denied(f.entry, tcp, "mixed", ALICE).await;
    provision(&f).await;
    let duplicate = proxy_grant(SECOND, (ALICE.0, BOB.1), "tablet");
    change(&f, json!({"op":"upsert","grant":duplicate}), 409).await;
    let mut a = connect(f.entry, tcp, ALICE).await;
    let mut b = http(f.entry, tcp, Some(BOB), 200).await;
    exchange(&mut a, b"phone", b"phone").await;
    exchange(&mut b, b"ok", b"ok").await;
    assert_managed(&traffic(&f).await);
    rotate_and_revoke(&f, tcp, &mut a).await;
    exchange(&mut b, b"alive", b"alive").await;
    assert_eq!(traffic(&f).await.len(), 3);
}

fn assert_managed(rows: &[Value]) {
    assert_eq!(rows.len(), 2, "{rows:?}");
    for (id, device, size) in [(FIRST, "phone", "5"), (SECOND, "tablet", "2")] {
        let row = rows.iter().find(|r| r["subject_id"] == id).unwrap();
        assert_eq!(row["device_id"], device);
        assert_eq!(row["uplink_bytes"], size);
        assert_eq!(row["downlink_bytes"], size);
        assert_eq!(row["active_connections"], 1);
    }
}

async fn rotate_and_revoke(f: &Fixture, tcp: SocketAddr, old: &mut TcpStream) {
    let next = (ALICE.0, "secret-c");
    let a = proxy_grant(FIRST, next, "phone");
    change(f, json!({"op":"upsert","grant":a}), 200).await;
    closed(old).await;
    denied(f.entry, tcp, "mixed", ALICE).await;
    let mut new = http(f.entry, tcp, Some(next), 200).await;
    exchange(&mut new, b"new", b"new").await;
    change(f, json!({"op":"revoke","subject":FIRST}), 200).await;
    closed(&mut new).await;
    denied(f.entry, tcp, "mixed", next).await;
}

async fn patch(f: &Fixture, edit: Value, status: u16) {
    let state = api(f, "GET", "/v1/runtime", Value::Null, 200).await;
    let body = json!({"epoch":state["epoch"],"generation":state["generation"],"changes":[edit]});
    let reply = api(f, "PATCH", "/v1/runtime/config", body, status).await;
    assert!(!reply.to_string().contains("secret-"));
}

#[tokio::test]
async fn static_mixed_update_is_atomic_and_never_opens_the_listener() {
    let (tcp, _, _echo) = echoes().await;
    let mut f = Fixture::new();
    f.write_entry("edge", json!({"protocol":{"type":"mixed","users":users()}}));
    let _core = f.start().await;
    let path = "/inbounds/edge/protocol/users";
    let mut old = connect(f.entry, tcp, ALICE).await;
    patch(&f, json!({"op":"remove","path":path}), 422).await;
    patch(&f, json!({"op":"set","path":path,"value":[]}), 422).await;
    exchange(&mut old, b"ok", b"ok").await;
    let value = json!([users()[1],{"username":"cam","password":"secret-c"}]);
    patch(&f, json!({"op":"set","path":path,"value":value}), 200).await;
    closed(&mut old).await;
    denied(f.entry, tcp, "mixed", ALICE).await;
    let mut new = http(f.entry, tcp, Some(("cam", "secret-c")), 200).await;
    exchange(&mut new, b"new", b"new").await;
}

#[tokio::test]
async fn mixed_http2_streams_are_individually_revocable() {
    use super::http2::{assert_h2_data, basic_connect, open_h2_client};
    use ::http::StatusCode;
    let (tcp, _, _echo) = echoes().await;
    let mut f = tagged();
    let _core = f.start().await;
    provision(&f).await;
    let (mut h2, _driver) = open_h2_client(TcpStream::connect(f.entry).await.unwrap()).await;
    let dest = tcp.to_string();
    let (mut a, mut ar) = basic_connect(&mut h2, &dest, "alice:secret-a", StatusCode::OK).await;
    let (mut b, mut br) = basic_connect(&mut h2, &dest, "bob:secret-b", StatusCode::OK).await;
    a.send_data(Bytes::from_static(b"phone"), false).unwrap();
    assert_h2_data(&mut ar, b"phone").await;
    change(&f, json!({"op":"revoke","subject":FIRST}), 200).await;
    let next = timeout(Duration::from_secs(3), ar.data()).await.unwrap();
    assert!(matches!(next, None | Some(Err(_))));
    b.send_data(Bytes::from_static(b"ok"), false).unwrap();
    assert_h2_data(&mut br, b"ok").await;
    assert_eq!(traffic(&f).await.len(), 2);
}

#[tokio::test]
async fn socks_udp_association_is_metered_and_revocable() {
    let (_, udp, _echo) = echoes().await;
    let mut f = tagged();
    let _core = f.start().await;
    provision(&f).await;
    let mut io = socks(f.entry, ALICE, true).await;
    let relay = association(&mut io).await;
    udp_exchange(relay, udp.port()).await;
    assert_udp(&traffic(&f).await);
    change(&f, json!({"op":"revoke","subject":FIRST}), 200).await;
    closed(&mut io).await;
}

async fn association(io: &mut TcpStream) -> u16 {
    io.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
    let mut reply = [0; 10];
    timeout(Duration::from_secs(3), io.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply[..4], [5, 0, 0, 1]);
    u16::from_be_bytes([reply[8], reply[9]])
}

fn assert_udp(rows: &[Value]) {
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["subject_id"], FIRST);
    assert_eq!(rows[0]["uplink_bytes"], "3");
    assert_eq!(rows[0]["downlink_bytes"], "3");
}

async fn udp_exchange(relay: u16, port: u16) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut data = vec![0, 0, 0];
    data.extend(address(port));
    data.extend(b"udp");
    socket
        .send_to(&data, (Ipv4Addr::LOCALHOST, relay))
        .await
        .unwrap();
    let mut reply = [0; 128];
    let (n, _) = timeout(Duration::from_secs(3), socket.recv_from(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply[..n], data);
}
