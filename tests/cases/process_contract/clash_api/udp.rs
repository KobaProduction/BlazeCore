use super::*;
use blazecore_test_support::{
    socks5::Socks5UdpAssociation,
    test_servers::{start_udp_echo_server_with_suffix, start_udp_response_server},
};
use std::sync::{Arc, Mutex};
type Received = (&'static str, Vec<u8>);
type DatagramLog = Arc<Mutex<Vec<Received>>>;

pub(super) async fn rotate_paths() {
    timeout(Duration::from_secs(30), rotate()).await.unwrap();
}

pub(super) async fn pin_paths() {
    let mut fixture = Fixture::new().await;
    let received = Arc::new(Mutex::new(Vec::new()));
    let endpoint = |name: &'static str| {
        let received = received.clone();
        start_udp_response_server("0.0.0.0", 0, move |payload, _| {
            received.lock().unwrap().push((name, payload.to_vec()));
            [payload, name.as_bytes()].concat()
        })
    };
    let direct = endpoint("direct").await.unwrap();
    let relay = endpoint("relay").await.unwrap();
    let target = SocketAddr::from(([127, 0, 0, 1], direct.local_addr().port()));
    configure_pin(&mut fixture, relay.local_addr().port());
    let mut process = fixture.start().await;
    let _flows = check_pinned(&fixture, target).await;
    fixture.stop(&mut process).await;
    assert_datagrams(&received);
}

async fn check_pinned(
    fixture: &Fixture,
    target: std::net::SocketAddr,
) -> [Socks5UdpAssociation; 3] {
    let chained = open_chain(fixture, target).await;
    let chained_id = chain_id(fixture, &chained).await;
    let direct = open_direct(fixture, &chained, target).await;
    let rejected = reject_udp(fixture, target).await;
    assert_pinned(&direct, &chained, target).await;
    verify_snapshot(fixture, &direct, chained_id).await;
    [chained, direct, rejected]
}

fn configure_pin(fixture: &mut Fixture, relay_port: u16) {
    let (prefix_reservation, prefix) = reserve_address();
    let (last_reservation, last) = reserve_address();
    let protocol =
        json!({"type":"vless","user_id":"550e8400-e29b-41d4-a716-446655440000","udp_enabled":true});
    fixture.outbound_mut()["client_chains"] = json!([
        {"name":"east","chain":[
            {"name":"udp-prefix","address":prefix.to_string(),"protocol":{"type":"socks"}},
            {"name":"udp-exit","address":last.to_string(),"protocol":protocol}
        ]},
        {"name":"west","protocol":{"type":"direct"}},
        {"name":"tcp-only","address":"192.0.2.1:80","protocol":{"type":"http"}}
    ]);
    fixture.config.as_array_mut().unwrap().extend([
        json!({"address":format!("0.0.0.0:{}",prefix.port()),"protocol":{"type":"socks"}}),
        json!({"address":format!("0.0.0.0:{}",last.port()),"protocol":protocol,"rules":[
            {"mask":"0.0.0.0/0","action":"allow","override_address":format!("127.0.0.1:{}",relay_port)}
        ]}),
    ]);
    drop((prefix_reservation, last_reservation));
}

async fn open_chain(fixture: &Fixture, target: std::net::SocketAddr) -> Socks5UdpAssociation {
    let chained = Socks5UdpAssociation::connect("127.0.0.1", fixture.entry.port())
        .await
        .unwrap();
    assert_eq!(chained.send_to(target, b"one").await.unwrap(), b"onerelay");
    chained
}

async fn chain_id(fixture: &Fixture, chained: &Socks5UdpAssociation) -> Value {
    let snapshot = api(fixture.api, "GET", "/connections", Value::Null).await.1;
    let source_port = chained.socket().local_addr().unwrap().port().to_string();
    let flow = snapshot["connections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|flow| {
            flow["metadata"]["network"] == "udp"
                && flow["metadata"]["sourcePort"] == source_port
                && flow["metadata"]["inboundName"] == "local-socks"
        })
        .unwrap();
    assert_eq!(
        flow["chains"],
        json!(["udp-exit", "udp-prefix", "outbound"])
    );
    flow["id"].clone()
}

async fn open_direct(
    fixture: &Fixture,
    chained: &Socks5UdpAssociation,
    target: std::net::SocketAddr,
) -> Socks5UdpAssociation {
    fixture.select("west").await;
    let direct = Socks5UdpAssociation::connect("127.0.0.1", fixture.entry.port())
        .await
        .unwrap();
    assert_eq!(direct.send_to(target, b"two").await.unwrap(), b"twodirect");
    assert_eq!(
        chained.send_to(target, b"three").await.unwrap(),
        b"threerelay"
    );
    direct
}

async fn reject_udp(fixture: &Fixture, target: std::net::SocketAddr) -> Socks5UdpAssociation {
    select_tcp(fixture).await;
    let rejected = Socks5UdpAssociation::connect("127.0.0.1", fixture.entry.port())
        .await
        .unwrap();
    assert!(
        rejected
            .send_to_with_timeout(
                blazecore_test_support::socks5::SocksDestination::Ip(target),
                b"fail-closed",
                Duration::from_millis(300),
            )
            .await
            .is_err()
    );
    rejected
}

async fn select_tcp(fixture: &Fixture) {
    fixture.select("tcp-only").await;
    assert_eq!(
        api(fixture.api, "GET", "/proxies/outbound", Value::Null)
            .await
            .1["udp"],
        false
    );
}

async fn assert_pinned(
    direct: &Socks5UdpAssociation,
    chained: &Socks5UdpAssociation,
    target: std::net::SocketAddr,
) {
    assert_eq!(
        direct.send_to(target, b"four").await.unwrap(),
        b"fourdirect"
    );
    assert_eq!(
        chained.send_to(target, b"five").await.unwrap(),
        b"fiverelay"
    );
}

async fn verify_snapshot(fixture: &Fixture, direct: &Socks5UdpAssociation, chained_id: Value) {
    let snapshot = api(fixture.api, "GET", "/connections", Value::Null).await.1;
    let flows = snapshot["connections"].as_array().unwrap();
    let retained = flows.iter().find(|flow| flow["id"] == chained_id).unwrap();
    assert_eq!(
        retained["chains"],
        json!(["udp-exit", "udp-prefix", "outbound"])
    );
    let source_port = direct.socket().local_addr().unwrap().port().to_string();
    let native = flows
        .iter()
        .find(|flow| {
            flow["metadata"]["network"] == "udp"
                && flow["metadata"]["sourcePort"] == source_port
                && flow["metadata"]["inboundName"] == "local-socks"
        })
        .unwrap();
    assert_eq!(native["chains"], json!(["west", "outbound"]));
}

fn assert_datagrams(received: &DatagramLog) {
    assert_eq!(
        *received.lock().unwrap(),
        [
            ("relay", b"one".to_vec()),
            ("direct", b"two".to_vec()),
            ("relay", b"three".to_vec()),
            ("direct", b"four".to_vec()),
            ("relay", b"five".to_vec()),
        ]
    );
}

pub(super) async fn isolate_destinations() {
    let mut fixture = Fixture::new().await;
    configure_destinations(&mut fixture);
    let mut process = fixture.start().await;
    let a = start_udp_echo_server_with_suffix("0.0.0.0", 0, b"")
        .await
        .unwrap();
    let b = start_udp_echo_server_with_suffix("0.0.0.0", 0, b"")
        .await
        .unwrap();
    let a = SocketAddr::from(([127, 0, 0, 1], a.local_addr().port()));
    let b = SocketAddr::from(([127, 0, 0, 1], b.local_addr().port()));
    let udp = send_first(&fixture, a, b).await;
    let id = verify_totals(&fixture, a).await;
    cancel_flow(&fixture, &id).await;
    wait_single(&fixture).await;
    reopen(&fixture, &udp, a, b, id).await;
    fixture.stop(&mut process).await;
}

fn configure_destinations(fixture: &mut Fixture) {
    fixture.outbound_mut()["client_chains"] = json!([
        {"chain":[{"name":"east", "protocol":{"type":"direct"}}]},
        {"chain":[{"name":"west", "protocol":{"type":"direct"}}]}
    ]);
}

async fn send_first(
    fixture: &Fixture,
    a: std::net::SocketAddr,
    b: std::net::SocketAddr,
) -> Socks5UdpAssociation {
    let udp = Socks5UdpAssociation::connect("127.0.0.1", fixture.entry.port())
        .await
        .unwrap();
    assert_eq!(udp.send_to(a, b"first").await.unwrap(), b"first");
    assert_eq!(udp.send_to(b, b"second").await.unwrap(), b"second");
    udp
}

async fn verify_totals(fixture: &Fixture, a: std::net::SocketAddr) -> String {
    let snapshot = api(fixture.api, "GET", "/connections", Value::Null).await.1;
    let connections = snapshot["connections"].as_array().unwrap();
    assert_eq!(connections.len(), 2);
    assert!(
        connections
            .iter()
            .all(|flow| flow["metadata"]["sourceIP"] == "127.0.0.1")
    );
    assert_eq!(snapshot["uploadTotal"], 11);
    assert_eq!(snapshot["downloadTotal"], 11);
    let id = connections
        .iter()
        .find(|flow| flow["metadata"]["destinationPort"].as_str() == Some(&a.port().to_string()))
        .unwrap()["id"]
        .as_str()
        .unwrap();
    id.to_owned()
}

async fn cancel_flow(fixture: &Fixture, id: &str) {
    assert_eq!(
        api(
            fixture.api,
            "DELETE",
            &format!("/connections/{id}"),
            Value::Null
        )
        .await
        .0,
        204
    );
}

async fn wait_single(fixture: &Fixture) {
    timeout(Duration::from_secs(2), async {
        loop {
            let snapshot = api(fixture.api, "GET", "/connections", Value::Null).await.1;
            if snapshot["connections"].as_array().unwrap().len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

async fn reopen(
    fixture: &Fixture,
    udp: &Socks5UdpAssociation,
    a: std::net::SocketAddr,
    b: std::net::SocketAddr,
    id: String,
) {
    assert_eq!(udp.send_to(b, b"survives").await.unwrap(), b"survives");
    assert_eq!(udp.send_to(a, b"reopened").await.unwrap(), b"reopened");
    let snapshot = api(fixture.api, "GET", "/connections", Value::Null).await.1;
    assert_eq!(snapshot["uploadTotal"], 27);
    assert_eq!(snapshot["downloadTotal"], 27);
    assert!(
        snapshot["connections"]
            .as_array()
            .unwrap()
            .iter()
            .all(|flow| flow["id"] != id)
    );
}

async fn rotate() {
    let mut fixture = Fixture::new().await;
    let direct = start_udp_echo_server_with_suffix("0.0.0.0", 0, b"direct")
        .await
        .unwrap();
    let relay = start_udp_echo_server_with_suffix("0.0.0.0", 0, b"relay")
        .await
        .unwrap();
    let target = SocketAddr::from(([127, 0, 0, 1], direct.local_addr().port()));
    let trap = TcpListener::bind("0.0.0.0:0").await.unwrap();
    configure_rotation(&mut fixture, &trap, relay.local_addr().port());
    let mut process = fixture.start().await;
    check_rotation(&fixture, target).await;
    assert!(
        timeout(Duration::from_millis(20), trap.accept())
            .await
            .is_err()
    );
    fixture.stop(&mut process).await;
}

fn configure_rotation(fixture: &mut Fixture, trap: &tokio::net::TcpListener, relay_port: u16) {
    let (prefix_reservation, prefix) = reserve_address();
    let (last_reservation, last) = reserve_address();
    let protocol =
        json!({"type":"vless","user_id":"550e8400-e29b-41d4-a716-446655440000","udp_enabled":true});
    rotate_rules(fixture, trap, prefix, last, &protocol);
    fixture.config.as_array_mut().unwrap().extend([
            json!({"address":format!("0.0.0.0:{}",prefix.port()),"protocol":{"type":"socks"}}),
            json!({"address":format!("0.0.0.0:{}",last.port()),"protocol":protocol,"rules":[
                {"mask":"0.0.0.0/0","action":"allow","override_address":format!("127.0.0.1:{}",relay_port)}
            ]}),
        ]);
    drop((prefix_reservation, last_reservation));
}

fn rotate_rules(
    fixture: &mut Fixture,
    trap: &TcpListener,
    prefix: std::net::SocketAddr,
    last: std::net::SocketAddr,
    protocol: &serde_json::Value,
) {
    let entry = fixture
        .config
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|entry| entry["name"] == "local-socks")
        .unwrap();
    entry["rules"][0]
        .as_object_mut()
        .unwrap()
        .remove("client_chain");
    entry["rules"][0]["client_chains"] = json!([
        ["direct"],
        [{"address":format!("127.0.0.1:{}", trap.local_addr().unwrap().port()),"protocol":{"type":"http"}}],
        [{"address":prefix.to_string(),"protocol":{"type":"socks"}},
         {"address":last.to_string(),"protocol":protocol}]
    ]);
}

async fn check_rotation(fixture: &Fixture, target: std::net::SocketAddr) {
    let mut retained = Vec::new();
    for suffix in [b"direct".as_slice(), b"relay", b"direct", b"relay"] {
        let association = Socks5UdpAssociation::connect("127.0.0.1", fixture.entry.port())
            .await
            .unwrap();
        assert_eq!(
            association.send_to(target, b"new-").await.unwrap(),
            [b"new-".as_slice(), suffix].concat()
        );
        retained.push((association, suffix));
    }
    for (association, suffix) in retained.into_iter().rev() {
        assert_eq!(
            association.send_to(target, b"pinned-").await.unwrap(),
            [b"pinned-".as_slice(), suffix].concat()
        );
    }
}
