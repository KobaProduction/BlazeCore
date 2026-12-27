use super::*;

pub(super) async fn restore() {
    let mut fixture = Fixture::new().await;
    configure_chain(&mut fixture);
    let (_old, _chained) = select_chain(&mut fixture).await;

    let mut process = fixture.start().await;
    let (_retained, _restored) = rollback(&mut fixture, &mut process).await;
    remove_prefix(&mut fixture, &mut process).await;
    let _failed = assert_failed(&fixture).await;
    check_unavailable(&fixture).await;
    fixture.select("east").await;
    flow(fixture.entry, b'E').await;
    fixture.stop(&mut process).await;
}

async fn select_chain(fixture: &mut Fixture) -> (TcpStream, TcpStream) {
    let mut process = fixture.start().await;
    let mut old = flow(fixture.entry, b'E').await;
    probe_relay(fixture).await;
    fixture.select("via-west").await;
    let mut chained = flow(fixture.entry, b'W').await;
    check_flow(&mut old, b'E').await;
    fixture.select("east").await;
    check_flow(&mut chained, b'W').await;
    check_chain(fixture, &chained).await;
    fixture.select("via-west").await;
    fixture.stop(&mut process).await;
    (old, chained)
}

async fn rollback(fixture: &mut Fixture, process: &mut Process) -> (TcpStream, TcpStream) {
    assert_eq!(fixture.selected().await, "via-west");
    let mut retained = flow(fixture.entry, b'W').await;
    let (before, retained_port, generation) = snapshot(fixture, &retained).await;
    let live = fixture.config.clone();
    let partial = reject_change(fixture, process).await;
    check_flow(&mut retained, b'W').await;
    let mut restored = flow(fixture.entry, b'W').await;
    check_restoration(fixture, retained_port, &restored, before, generation).await;
    drop(std::net::TcpListener::bind(partial).unwrap());
    probe_after_restore(fixture).await;
    restore_live(fixture, process, live, &mut retained, &mut restored).await;
    (retained, restored)
}

fn configure_chain(fixture: &mut Fixture) {
    let (reservation, prefix) = reserve_address();
    let west = fixture.outbound_mut()["client_chains"][1]["chain"][0].clone();
    fixture.outbound_mut()["client_chains"][1] = json!({"name":"via-west","chain":["prefix",west]});
    fixture.config.as_array_mut().unwrap().extend([
        json!({"client_group":"prefix","client_chains":[{"name":"prefix-client","address":prefix.to_string(),"protocol":{"type":"socks"}}]}),
        json!({"name":"prefix-server","address":format!("0.0.0.0:{}", prefix.port()),"protocol":{"type":"socks"}}),
    ]);
    drop(reservation);
}

async fn probe_relay(fixture: &Fixture) {
    let node = api(fixture.api, "GET", "/proxies/via-west", Value::Null)
        .await
        .1;
    assert_eq!(node["type"], "Relay");
    assert_eq!(node["all"], json!(["prefix", "west"]));
    assert_eq!(node["udp"], false);
    let probe = api(
        fixture.api,
        "GET",
        "/proxies/via-west/delay?url=http%3A%2F%2F192.0.2.1%2F&timeout=2000",
        Value::Null,
    )
    .await;
    assert_eq!(probe.0, 200, "{}", probe.1);
    assert_eq!(fixture.selected().await, "east");
}

async fn check_chain(fixture: &Fixture, chained: &tokio::net::TcpStream) {
    let snapshot = api(fixture.api, "GET", "/connections", Value::Null).await.1;
    let source_port = chained.local_addr().unwrap().port().to_string();
    let retained = snapshot["connections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| {
            entry["metadata"]["sourcePort"] == source_port
                && entry["metadata"]["destinationIP"] == "192.0.2.100"
        })
        .unwrap();
    assert_eq!(
        retained["chains"],
        json!(["west", "prefix-client", "prefix", "outbound"])
    );
}

async fn snapshot(fixture: &Fixture, retained: &tokio::net::TcpStream) -> (Value, String, u64) {
    let snapshot = api(fixture.api, "GET", "/connections", Value::Null).await.1;
    let retained_port = retained.local_addr().unwrap().port().to_string();
    let before = snapshot["connections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|connection| connection["metadata"]["sourcePort"] == retained_port)
        .unwrap();
    let generation = before["blazecoreGeneration"].as_u64().unwrap();
    (before.clone(), retained_port, generation)
}

async fn reject_change(fixture: &mut Fixture, process: &mut Process) -> SocketAddr {
    fixture.outbound_mut()["client_chains"][1]["name"] = json!("via-west-candidate");
    let partial = available_address();
    fixture.config.as_array_mut().unwrap().extend([
        json!({"address":partial.to_string(), "protocol":{"type":"socks"}}),
        json!({"path":fixture.directory.path().join("missing/listener.sock"), "protocol":{"type":"socks"}}),
    ]);
    fixture.write();
    process.signal(libc::SIGHUP);
    process
        .wait_for("Reload rejected; previous servers restored")
        .await;
    assert_eq!(fixture.selected().await, "via-west");
    partial
}

async fn check_restoration(
    fixture: &Fixture,
    retained_port: String,
    restored: &tokio::net::TcpStream,
    before: serde_json::Value,
    generation: u64,
) {
    let snapshot = api(fixture.api, "GET", "/connections", Value::Null).await.1;
    let connections = snapshot["connections"].as_array().unwrap();
    for port in [
        retained_port,
        restored.local_addr().unwrap().port().to_string(),
    ] {
        check_connection(connections, port, generation);
    }
    assert!(
        connections
            .iter()
            .any(|connection| connection["id"] == before["id"])
    );
}

async fn probe_after_restore(fixture: &Fixture) {
    let probe = api(
        fixture.api,
        "GET",
        "/proxies/via-west/delay?url=http%3A%2F%2F192.0.2.1%2F&timeout=2000",
        Value::Null,
    )
    .await;
    assert_eq!(probe.0, 200, "{}", probe.1);
}

async fn restore_live(
    fixture: &mut Fixture,
    process: &mut Process,
    live: serde_json::Value,
    retained: &mut tokio::net::TcpStream,
    restored: &mut tokio::net::TcpStream,
) {
    fixture.config = live;
    fixture.write();
    process.signal(libc::SIGHUP);
    process.wait_for("Servers ready").await;
    assert_eq!(fixture.selected().await, "via-west");
    check_flow(retained, b'W').await;
    check_flow(restored, b'W').await;
    flow(fixture.entry, b'W').await;
}

async fn remove_prefix(fixture: &mut Fixture, process: &mut Process) {
    fixture
        .config
        .as_array_mut()
        .unwrap()
        .retain(|entry| entry["name"] != "prefix-server");
    fixture.write();
    process.signal(libc::SIGHUP);
    process.wait_for("Servers ready").await;
}

async fn assert_failed(fixture: &Fixture) -> Option<TcpStream> {
    let target = "192.0.2.100:80".parse().unwrap();
    let connect = blazecore_test_support::wireguard::connect(fixture.entry.port(), target);
    let mut failed = timeout(Duration::from_secs(3), connect).await.unwrap();
    if let Ok(stream) = &mut failed {
        let _ = stream.write_all(b"ping").await;
        assert!(
            timeout(Duration::from_secs(3), stream.read_u8())
                .await
                .unwrap()
                .is_err()
        );
    }
    failed.ok()
}

async fn check_unavailable(fixture: &Fixture) {
    assert_eq!(fixture.selected().await, "via-west");
    let unavailable_probe = api(
        fixture.api,
        "GET",
        "/proxies/via-west/delay?url=http%3A%2F%2F192.0.2.1%2F&timeout=2000",
        Value::Null,
    )
    .await;
    assert_eq!(unavailable_probe.0, 503, "{}", unavailable_probe.1);
    let unavailable_node = api(fixture.api, "GET", "/proxies/via-west", Value::Null)
        .await
        .1;
    assert_eq!(last_delay(&unavailable_node), &0);
}

fn check_connection(connections: &[Value], port: String, generation: u64) {
    let connection = connections
        .iter()
        .find(|connection| connection["metadata"]["sourcePort"] == port)
        .unwrap();
    assert_eq!(
        connection["blazecoreGeneration"].as_u64().unwrap(),
        generation
    );
    assert_eq!(
        connection["chains"],
        json!(["west", "prefix-client", "prefix", "outbound"])
    );
}
