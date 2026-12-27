use super::*;

pub(super) async fn remove_url_test() {
    let mut fixture = Fixture::new().await;
    configure_url_test(&mut fixture);
    let mut process = fixture.start().await;
    check_url_test(&fixture).await;
    let west = fixture.outbound_mut()["client_chains"][1]["chain"][0].clone();
    *fixture.outbound_mut() = json!({
        "client_group":"outbound", "type":"round-robin", "client_chains":[west]
    });
    fixture.write();
    process.signal(libc::SIGHUP);
    process.wait_for("Servers ready").await;
    let _flow = flow(fixture.entry, b'W').await;
    fixture.stop(&mut process).await;
    std::net::TcpListener::bind(fixture.entry).unwrap();
}

fn configure_url_test(fixture: &mut Fixture) {
    fixture
        .config
        .as_array_mut()
        .unwrap()
        .retain(|entry| entry.get("client_group").is_some() || entry.get("rules").is_some());
    let group = fixture.outbound_mut();
    group.as_object_mut().unwrap().remove("default");
    group["type"] = json!("url-test");
    group["url"] = json!("http://probe.invalid/");
    group["interval"] = json!(1);
    group["timeout"] = json!(500);
    group["client_chains"][0]["chain"][0]["address"] = json!(available_address().to_string());
}

async fn check_url_test(fixture: &Fixture) {
    timeout(Duration::from_secs(5), async {
        loop {
            let result = blazecore_test_support::wireguard::connect(
                fixture.entry.port(),
                "192.0.2.100:80".parse().unwrap(),
            )
            .await;
            if let Ok(mut stream) = result {
                check_flow(&mut stream, b'W').await;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(!fixture.directory.path().join("cache.db").exists());
}

pub(super) async fn restore_selection() {
    let mut fixture = Fixture::new().await;
    let mut process = fixture.start().await;
    let mut old = flow(fixture.entry, b'E').await;
    let generation = api(fixture.api, "GET", "/connections", Value::Null).await.1["connections"][0]
        ["blazecoreGeneration"]
        .clone();
    let live = fixture.config.clone();
    let partial = reject_reload(&mut fixture, &mut process).await;
    check_flow(&mut old, b'E').await;
    let mut restored = flow(fixture.entry, b'E').await;
    check_generations(&fixture, generation).await;
    drop(std::net::TcpListener::bind(partial).unwrap());
    fixture.select("west").await;
    check_flow(&mut restored, b'E').await;
    flow(fixture.entry, b'W').await;
    restore_live(&mut fixture, live, &mut process).await;
}

async fn reject_reload(fixture: &mut Fixture, process: &mut Process) -> std::net::SocketAddr {
    fixture.outbound_mut()["default"] = json!("west");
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
    assert_eq!(fixture.selected().await, "east");
    partial
}

async fn check_generations(fixture: &Fixture, generation: serde_json::Value) {
    let snapshot = api(fixture.api, "GET", "/connections", Value::Null).await.1;
    assert!(
        snapshot["connections"]
            .as_array()
            .unwrap()
            .iter()
            .all(|flow| flow["blazecoreGeneration"] == generation)
    );
}

async fn restore_live(fixture: &mut Fixture, live: serde_json::Value, process: &mut Process) {
    fixture.config = live;
    fixture.write();
    process.signal(libc::SIGHUP);
    process.wait_for("Servers ready").await;
    assert_eq!(fixture.selected().await, "west");
    flow(fixture.entry, b'W').await;
    fixture.stop(process).await;
}

pub(super) async fn close_stream() {
    let mut fixture = Fixture::new().await;
    let mut process = start_management(&mut fixture).await;
    let mut old = flow(fixture.entry, b'E').await;
    fixture.select("east").await;
    check_flow(&mut old, b'E').await;
    fixture.select("west").await;
    assert!(!matches!(
        timeout(Duration::from_secs(3), old.read_u8()).await,
        Err(_) | Ok(Ok(_))
    ));
    flow(fixture.entry, b'W').await;
    fixture.stop(&mut process).await;
}

async fn start_management(fixture: &mut Fixture) -> Process {
    fixture.write();
    let path = fixture.directory.path().join("config.json");
    let mut document: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let local = document["management"]["listeners"]
        .as_object_mut()
        .unwrap()
        .values_mut()
        .find(|item| item.get("path").is_some())
        .unwrap();
    local["management_api"] = json!(true);
    std::fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();
    drop(fixture.reservations.take());
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;
    process
}

pub(super) async fn reject_controller() {
    let mut fixture = Fixture::new().await;
    change_default(&mut fixture).await;
    fixture.outbound_mut()["default"] = json!("east");
    let mut process = fixture.start().await;
    assert_eq!(fixture.selected().await, "east");
    flow(fixture.entry, b'E').await;
    fixture.tcp_controller_mut()["secret"] = json!("changed-secret");
    fixture.write();
    process.signal(libc::SIGHUP);
    process.wait_for("require a restart").await;
    assert_eq!(fixture.selected().await, "east");
    flow(fixture.entry, b'E').await;
    fixture.stop(&mut process).await;
}

async fn change_default(fixture: &mut Fixture) {
    let mut process = fixture.start().await;
    assert_eq!(fixture.selected().await, "east");
    flow(fixture.entry, b'E').await;
    fixture.outbound_mut()["default"] = json!("west");
    fixture.write();
    process.signal(libc::SIGHUP);
    process.wait_for("Servers ready").await;
    assert_eq!(fixture.selected().await, "west");
    flow(fixture.entry, b'W').await;
    assert!(!fixture.directory.path().join("cache.db").exists());
    fixture.stop(&mut process).await;
}
