use super::*;

pub(super) async fn restore() {
    let mut fixture = Fixture::new().await;
    let mut process = fixture.start().await;
    let (_old, mut new) = switch_to_west(&fixture).await;
    let before_reload = snapshot_new(&fixture, &new).await;
    let mut ws = websocket(fixture.api).await;
    frame(&mut ws).await;
    reload(&mut fixture, &mut process, &mut new).await;
    let mut reopened = flow(fixture.entry, b'W').await;
    check_reopened(&fixture, &before_reload, &reopened).await;
    close_retained(&fixture, &before_reload, &mut new).await;
    check_flow(&mut reopened, b'W').await;
    frame(&mut ws).await;
    let _lock = check_lock(&fixture).await;
    restart(&mut fixture, &mut process).await;
}

async fn switch_to_west(fixture: &Fixture) -> (TcpStream, TcpStream) {
    assert_eq!(fixture.selected().await, "east");
    let mut old = flow(fixture.entry, b'E').await;
    let id = check_original(fixture, &old).await;
    fixture.select("west").await;
    let mut new = flow(fixture.entry, b'W').await;
    check_flow(&mut old, b'E').await;
    check_west(fixture).await;
    close_original(fixture, &mut old, id).await;
    check_flow(&mut new, b'W').await;
    (old, new)
}

async fn check_original(fixture: &Fixture, old: &tokio::net::TcpStream) -> String {
    let snapshot = api(fixture.api, "GET", "/connections", Value::Null).await.1;
    assert_eq!(snapshot["connections"].as_array().unwrap().len(), 1);
    assert_eq!(snapshot["uploadTotal"], 4);
    assert_eq!(snapshot["downloadTotal"], 4);
    let id = snapshot["connections"][0]["id"].as_str().unwrap();
    assert_eq!(
        snapshot["connections"][0]["metadata"]["sourceIP"],
        "127.0.0.1"
    );
    assert_eq!(
        snapshot["connections"][0]["metadata"]["sourcePort"],
        old.local_addr().unwrap().port().to_string()
    );
    assert_eq!(
        snapshot["connections"][0]["chains"],
        json!(["east", "outbound"])
    );
    id.to_owned()
}

async fn check_west(fixture: &Fixture) {
    let socket = tokio::net::UnixStream::connect(fixture.directory.path().join("api.sock"))
        .await
        .unwrap();
    let (_, _, proxy) = request_io(
        socket,
        "GET",
        "/proxies/outbound",
        Value::Null,
        &[("Authorization", &format!("Bearer {SECRET}"))],
    )
    .await;
    assert_eq!(proxy["now"], "west");
}

async fn delete_connection(fixture: &Fixture, id: &str) {
    let path = format!("/connections/{id}");
    let (status, _) = api(fixture.api, "DELETE", &path, Value::Null).await;
    assert_eq!(status, 204);
}

async fn close_original(fixture: &Fixture, old: &mut tokio::net::TcpStream, id: String) {
    delete_connection(fixture, &id).await;
    assert!(!matches!(
        timeout(Duration::from_secs(3), old.read_u8()).await,
        Err(_) | Ok(Ok(_))
    ));
}

async fn snapshot_new(fixture: &Fixture, new: &tokio::net::TcpStream) -> serde_json::Value {
    let snapshot = api(fixture.api, "GET", "/connections", Value::Null).await.1;
    let source_port = new.local_addr().unwrap().port().to_string();
    snapshot["connections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["metadata"]["sourcePort"] == source_port)
        .unwrap()
        .clone()
}

async fn reload(fixture: &mut Fixture, process: &mut Process, new: &mut tokio::net::TcpStream) {
    assert_eq!(fixture.outbound_mut()["default"], "east");
    fixture.write();
    process.signal(libc::SIGHUP);
    process.wait_for("Servers ready").await;
    assert_eq!(fixture.selected().await, "west");
    check_flow(new, b'W').await;
}

async fn check_reopened(
    fixture: &Fixture,
    before_reload: &serde_json::Value,
    reopened: &tokio::net::TcpStream,
) {
    let snapshot = api(fixture.api, "GET", "/connections", Value::Null).await.1;
    let connections = snapshot["connections"].as_array().unwrap();
    let retained = connections
        .iter()
        .find(|entry| entry["id"] == before_reload["id"])
        .unwrap();
    let generation = &before_reload["blazecoreGeneration"];
    assert_eq!(&retained["blazecoreGeneration"], generation);
    let reopened_port = reopened.local_addr().unwrap().port().to_string();
    let after_reload = connections
        .iter()
        .find(|entry| entry["metadata"]["sourcePort"] == reopened_port)
        .unwrap();
    assert!(after_reload["blazecoreGeneration"].as_u64().unwrap() > generation.as_u64().unwrap());
}

async fn close_retained(
    fixture: &Fixture,
    before_reload: &serde_json::Value,
    new: &mut tokio::net::TcpStream,
) {
    let retained_id = before_reload["id"].as_str().unwrap();
    delete_connection(fixture, retained_id).await;
    assert!(
        timeout(Duration::from_secs(3), new.read_u8())
            .await
            .unwrap()
            .is_err()
    );
    wait_until_removed(fixture, retained_id).await;
}

async fn wait_until_removed(fixture: &Fixture, retained_id: &str) {
    timeout(Duration::from_secs(3), async {
        loop {
            let snapshot = api(fixture.api, "GET", "/connections", Value::Null).await.1;
            if snapshot["connections"]
                .as_array()
                .unwrap()
                .iter()
                .all(|entry| entry["id"] != retained_id)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
}

async fn check_lock(fixture: &Fixture) -> std::fs::File {
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(fixture.directory.path().join("cache.db.lock"))
        .unwrap();
    assert!(lock.try_lock().is_err());
    assert!(
        api(fixture.api, "GET", "/connections", Value::Null).await.1["uploadTotal"]
            .as_u64()
            .unwrap()
            >= 16
    );
    lock
}

async fn restart(fixture: &mut Fixture, process: &mut Process) {
    fixture.stop(process).await;
    assert!(!fixture.directory.path().join("api.sock").exists());
    let mut process = fixture.start().await;
    assert_eq!(fixture.selected().await, "west");
    flow(fixture.entry, b'W').await;
    fixture.stop(&mut process).await;
}
