use super::*;
use blazecore_application::runtime;
use hickory_resolver::proto::op::ResponseCode;
async fn fake(path: &Path, paths: &[String]) -> PreparedServers {
    std::fs::write(
        path,
        r#"{"version":1,"dns":{"groups":{"fake":{"servers":"udp://127.0.0.1:9","fake_ip":true}}}}"#,
    )
    .unwrap();
    prepare(paths, None).await.unwrap()
}
#[cfg(unix)]
pub(super) async fn rejected() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let paths = [path.to_str().unwrap().to_owned()];
    let live = fake(&path, &paths).await;
    let context = live
        .dns
        .get_by_name("fake")
        .unwrap()
        .fake_dns_context()
        .unwrap();
    context.allocate("before.example", false).unwrap();
    std::fs::write(
        &path,
        r#"{"version":1,"dns":{"groups":{"ordinary":{"servers":"udp://198.18.0.5:53"}}}}"#,
    )
    .unwrap();
    check_rejected(&paths, &live).await;
    context.allocate("after.example", false).unwrap();
}
async fn check_rejected(paths: &[String], live: &PreparedServers) {
    load_validated(paths, &mut |_, _, _| {}).await.unwrap();
    let error = prepare(paths, Some(live)).await.err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(
        error
            .to_string()
            .contains("running configuration until restart")
    );
}
pub(super) async fn removed() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let paths = [path.to_str().unwrap().to_owned()];
    let live = fake(&path, &paths).await;
    std::fs::write(&path, r#"{"version":1}"#).unwrap();
    let removed = prepare(&paths, Some(&live)).await.unwrap();
    assert!(!removed.dns.forbidden_ranges().is_empty());
    for document in targets() {
        std::fs::write(&path, document.to_string()).unwrap();
        check_rejected(&paths, &removed).await;
    }
}
fn targets() -> [Value; 2] {
    let forward = inbound_document(
        json!({"listen": "127.0.0.1:1080", "protocol": {"type": "forward", "targets": ["198.18.0.5:443"]}}),
        direct_policy(json!([])),
    );
    let override_address = inbound_document(
        json!({"listen": "127.0.0.1:1080", "protocol": {"type": "socks"}}),
        json!({
            "rules": [{
                "match": "0.0.0.0/0",
                "action": {"type": "route", "target": "direct", "override_address": "198.18.0.5:443"}
            }],
            "default": {"type": "reject"}
        }),
    );
    [forward, override_address]
}
pub(super) async fn rollback() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let paths = [path.to_str().unwrap().to_owned()];
    let mut live = shared(&path, &paths).await;
    let mut candidate = prepare(&paths, Some(&live)).await.unwrap();
    let mut running = RunningServers::default();
    let mut effects = ReloadEffects::default();
    restore_pools(&mut effects, &mut live, &mut candidate, &mut running).await;
    drop(candidate);
    publish(&paths, &mut live, &mut running, &mut effects).await;
}

async fn restore_pools(
    effects: &mut ReloadEffects<'_>,
    live: &mut PreparedServers,
    candidate: &mut PreparedServers,
    running: &mut RunningServers,
) {
    hidden(candidate, candidate).await;
    Box::pin(runtime::restore(effects, live, candidate, running))
        .await
        .unwrap();
    hidden(candidate, live).await;
    let synthetic = "198.18.0.0/15".parse().unwrap();
    assert!(!live.dns.synthetic_ranges().contains(&synthetic));
}
async fn shared(path: &Path, paths: &[String]) -> PreparedServers {
    let shared = json!({"servers": "udp://127.0.0.1:9", "fake_ip": {
        "ipv4_range": "203.0.113.0/29", "max_entries": 5
    }});
    let old = json!({"version": 1, "dns": {"groups": {
        "shared": &shared,
        "ordinary": {"servers": "udp://198.18.0.5:53"}
    }}});
    std::fs::write(path, old.to_string()).unwrap();
    let live = prepare(paths, None).await.unwrap();
    let next = json!({"version": 1, "dns": {"groups": {
        "shared": shared,
        "new": {"servers": "udp://127.0.0.1:9", "fake_ip": true}
    }}});
    std::fs::write(path, next.to_string()).unwrap();
    live
}
async fn hidden(candidate: &PreparedServers, shared: &PreparedServers) {
    assert_eq!(
        fake_dns_reply(candidate, "new").await,
        (ResponseCode::ServFail, 0)
    );
    assert_eq!(
        fake_dns_reply(shared, "shared").await,
        (ResponseCode::NoError, 1)
    );
}
async fn publish(
    paths: &[String],
    live: &mut PreparedServers,
    running: &mut RunningServers,
    effects: &mut ReloadEffects<'_>,
) {
    let mut candidate = prepare(paths, Some(live)).await.unwrap();
    assert_eq!(
        fake_dns_reply(&candidate, "new").await,
        (ResponseCode::ServFail, 0)
    );
    assert!(matches!(
        Box::pin(runtime::replace(effects, live, &mut candidate, running)).await,
        blazecore_domain::runtime::Replacement::Applied
    ));
    assert_eq!(
        fake_dns_reply(&candidate, "new").await,
        (ResponseCode::NoError, 1)
    );
    running.shutdown(&[&candidate, live]).await.unwrap();
}
async fn fake_dns_reply(
    prepared: &PreparedServers,
    group: &str,
) -> (hickory_resolver::proto::op::ResponseCode, usize) {
    use hickory_resolver::proto::op::Message;
    let context = prepared
        .dns
        .get_by_name(group)
        .unwrap()
        .fake_dns_context()
        .unwrap();
    let request = query();
    let bytes = context
        .exchange(request.to_vec().unwrap(), false)
        .await
        .unwrap()
        .unwrap();
    let reply = Message::from_vec(&bytes).unwrap();
    (reply.metadata.response_code, reply.answers.len())
}
fn query() -> hickory_resolver::proto::op::Message {
    use hickory_resolver::proto::op::{Message, Query};
    use hickory_resolver::proto::rr::{Name, RecordType};
    let mut request = Message::query();
    request.add_query(Query::query(
        Name::from_ascii("reload.example").unwrap(),
        RecordType::A,
    ));
    request
}
pub(super) async fn shutdown() {
    let directory = tempfile::tempdir().unwrap();
    let mut registries = Vec::new();
    let mut contexts = Vec::new();
    for index in 0..2 {
        let prepared = registry(directory.path(), index).await;
        let context = allocate(&prepared);
        contexts.push(context);
        registries.push(prepared);
    }
    let failed_state = directory.path().join("state-0.json");
    std::fs::remove_file(&failed_state).unwrap();
    std::fs::create_dir(&failed_state).unwrap();
    fail_shutdown(&registries).await;
    for context in contexts {
        assert!(context.allocate("after.example", false).is_err());
    }
    verify_snapshot(directory.path())
}

fn allocate(prepared: &PreparedServers) -> Arc<crate::dns::DnsContext> {
    let context = prepared
        .dns
        .get_by_name("fake")
        .unwrap()
        .fake_dns_context()
        .unwrap();
    context.allocate("before.example", false).unwrap();
    context
}
async fn registry(directory: &Path, index: usize) -> PreparedServers {
    let path = directory.join(format!("config-{index}.json"));
    let state = directory.join(format!("state-{index}.json"));
    std::fs::write(
        &path,
        json!({"version": 1, "dns": {"groups": {
            "fake": {"servers": "system", "fake_ip": {"state_file": state}}
        }}})
        .to_string(),
    )
    .unwrap();
    prepare(&[path.to_str().unwrap().to_owned()], None)
        .await
        .unwrap()
}
async fn fail_shutdown(registries: &[PreparedServers]) {
    let marker = std::sync::Arc::new(());
    let owned = marker.clone();
    let mut running = RunningServers::default();
    running.listeners.push(tokio::spawn(async move {
        let _owned = owned;
        std::future::pending::<()>().await;
    }));
    assert!(
        running
            .shutdown(&[&registries[0], &registries[1]])
            .await
            .is_err()
    );
    assert_eq!(std::sync::Arc::strong_count(&marker), 1);
}
fn verify_snapshot(directory: &Path) {
    let snapshot: serde_json::Value =
        serde_json::from_reader(std::fs::File::open(directory.join("state-1.json")).unwrap())
            .unwrap();
    assert!(
        snapshot["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry[0] == "before.example")
    );
}
