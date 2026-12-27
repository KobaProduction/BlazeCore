use super::*;
use std::os::unix::fs::PermissionsExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
pub(super) async fn reconcile() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let (cache, path) = cache(&root);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut prepared = server(&root, &path, &cache, &listener).await;
    let (events, receiver) = mpsc::channel(1);
    let (ack, reconciled) = mpsc::channel(1);
    let mut network = crate::desktop::NetworkSession::with_test_events(receiver, ack);
    let body = br#"{"version":1,"rules":[{"domain":["new.example"]}]}"#;
    let fixture = serve(listener, events, reconciled, body);
    tokio::select! {
        _result = wait_with_reconciliation(remote_rule_change(&mut prepared), &mut network) => _result.unwrap(),
        _ = fixture => unreachable!(),
    }
    assert_eq!(std::fs::read(path).unwrap(), body);
}
fn cache(root: &Path) -> (PathBuf, PathBuf) {
    let cache = root.join("cache");
    std::fs::create_dir(&cache).unwrap();
    std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = cache.join("rules.json");
    std::fs::write(
        &path,
        br#"{"version":1,"rules":[{"domain":["old.example"]}]}"#,
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(std::time::SystemTime::UNIX_EPOCH)
        .unwrap();
    (cache, path)
}
async fn server(
    root: &Path,
    path: &Path,
    cache: &Path,
    listener: &tokio::net::TcpListener,
) -> PreparedServers {
    let config = root.join("config.json");
    let rules = json!([{
        "match": {
            "path": path, "url": format!("http://{}/rules.json", listener.local_addr().unwrap()),
            "download": {"client_chain": "direct", "bootstrap_url": "system"}, "update_interval": "7d"
        },
        "action": {"type": "reject"}
    }]);
    let mut document = inbound_document(
        json!({"listen": "127.0.0.1:0", "protocol": {"type": "socks"}}),
        json!({"rules": rules, "default": {"type": "reject"}}),
    );
    document["settings"] = json!({"rule_cache_dir": cache});
    std::fs::write(&config, document.to_string()).unwrap();
    prepare(&[config.to_str().unwrap().into()], None)
        .await
        .unwrap()
}
async fn serve(
    listener: tokio::net::TcpListener,
    events: mpsc::Sender<()>,
    mut reconciled: mpsc::Receiver<()>,
    body: &[u8],
) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        request.push(stream.read_u8().await.unwrap());
    }
    for _ in 0..3 {
        events.send(()).await.unwrap();
        reconciled.recv().await.unwrap();
    }
    stream
        .write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes())
        .await
        .unwrap();
    stream.write_all(body).await.unwrap();
    std::future::pending::<()>().await;
}
pub(super) async fn lost_lease(replace_root: bool) {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let cache = root.join("cache");
    let config = root.join("config.json");
    let mut document = socks_document("127.0.0.1:0");
    document["settings"] = json!({"rule_cache_dir": cache});
    std::fs::write(&config, document.to_string()).unwrap();
    let paths = [config.to_str().unwrap().to_owned()];
    let previous = prepare(&paths, None).await.unwrap();
    if replace_root {
        std::fs::rename(&cache, root.join("moved")).unwrap();
        crate::rule_updater::create_cache_directory(&cache).unwrap();
    } else {
        std::fs::remove_file(cache.join("owner.lock")).unwrap();
    }
    let _other = crate::rule_updater::cache_lease(&cache).unwrap();
    reload(&paths, &previous).await;
    load_validated(&paths, &mut |_, _, _| {}).await.unwrap();
}
async fn reload(paths: &[String], previous: &PreparedServers) {
    let mut lease = previous.services.cache_lease.clone();
    let configs = config::load_config_files(paths).await.unwrap();
    let services = CandidateServices {
        previous_servers: Some(previous),
        browser: &previous.browser,
        clock: &Arc::new(crate::clock::RuntimeClock::default()),
        egress: &EgressSockets::Standalone,
        cache_lease: &mut lease,
        resources: &previous.resources,
        workers: previous.workers,
    };
    let mode = preparation::CandidateMode::Runtime;
    load_candidate(paths, configs, &mut |_, _, _| {}, mode, &[], services)
        .await
        .unwrap();
    check_lost(lease, previous);
}

fn check_lost(lease: Option<Arc<CacheLease>>, previous: &PreparedServers) {
    assert!(std::sync::Arc::ptr_eq(
        lease.as_ref().unwrap(),
        previous.services.cache_lease.as_ref().unwrap()
    ));
    let error = lease.unwrap().check().unwrap_err();
    assert!(error.to_string().contains("lease lost"), "{error}");
}
