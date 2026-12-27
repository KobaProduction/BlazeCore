use super::*;
struct Identity {
    config: PathBuf,
    cert: PathBuf,
    key: PathBuf,
    trust: PathBuf,
    pem: String,
}
fn identity(directory: &Path) -> Identity {
    let config = directory.join("config.json");
    let cert = directory.join("cert.pem");
    let key = directory.join("key.pem");
    let trust = directory.join("ca.pem");
    let pair = rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap();
    std::fs::write(&cert, pair.cert.pem()).unwrap();
    std::fs::write(&key, pair.signing_key.serialize_pem()).unwrap();
    std::fs::write(&trust, pair.cert.pem()).unwrap();
    write_config(&config, &cert, &key);
    Identity {
        config,
        cert,
        key,
        trust,
        pem: pair.signing_key.serialize_pem(),
    }
}
fn write_config(config: &Path, cert: &Path, key: &Path) {
    std::fs::write(
        config,
        inbound_document(
            json!({"listen": "127.0.0.1:18443", "protocol": {"type": "tls", "default_tls_target": {
                "cert": cert, "key": key, "protocol": {"type": "socks"}
            }}}),
            direct_policy(json!([])),
        )
        .to_string(),
    )
    .unwrap();
}
pub(super) async fn events() {
    let directory = tempfile::tempdir().unwrap();
    let files = identity(directory.path());
    let Identity {
        config, cert, key, ..
    } = &files;
    let paths = [config.to_str().unwrap().to_owned()];
    let (tx, mut changes) = mpsc::channel(1);
    let mut watches = ConfigWatches::new(&paths, tx, false).unwrap();
    let validated = load_validated(&paths, &mut |reload, recovery, root| {
        assert!(!reload.contains(cert) && !reload.contains(key));
        assert!(recovery.contains(cert) && recovery.contains(key));
        watches.discovered(reload, recovery, root);
    })
    .await
    .unwrap();
    settle(config, &mut watches, &mut changes).await;
    renew(&files, &mut watches, &mut changes, &validated).await;
    preserve(&files, &mut watches, &mut changes).await;
}
async fn settle(config: &Path, watches: &mut ConfigWatches, changes: &mut mpsc::Receiver<()>) {
    // Native fixture-creation events can arrive after watch registration.
    // Settle both setup queues before isolating the deliberate key write.
    let contents = std::fs::read(config).unwrap();
    std::fs::write(config, contents).unwrap();
    changes.recv().await.unwrap();
    while tokio::time::timeout(Duration::from_millis(100), watches.changed(changes))
        .await
        .is_ok()
    {}
    assert!(changes.is_empty());
    assert!(watches.recovery_changes.is_empty());
}
async fn renew(
    files: &Identity,
    watches: &mut ConfigWatches,
    changes: &mut mpsc::Receiver<()>,
    validated: &ValidatedConfigs,
) {
    // A renewal while preparation is still in progress must not leak into
    // the active reload queue, even if a notifier callback arrives late.
    let late_callback = watches.recovery_tx.clone();
    std::fs::write(&files.key, &files.pem).unwrap();
    while watches.recovery_changes.is_empty() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(changes.is_empty());
    watches.activated(&validated.reload_files);
    assert!(late_callback.try_send(()).is_err());
    assert!(
        tokio::time::timeout(Duration::from_millis(100), watches.changed(changes))
            .await
            .is_err()
    );
}
async fn preserve(files: &Identity, watches: &mut ConfigWatches, changes: &mut mpsc::Receiver<()>) {
    let trust = &files.trust;
    for changed in [&files.config, trust] {
        let recovery = [files.cert.clone(), files.key.clone()];
        watches.discovered(std::slice::from_ref(trust), &recovery, None);
        let contents = std::fs::read(changed).unwrap();
        std::fs::write(changed, contents).unwrap();
        while changes.is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        watches.activated(std::slice::from_ref(trust));
        assert!(
            changes.try_recv().is_ok(),
            "activation must retain JSON config and reload-only dependency events"
        );
    }
}
pub(super) async fn dependencies() {
    let resources = resources::test_support::new_scope(Default::default());
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("local.json");
    let config = dir.path().join("config.json");
    write_sources(&config, &source);
    let paths = [config.to_str().unwrap().to_owned()];
    let configs = config::load_config_files(&paths).await.unwrap();
    let services = CandidateServices {
        previous_servers: None,
        browser: &Dialer::Native,
        clock: &Arc::new(crate::clock::RuntimeClock::default()),
        egress: &EgressSockets::Standalone,
        cache_lease: &mut None,
        resources: &resources,
        workers: WorkerCount::STANDALONE,
    };
    check_source(&source, &paths, configs, services).await;
}

async fn check_source(
    source: &PathBuf,
    paths: &[String],
    configs: Vec<Config>,
    services: CandidateServices<'_>,
) {
    let mut discover = |paths: &[PathBuf], _: &[PathBuf], _: Option<&Path>| {
        assert!(paths.contains(source));
        std::fs::write(source, "invalid").unwrap();
    };
    let mode = preparation::CandidateMode::Runtime;
    let error = load_candidate(paths, configs, &mut discover, mode, &[], services)
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("rule source"), "{error}");
}
fn write_sources(config: &Path, source: &Path) {
    std::fs::write(
        source,
        r#"{"version":1,"rules":[{"domain":["example.com"]}]}"#,
    )
    .unwrap();
    std::fs::write(
        config,
        inbound_document(
            json!({"listen": "127.0.0.1:0", "protocol": {"type": "socks"}}),
            json!({
                "rules": [{"match": {"path": source}, "action": {"type": "reject"}}],
                "default": {"type": "reject"}
            }),
        )
        .to_string(),
    )
    .unwrap();
}
#[cfg(unix)]
pub(super) async fn cache() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("cache");
    std::fs::create_dir(&root).unwrap();
    let cache = root.join("rules.json");
    let alias = directory.path().join("alias.json");
    std::fs::write(&cache, "old").unwrap();
    std::os::unix::fs::symlink(&cache, &alias).unwrap();
    let config = directory.path().join("config.json");
    std::fs::write(&config, "config").unwrap();
    let (tx, mut changes) = mpsc::channel(1);
    let mut watches = ConfigWatches::new(&[config.to_str().unwrap().into()], tx, false).unwrap();
    watches.discovered(
        std::slice::from_ref(&alias),
        std::slice::from_ref(&cache),
        Some(&root),
    );
    settle_cache(&config, &mut watches, &mut changes).await;
    rewrite_cache(&config, &cache, &mut watches, &mut changes).await;
}
#[cfg(unix)]
async fn settle_cache(
    config: &Path,
    watches: &mut ConfigWatches,
    changes: &mut mpsc::Receiver<()>,
) {
    // FSEvents can deliver fixture-creation events after watch registration.
    tokio::time::timeout(Duration::from_secs(3), async {
        std::fs::write(config, "ready").unwrap();
        changes.recv().await.unwrap();
        while tokio::time::timeout(Duration::from_millis(100), watches.changed(changes))
            .await
            .is_ok()
        {}
    })
    .await
    .unwrap();
}
#[cfg(unix)]
async fn rewrite_cache(
    config: &Path,
    cache: &Path,
    watches: &mut ConfigWatches,
    changes: &mut mpsc::Receiver<()>,
) {
    std::fs::write(cache, "new").unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(250), watches.changed(changes))
            .await
            .is_err()
    );
    std::fs::write(config, "changed").unwrap();
    tokio::time::timeout(Duration::from_secs(3), watches.changed(changes))
        .await
        .unwrap();
}
