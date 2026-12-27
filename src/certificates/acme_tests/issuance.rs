use super::*;
pub(super) async fn issuance_roundtrip(tls_alpn: bool) {
    let directory = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut fixture = Fixture::new(listener.local_addr().unwrap(), tls_alpn).await;
    let config = fixture.config(directory.path(), tls_alpn);
    let (source, lock) = exclusive_source(&config);
    let count = Arc::new(AtomicUsize::new(0));
    let mut serving = serve_challenges(listener, source.clone(), tls_alpn, count.clone());
    let client = HttpClient::new(client_tls(config.ca_cert.as_deref()).unwrap(), &config);
    let first = issue_initial_certificate(&fixture, &source, &config, &client, &count).await;
    let resumed = load_issued_certificate(&fixture, &config, &client, &first).await;
    renew_through_failed_persistence(&fixture, &config, &source, &client, &first).await;
    let _restarted = recover_during_outage(&fixture, &config, &source, &resumed, client).await;
    wait_for_deferred_retry(&fixture, &config, &source).await;
    serving.shutdown().await;
    fixture.tasks.shutdown().await;
    drop(lock);
    assert!(lock_state(&config).is_ok());
}

async fn issue_initial_certificate(
    fixture: &Fixture,
    source: &Arc<Source>,
    config: &AcmeConfig,
    client: &HttpClient,
    count: &AtomicUsize,
) -> rustls::pki_types::CertificateDer<'static> {
    drive(source, config, client.clone()).await.unwrap();
    let first = source.current().unwrap().cert[0].clone();
    assert!(source.challenges.read().is_empty());
    assert_eq!(fixture.state.lock().accounts, 1);
    assert_eq!(fixture.state.lock().orders.len(), 1);
    assert_eq!(count.load(Ordering::SeqCst), 0);
    first
}

async fn load_issued_certificate(
    fixture: &Fixture,
    config: &AcmeConfig,
    client: &HttpClient,
    first: &rustls::pki_types::CertificateDer<'static>,
) -> Arc<Source> {
    let resumed = fixture_source(config);
    load_cached(&resumed, config).unwrap();
    assert_eq!(resumed.current().unwrap().cert[0], *first);
    drive(&resumed, config, client.clone()).await.unwrap();
    assert_eq!(fixture.state.lock().accounts, 1);
    assert_eq!(fixture.state.lock().orders.len(), 1);
    resumed
}

fn mark_due_for_renewal(source: &Source) {
    let mut material = source.material.write();
    let material = material.as_mut().unwrap();
    material.not_before = now() - 600;
    material.not_after = now() + 30;
}

async fn renew_through_failed_persistence(
    fixture: &Fixture,
    config: &AcmeConfig,
    source: &Arc<Source>,
    client: &HttpClient,
    first: &rustls::pki_types::CertificateDer<'static>,
) {
    renew(fixture, config, source, client, first).await;
    let durable = source.current().unwrap().cert[0].clone();
    mark_due_for_renewal(source);
    fixture.state.lock().behavior.break_state = Some(config.state_dir.clone());
    assert!(drive(source, config, client.clone()).await.is_err());
    assert_eq!(
        source.current().unwrap().cert[0],
        durable,
        "failed persistence must not publish"
    );
    restore_previous(config);
    drive(source, config, client.clone()).await.unwrap();
    assert_ne!(source.current().unwrap().cert[0], durable);
    assert_eq!(
        fixture.state.lock().orders.len(),
        3,
        "resume the persisted order instead of issuing another"
    );
}
async fn renew(
    fixture: &Fixture,
    config: &AcmeConfig,
    source: &Arc<Source>,
    client: &HttpClient,
    first: &rustls::pki_types::CertificateDer<'static>,
) {
    mark_due_for_renewal(source);
    drive(source, config, client.clone()).await.unwrap();
    assert_ne!(source.current().unwrap().cert[0], *first);
    assert_eq!(fixture.state.lock().orders.len(), 2);
    assert_eq!(fixture.state.lock().accounts, 1);
}
fn restore_previous(config: &AcmeConfig) {
    std::fs::remove_dir(config.state_dir.join("state.json")).unwrap();
    std::fs::rename(
        config.state_dir.join("state.before"),
        config.state_dir.join("state.json"),
    )
    .unwrap();
}
async fn recover_during_outage(
    fixture: &Fixture,
    config: &AcmeConfig,
    source: &Arc<Source>,
    resumed: &Arc<Source>,
    client: HttpClient,
) -> Arc<Source> {
    fixture.fail.store(true, Ordering::SeqCst);
    let before = source.current().unwrap().cert[0].clone();
    drive(resumed, config, client.clone()).await.unwrap();
    assert_eq!(
        resumed.current().unwrap().cert[0],
        before,
        "recover a durable pair not yet published, even while the CA is unavailable"
    );
    assert_eq!(fixture.state.lock().orders.len(), 3);
    mark_due_for_renewal(source);
    let error = drive(source, config, client).await.unwrap_err();
    assert!(failure_message(&error).contains("HTTP 503"));
    assert!(!failure_message(&error).contains("terms_of_service"));
    assert_eq!(source.current().unwrap().cert[0], before);
    reload_during_outage(config)
}
fn reload_during_outage(config: &AcmeConfig) -> Arc<Source> {
    let restarted = Source::new(
        "fixture".into(),
        super::super::super::Spec::Acme(config.clone()),
    )
    .unwrap();
    load_cached(&restarted, config).unwrap();
    assert!(
        restarted.current().is_some(),
        "cached certificate must not depend on CA availability"
    );
    restarted
}

async fn wait_for_deferred_retry(fixture: &Fixture, config: &AcmeConfig, source: &Arc<Source>) {
    let mut renewal = JoinSet::new();
    let worker_source = source.clone();
    let worker_config = config.clone();
    renewal.spawn(async move { run(worker_source, &worker_config, test_runtime()).await });
    wait_for_retry(config).await;
    let requests = fixture.requests.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(fixture.requests.load(Ordering::SeqCst), requests);
    renewal.shutdown().await;
}
async fn wait_for_retry(config: &AcmeConfig) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if load(config)
                .unwrap()
                .is_some_and(|state| state.retry_at >= now() + 100)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

fn exclusive_source(config: &AcmeConfig) -> (Arc<Source>, std::fs::File) {
    let source = fixture_source(config);
    assert!(source.current().is_none());
    let lock = lock_state(config).unwrap();
    assert!(lock_state(config).is_err(), "storage must have one owner");
    (source, lock)
}
