use super::*;
pub(super) async fn overflow() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (mut case, mut serving) = Case::serving().await;
        case.fixture.state.lock().behavior.ari_window = Some((now() + 1000, now() + 2000));
        case.fixture.state.lock().behavior.order_retry_after = Some(u64::MAX);
        let client = case.client();
        order_overflow(&case, &client).await;
        ari_overflow(&case, client).await;
        serving.shutdown().await;
        case.fixture.tasks.shutdown().await;
    })
    .await
    .unwrap();
}
async fn order_overflow(case: &Case, client: &HttpClient) {
    let error = drive(&case.source, &case.config, client.clone())
        .await
        .err()
        .unwrap();
    assert!(failure_message(&error).contains("Retry-After exceeds supported range"));
    assert_eq!(case.fixture.state.lock().order_requests, 1);
    case.fixture.state.lock().behavior.order_retry_after = None;
    expire_retry(&case.config);
    case.drive(client.clone()).await;
    assert!(case.source.current().is_some());
}
async fn ari_overflow(case: &Case, client: HttpClient) {
    case.fixture.state.lock().behavior.ari_retry_after = u64::MAX;
    case.drive(client.clone()).await;
    assert_eq!(case.fixture.state.lock().ari_requests, 1);
    assert!(case.source.current().is_some());
    let mut state = case.state();
    assert!(state.ari_retry_at >= now() + 6 * 3600 - 1);
    state.ari_retry_at = 0;
    persist(&case.config, &state).unwrap();
    case.fixture.state.lock().behavior.ari_retry_after = 3600;
    case.drive(client).await;
    assert_eq!(case.fixture.state.lock().ari_requests, 2);
    assert_eq!(case.fixture.state.lock().orders.len(), 1);
}
pub(super) async fn persisted() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (mut case, listener) = Case::new(false).await;
        case.fixture.state.lock().behavior.new_order_retry_after = Some(900);
        case.fixture.state.lock().behavior.defer_validation = true;
        let mut serving = JoinSet::new();
        let serving_source = case.source.clone();
        serving
            .spawn(async move { challenge::serve(vec![Arc::new(listener)], serving_source).await });
        let mut workers = start(&case);
        let retry_at = wait_hint(&case).await;
        let requests = expect_quiet(&case).await;
        workers.shutdown().await;
        assert_deferred(&case, retry_at, requests).await;
        serving.shutdown().await;
        case.fixture.tasks.shutdown().await;
    })
    .await
    .unwrap();
}
fn start(case: &Case) -> JoinSet<()> {
    let mut workers = JoinSet::new();
    let worker_config = case.config.clone();
    let worker_source = case.source.clone();
    workers.spawn(async move { run(worker_source, &worker_config, test_runtime()).await });
    workers
}
async fn wait_hint(case: &Case) -> i64 {
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            if let Some(state) = load(&case.config).unwrap()
                && state.retry_at >= now() + 890
            {
                assert_eq!(case.fixture.state.lock().orders[0].status, "pending");
                assert!(
                    state.retry_at >= now() + 890,
                    "lost successful order Retry-After"
                );
                break state.retry_at;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap()
}
async fn expect_quiet(case: &Case) -> usize {
    tokio::time::sleep(Duration::from_millis(100)).await;
    let requests = case.fixture.requests.load(Ordering::SeqCst);
    assert_eq!(
        case.fixture.state.lock().challenge_requests,
        1,
        "a new order's polling hint must not postpone challenge preparation"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(case.fixture.requests.load(Ordering::SeqCst), requests);
    requests
}
async fn assert_deferred(case: &Case, retry_at: i64, requests: usize) {
    let resumed = restarted(case);
    let client = case.client();
    let turn = drive(&resumed, &case.config, client).await.unwrap();
    assert!(matches!(turn.outcome, Ok(Progress::Deferred)));
    assert!(turn.wake_at >= now() + 890);
    assert_eq!(case.fixture.requests.load(Ordering::SeqCst), requests);
    assert_eq!(case.state().retry_at, retry_at);
    assert!(case.source.current().is_none());
    assert!(case.source.challenges.read().is_empty());
}
fn restarted(case: &Case) -> Arc<Source> {
    Source::new(
        "restarted".into(),
        super::super::super::Spec::Acme(case.config.clone()),
    )
    .unwrap()
}
pub(super) async fn finalize() {
    tokio::time::timeout(Duration::from_secs(12), async {
        let (mut case, mut serving) = Case::serving().await;
        let client = case.client();
        check_finalize(&case, &client).await;
        let restarted = restore(&case, &client).await;
        assert_quiet(&case, &restarted, &client).await;
        expire_retry(&case.config);
        case.fixture.state.lock().orders[0].status = "valid";
        case.fixture.state.lock().behavior.order_retry_after = None;
        drive(&restarted, &case.config, client).await.unwrap();
        assert!(restarted.current().is_some());
        serving.shutdown().await;
        case.fixture.tasks.shutdown().await;
    })
    .await
    .unwrap();
}
async fn check_finalize(case: &Case, client: &HttpClient) {
    case.fixture.state.lock().behavior.finalize_retry_after = Some(900);
    let outcome = case.drive(client.clone()).await;
    assert!(matches!(outcome.outcome, Ok(Progress::Pending)));
    assert!(outcome.wake_at >= now() + 890);
    assert_eq!(
        case.fixture.state.lock().order_requests,
        1,
        "must not poll after finalize"
    );
    assert!(case.state().retry_at >= now() + 890);
    assert!(case.source.challenges.read().is_empty());
}
async fn restore(case: &Case, client: &HttpClient) -> Arc<Source> {
    // Simulate the first deadline passing, then a resumed processing response
    // that requests a new delay. No subsequent status response has been read.
    expire_retry(&case.config);
    case.fixture.state.lock().behavior.finalize_retry_after = None;
    case.fixture.state.lock().behavior.order_retry_after = Some(900);
    let restarted = restarted(case);
    let outcome = drive(&restarted, &case.config, client.clone())
        .await
        .unwrap();
    assert!(matches!(outcome.outcome, Ok(Progress::Pending)));
    assert!(outcome.wake_at >= now() + 890);
    assert_eq!(
        case.fixture.state.lock().order_requests,
        2,
        "must not poll after restoration"
    );
    assert!(case.state().retry_at >= now() + 890);
    restarted
}
async fn assert_quiet(case: &Case, restarted: &Arc<Source>, client: &HttpClient) {
    let requests = case.fixture.requests.load(Ordering::SeqCst);
    let outcome = drive(restarted, &case.config, client.clone())
        .await
        .unwrap();
    assert!(matches!(outcome.outcome, Ok(Progress::Deferred)));
    assert!(outcome.wake_at >= now() + 890);
    assert_eq!(case.fixture.requests.load(Ordering::SeqCst), requests);
}
pub(super) async fn cancelled() {
    tokio::time::timeout(Duration::from_secs(20), async {
        for tls_alpn in [false, true] {
            cancel(tls_alpn).await;
        }
    })
    .await
    .unwrap();
}
async fn cancel(tls_alpn: bool) {
    let (mut case, listener) = Case::new(tls_alpn).await;
    case.fixture.state.lock().behavior.new_order_retry_after = Some(900);
    case.fixture.state.lock().behavior.defer_validation = true;
    let count = Arc::new(AtomicUsize::new(0));
    let mut serving = serve_challenges(listener, case.source.clone(), tls_alpn, count.clone());
    let mut workers = start(&case);
    validate(&case, &count).await;
    workers.shutdown().await;
    assert!(
        case.source.challenges.read().is_empty(),
        "cancellation must end the challenge lease"
    );
    serving.shutdown().await;
    case.fixture.tasks.shutdown().await;
}
async fn validate(case: &Case, count: &AtomicUsize) {
    loop {
        if load(&case.config)
            .unwrap()
            .is_some_and(|state| state.retry_at >= now() + 890)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let requests = case.fixture.requests.load(Ordering::SeqCst);
    assert_eq!(case.source.challenges.read().len(), 1);
    validate_challenge(&case.fixture.state, 0).await.unwrap();
    assert_eq!(case.fixture.requests.load(Ordering::SeqCst), requests);
    assert_eq!(count.load(Ordering::SeqCst), 0);
}
