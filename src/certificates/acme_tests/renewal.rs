use super::*;
pub(super) async fn restart() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let (mut case, listener) = Case::new(false).await;
        case.fixture.state.lock().behavior.ari_window = Some((now() + 1000, now() + 2000));
        let mut serving = JoinSet::new();
        let serving_source = case.source.clone();
        serving
            .spawn(async move { challenge::serve(vec![Arc::new(listener)], serving_source).await });
        let client = case.client();
        let reloaded = issue(&case, &client).await;
        let failed = failed_probe(&case, &client).await;
        assert_deferred(&case, &reloaded, &client, &failed).await;
        retry(&case, client).await;
        serving.shutdown().await;
        case.fixture.tasks.shutdown().await;
    })
    .await
    .unwrap();
}
async fn issue(case: &Case, client: &HttpClient) -> Arc<Source> {
    case.drive(client.clone()).await;
    let turn = case.drive(client.clone()).await;
    assert!(matches!(turn.outcome, Ok(Progress::Idle)));
    assert!((990..=2000).contains(&(turn.wake_at - now())));
    assert_eq!(case.fixture.state.lock().ari_requests, 1);
    let reloaded = fixture_source(&case.config);
    load_cached(&reloaded, &case.config).unwrap();
    drive(&reloaded, &case.config, client.clone())
        .await
        .unwrap();
    assert_eq!(case.fixture.state.lock().ari_requests, 1);
    reloaded
}
async fn failed_probe(case: &Case, client: &HttpClient) -> State {
    let mut state = case.state();
    state.ari_retry_at = 0;
    persist(&case.config, &state).unwrap();
    case.fixture.state.lock().behavior.ari_failure = true;
    case.fixture.state.lock().behavior.ari_retry_after = 24 * 3600;
    case.drive(client.clone()).await;
    let failed = case.state();
    assert!(failed.ari_retry_at >= now() + 24 * 3600);
    assert_eq!(
        failed.retry_at, 0,
        "ARI must not set an order retry deadline"
    );
    assert_eq!(case.fixture.state.lock().ari_requests, 2);
    failed
}
async fn assert_deferred(case: &Case, reloaded: &Arc<Source>, client: &HttpClient, failed: &State) {
    let restarted_client = HttpClient {
        last: Arc::new(Mutex::new(None)),
        ..client.clone()
    };
    drive(reloaded, &case.config, restarted_client)
        .await
        .unwrap();
    assert_eq!(case.fixture.state.lock().ari_requests, 2);
    assert_eq!(case.state().ari_retry_at, failed.ari_retry_at);
}
async fn retry(case: &Case, client: HttpClient) {
    let mut state = case.state();
    state.ari_retry_at = 0;
    persist(&case.config, &state).unwrap();
    case.fixture.state.lock().behavior.ari_failure = false;
    case.fixture.state.lock().behavior.ari_retry_after = 3600;
    case.fixture.state.lock().behavior.ari_window = Some((now() - 200, now() - 100));
    case.drive(client).await;
    assert_eq!(case.fixture.state.lock().ari_requests, 3);
    assert_eq!(case.fixture.state.lock().orders.len(), 2);
}
pub(super) async fn malformed() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (mut case, mut serving) = Case::serving().await;
        case.fixture.state.lock().nonce_url = Some("https://ca.test/non ce-PRIVATE-DATA".into());
        let mut scheduler = Scheduler::new();
        expect_invalid(&case, &mut scheduler).await;
        recover(&case, &mut scheduler).await;
        serving.shutdown().await;
        case.fixture.tasks.shutdown().await;
    })
    .await
    .unwrap();
}
async fn expect_invalid(case: &Case, scheduler: &mut Scheduler) {
    let failed = case.turn(scheduler).await;
    assert_eq!(
        failure_message(&failed.outcome.unwrap_err()),
        "invalid ACME directory"
    );
    assert!(failed.wake_at >= now() + 60);
    assert_eq!(case.state().retry_at, failed.wake_at);
    assert_eq!(scheduler.backoff, 120);
    assert_eq!(case.fixture.state.lock().accounts, 0);
    assert!(case.fixture.state.lock().orders.is_empty());
}
async fn recover(case: &Case, scheduler: &mut Scheduler) {
    case.fixture.state.lock().nonce_url = None;
    let requests = case.fixture.requests.load(Ordering::SeqCst);
    let deferred = case.turn(scheduler).await;
    assert_eq!(deferred.outcome.unwrap(), Progress::Deferred);
    assert_eq!(case.fixture.requests.load(Ordering::SeqCst), requests);
    for expected in [Progress::Pending, Progress::Installed] {
        expire_retry(&case.config);
        let turn = case.turn(scheduler).await;
        assert_eq!(turn.outcome.unwrap(), expected);
    }
    assert!(case.source.current().is_some());
    assert_eq!(case.fixture.state.lock().accounts, 1);
    assert_eq!(case.fixture.state.lock().orders.len(), 1);
}
pub(super) async fn worker() {
    for restart in [false, true] {
        let (mut case, mut serving) = Case::serving().await;
        case.fixture.state.lock().behavior.ari_window = Some((now() + 1000, now() + 2000));
        case.fixture.state.lock().behavior.ari_failure = true;
        case.fixture.state.lock().behavior.ari_retry_after = 24 * 3600;
        case.drive(case.client()).await;
        let mut workers = JoinSet::new();
        spawn(&case, &mut workers);
        let ari_deadline = force_renewal(&case).await;
        wake(&case, &mut workers, restart).await;
        wait_for_renewal(&case, ari_deadline).await;
        workers.shutdown().await;
        serving.shutdown().await;
        case.fixture.tasks.shutdown().await;
    }
}
fn spawn(case: &Case, workers: &mut JoinSet<()>) {
    let worker_source = case.source.clone();
    let worker_config = case.config.clone();
    workers.spawn(async move { run(worker_source, &worker_config, test_runtime()).await });
}
async fn force_renewal(case: &Case) -> i64 {
    let mut state = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let state = case.state();
            if state.ari_retry_at >= now() + 24 * 3600 {
                break state;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(state.retry_at, 0);
    let ari_deadline = state.ari_retry_at;
    state.ari_renew_at = now() - 1;
    persist(&case.config, &state).unwrap();
    ari_deadline
}
async fn wake(case: &Case, workers: &mut JoinSet<()>, restart: bool) {
    if restart {
        workers.shutdown().await;
        spawn(case, workers);
    } else {
        tokio::time::pause();
        tokio::time::advance(MAINTENANCE_INTERVAL).await;
        tokio::time::resume();
    }
}
async fn wait_for_renewal(case: &Case, ari_deadline: i64) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let renewed = {
                let state = case.fixture.state.lock();
                state.orders.len() == 2 && state.challenge_requests == 2
            };
            if renewed {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(case.fixture.state.lock().ari_requests, 1);
    assert_eq!(case.state().ari_retry_at, ari_deadline);
    assert!(case.state().retry_at < now() + 30);
}
pub(super) async fn optional() {
    for mode in ["setup-failure", "timeout", "unsupported", "contacts"] {
        tokio::time::timeout(Duration::from_secs(15), async {
            let (mut case, mut serving) = Case::serving().await;
            if mode != "unsupported" {
                case.fixture.state.lock().behavior.ari_window = Some((now() + 1000, now() + 2000));
            }
            let mut scheduler = setup_probe(&mut case, mode).await;
            exercise_probe(&case, &mut scheduler, mode).await;
            expect_renewal(&case, &mut scheduler, mode).await;
            serving.shutdown().await;
            case.fixture.tasks.shutdown().await;
        })
        .await
        .unwrap_or_else(|_| panic!("ACME case timed out after 15s: mode={mode}"));
    }
}
async fn setup_probe(case: &mut Case, mode: &str) -> Scheduler {
    let client = case.client();
    case.drive(client.clone()).await;
    if mode == "contacts" {
        case.config
            .contacts
            .push("mailto:updated@example.invalid".into());
        let mut state = case.state();
        state.ari_retry_at = now() + 24 * 3600;
        persist(&case.config, &state).unwrap();
    }
    let mut scheduler = Scheduler::new();
    scheduler.client = Some(client);
    scheduler.backoff = 240;
    configure_failure(case, mode);
    scheduler
}
fn configure_failure(case: &Case, mode: &str) {
    case.fixture
        .fail
        .store(mode == "setup-failure", Ordering::SeqCst);
    case.fixture.state.lock().behavior.failure_retry_after = Some(24 * 3600);
    if mode == "timeout" {
        case.fixture.state.lock().behavior.ari_stall = true;
        let mut state = case.state();
        state.ari_renew_at = now() + 2;
        persist(&case.config, &state).unwrap();
    }
}
async fn exercise_probe(case: &Case, scheduler: &mut Scheduler, mode: &str) {
    let started_at = now();
    let started = Instant::now();
    let turn = case.turn(scheduler).await;
    assert!(
        matches!(turn.outcome, Ok(Progress::Idle)),
        "{mode}: {turn:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "optional work exceeded renewal deadline"
    );
    assert_eq!(scheduler.backoff, 240);
    let mut state = case.state();
    check_probe(case, mode, &state, started_at);
    case.fixture.fail.store(false, Ordering::SeqCst);
    case.fixture.state.lock().behavior.ari_stall = false;
    state.ari_renew_at = now() - 1;
    persist(&case.config, &state).unwrap();
}
fn check_probe(case: &Case, mode: &str, state: &State, started_at: i64) {
    assert_eq!(state.retry_at, 0, "{mode}");
    assert!(state.ari_retry_at >= started_at + 6 * 3600);
    if mode == "contacts" {
        assert_eq!(state.contacts, case.config.contacts);
        assert_eq!(
            case.fixture.state.lock().ari_requests,
            0,
            "contact updates must not bypass an ARI deadline"
        );
    }
    if mode == "setup-failure" {
        assert!(state.ari_retry_at >= started_at + 24 * 3600);
    }
    if mode == "timeout" {
        assert_eq!(case.fixture.state.lock().ari_requests, 1);
    }
}
async fn expect_renewal(case: &Case, scheduler: &mut Scheduler, mode: &str) {
    let turn = case.turn(scheduler).await;
    assert!(
        matches!(turn.outcome, Ok(Progress::Pending)),
        "{mode}: {turn:?}"
    );
    assert!(turn.wake_at < now() + 30);
    assert_eq!(
        scheduler.backoff, 240,
        "intermediate progress must not reset failures"
    );
    expire_retry(&case.config);
    assert!(matches!(
        case.turn(scheduler).await.outcome,
        Ok(Progress::Installed)
    ));
    assert_eq!(scheduler.backoff, 60);
    assert!(scheduler.account.is_none());
    assert_eq!(case.fixture.state.lock().orders.len(), 2);
}
