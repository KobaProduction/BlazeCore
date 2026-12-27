use super::*;
pub(super) async fn terminal() {
    for mode in ["404", "410", "invalid-order", "invalid-authorization"] {
        tokio::time::timeout(Duration::from_secs(25), async {
            let (mut case, mut serving) = Case::serving().await;
            let client = case.client();
            prepare_failure(&case, &client, mode).await;
            let error = drive(&case.source, &case.config, client.clone())
                .await
                .unwrap_err();
            assert_error(mode, error);
            cleared(&case, mode);
            recover(&case, client, mode).await;
            serving.shutdown().await;
            case.fixture.tasks.shutdown().await;
        })
        .await
        .unwrap_or_else(|_| panic!("ACME case timed out after 25s: mode={mode}"));
    }
}
async fn prepare_failure(case: &Case, client: &HttpClient, mode: &str) {
    if let Ok(status) = mode.parse::<u16>() {
        missing(case, client, status).await
    } else {
        invalid_order(case, mode).await
    }
}
async fn missing(case: &Case, client: &HttpClient, status: u16) {
    case.fixture.state.lock().behavior.finalize_retry_after = Some(900);
    assert!(matches!(
        case.drive(client.clone()).await.outcome,
        Ok(Progress::Pending)
    ));
    expire_retry(&case.config);
    case.fixture.state.lock().behavior.finalize_retry_after = None;
    case.fixture.state.lock().behavior.missing_order_status = Some(status);
}
async fn invalid_order(case: &Case, mode: &str) {
    case.fixture.state.lock().behavior.defer_validation = true;
    case.fixture.state.lock().behavior.invalidate_on_poll = mode == "invalid-order";
    case.fixture.state.lock().behavior.invalid_authorization = mode == "invalid-authorization";
    if mode == "invalid-order" {
        assert_eq!(
            Scheduler::new()
                .turn(&case.source, &case.config)
                .await
                .outcome
                .unwrap(),
            Progress::Pending
        );
        expire_retry(&case.config);
        // Only the terminal diagnostic fetch carries this hint.
        case.fixture.state.lock().behavior.authorization_retry_after = Some(900);
    }
}
fn assert_error(mode: &str, error: instant_acme::Error) {
    if mode.starts_with("invalid-") {
        let message = failure_message(&error);
        assert!(message.contains("connection"), "{message}");
        assert!(!message.contains("PRIVATE VALIDATION DATA"));
    } else {
        assert!(matches!(error, instant_acme::Error::Api(problem) if problem.status.is_none()));
    }
}
fn cleared(case: &Case, mode: &str) {
    let state = case.state();
    assert!(
        state.order_url.is_none() && state.order_key.is_none(),
        "{mode}"
    );
    assert!(case.source.challenges.read().is_empty());
    if mode == "invalid-order" {
        assert!(
            state.retry_at < now() + 100,
            "diagnostic response hint leaked"
        );
    }
}
async fn recover(case: &Case, client: HttpClient, mode: &str) {
    {
        let mut state = case.fixture.state.lock();
        state.behavior.missing_order_status = None;
        state.behavior.invalidate_on_poll = false;
        state.behavior.invalid_authorization = false;
        state.behavior.defer_validation = false;
        state.behavior.authorization_retry_after = None;
    }
    expire_retry(&case.config);
    case.drive(client).await;
    assert!(case.source.current().is_some(), "{mode}");
    assert_eq!(case.fixture.state.lock().orders.len(), 2);
}
pub(super) async fn processing() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (mut case, mut serving) = Case::serving().await;
        case.fixture.state.lock().behavior.defer_validation = true;
        case.fixture.state.lock().behavior.order_retry_after = Some(900);
        let client = case.client();
        pending(&case, &client).await;
        case.source.challenges.write().clear();
        expire_retry(&case.config);
        pending(&case, &client).await;
        validate(&case, client).await;
        serving.shutdown().await;
        case.fixture.tasks.shutdown().await;
    })
    .await
    .unwrap();
}
async fn validate(case: &Case, client: HttpClient) {
    assert_eq!(case.fixture.state.lock().challenge_requests, 1);
    validate_challenge(&case.fixture.state, 0).await.unwrap();
    expire_retry(&case.config);
    case.fixture.state.lock().behavior.order_retry_after = None;
    case.drive(client).await;
    assert!(case.source.current().is_some());
}
async fn pending(case: &Case, client: &HttpClient) {
    assert!(matches!(
        case.drive(client.clone()).await.outcome,
        Ok(Progress::Pending)
    ));
}
pub(super) async fn trust() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let directory = tempfile::tempdir().unwrap();
        let mut fixture = Fixture::new("127.0.0.1:9".parse().unwrap(), false).await;
        let config = fixture.config(directory.path(), false);
        let _lock = lock_state(&config).unwrap();
        let source = fixture_source(&config);
        try_untrusted(&fixture, &config, &source).await;
        fixture.tasks.shutdown().await;
    })
    .await
    .unwrap();
}
async fn try_untrusted(fixture: &Fixture, config: &AcmeConfig, source: &Arc<Source>) {
    for (trusted, terms) in [
        (false, config.terms_of_service.clone()),
        (true, None),
        (true, Some("https://ca.test/different-terms".into())),
    ] {
        let client = untrusted(config, trusted, terms);
        let error = drive(source, config, client).await.unwrap_err();
        if trusted {
            assert!(failure_message(&error).contains("terms_of_service"));
        }
        assert_eq!(fixture.state.lock().accounts, 0);
        assert!(source.current().is_none());
        expire_retry(config);
    }
}
fn untrusted(config: &AcmeConfig, trusted: bool, terms: Option<String>) -> HttpClient {
    HttpClient {
        runtime: test_runtime(),
        tls: client_tls(if trusted {
            config.ca_cert.as_deref()
        } else {
            None
        })
        .unwrap(),
        directory: config.directory_url.clone(),
        terms,
        last: Arc::new(Mutex::new(None)),
    }
}
pub(super) async fn backoff() {
    let directory = tempfile::tempdir().unwrap();
    let mut fixture = Fixture::new("127.0.0.1:9".parse().unwrap(), false).await;
    fixture.state.lock().behavior.failure_retry_after = None;
    fixture.fail.store(true, Ordering::SeqCst);
    let config = fixture.config(directory.path(), false);
    let _lock = lock_state(&config).unwrap();
    let source = backoff_source(&config);
    let mut workers = JoinSet::new();
    let worker_config = config.clone();
    workers.spawn(async move { run(source, &worker_config, test_runtime()).await });
    for (attempt, backoff) in [60, 120, 240].into_iter().enumerate() {
        let mut state = wait_attempt(&config, &fixture, attempt).await;
        check_delay(&state, attempt, backoff);
        advance(&config, &fixture, &mut state, attempt).await;
    }
    workers.shutdown().await;
    fixture.tasks.shutdown().await;
}
fn backoff_source(config: &AcmeConfig) -> Arc<Source> {
    Source::new(
        "backoff".into(),
        super::super::super::Spec::Acme(config.clone()),
    )
    .unwrap()
}
async fn wait_attempt(config: &AcmeConfig, fixture: &Fixture, attempt: usize) -> State {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(state) = load(config).unwrap()
                && state.retry_at != 0
                && fixture.requests.load(Ordering::SeqCst) == attempt + 1
            {
                break state;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap()
}
fn check_delay(state: &State, attempt: usize, backoff: i64) {
    let delay = state.retry_at - now();
    assert!(
        (backoff..=backoff * 5 / 4 + 3).contains(&delay),
        "attempt {attempt}: retry in {delay} seconds"
    );
}
async fn advance(config: &AcmeConfig, fixture: &Fixture, state: &mut State, attempt: usize) {
    // Advance only the worker's timer, leaving the persisted wall-clock deadline
    // in the future to exercise the deferred path between consecutive failures.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(400)).await;
    tokio::time::resume();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(fixture.requests.load(Ordering::SeqCst), attempt + 1);
    assert_eq!(load(config).unwrap().unwrap().retry_at, state.retry_at);
    state.retry_at = 0;
    persist(config, state).unwrap();
    if attempt != 2 {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(400)).await;
        tokio::time::resume();
    }
}
