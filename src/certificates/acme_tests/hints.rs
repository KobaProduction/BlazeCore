use super::*;
pub(super) async fn nonce() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (mut case, mut serving) = Case::serving().await;
        case.fixture.state.lock().behavior.defer_validation = true;
        case.fixture.state.lock().behavior.bad_nonces = 1;
        let mut scheduler = Scheduler::new();
        let order_url = recovered_nonce(&case, &mut scheduler).await;
        nonce_failures(&case, &mut scheduler, order_url).await;
        complete(&case, &mut scheduler).await;
        serving.shutdown().await;
        case.fixture.tasks.shutdown().await;
    })
    .await
    .unwrap();
}
async fn recovered_nonce(case: &Case, scheduler: &mut Scheduler) -> Option<String> {
    let turn = case.turn(scheduler).await;
    assert!(matches!(turn.outcome, Ok(Progress::Pending)));
    assert!(turn.wake_at < now() + 30, "recovered badNonce hint leaked");
    assert_eq!(case.fixture.state.lock().behavior.bad_nonces, 0);
    case.state().order_url
}
async fn nonce_failures(case: &Case, scheduler: &mut Scheduler, order_url: Option<String>) {
    expire_retry(&case.config);
    case.fixture.state.lock().behavior.nonce_failure = true;
    let turn = case.turn(scheduler).await;
    assert!(turn.outcome.is_err());
    assert_eq!(case.state().order_url, order_url);
    assert!(turn.wake_at < now() + 100);
    expire_retry(&case.config);
    case.fixture.state.lock().behavior.nonce_failure = false;
    case.fixture.state.lock().behavior.bad_nonces = 10;
    let turn = case.turn(scheduler).await;
    assert!(turn.outcome.is_err());
    assert!(turn.wake_at >= now() + 890, "terminal badNonce hint lost");
    assert_eq!(case.state().order_url, order_url);
}
async fn complete(case: &Case, scheduler: &mut Scheduler) {
    expire_retry(&case.config);
    case.fixture.state.lock().behavior.bad_nonces = 0;
    let turn = case.turn(scheduler).await;
    assert!(matches!(turn.outcome, Ok(Progress::Pending)));
    assert!(turn.wake_at < now() + 30, "previous failure hint leaked");
    assert_eq!(case.fixture.state.lock().challenge_requests, 1);
    assert_eq!(scheduler.backoff, 240);
    validate_challenge(&case.fixture.state, 0).await.unwrap();
    expire_retry(&case.config);
    assert!(matches!(
        case.turn(scheduler).await.outcome,
        Ok(Progress::Installed)
    ));
    assert_eq!(scheduler.backoff, 60);
}
pub(super) async fn pending() {
    for (processing, authorization_hint, challenge_hint) in [
        (true, Some(900), None),
        (false, Some(900), None),
        (false, None, Some(900)),
        (false, Some(900), Some(300)),
    ] {
        tokio::time::timeout(Duration::from_secs(15), async {
let (mut case,_listener)=Case::new(false).await;
let mut scheduler=prepare(&case,processing).await;
check_hints(&case,&mut scheduler,authorization_hint,challenge_hint).await;
            case.fixture.tasks.shutdown().await;
        })
        .await
        .unwrap_or_else(|_| panic!("ACME case timed out after 15s: processing={processing}, authorization_hint={authorization_hint:?}, challenge_hint={challenge_hint:?}"));
    }
}
async fn prepare(case: &Case, processing: bool) -> Scheduler {
    case.fixture.state.lock().behavior.defer_validation = true;
    let mut scheduler = Scheduler::new();
    if processing {
        assert_eq!(
            case.turn(&mut scheduler).await.outcome.unwrap(),
            Progress::Pending
        );
        expire_retry(&case.config);
    }
    scheduler
}
async fn check_hints(
    case: &Case,
    scheduler: &mut Scheduler,
    authorization_hint: Option<u64>,
    challenge_hint: Option<u64>,
) {
    {
        let mut state = case.fixture.state.lock();
        state.behavior.authorization_retry_after = authorization_hint;
        state.behavior.challenge_retry_after = challenge_hint;
    }
    let turn = case.turn(scheduler).await;
    assert_eq!(turn.outcome.unwrap(), Progress::Pending);
    assert!(turn.wake_at >= now() + 890, "pending hint lost");
    assert_eq!(case.state().retry_at, turn.wake_at);
    assert_eq!(scheduler.backoff, 60);
    assert_eq!(case.fixture.state.lock().challenge_requests, 1);
    assert_eq!(case.source.challenges.read().len(), 1);
    check_restart(case, scheduler, turn.wake_at).await
}
async fn check_restart(case: &Case, scheduler: &mut Scheduler, wake_at: i64) {
    let requests = case.fixture.requests.load(Ordering::SeqCst);
    for scheduler in [scheduler, &mut Scheduler::new()] {
        let deferred = case.turn(scheduler).await;
        assert_eq!(deferred.outcome.unwrap(), Progress::Deferred);
        assert_eq!(deferred.wake_at, wake_at);
    }
    assert_eq!(case.fixture.requests.load(Ordering::SeqCst), requests);
}
pub(super) async fn stalled() {
    let (mut case, _listener) = Case::new(false).await;
    {
        let mut state = case.fixture.state.lock();
        state.behavior.authorization_retry_after = Some(900);
        state.behavior.challenge_stall = true;
    }
    cancel(&case).await;
    let state = case.state();
    assert!(state.retry_at >= now() + 890);
    let requests = case.fixture.requests.load(Ordering::SeqCst);
    let deferred = Scheduler::new().turn(&case.source, &case.config).await;
    assert_eq!(deferred.outcome.unwrap(), Progress::Deferred);
    assert_eq!(deferred.wake_at, state.retry_at);
    assert_eq!(case.fixture.requests.load(Ordering::SeqCst), requests);
    case.fixture.tasks.shutdown().await;
}
async fn cancel(case: &Case) {
    let mut scheduler = Scheduler::new();
    let mut turn = Box::pin(case.turn(&mut scheduler));
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            tokio::select! {
                _result = &mut turn => panic!("stalled submission completed: {_result:?}"),
                _ = tokio::time::sleep(Duration::from_millis(10)) => {
                    if case.fixture.state.lock().challenge_requests == 1 {
                        break;
                    }
                }
            }
        }
    })
    .await
    .unwrap();
    // Cancellation must not depend on the final Pending or failure save.
    drop(turn);
}
const FAILURE_MODES: [&str; 6] = [
    "create",
    "missing",
    "challenge",
    "authorization",
    "ready-response",
    "invalid-authorization-hint",
];
pub(super) async fn failures() {
    for mode in FAILURE_MODES {
        tokio::time::timeout(Duration::from_secs(15), async {
            let (mut case, mut serving) = Case::serving().await;
            case.fixture.state.lock().behavior.defer_validation = true;
            let mut scheduler = Scheduler::new();
            configure(&case, &mut scheduler, mode).await;
            let state = fail(&case, &mut scheduler, mode).await;
            assert_deferred(&case, &mut scheduler, &state).await;
            serving.shutdown().await;
            case.fixture.tasks.shutdown().await;
        })
        .await
        .unwrap_or_else(|_| panic!("ACME case timed out after 15s: mode={mode}"));
    }
}
async fn configure(case: &Case, scheduler: &mut Scheduler, mode: &str) {
    if mode == "missing" {
        assert!(matches!(
            case.turn(scheduler).await.outcome,
            Ok(Progress::Pending)
        ));
        expire_retry(&case.config);
        let mut state = case.fixture.state.lock();
        state.behavior.missing_order_status = Some(404);
        state.behavior.order_retry_after = Some(900);
        state.behavior.fail_state_sync_on = Some("/order/0");
    } else {
        configure_failure(&mut case.fixture.state.lock(), mode);
    }
}
fn configure_failure(state: &mut CaState, mode: &str) {
    match mode {
        "create" => {
            state.behavior.new_order_retry_after = Some(900);
            state.behavior.fail_state_sync_on = Some("/new-order");
        }
        "challenge" => {
            state.behavior.new_order_retry_after = Some(900);
            state.behavior.invalid_authorization = true;
        }
        _ => configure_submission(state, mode),
    }
}
fn configure_submission(state: &mut CaState, mode: &str) {
    match mode {
        "authorization" => {
            state.behavior.authorization_retry_after = Some(900);
            state.behavior.fail_state_sync_on = Some("/auth/0");
        }
        "ready-response" => {
            state.behavior.challenge_retry_after = Some(900);
            state.behavior.fail_state_sync_on = Some("/challenge/0");
        }
        "invalid-authorization-hint" => {
            state.behavior.invalid_authorization = true;
            state.behavior.authorization_retry_after = Some(900);
        }
        _ => unreachable!(),
    }
}
async fn fail(case: &Case, scheduler: &mut Scheduler, mode: &str) -> State {
    let turn = case.turn(scheduler).await;
    let error = turn.outcome.unwrap_err();
    assert!(!FAIL_STATE_SYNC.get());
    if !matches!(mode, "challenge" | "invalid-authorization-hint") {
        assert!(failure_message(&error).contains("fixture state sync failure"));
    }
    assert!(turn.wake_at >= now() + 890, "{mode}: response hint lost");
    let state = case.state();
    assert_eq!(state.retry_at, turn.wake_at);
    let order_retained = matches!(mode, "create" | "authorization" | "ready-response");
    assert_eq!(state.order_url.is_some(), order_retained);
    assert_eq!(state.order_key.is_some(), order_retained);
    state
}
async fn assert_deferred(case: &Case, scheduler: &mut Scheduler, state: &State) {
    let requests = case.fixture.requests.load(Ordering::SeqCst);
    assert!(matches!(
        case.turn(scheduler).await.outcome,
        Ok(Progress::Deferred)
    ));
    assert!(matches!(
        Scheduler::new()
            .turn(&case.source, &case.config)
            .await
            .outcome,
        Ok(Progress::Deferred)
    ));
    assert_eq!(case.fixture.requests.load(Ordering::SeqCst), requests);
    assert_eq!(case.state().retry_at, state.retry_at);
}
