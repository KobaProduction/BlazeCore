use super::*;
pub(super) async fn publication() {
    let runtime_clock = Arc::new(RuntimeClock::default());
    const CHILD: &str = "BLAZECORE_NTP_LIFECYCLE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        blazecore_test_support::isolated::run_isolated(
            "ntp::tests::lifecycle_reuses_deadlines_retains_offsets_and_restores_publication",
            CHILD,
            "1",
        );
        return;
    }
    publication_cycle(&runtime_clock).await;
}
async fn publication_cycle(runtime_clock: &Arc<RuntimeClock>) {
    let raw = runtime_clock.unix_seconds().unwrap();
    let server = FakeServer::new(Reply::Offset(600)).await;
    let prepared = Prepared::new(Some(server.config()), None);
    assert_eq!(server.requests(), 0);
    let (running, due) = initial_sample(runtime_clock, raw, &server, &prepared).await;
    let same = Prepared::new(Some(server.config()), Some(&prepared));
    let mut replacement = start(&same, runtime_clock, Arc::from([])).await;
    drop(running);
    assert_eq!(server.requests(), 2);
    assert_eq!(same.state.schedule.lock().next, due);
    assert!(runtime_clock.unix_seconds().unwrap().abs_diff(raw + 600) <= 2);
    failed_refresh(&server, &same).await;
    assert!(runtime_clock.unix_seconds().unwrap().abs_diff(raw + 600) <= 2);
    replacement.stop().await;
    rollback_cycle(runtime_clock, raw, &server, &prepared, replacement).await;
}
async fn initial_sample(
    runtime_clock: &Arc<RuntimeClock>,
    raw: u64,
    server: &FakeServer,
    prepared: &Prepared,
) -> (Running, Option<Instant>) {
    let started = Instant::now();
    let mut running = start(prepared, runtime_clock, Arc::from([])).await;
    let due = prepared.state.schedule.lock().next;
    let interval = Duration::from_secs(server.config().interval_secs);
    assert!((started + interval..=Instant::now() + interval).contains(&due.unwrap()));
    assert!(runtime_clock.unix_seconds().unwrap().abs_diff(raw + 600) <= 2);
    let offset = query(&server.config(), Arc::from([])).await.unwrap();
    assert!(
        offset.abs_diff(600_000_000) < 250_000,
        "corrected-clock feedback: {offset}"
    );
    running.stop().await;
    assert!(runtime_clock.unix_seconds().unwrap().abs_diff(raw + 600) <= 2);
    (running, due)
}
async fn failed_refresh(server: &FakeServer, same: &Prepared) {
    *server.reply.lock() = Reply::Mutate(|p| p[24] ^= 1);
    refresh(
        &server.config(),
        &same.state,
        &standalone_network(Arc::from([])),
    )
    .await;
}
async fn rollback_cycle(
    runtime_clock: &Arc<RuntimeClock>,
    raw: u64,
    server: &FakeServer,
    prepared: &Prepared,
    replacement: Running,
) {
    let next_server = FakeServer::new(Reply::Offset(1200)).await;
    let next = Prepared::new(Some(next_server.config()), Some(prepared));
    let mut candidate = start(&next, runtime_clock, Arc::from([])).await;
    assert!(runtime_clock.unix_seconds().unwrap().abs_diff(raw + 1200) <= 2);
    candidate.stop().await;
    let count = server.requests();
    let mut rollback = start(prepared, runtime_clock, Arc::from([])).await;
    drop(candidate);
    drop(replacement);
    assert_eq!(server.requests(), count);
    assert!(runtime_clock.unix_seconds().unwrap().abs_diff(raw + 600) <= 2);
    rollback.stop().await;
    check_disabled(runtime_clock, raw, prepared, rollback).await;
}
pub(super) async fn worker() {
    let runtime_clock = Arc::new(RuntimeClock::default());
    const CHILD: &str = "BLAZECORE_NTP_WORKER_CHILD";
    if std::env::var_os(CHILD).is_none() {
        blazecore_test_support::isolated::run_isolated(
            "ntp::tests::worker_refreshes_on_retained_deadline_and_stops_on_drop",
            CHILD,
            "1",
        );
        return;
    }
    let server = FakeServer::new(Reply::Offset(600)).await;
    let prepared = Prepared::new(Some(server.config()), None);
    retained_sample(&runtime_clock, &prepared, &server).await;
}
async fn retained_sample(
    runtime_clock: &Arc<RuntimeClock>,
    prepared: &Prepared,
    server: &FakeServer,
) {
    let mut first = start(prepared, runtime_clock, Arc::from([])).await;
    first.stop().await;
    *server.reply.lock() = Reply::Offset(-600);
    prepared.state.schedule.lock().next = Some(Instant::now() + Duration::from_millis(50));
    let same = Prepared::new(Some(server.config()), Some(prepared));
    let mut running = start(&same, runtime_clock, Arc::from([])).await;
    drop(first);
    wait_negative(runtime_clock).await;
    assert_eq!(server.requests(), 2);
    running.stop().await;
    *server.reply.lock() = Reply::Silent;
    for (index, stop) in [false, true].into_iter().enumerate() {
        cancel(runtime_clock, prepared, &same, server, (index, stop)).await;
    }
    guarded_refresh(runtime_clock, prepared, &same, server).await;
}
fn has_negative_offset(runtime_clock: &RuntimeClock) -> bool {
    let raw = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    runtime_clock.unix_seconds().unwrap().abs_diff(raw - 600) <= 2
}
async fn wait_negative(runtime_clock: &RuntimeClock) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while !has_negative_offset(runtime_clock) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}
async fn cancel(
    runtime_clock: &Arc<RuntimeClock>,
    prepared: &Prepared,
    same: &Prepared,
    server: &FakeServer,
    (index, stop): (usize, bool),
) {
    let due = Some(Instant::now());
    prepared.state.schedule.lock().next = due;
    let mut running = start(same, runtime_clock, Arc::from([])).await;
    let expected_requests = index + 3;
    wait_for_requests(server, expected_requests).await;
    let worker = running.task.as_ref().unwrap().abort_handle();
    if stop {
        stop_worker(&mut running, &worker, runtime_clock).await;
    }
    drop(running);
    assert_unpublished(runtime_clock);
    wait_stopped(worker).await;
    assert_eq!(prepared.state.schedule.lock().next, due);
    assert_eq!(server.requests(), expected_requests);
}

async fn wait_for_requests(server: &FakeServer, expected_requests: usize) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while server.requests() < expected_requests {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}
async fn stop_worker(
    running: &mut Running,
    worker: &tokio::task::AbortHandle,
    runtime_clock: &RuntimeClock,
) {
    tokio::time::timeout(Duration::from_secs(2), running.stop())
        .await
        .expect("stopping the worker did not cancel its in-flight exchange");
    assert!(
        worker.is_finished(),
        "stop returned before the worker exited"
    );
    assert!(has_negative_offset(runtime_clock));
}
fn assert_unpublished(runtime_clock: &RuntimeClock) {
    assert!(
        runtime_clock.unix_seconds().unwrap().abs_diff(
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_secs()
        ) <= 1
    );
}
async fn wait_stopped(worker: tokio::task::AbortHandle) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while !worker.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("dropping the worker did not cancel its in-flight exchange");
}
async fn guarded_refresh(
    runtime_clock: &Arc<RuntimeClock>,
    prepared: &Prepared,
    same: &Prepared,
    server: &FakeServer,
) {
    // Reusing the sample must not reuse the previous generation's resolver guards.
    let forced = Instant::now();
    prepared.state.schedule.lock().next = Some(forced);
    let mut guarded = start(
        same,
        runtime_clock,
        vec!["127.0.0.0/8".parse().unwrap()].into(),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while prepared.state.schedule.lock().next == Some(forced) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("guarded worker never completed its refresh");
    guarded.stop().await;
    assert_eq!(server.requests(), 4);
}

async fn check_disabled(
    runtime_clock: &Arc<RuntimeClock>,
    raw: u64,
    prepared: &Prepared,
    rollback: Running,
) {
    let disabled = Prepared::new(None, Some(prepared));
    let disabled_running = start(&disabled, runtime_clock, Arc::from([])).await;
    drop(rollback);
    prepared.state.clock.set_offset(3_600_000_000).unwrap();
    assert!(runtime_clock.unix_seconds().unwrap().abs_diff(raw) <= 2);
    drop(disabled_running);
    assert!(runtime_clock.unix_seconds().unwrap().abs_diff(raw) <= 2);
}
