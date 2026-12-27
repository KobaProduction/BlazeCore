use super::*;
pub(super) async fn changed() {
    let runtime_clock = Arc::new(RuntimeClock::default());
    const CHILD: &str = "BLAZECORE_NTP_INHERIT_CHILD";
    if std::env::var_os(CHILD).is_none() {
        blazecore_test_support::isolated::run_isolated(
            "ntp::tests::ntp_changed_settings_inherit_the_last_active_sample",
            CHILD,
            "1",
        );
        return;
    }
    for reply in [Reply::KissOfDeath(*b"DENY"), Reply::Mutate(|p| p[24] ^= 1)] {
        check_changes(&runtime_clock, reply).await;
    }
}
async fn check_changes(runtime_clock: &Arc<RuntimeClock>, reply: Reply) {
    let server = FakeServer::new(Reply::Offset(600)).await;
    let previous = Prepared::new(Some(server.config()), None);
    let mut old = start(&previous, runtime_clock, Arc::from([])).await;
    let changed = FakeServer::new(reply).await;
    let candidate = Prepared::new(Some(changed.config()), Some(&previous));
    assert!(!Arc::ptr_eq(&candidate.state.clock, &previous.state.clock));
    *server.reply.lock() = Reply::Offset(1200);
    refresh(
        &server.config(),
        &previous.state,
        &standalone_network(Arc::from([])),
    )
    .await;
    old.stop().await;
    check_inherited(runtime_clock, &candidate, &previous, &server, &changed).await;
    drop(old);
}
async fn check_inherited(
    runtime_clock: &Arc<RuntimeClock>,
    candidate: &Prepared,
    previous: &Prepared,
    server: &FakeServer,
    changed: &FakeServer,
) {
    let raw = system_seconds();
    let mut running = start(candidate, runtime_clock, Arc::from([])).await;
    assert!(runtime_clock.unix_seconds().unwrap().abs_diff(raw + 1200) <= 2);
    running.stop().await;
    candidate.state.clock.set_offset(1_800_000_000).unwrap();
    let mut retry = start(candidate, runtime_clock, Arc::from([])).await;
    drop(running);
    assert!(runtime_clock.unix_seconds().unwrap().abs_diff(raw + 1800) <= 2);
    assert_eq!(changed.requests(), 1, "bind retry repeated synchronization");
    retry.stop().await;
    let mut rollback = start(previous, runtime_clock, Arc::from([])).await;
    drop(retry);
    assert!(runtime_clock.unix_seconds().unwrap().abs_diff(raw + 1200) <= 2);
    assert_eq!(server.requests(), 2, "rollback repeated synchronization");
    rollback.stop().await;
    drop(rollback);
}
pub(super) async fn status_codes() {
    for (code, refused) in [
        (*b"DENY", true),
        (*b"RSTR", true),
        (*b"RATE", true),
        (*b"INIT", false),
        (*b"STEP", false),
        (*b"X123", false),
    ] {
        check_code(code, refused).await;
    }
}
async fn check_code(code: [u8; 4], refused: bool) {
    let first = FakeServer::new(Reply::KissOfDeath(code)).await;
    let second = FakeServer::new(Reply::Offset(600)).await;
    let deadline = Instant::now() + Duration::from_secs(1);
    let result = timeout_at(
        deadline,
        query_addresses(&[first.address, second.address], deadline),
    )
    .await
    .unwrap();
    assert_eq!(first.requests(), 1);
    check_response(result, refused, &second);
}
fn check_response(result: Result<i64, QueryError>, refused: bool, second: &FakeServer) {
    if refused {
        assert!(matches!(
            result,
            Err(QueryError::Protocol(sntpc::Error::KissOfDeath(_)))
        ));
        assert_eq!(second.requests(), 0);
    } else {
        assert!(result.unwrap().abs_diff(600_000_000) < 250_000);
        assert_eq!(second.requests(), 1);
    }
}
pub(super) async fn retry() {
    let runtime_clock = Arc::new(RuntimeClock::default());
    const CHILD: &str = "BLAZECORE_NTP_STATUS_CHILD";
    if std::env::var_os(CHILD).is_none() {
        blazecore_test_support::isolated::run_isolated(
            "ntp::tests::ntp_non_refusal_codes_retain_samples_and_retry_after_reload",
            CHILD,
            "1",
        );
        return;
    }
    for code in [*b"INIT", *b"STEP", *b"X123"] {
        check_retry(&runtime_clock, code).await;
    }
}
async fn check_retry(runtime_clock: &Arc<RuntimeClock>, code: [u8; 4]) {
    let server = FakeServer::new(Reply::KissOfDeath(code)).await;
    let prepared = Prepared::new(Some(server.config()), None);
    prepared.state.clock.set_offset(600_000_000).unwrap();
    let mut running = start(&prepared, runtime_clock, Arc::from([])).await;
    assert!(prepared.state.schedule.lock().next.is_some());
    assert!(runtime_clock.now().unwrap() > SystemTime::now() + Duration::from_secs(599));
    running.stop().await;
    *server.reply.lock() = Reply::Offset(1200);
    prepared.state.schedule.lock().next = Some(Instant::now());
    let same = Prepared::new(Some(server.config()), Some(&prepared));
    let mut replacement = start(&same, runtime_clock, Arc::from([])).await;
    drop(running);
    wait_retry(runtime_clock).await;
    assert_eq!(server.requests(), 2);
    replacement.stop().await;
}
async fn wait_retry(runtime_clock: &RuntimeClock) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while runtime_clock.now().unwrap() < SystemTime::now() + Duration::from_secs(1199) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}
pub(super) async fn refusal() {
    let runtime_clock = Arc::new(RuntimeClock::default());
    const CHILD: &str = "BLAZECORE_NTP_KOD_CHILD";
    if std::env::var_os(CHILD).is_none() {
        blazecore_test_support::isolated::run_isolated(
            "ntp::tests::kiss_of_death_with_zero_timestamps_stops_polling_across_reload",
            CHILD,
            "1",
        );
        return;
    }
    for code in [*b"DENY", *b"RATE", *b"RSTR"] {
        check_refusal(&runtime_clock, code).await;
    }
}
async fn check_refusal(runtime_clock: &Arc<RuntimeClock>, code: [u8; 4]) {
    let server = FakeServer::new(Reply::KissOfDeath(code)).await;
    let prepared = Prepared::new(Some(server.config()), None);
    prepared.state.clock.set_offset(600_000_000).unwrap();
    let mut running = start(&prepared, runtime_clock, Arc::from([])).await;
    assert!(prepared.state.schedule.lock().initialized);
    assert!(prepared.state.schedule.lock().next.is_none());
    let same = Prepared::new(Some(server.config()), Some(&prepared));
    assert!(Arc::ptr_eq(&same.state, &prepared.state));
    running.stop().await;
    let mut replacement = start(&same, runtime_clock, Arc::from([])).await;
    drop(running);
    check_stopped(runtime_clock, &server, &same, &mut replacement).await;
    check_restart(runtime_clock, &server, &same).await;
}
async fn check_stopped(
    runtime_clock: &RuntimeClock,
    server: &FakeServer,
    same: &Prepared,
    replacement: &mut Running,
) {
    let worker = replacement.task.as_ref().unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !worker.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("refused worker did not stop after reload");
    assert_eq!(server.requests(), 1);
    assert!(same.state.schedule.lock().next.is_none());
    assert!(runtime_clock.now().unwrap() > SystemTime::now() + Duration::from_secs(599));
    replacement.stop().await;
}
async fn check_restart(runtime_clock: &Arc<RuntimeClock>, server: &FakeServer, same: &Prepared) {
    *server.reply.lock() = Reply::Offset(1200);
    for (index, (interval_secs, timeout_secs)) in [(61, 1), (60, 2)].into_iter().enumerate() {
        let config = NtpConfig {
            interval_secs,
            timeout_secs,
            ..server.config()
        };
        let changed = Prepared::new(Some(config), Some(same));
        assert!(!Arc::ptr_eq(&changed.state, &same.state));
        let mut restarted = start(&changed, runtime_clock, Arc::from([])).await;
        assert_eq!(server.requests(), index + 2);
        assert!(changed.state.schedule.lock().next.is_some());
        assert!(runtime_clock.now().unwrap() > SystemTime::now() + Duration::from_secs(1199));
        restarted.stop().await;
    }
}

fn system_seconds() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
