use super::*;
pub(super) async fn clock_steps() {
    let server = FakeServer::new(Reply::KissOfDeath(*b"DENY")).await;
    let start = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
    let elapsed = Duration::from_millis(10);
    for (invalid, end, message) in steps(start) {
        let error = finish_exchange(Ok(600_000_000), invalid, start, end, elapsed).unwrap_err();
        assert!(error.to_string().contains(message), "{error}");
        check_refusal(&server, invalid, start, end, elapsed).await;
    }
    assert_eq!(
        finish_exchange(Ok(123), false, start, start + elapsed, elapsed).unwrap(),
        123
    );
}
fn steps(start: SystemTime) -> [(bool, SystemTime, &'static str); 3] {
    [
        (
            false,
            start + Duration::from_secs(2),
            "system clock changed",
        ),
        (
            false,
            start - Duration::from_secs(2),
            "system clock moved backward",
        ),
        (
            true,
            SystemTime::UNIX_EPOCH - Duration::from_secs(1),
            "before the Unix epoch",
        ),
    ]
}
async fn check_refusal(
    server: &FakeServer,
    invalid: bool,
    start: SystemTime,
    end: SystemTime,
    elapsed: Duration,
) {
    let response = tokio::time::timeout(Duration::from_secs(1), exchange(server.address))
        .await
        .unwrap();
    let Err(QueryError::Protocol(refusal)) = response else {
        panic!("expected a correlated refusal");
    };
    assert!(matches!(
        finish_exchange(Err(refusal), invalid, start, end, elapsed),
        Err(QueryError::Protocol(sntpc::Error::KissOfDeath(
            sntpc::KissOfDeathCode::Deny
        )))
    ));
}
