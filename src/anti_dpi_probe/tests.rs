use super::*;

#[tokio::test(start_paused = true)]
async fn manual_probe_failure_reasons_distinguish_deadline_and_io_errors() {
    let timeout = AttemptTimeout::new(Duration::from_millis(1)).unwrap();
    let elapsed = run_attempt(std::future::pending::<io::Result<()>>(), timeout)
        .await
        .unwrap_err();
    assert_eq!(elapsed.reason, FailureReason::Deadline);
    assert_eq!(elapsed.error.kind(), io::ErrorKind::TimedOut);

    for (kind, expected) in failures() {
        let result = std::future::ready(Err::<(), _>(kind.into()));
        let failed = run_attempt(result, timeout).await.unwrap_err();
        assert_eq!(failed.reason, expected, "{kind:?}");
        assert_eq!(failed.error.kind(), kind);
    }
}

fn failures() -> [(io::ErrorKind, FailureReason); 7] {
    use io::ErrorKind::*;
    [
        (TimedOut, FailureReason::Failed),
        (InvalidInput, FailureReason::Failed),
        (ConnectionRefused, FailureReason::ConnectionRefused),
        (UnexpectedEof, FailureReason::ConnectionClosed),
        (ConnectionAborted, FailureReason::ConnectionClosed),
        (ConnectionReset, FailureReason::ConnectionClosed),
        (BrokenPipe, FailureReason::ConnectionClosed),
    ]
}
