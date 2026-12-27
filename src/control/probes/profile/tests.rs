use super::*;
#[test]
fn rejects_targets_without_a_destination_and_unbounded_runs() {
    let mut request = Request {
        config: Value::Null,
        method: Method::Get,
        url: "https://example.test/".into(),
        timeout_ms: 3000,
        attempts: 3,
        warmup: true,
        reuse: true,
    };
    assert!(request.target().is_ok());
    request.attempts = 0;
    assert!(request.target().is_err());
    request.attempts = 1;
    request.url = "file:///test".into();
    assert!(request.target().is_err());
    request.url = "tcp://localhost:80".into();
    assert!(request.target().is_err());
}
