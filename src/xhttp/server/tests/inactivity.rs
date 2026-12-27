use super::*;
type Post = tokio::task::JoinHandle<StatusCode>;
pub(super) async fn timeout() {
    for finish in [false, true] {
        timeout_case(finish).await;
    }
}
async fn trickle_bytes(writer: &mut Writer, post: &Post) {
    for _ in 0..5 {
        writer.write_all(b"a").await.unwrap();
        writer.flush().await.unwrap();
        tokio::time::advance(Duration::from_secs(9)).await;
        assert!(!post.is_finished());
    }
}
async fn timeout_case(finish: bool) {
    let state = inactivity_service(64);
    let mut reader = attached_reader(&state, "a");
    let session = state.session("a").unwrap();
    let (mut writer, post) = open_post(&state, "a/0");
    trickle_bytes(&mut writer, &post).await;
    if finish {
        writer.shutdown().await.unwrap();
        let mut data = [0; 5];
        reader.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"aaaaa");
        assert_eq!(post.await.unwrap(), StatusCode::OK);
    } else {
        stall(&state, &session, writer, post).await;
    }
}
async fn stall(state: &State, session: &Session, mut writer: Writer, post: Post) {
    // Neither session activity nor barriers rescue an individually stalled body.
    session.activity.touch();
    writer.flush().await.unwrap();
    tokio::time::advance(Duration::from_millis(999)).await;
    assert!(!post.is_finished());
    tokio::time::advance(Duration::from_millis(1)).await;
    assert_eq!(post.await.unwrap(), StatusCode::REQUEST_TIMEOUT);
    assert!(session.cancel.is_cancelled());
    assert_eq!(state.admission.snapshot().active, 0);
    assert!(session.state.lock().reserved.is_empty());
    assert!(session.memory.reserve_packet(64, 0).is_some());
}
pub(super) async fn trickle() {
    let state = inactivity_service(16);
    let mut reader = attached_reader(&state, "a");
    let (mut first, first_post) = open_post(&state, "a/0");
    first.flush().await.unwrap();
    let (mut second, second_post) = open_post(&state, "a/1");
    second.write_all(b"b").await.unwrap();
    second.shutdown().await.unwrap();
    trickle_bytes(&mut first, &second_post).await;
    first.shutdown().await.unwrap();
    let mut data = [0; 6];
    reader.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"aaaaab");
    assert_eq!(first_post.await.unwrap(), StatusCode::OK);
    assert_eq!(second_post.await.unwrap(), StatusCode::OK);
}

pub(super) async fn queue() {
    let state = inactivity_service(64);
    let mut reader = attached_reader(&state, "a");
    fill(&state).await;
    let (mut fifth, fifth_post) = open_post(&state, "a/8");
    fifth.write_all(b"fifth").await.unwrap();
    fifth.shutdown().await.unwrap();
    let (mut sixth, sixth_post) = open_post(&state, "a/9");
    sixth.write_all(b"sixth").await.unwrap();
    sixth.shutdown().await.unwrap();
    tokio::task::yield_now().await;
    consume(&mut reader, &sixth_post).await;
    assert_eq!(fifth_post.await.unwrap(), StatusCode::OK);
    tokio::time::advance(Duration::from_millis(9999)).await;
    assert!(!sixth_post.is_finished());
    tokio::time::advance(Duration::from_millis(1)).await;
    assert_eq!(sixth_post.await.unwrap(), StatusCode::REQUEST_TIMEOUT);
}
async fn consume(reader: &mut Reader, sixth_post: &Post) {
    for _ in 0..16 {
        tokio::time::advance(Duration::from_secs(9)).await;
        reader.read_u8().await.unwrap();
        tokio::task::yield_now().await;
        assert!(!sixth_post.is_finished());
    }
}
async fn fill(state: &Arc<State>) {
    for sequence in 0..8 {
        assert_eq!(
            request(state, "POST", &format!("a/{sequence}"), b"12345678")
                .await
                .status(),
            StatusCode::OK
        );
    }
}
pub(super) async fn duplicates() {
    let state = inactivity_service(64);
    let _reader = attached_reader(&state, "a");
    let mut other = attached_reader(&state, "b");
    let session = state.session("a").unwrap();
    let (mut duplicate, duplicate_post, _original) = duplicate(&state).await;
    let held = session.memory.reserve_packet(48, 0).unwrap();
    let (mut later, later_post) = open_post(&state, "a/1");
    later.write_all(b"later").await.unwrap();
    later.shutdown().await.unwrap();
    tokio::task::yield_now().await;
    keep_busy(&state, &session, &mut duplicate, &mut other, &later_post).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(later_post.await.unwrap(), StatusCode::REQUEST_TIMEOUT);
    let status = duplicate_post.await.unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    drop(held);
    assert!(session.memory.reserve_packet(64, 0).is_some());
}
async fn duplicate(state: &Arc<State>) -> (Writer, Post, Writer) {
    let (mut original, original_post) = open_post(state, "a/0");
    original.flush().await.unwrap();
    let (mut duplicate, duplicate_post) = open_post(state, "a/0");
    duplicate.flush().await.unwrap();
    // Cancelling the original does not promote an already-running duplicate.
    original_post.abort();
    assert!(original_post.await.is_err());
    (duplicate, duplicate_post, original)
}
async fn keep_busy(
    state: &Arc<State>,
    session: &Session,
    duplicate: &mut Writer,
    other: &mut Reader,
    later_post: &Post,
) {
    for sequence in 0..3 {
        tokio::time::advance(Duration::from_secs(3)).await;
        duplicate.write_all(b"d").await.unwrap();
        duplicate.flush().await.unwrap();
        session.progress.notify_waiters();
        assert_eq!(
            request(state, "POST", &format!("b/{sequence}"), b"b")
                .await
                .status(),
            StatusCode::OK
        );
        other.read_u8().await.unwrap();
        assert!(!later_post.is_finished());
    }
}
