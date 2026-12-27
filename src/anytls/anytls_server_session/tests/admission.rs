use super::*;
pub(super) async fn scopes() {
    timeout(Duration::from_secs(5), exercise()).await.unwrap();
}
async fn exercise() {
    let limits = crate::config::GlobalLimits {
        max_streams: Some(1),
        ..Default::default()
    };
    let first = crate::resources::test_support::new_scope(limits);
    let second = crate::resources::test_support::new_scope(limits);
    let (a, _peer_a) = syn_session_with_scope(&first);
    let (sibling, _peer_sibling) = syn_session_with_scope(&first);
    let (b, _peer_b) = syn_session_with_scope(&second);
    admit(&a, &sibling, &b).await;
    assert_scope(&first, &second);
    reload(&first, &sibling, limits).await;
    assert_eq!(first.snapshot().streams.active, 2);
    assert_eq!(second.snapshot().streams.active, 1);
    a.close().await;
    sibling.close().await;
    b.close().await;
    released(&first, &second).await;
}
fn assert_scope(first: &Arc<ResourceScope>, second: &Arc<ResourceScope>) {
    assert_eq!(first.snapshot().streams.active, 1);
    assert_eq!(second.snapshot().streams.active, 1);
    assert_eq!(first.snapshot().streams.rejected, 1);
    assert_eq!(second.snapshot().streams.rejected, 0);
}

async fn admit(a: &Arc<AnyTlsSession>, sibling: &Arc<AnyTlsSession>, b: &Arc<AnyTlsSession>) {
    a.handle_frame(Frame::control(Command::Syn, 1))
        .await
        .unwrap();
    sibling
        .handle_frame(Frame::control(Command::Syn, 2))
        .await
        .unwrap();
    assert!(!sibling.stream_tasks.lock().contains_key(&2));
    b.handle_frame(Frame::control(Command::Syn, 3))
        .await
        .unwrap();
}
async fn reload(
    first: &Arc<ResourceScope>,
    sibling: &Arc<AnyTlsSession>,
    limits: crate::config::GlobalLimits,
) {
    first
        .configure(crate::config::GlobalLimits {
            max_streams: Some(2),
            ..limits
        })
        .unwrap();
    sibling
        .handle_frame(Frame::control(Command::Syn, 4))
        .await
        .unwrap();
    assert!(sibling.stream_tasks.lock().contains_key(&4));
}
async fn released(first: &Arc<ResourceScope>, second: &Arc<ResourceScope>) {
    while first.snapshot().streams.active != 0 || second.snapshot().streams.active != 0 {
        tokio::task::yield_now().await;
    }
}
