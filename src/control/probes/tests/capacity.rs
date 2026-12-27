use super::*;

fn active_service() -> crate::control::runtime::ControlService {
    let service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
    service
        .runtime
        .activating
        .store(false, std::sync::atomic::Ordering::Release);
    service
}
fn pending_catalog() -> (Catalog, Vec<String>) {
    let mut catalog = catalog();
    let members: Vec<_> = (0..32).map(|index| format!("direct-{index}")).collect();
    for name in &members {
        catalog
            .nodes
            .insert(name.clone(), CatalogNode::Leaf(Box::default()));
    }
    (catalog, members)
}
pub(super) async fn deadline() {
    let service = active_service();
    let resolver = Arc::new(PendingAnswers::default());
    let (catalog, members) = pending_catalog();
    let generation = Arc::new(generation(catalog, resolver.clone()));
    service.runtime.publish(generation.clone()).await.unwrap();
    let start = tokio::time::Instant::now();
    let error = probe_group(&service.runtime, &generation, &members, &query())
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(start.elapsed(), Duration::from_secs(1));
    assert_eq!(resolver.0.load(std::sync::atomic::Ordering::Relaxed), 16);
    assert_eq!(generation.probes.history.lock().len(), 16);
    assert_eq!(service.runtime.probes.available_permits(), 16);
}
pub(super) async fn exhaustion() {
    let service = active_service();
    let resolver = Arc::new(PendingAnswers::default());
    let generation = Arc::new(generation(catalog(), resolver.clone()));
    service.runtime.publish(generation.clone()).await.unwrap();
    let members = vec!["DIRECT".into(), "DIRECT".into()];
    let permits = service.runtime.probes.acquire_many(16).await.unwrap();
    let start = tokio::time::Instant::now();
    let error = probe_group(&service.runtime, &generation, &members, &query())
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    assert_eq!(start.elapsed(), Duration::from_secs(1));
    assert_eq!(resolver.0.load(std::sync::atomic::Ordering::Relaxed), 0);
    assert!(generation.probes.history.lock().is_empty());
    drop(permits);
    check_activating(&service.runtime, &generation, &members).await;
}
async fn check_activating(runtime: &ControlRuntime, generation: &Generation, members: &[String]) {
    runtime
        .activating
        .store(true, std::sync::atomic::Ordering::Release);
    let start = tokio::time::Instant::now();
    assert_eq!(
        probe_group(runtime, generation, members, &query())
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert!(generation.probes.history.lock().is_empty());
}
