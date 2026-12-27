use super::*;

async fn active_batch(
    runtime: &Arc<ControlRuntime>,
    resolver: &Arc<TrackedAnswers>,
) -> Arc<Generation> {
    let generation = automatic_generation(1, 32, resolver.clone());
    runtime.publish(generation.clone()).await.unwrap();
    runtime.resume().await.unwrap();
    generation
}
pub(super) async fn batch() {
    let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
    let resolver = Arc::new(TrackedAnswers::default());
    let generation = active_batch(&service.runtime, &resolver).await;
    resolver.wait(16, 16).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    resolver.wait(32, 16).await;
    assert_eq!(generation.probes.history.lock().len(), 16);
    let group = &generation.catalog.selection.automatic.0["auto"];
    assert_eq!(group.health("member-0"), "dead");
    assert_eq!(group.health("member-31"), "unprobed");
    assert_eq!(service.runtime.probes.available_permits(), 0);
    finish_batch(&service.runtime, &generation, &resolver).await;
    service.shutdown().await;
}

async fn finish_batch(
    runtime: &ControlRuntime,
    generation: &Generation,
    resolver: &TrackedAnswers,
) {
    let group = &generation.catalog.selection.automatic.0["auto"];
    tokio::time::advance(Duration::from_millis(900)).await;
    assert_eq!(group.health("member-31"), "unprobed");
    tokio::time::advance(Duration::from_millis(100)).await;
    resolver.wait(32, 0).await;
    assert_eq!(group.health("member-31"), "dead");
    assert_eq!(generation.probes.history.lock().len(), 32);
    assert!(generation.probes.full_budget_attempts.lock().is_empty());
    assert_eq!(runtime.probes.available_permits(), 16);
}
fn manual() -> Catalog {
    crate::config::create_server_configs(
        serde_json::from_value(json!([
            {"client_group":"auto","type":"url-test","url":"http://probe.invalid/",
             "interval":10,"timeout":1000,"client_chains":[
                {"chain": [{"name":"a","protocol":{"type":"direct"}}]},
                {"chain": [{"name":"b","protocol":{"type":"direct"}}]}
             ]},
        {"client_group":"manual","type":"selector","client_chains":[{"chain": ["direct"]},{"chain": ["auto"]}]}
        ]))
        .unwrap(),
    )
    .unwrap()
    .catalog
    .unwrap()
}
async fn hold(runtime: &ControlRuntime, count: u32) -> tokio::sync::OwnedSemaphorePermit {
    runtime
        .probes
        .clone()
        .acquire_many_owned(count)
        .await
        .unwrap()
}
pub(super) async fn invalidate() {
    let catalog = manual();
    let resolver = Arc::new(TrackedAnswers::default());
    let generation = Arc::new(generation(catalog, resolver.clone()));
    let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
    let held = hold(&service.runtime, 15).await;
    service.runtime.publish(generation.clone()).await.unwrap();
    service.runtime.resume().await.unwrap();
    resolver.wait(1, 1).await;
    service
        .runtime
        .select(1, "manual".into(), "auto".into())
        .await
        .unwrap();
    check_invalidated(&resolver, &generation).await;
    service.shutdown().await;
    resolver.wait(3, 0).await;
    drop(held);
    assert_eq!(service.runtime.probes.available_permits(), 16);
}
async fn check_invalidated(resolver: &TrackedAnswers, generation: &Generation) {
    tokio::time::advance(Duration::from_secs(1)).await;
    resolver.wait(2, 1).await;
    let group = &generation.catalog.selection.automatic.0["auto"];
    assert_eq!(group.health("a"), "unprobed");
    assert_eq!(group.health("b"), "unprobed");
    tokio::time::advance(Duration::from_millis(900)).await;
    assert_eq!(
        resolver.started.load(std::sync::atomic::Ordering::Relaxed),
        2
    );
    tokio::time::advance(Duration::from_millis(100)).await;
    resolver.wait(3, 1).await;
    assert_eq!(group.health("a"), "unprobed");
    assert_eq!(group.health("b"), "dead");
}
pub(super) async fn capacity() {
    let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
    let permits = hold(&service.runtime, 16).await;
    let resolver = Arc::new(TrackedAnswers::default());
    let generation = automatic_generation(1, 32, resolver.clone());
    service.runtime.publish(generation.clone()).await.unwrap();
    service.runtime.resume().await.unwrap();
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(generation.probes.history.lock().is_empty());
    let group = &generation.catalog.selection.automatic.0["auto"];
    assert_eq!(group.health("member-0"), "unprobed");
    assert_eq!(
        resolver.started.load(std::sync::atomic::Ordering::Relaxed),
        0
    );
    service.shutdown().await;
    drop(permits);
    assert_eq!(service.runtime.probes.available_permits(), 16);
}
#[derive(Debug)]
struct ErrorAnswers(io::ErrorKind);
impl Resolver for ErrorAnswers {
    fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
        let kind = self.0;
        Box::pin(async move { Err(io::Error::from(kind)) })
    }
}
pub(super) async fn errors() {
    for (kind, local) in [
        (io::ErrorKind::WouldBlock, true),
        (io::ErrorKind::Unsupported, true),
        (io::ErrorKind::OutOfMemory, true),
        (io::ErrorKind::PermissionDenied, false),
        (io::ErrorKind::InvalidInput, false),
    ] {
        connector_error(kind, local).await;
    }
}
async fn connector_error(kind: io::ErrorKind, local: bool) {
    let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
    let generation = automatic_generation(1, 1, Arc::new(ErrorAnswers(kind)));
    let automatic = &generation.catalog.selection.automatic;
    automatic.record("member-0", "http://probe.invalid/", Some(5));
    publish_for_api_probes(&service.runtime, &generation).await;
    assert_eq!(
        probe(&service.runtime, &generation, "member-0", &query())
            .await
            .unwrap_err()
            .kind(),
        kind
    );
    assert_eq!(
        automatic.0["auto"].health("member-0"),
        if local { "healthy" } else { "dead" }
    );
    assert_eq!(generation.probes.history.lock().is_empty(), local);
    service.shutdown().await;
}
pub(super) async fn generations() {
    let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
    let runtime = &service.runtime;
    let resolver = Arc::new(TrackedAnswers::default());
    let first = automatic_generation(1, 32, resolver.clone());
    let second =
        automatic_generation_with_resources(2, 16, resolver.clone(), &first.probes.resources);
    activate(runtime, &resolver, &first, &second).await;
    check_old(runtime, first).await;
    remove(runtime, &resolver, second).await;
    tokio::time::advance(Duration::from_secs(30)).await;
    assert_eq!(
        resolver.started.load(std::sync::atomic::Ordering::Relaxed),
        32
    );
    service.shutdown().await;
    assert_eq!(service.runtime.probes.available_permits(), 16);
}
async fn activate(
    runtime: &Arc<ControlRuntime>,
    resolver: &TrackedAnswers,
    first: &Arc<Generation>,
    second: &Arc<Generation>,
) {
    runtime.publish(first.clone()).await.unwrap();
    runtime.resume().await.unwrap();
    resolver.wait(16, 16).await;
    assert_eq!(
        resolver.started.load(std::sync::atomic::Ordering::Relaxed),
        16
    );
    runtime.begin_activation(second).await.unwrap();
    resolver.wait(16, 0).await;
    assert!(first.probes.history.lock().is_empty());
    runtime.publish(second.clone()).await.unwrap();
    assert_eq!(
        resolver.started.load(std::sync::atomic::Ordering::Relaxed),
        16
    );
    runtime.resume().await.unwrap();
    resolver.wait(32, 16).await;
}
async fn check_old(runtime: &ControlRuntime, first: Arc<Generation>) {
    assert_eq!(
        probe(runtime, &first, "member-0", &query())
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::Interrupted
    );
    assert!(first.probes.history.lock().is_empty());
    let old = Arc::downgrade(&first);
    drop(first);
    assert!(old.upgrade().is_none());
}
async fn remove(
    runtime: &Arc<ControlRuntime>,
    resolver: &Arc<TrackedAnswers>,
    second: Arc<Generation>,
) {
    let mut removed = crate::config::create_server_configs(Vec::new()).unwrap();
    assert!(removed.catalog.is_none());
    runtime.prepare(&mut removed).await.unwrap();
    let mut removed = generation_with_resources(
        removed.catalog.unwrap(),
        resolver.clone(),
        &second.probes.resources,
    );
    removed.id = 3;
    let removed = Arc::new(removed);
    runtime.begin_activation(&removed).await.unwrap();
    resolver.wait(32, 0).await;
    runtime.publish(removed).await.unwrap();
    runtime.resume().await.unwrap();
    let old = Arc::downgrade(&second);
    drop(second);
    assert!(old.upgrade().is_none());
}
pub(super) async fn abandoned() {
    let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
    let resolver = Arc::new(TrackedAnswers::default());
    let first = automatic_generation(1, 16, resolver.clone());
    let candidate =
        automatic_generation_with_resources(2, 16, resolver.clone(), &first.probes.resources);
    service.runtime.publish(first.clone()).await.unwrap();
    service.runtime.resume().await.unwrap();
    resolver.wait(16, 16).await;
    service.runtime.begin_activation(&candidate).await.unwrap();
    resolver.wait(16, 0).await;
    service.runtime.resume().await.unwrap();
    resolver.wait(32, 16).await;
    assert_eq!(service.runtime.generation().unwrap().id, 1);
    assert!(candidate.probes.history.lock().is_empty());
    service.shutdown().await;
    resolver.wait(32, 0).await;
    assert!(first.probes.history.lock().is_empty());
}
