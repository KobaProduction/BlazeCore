use super::*;

fn filtered_generation() -> Arc<Generation> {
    let resolver = Arc::new(ScheduledAnswers {
        local_failures: (1..17)
            .map(|index| format!("auto-{index}.invalid"))
            .collect(),
        ..Default::default()
    });
    let generation = scheduled_generation(&[("auto", 17, 10, 1000)], resolver);
    generation
        .catalog
        .selection
        .automatic
        .record("auto-0", "http://probe.invalid/", Some(5));
    generation
}
pub(super) async fn filtered() {
    let generation = filtered_generation();
    let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
    publish_for_api_probes(&service.runtime, &generation).await;
    let mut filtered = query();
    filtered.expected = vec![(204, 204)];
    assert!(
        probe(&service.runtime, &generation, "auto-0", &filtered)
            .await
            .is_err()
    );
    let group = &generation.catalog.selection.automatic.0["auto"];
    assert_eq!(group.health("auto-0"), "healthy");
    service.runtime.resume().await.unwrap();
    advance_rounds(2).await;
    assert_eq!(group.health("auto-0"), "dead");
    service.shutdown().await;
}
pub(super) async fn eviction() {
    for filtered in [true, false] {
        let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
        let occupied = service.runtime.probes.acquire_many(15).await.unwrap();
        let resolver = Arc::new(ScheduledAnswers {
            local_failures: ["auto-0.invalid".into()].into(),
            ..Default::default()
        });
        let generation = scheduled_generation(&[("auto", 2, 10, 1000)], resolver.clone());
        publish_for_api_probes(&service.runtime, &generation).await;
        evict(&service.runtime, &generation, filtered).await;
        assert_eq!(resolver.calls.lock().len(), 9);
        resolver.calls.lock().clear();
        service.runtime.resume().await.unwrap();
        advance_rounds(2).await;
        check_eviction(&resolver, &generation, filtered);
        drop(occupied);
        service.shutdown().await;
    }
}
async fn evict(runtime: &ControlRuntime, generation: &Generation, filtered: bool) {
    assert!(
        probe(runtime, generation, "auto-0", &query())
            .await
            .is_err()
    );
    let mut other = query();
    if filtered {
        other.expected = vec![(204, 204)];
    }
    for index in 0..8 {
        other.url = url::Url::parse(&format!("http://other.invalid/{index}")).unwrap();
        assert!(probe(runtime, generation, "auto-0", &other).await.is_err());
    }
}
fn check_eviction(resolver: &ScheduledAnswers, generation: &Generation, filtered: bool) {
    assert_eq!(
        *resolver.calls.lock(),
        ["auto-0.invalid", "auto-1.invalid"],
        "filtered={filtered}"
    );
    let automatic = &generation.catalog.selection.automatic.0["auto"];
    assert_eq!(automatic.health("auto-0"), "unprobed");
    assert_eq!(automatic.health("auto-1"), "dead");
}
fn deep_catalog() -> Catalog {
    let configs = json!([
        {"client_group":"deep-0","client_chains":["direct"]},
        {
        "client_group":"auto", "type":"url-test", "url":"http://probe.invalid/",
        "interval":10, "timeout":1000, "lazy":false, "client_chains":["deep-0"]
        }
    ]);
    let validated =
        crate::config::create_server_configs(serde_json::from_value(configs).unwrap()).unwrap();
    let mut catalog = validated.catalog.unwrap();
    // Exercise the defensive limit after bypassing configuration validation.
    let CatalogNode::Group { members, .. } = catalog.nodes.get_mut("deep-0").unwrap() else {
        panic!()
    };
    *members = vec!["DIRECT".into(); crate::config::composition::MAX_NODES];
    catalog
}
fn prime(generation: &Generation) -> Value {
    generation
        .catalog
        .selection
        .automatic
        .record("deep-0", "http://probe.invalid/", Some(5));
    generation
        .probes
        .record("deep-0", "http://probe.invalid/", 5, true);
    generation
        .probes
        .url_history("deep-0", "http://probe.invalid/")
}
pub(super) async fn expansion() {
    for automatic in [false, true] {
        let catalog = deep_catalog();
        let resolver = Arc::new(TrackedAnswers::default());
        let generation = Arc::new(generation(catalog, resolver.clone()));
        let history = prime(&generation);
        let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
        service.runtime.publish(generation.clone()).await.unwrap();
        expand(&service.runtime, &generation, automatic).await;
        assert_preserved(&resolver, &generation, history, automatic);
        service.shutdown().await;
    }
}
async fn expand(runtime: &Arc<ControlRuntime>, generation: &Generation, automatic: bool) {
    if automatic {
        runtime.resume().await.unwrap();
        advance_rounds(2).await;
    } else {
        runtime
            .activating
            .store(false, std::sync::atomic::Ordering::Release);
        assert!(
            probe_group(runtime, generation, &["deep-0".into()], &query())
                .await
                .is_err()
        );
    }
}
fn assert_preserved(
    resolver: &TrackedAnswers,
    generation: &Generation,
    history: Value,
    automatic: bool,
) {
    assert_eq!(
        resolver.started.load(std::sync::atomic::Ordering::Relaxed),
        0
    );
    assert_eq!(
        generation.catalog.selection.automatic.0["auto"].health("deep-0"),
        "healthy",
        "automatic={automatic}"
    );
    assert_eq!(
        generation
            .probes
            .url_history("deep-0", "http://probe.invalid/"),
        history
    );
}
pub(super) async fn partial() {
    let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
    let _occupied = service.runtime.probes.acquire_many(15).await.unwrap();
    let resolver = Arc::new(ScheduledAnswers::default());
    let generation = scheduled_generation(&[("auto", 32, 1, 1000)], resolver.clone());
    service.runtime.publish(generation.clone()).await.unwrap();
    service.runtime.resume().await.unwrap();
    advance_rounds(1).await;
    assert_eq!(generation.probes.history.lock().len(), 1);
    assert_eq!(
        generation.catalog.selection.automatic.0["auto"].health("auto-31"),
        "unprobed"
    );
    advance_rounds(35).await;
    let seen: std::collections::HashSet<_> = resolver.calls.lock().iter().cloned().collect();
    assert_eq!(seen.len(), 32, "admitted: {seen:?}");
    drop(_occupied);
    service.shutdown().await;
}
pub(super) async fn intervals() {
    let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
    let resolver = Arc::new(ScheduledAnswers::default());
    let generation = scheduled_generation(
        &[("a", 16, 1, 1000), ("b", 16, 2, 1000), ("c", 16, 2, 1000)],
        resolver.clone(),
    );
    service.runtime.publish(generation).await.unwrap();
    service.runtime.resume().await.unwrap();
    advance_rounds(8).await;
    let seen: std::collections::HashSet<_> = resolver.calls.lock().iter().cloned().collect();
    assert_eq!(seen.len(), 48, "admitted: {seen:?}");
    service.shutdown().await;
}
pub(super) async fn concurrent() {
    let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
    let resolver = Arc::new(ScheduledAnswers::default());
    let generation =
        scheduled_generation(&[("a", 32, 1, 1000), ("b", 16, 1, 1000)], resolver.clone());
    service.runtime.publish(generation).await.unwrap();
    service.runtime.resume().await.unwrap();
    advance_rounds(6).await;
    let seen: std::collections::HashSet<_> = resolver.calls.lock().iter().cloned().collect();
    assert_eq!(seen.len(), 48, "admitted: {seen:?}");
    service.shutdown().await;
}
pub(super) async fn slow() {
    let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
    let resolver = Arc::new(ScheduledAnswers {
        delays: HashMap::from([("b-0.invalid".into(), Duration::ZERO)]),
        ..Default::default()
    });
    let generation =
        scheduled_generation(&[("a", 1, 60, 60000), ("b", 1, 1, 500)], resolver.clone());
    service.runtime.publish(generation).await.unwrap();
    service.runtime.resume().await.unwrap();
    advance_rounds(5).await;
    let checks = resolver
        .calls
        .lock()
        .iter()
        .filter(|host| *host == "b-0.invalid")
        .count();
    assert!(checks >= 4, "short-interval checks: {checks}");
    service.shutdown().await;
}
fn queued_generation() -> Arc<Generation> {
    let resolver = Arc::new(ScheduledAnswers {
        delays: (0..16)
            .map(|index| (format!("a-{index}.invalid"), Duration::from_millis(10)))
            .collect(),
        ..Default::default()
    });
    let generation = scheduled_generation(&[("a", 16, 10, 1000), ("b", 2, 10, 1000)], resolver);
    generation
        .catalog
        .selection
        .automatic
        .record("b-0", "http://probe.invalid/", Some(5));
    generation
}
pub(super) async fn queued() {
    let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
    let generation = queued_generation();
    service.runtime.publish(generation.clone()).await.unwrap();
    service.runtime.resume().await.unwrap();
    advance_rounds(1).await;
    assert_eq!(
        generation.catalog.selection.automatic.0["b"].health("b-0"),
        "healthy"
    );
    advance_rounds(1).await;
    assert_eq!(
        generation.catalog.selection.automatic.0["b"].health("b-0"),
        "dead"
    );
    service.shutdown().await;
}
