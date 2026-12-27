use super::*;

pub(super) async fn denied() {
    let resolver = crate::dns::real_only(
        Arc::new(Answers(vec!["198.18.0.2:80".parse().unwrap()])),
        vec!["198.18.0.0/15".parse().unwrap()].into(),
    );
    let generation = automatic_generation(1, 1, resolver);
    let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
    let history = record(&generation);
    publish_for_api_probes(&service.runtime, &generation).await;
    let error = probe(&service.runtime, &generation, "member-0", &query())
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_preserved(&generation, history);
    service.shutdown().await;
}
fn record(generation: &Generation) -> Value {
    generation
        .catalog
        .selection
        .automatic
        .record("member-0", "http://probe.invalid/", Some(5));
    generation
        .probes
        .record("member-0", "http://probe.invalid/", 5, true);
    generation
        .probes
        .url_history("member-0", "http://probe.invalid/")
}
fn assert_preserved(generation: &Generation, history: Value) {
    assert_eq!(
        generation.catalog.selection.automatic.0["auto"].health("member-0"),
        "healthy"
    );
    assert_eq!(
        generation
            .probes
            .url_history("member-0", "http://probe.invalid/"),
        history
    );
    assert!(!local_failure(&io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid TLS record"
    )));
}
pub(super) async fn ties() {
    let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
    let resolver = Arc::new(ScheduledAnswers::default());
    let generation = scheduled_generation(
        &[("z-first", 16, 10, 1000), ("a-second", 16, 10, 1000)],
        resolver.clone(),
    );
    service.runtime.publish(generation).await.unwrap();
    service.runtime.resume().await.unwrap();
    tokio::task::yield_now().await;
    assert!(
        resolver
            .calls
            .lock()
            .iter()
            .all(|host| host.starts_with("z-first-"))
    );
    assert_eq!(resolver.calls.lock().len(), 16);
    service.shutdown().await;
}
fn buffered(local_failures: bool) -> Arc<Generation> {
    let resolver = Arc::new(ScheduledAnswers {
        delays: (0..16)
            .map(|index| (format!("auto-{index}.invalid"), Duration::ZERO))
            .collect(),
        local_failures: if local_failures {
            (0..16)
                .map(|index| format!("auto-{index}.invalid"))
                .collect()
        } else {
            Default::default()
        },
        ..Default::default()
    });
    scheduled_generation(&[("auto", 17, 10, 1000)], resolver)
}
pub(super) async fn timeouts() {
    for (automatic, local_failures) in [(false, true), (true, true), (false, false), (true, false)]
    {
        let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
        let generation = buffered(local_failures);
        prime(&generation);
        tokio::time::advance(Duration::from_millis(1)).await;
        service.runtime.publish(generation.clone()).await.unwrap();
        exercise(&service.runtime, &generation, automatic).await;
        let automatic_groups = &generation.catalog.selection.automatic;
        assert_eq!(
            automatic_groups.0["auto"].health("auto-16"),
            "dead",
            "automatic={automatic}, local_failures={local_failures}"
        );
        check(&generation, local_failures);
        service.shutdown().await;
    }
}

async fn exercise(runtime: &Arc<ControlRuntime>, generation: &Generation, automatic: bool) {
    if automatic {
        runtime.resume().await.unwrap();
        advance_rounds(12).await;
    } else {
        manual(runtime, generation).await;
    }
}
fn prime(generation: &Generation) {
    let automatic_groups = &generation.catalog.selection.automatic;
    automatic_groups.record("auto-16", "http://probe.invalid/", Some(5));
    generation
        .probes
        .record("auto-16", "http://probe.invalid/", 5, true);
}
async fn manual(runtime: &ControlRuntime, generation: &Generation) {
    let automatic_groups = &generation.catalog.selection.automatic;
    runtime
        .activating
        .store(false, std::sync::atomic::Ordering::Release);
    for _ in 0..2 {
        assert!(
            probe_group(
                runtime,
                generation,
                &automatic_groups.0["auto"].members,
                &query()
            )
            .await
            .is_err()
        );
    }
}
fn check(generation: &Generation, local_failures: bool) {
    let automatic_groups = &generation.catalog.selection.automatic;
    if local_failures {
        assert_eq!(automatic_groups.0["auto"].health("auto-0"), "unprobed");
        assert!(
            generation
                .probes
                .url_history("auto-0", "http://probe.invalid/")
                .as_array()
                .unwrap()
                .is_empty()
        );
    }
    let samples = generation
        .probes
        .url_history("auto-16", "http://probe.invalid/");
    assert_eq!(samples.as_array().unwrap().last().unwrap()["delay"], 0);
}
pub(super) async fn canceled() {
    let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
    let resolver = Arc::new(PendingAnswers::default());
    let generation = Arc::new(generation(catalog(), resolver.clone()));
    service.runtime.publish(generation.clone()).await.unwrap();
    service.runtime.resume().await.unwrap();
    cancel_queued(&service.runtime, &generation, &resolver).await;
    service.shutdown().await;
}

async fn cancel_queued(
    runtime: &Arc<ControlRuntime>,
    generation: &Arc<Generation>,
    resolver: &PendingAnswers,
) {
    let members = vec!["DIRECT".into()];
    let query = query();
    for _ in 0..32 {
        let occupied = runtime.probes.acquire_many(16).await.unwrap();
        let mut probes = Box::pin(probe_group(runtime, generation, &members, &query));
        assert!(futures::poll!(&mut probes).is_pending());
        runtime.begin_activation(generation).await.unwrap();
        runtime.resume().await.unwrap();
        drop(occupied);
        let _ = futures::poll!(&mut probes);
        assert_eq!(resolver.0.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert!(generation.probes.history.lock().is_empty());
    }
}
