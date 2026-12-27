use super::*;

fn delayed() -> Arc<ScheduledAnswers> {
    Arc::new(ScheduledAnswers {
        delays: (0..16)
            .map(|index| (format!("auto-{index}.invalid"), Duration::from_millis(900)))
            .collect(),
        ..Default::default()
    })
}
pub(super) async fn late_admission() {
    for automatic in [false, true] {
        let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
        let resolver = delayed();
        let generation = scheduled_generation(&[("auto", 17, 10, 1000)], resolver.clone());
        generation
            .catalog
            .selection
            .automatic
            .record("auto-16", "http://probe.invalid/", Some(5));
        service.runtime.publish(generation.clone()).await.unwrap();
        exercise(&service.runtime, &generation, automatic).await;
        check(&resolver, &generation, automatic);
        service.shutdown().await;
    }
}
async fn exercise(runtime: &Arc<ControlRuntime>, generation: &Generation, automatic: bool) {
    if automatic {
        runtime.resume().await.unwrap();
        advance_rounds(2).await;
    } else {
        runtime
            .activating
            .store(false, std::sync::atomic::Ordering::Release);
        let query = query();
        let members = &generation.catalog.selection.automatic.0["auto"].members;
        assert!(
            probe_group(runtime, generation, members, &query)
                .await
                .is_err()
        );
    }
}
fn check(resolver: &ScheduledAnswers, generation: &Generation, automatic: bool) {
    assert!(
        resolver
            .calls
            .lock()
            .iter()
            .any(|host| host == "auto-16.invalid")
    );
    assert_eq!(
        generation.catalog.selection.automatic.0["auto"].health("auto-16"),
        if automatic { "dead" } else { "healthy" }
    );
    assert_eq!(
        generation.probes.history.lock().member("auto-16").is_some(),
        automatic
    );
}
