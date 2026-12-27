use super::*;

struct DropObservedResolver {
    runtime: std::sync::Weak<ControlRuntime>,
    dropped_with_available: Arc<Mutex<Vec<usize>>>,
    started: CancellationToken,
}

impl std::fmt::Debug for DropObservedResolver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DropObservedResolver")
            .finish_non_exhaustive()
    }
}

struct PendingProbeGuard {
    runtime: std::sync::Weak<ControlRuntime>,
    dropped_with_available: Arc<Mutex<Vec<usize>>>,
}

impl Drop for PendingProbeGuard {
    fn drop(&mut self) {
        let runtime = self
            .runtime
            .upgrade()
            .expect("probe caller retains runtime");
        self.dropped_with_available
            .lock()
            .push(runtime.probes.available_permits());
    }
}

impl Resolver for DropObservedResolver {
    fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
        let guard = PendingProbeGuard {
            runtime: self.runtime.clone(),
            dropped_with_available: self.dropped_with_available.clone(),
        };
        let started = self.started.clone();
        Box::pin(async move {
            let _guard = guard;
            started.cancel();
            std::future::pending().await
        })
    }
}

async fn assert_probe_cancel_drops_operation_before_permit(shutdown: bool) {
    let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
    let runtime = &service.runtime;
    let dropped = Arc::new(Mutex::new(Vec::new()));
    let started = CancellationToken::new();
    let resolver = observed_resolver(runtime, &dropped, &started);
    let generation = automatic_generation(1, 1, resolver);
    let query = query();
    let history = record(&generation, &query);
    publish_for_api_probes(runtime, &generation).await;
    let error = cancel(runtime, &generation, &query, &started, shutdown).await;
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert_eq!(&*dropped.lock(), &[15]);
    assert_eq!(runtime.probes.available_permits(), 16);
    check_history(&generation, &query, history);
    service.shutdown().await;
}

fn observed_resolver(
    runtime: &Arc<ControlRuntime>,
    dropped: &Arc<Mutex<Vec<usize>>>,
    started: &CancellationToken,
) -> Arc<DropObservedResolver> {
    Arc::new(DropObservedResolver {
        runtime: Arc::downgrade(runtime),
        dropped_with_available: dropped.clone(),
        started: started.clone(),
    })
}
fn record(generation: &Generation, query: &ProbeQuery) -> Value {
    generation
        .catalog
        .selection
        .automatic
        .record("member-0", query.url.as_str(), Some(5));
    generation
        .probes
        .record("member-0", query.url.as_str(), 5, true);
    generation
        .probes
        .url_history("member-0", query.url.as_str())
}
async fn cancel(
    runtime: &ControlRuntime,
    generation: &Generation,
    query: &ProbeQuery,
    started: &CancellationToken,
    shutdown: bool,
) -> io::Error {
    let operation = probe(runtime, generation, "member-0", query);
    tokio::pin!(operation);
    tokio::select! {
        _ = started.cancelled() => {}
        _result = &mut operation => panic!("probe must be pending in resolver: {_result:?}"),
    }
    assert_eq!(runtime.probes.available_permits(), 15);
    if shutdown {
        runtime.shutdown.cancel();
    } else {
        runtime.probe_epoch().cancel();
    }
    operation.await.unwrap_err()
}
fn check_history(generation: &Generation, query: &ProbeQuery, history: Value) {
    assert_eq!(
        generation.catalog.selection.automatic.0["auto"].health("member-0"),
        "healthy"
    );
    assert_eq!(
        generation
            .probes
            .url_history("member-0", query.url.as_str()),
        history
    );
}
pub(super) async fn check() {
    for shutdown in [false, true] {
        tokio::time::timeout(
            Duration::from_secs(3),
            assert_probe_cancel_drops_operation_before_permit(shutdown),
        )
        .await
        .unwrap();
    }
}
