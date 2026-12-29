use super::*;
enum Tick {
    Stop,
    Completed(usize),
    Due,
}
async fn tick<F: std::future::Future<Output = usize>>(
    runtime: &ControlRuntime,
    epoch: &CancellationToken,
    ticker: &mut tokio::time::Interval,
    rounds: &mut futures::stream::FuturesUnordered<F>,
) -> Tick {
    tokio::select! {
    biased;
    _=runtime.shutdown.cancelled()=>Tick::Stop,
    _=epoch.cancelled()=>Tick::Stop,
    Some(index)=rounds.next(),if !rounds.is_empty()=>Tick::Completed(index),
    _=ticker.tick()=>Tick::Due,
    }
}
fn groups(generation: &Generation) -> Vec<&crate::control::url_test::AutomaticGroup> {
    generation
        .catalog
        .nodes
        .keys()
        .filter_map(|name| generation.catalog.selection.automatic.0.get(name))
        .collect()
}
pub(crate) async fn run_automatic(
    runtime: std::sync::Weak<ControlRuntime>,
    generation: Arc<Generation>,
    epoch: CancellationToken,
) {
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let groups = groups(&generation);
    let mut rounds = futures::stream::FuturesUnordered::new();
    let mut checking = AutomaticRounds::new(groups.len());
    while let Some(runtime) = runtime.upgrade() {
        match tick(&runtime, &epoch, &mut ticker, &mut rounds).await {
            Tick::Stop => return,
            Tick::Completed(index) => checking.complete(index),
            Tick::Due if runtime.with_probe_generation(generation.id, || ()).is_err() => return,
            Tick::Due => {
                let sampled_at = tokio::time::Instant::now().into_std();
                for round in checking.due(&groups, sampled_at) {
                    rounds.push(execute(round, runtime.clone(), &generation, &epoch));
                }
            }
        }
    }
}
async fn execute(
    round: AutomaticRound<'_, crate::control::url_test::AutomaticGroup>,
    runtime: Arc<ControlRuntime>,
    generation: &Generation,
    epoch: &CancellationToken,
) -> usize {
    run_automatic_round(round, &runtime, generation, epoch).await
}
pub(super) async fn run_automatic_round(
    round: AutomaticRound<'_, crate::control::url_test::AutomaticGroup>,
    runtime: &ControlRuntime,
    generation: &Generation,
    epoch: &CancellationToken,
) -> usize {
    let group = round.group();
    let query = ProbeQuery {
        url: url::Url::parse(&group.config.url).expect("validated url-test URL"),
        timeout: Duration::from_millis(group.config.timeout),
        expected: group.expected.clone(),
    };
    let effects = scheduler::TokioRound {
        runtime,
        generation,
        members: &group.members,
        query: &query,
        epoch,
        automatic: Some(group),
    };
    probe_scheduler::run_automatic(round, query.timeout, &scheduler::FuturesWindow, &effects).await
}
