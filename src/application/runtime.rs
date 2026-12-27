//! Runtime lifecycle recipes. Adapters own resources; these scenarios own ordering.
use std::future::Future;

use blazecore_domain::runtime::{Failure, Mode, Step};

/// Each effect handles exactly one stage. Resource representations stay opaque.
pub trait Effects: Send {
    type Prepared: Send;
    type Running: Send;
    type Error: Send;

    fn perform(
        &mut self,
        step: Step,
        prepared: &mut Self::Prepared,
        running: &mut Self::Running,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
}

async fn sequence<E: Effects>(
    effects: &mut E,
    prepared: &mut E::Prepared,
    running: &mut E::Running,
    steps: &[Step],
) -> Result<(), Failure<E::Error>> {
    for &step in steps {
        effects
            .perform(step, prepared, running)
            .await
            .map_err(|error| Failure {
                step,
                error,
                cleanup: Vec::new(),
            })?;
    }
    Ok(())
}

fn worker_steps(mode: Mode) -> &'static [Step] {
    match mode {
        Mode::Initial | Mode::Reload => &[
            Step::ConfigureLimits,
            Step::StartClock,
            Step::BindCertificates,
            Step::StartReporting,
            Step::StartWireguard,
            Step::StartListeners,
        ],
        Mode::Mobile => &[Step::StartClock, Step::StartWireguard, Step::StartListeners],
    }
}
/// One attempt only. Rebind retry budgets and waiting belong to the socket adapter.
pub async fn start_workers<E: Effects>(
    mode: Mode,
    effects: &mut E,
    prepared: &mut E::Prepared,
    running: &mut E::Running,
) -> Result<(), Failure<E::Error>> {
    let steps = worker_steps(mode);
    let mut result = sequence(effects, prepared, running, steps).await;
    if let Err(failure) = &mut result
        && mode != Mode::Mobile
    {
        failure.cleanup = stop_workers(effects, prepared, running)
            .await
            .into_iter()
            .map(|failure| (failure.step, failure.error))
            .collect();
    }
    result
}

/// Initial process publication precedes workers; reload publication follows them.
pub async fn before_workers<E: Effects>(
    mode: Mode,
    effects: &mut E,
    prepared: &mut E::Prepared,
    running: &mut E::Running,
) -> Result<(), Failure<E::Error>> {
    let steps: &[Step] = match mode {
        Mode::Initial => &[Step::BeginActivation, Step::Publish, Step::StartApi],
        Mode::Reload => &[],
        Mode::Mobile => &[Step::Publish],
    };
    sequence(effects, prepared, running, steps).await
}

pub trait StartupMonitor: Send {
    fn shutdown_requested(&mut self) -> impl Future<Output = bool> + Send;
}

/// Finish the network transaction before checking for an interruption and publishing readiness.
pub async fn finish_initial<E: Effects>(
    effects: &mut E,
    prepared: &mut E::Prepared,
    running: &mut E::Running,
    monitor: &mut impl StartupMonitor,
) -> Result<bool, Failure<E::Error>> {
    let activation = &[
        Step::ResumeControl,
        Step::StartCertificates,
        Step::AdmitConnections,
        Step::ActivateNetwork,
    ];
    sequence(effects, prepared, running, activation).await?;
    if monitor.shutdown_requested().await {
        return Ok(false);
    }
    sequence(effects, prepared, running, &[Step::CheckNativeNetwork]).await?;
    if monitor.shutdown_requested().await {
        return Ok(false);
    }
    let readiness = &[Step::CheckTunWorkers, Step::CommitReadiness];
    sequence(effects, prepared, running, readiness).await?;
    Ok(true)
}

pub async fn after_mobile_workers<E: Effects>(
    effects: &mut E,
    prepared: &mut E::Prepared,
    running: &mut E::Running,
) -> Result<(), Failure<E::Error>> {
    sequence(effects, prepared, running, &[Step::StartCertificates]).await
}

/// Mobile final cleanup retains every failure in stage order.
/// The report contains at most six entries, bounded by this recipe.
pub async fn shutdown_mobile<E: Effects>(
    effects: &mut E,
    prepared: &mut E::Prepared,
    running: &mut E::Running,
) -> Vec<Failure<E::Error>> {
    let steps = [
        Step::StopClock,
        Step::StopListeners,
        Step::StopCertificates,
        Step::StopWireguard,
        Step::DropReporting,
        Step::Checkpoint,
    ];
    let mut failures = Vec::with_capacity(steps.len());
    for step in steps {
        collect_failure(effects, prepared, running, step, &mut failures).await;
    }
    failures
}

pub trait RegistryCleanup: Effects {
    fn registry_count(&self, prepared: &Self::Prepared) -> usize;

    fn close_registry(
        &mut self,
        index: usize,
        step: Step,
        prepared: &mut Self::Prepared,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
}

pub struct ProcessCleanupReport<E> {
    pub network: Option<E>,
    pub workers: Vec<Failure<E>>,
}

/// Withdraw readiness before teardown. Network capture is disabled before workers;
/// each registry closes certificates immediately before its own checkpoint.
pub async fn shutdown_process<E: RegistryCleanup>(
    effects: &mut E,
    prepared: &mut E::Prepared,
    running: &mut E::Running,
    deactivate_network: bool,
) -> ProcessCleanupReport<E::Error> {
    let mut workers = Vec::new();
    let withdrawal = sequence(effects, prepared, running, &[Step::WithdrawReadiness]).await;
    workers.extend(withdrawal.err());
    let network = if deactivate_network {
        collect_failure(effects, prepared, running, Step::StopClock, &mut workers).await;
        effects
            .perform(Step::DeactivateNetwork, prepared, running)
            .await
            .err()
    } else {
        None
    };
    workers.extend(stop_workers(effects, prepared, running).await);
    collect_failure(effects, prepared, running, Step::DropClock, &mut workers).await;
    close_registries(effects, prepared, &mut workers).await;
    ProcessCleanupReport { network, workers }
}

async fn collect_failure<E: Effects>(
    effects: &mut E,
    prepared: &mut E::Prepared,
    running: &mut E::Running,
    step: Step,
    workers: &mut Vec<Failure<E::Error>>,
) {
    if let Err(failure) = sequence(effects, prepared, running, &[step]).await {
        workers.push(failure);
    }
}

async fn close_registries<E: RegistryCleanup>(
    effects: &mut E,
    prepared: &mut E::Prepared,
    workers: &mut Vec<Failure<E::Error>>,
) {
    for index in 0..effects.registry_count(prepared) {
        for step in [Step::StopCertificates, Step::Checkpoint] {
            if let Err(error) = effects.close_registry(index, step, prepared).await {
                workers.push(Failure {
                    step,
                    error,
                    cleanup: Vec::new(),
                });
            }
        }
    }
}

/// Startup rejection precedes certificate workers; snapshots remain owned until return.
pub async fn cleanup_failed_start<E: Effects>(
    effects: &mut E,
    prepared: &mut E::Prepared,
    running: &mut E::Running,
) -> Vec<Failure<E::Error>> {
    let mut failures = Vec::with_capacity(4);
    for step in [
        Step::StopClock,
        Step::StopListeners,
        Step::StopWireguard,
        Step::Checkpoint,
    ] {
        collect_failure(effects, prepared, running, step, &mut failures).await;
    }
    failures
}

/// Rebind retry is an adapter policy. Every attempt must call `start_workers`.
#[derive(Debug, Eq, PartialEq)]
pub enum PhaseResult<E> {
    Completed(Result<(), E>),
    Cancelled,
}

pub trait ReplacementEffects: Effects {
    fn phase(
        &mut self,
        phase: blazecore_domain::runtime::Phase,
        previous: &mut Self::Prepared,
        candidate: &mut Self::Prepared,
        running: &mut Self::Running,
    ) -> impl Future<Output = PhaseResult<Self::Error>> + Send
    where
        Self: Sized,
    {
        async move {
            PhaseResult::Completed(
                replacement_phase(phase, self, previous, candidate, running).await,
            )
        }
    }

    fn pair(
        &mut self,
        step: blazecore_domain::runtime::PairStep,
        previous: &mut Self::Prepared,
        candidate: &mut Self::Prepared,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    fn retry_workers(
        &mut self,
        prepared: &mut Self::Prepared,
        running: &mut Self::Running,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
}

pub async fn stop_workers<E: Effects>(
    effects: &mut E,
    prepared: &mut E::Prepared,
    running: &mut E::Running,
) -> Vec<Failure<E::Error>> {
    let mut failures = Vec::with_capacity(4);
    for step in [
        Step::StopClock,
        Step::StopListeners,
        Step::StopWireguard,
        Step::DropReporting,
    ] {
        collect_failure(effects, prepared, running, step, &mut failures).await;
    }
    failures
}

/// Reserve and fence before retiring the previous runtime.
pub async fn reserve<E: ReplacementEffects>(
    effects: &mut E,
    previous: &mut E::Prepared,
    candidate: &mut E::Prepared,
    running: &mut E::Running,
) -> Result<(), E::Error> {
    effects
        .pair(
            blazecore_domain::runtime::PairStep::ReserveListeners,
            previous,
            candidate,
        )
        .await?;
    effects
        .perform(Step::BeginActivation, candidate, running)
        .await
}

async fn retire_workers<E: ReplacementEffects>(
    effects: &mut E,
    prepared: &mut E::Prepared,
    running: &mut E::Running,
) -> Result<(), E::Error> {
    if let Some(failure) = stop_workers(effects, prepared, running)
        .await
        .into_iter()
        .next()
    {
        return Err(failure.error);
    }
    Ok(())
}

pub async fn retire<E: ReplacementEffects>(
    effects: &mut E,
    previous: &mut E::Prepared,
    candidate: &mut E::Prepared,
    running: &mut E::Running,
) -> Result<(), E::Error> {
    use blazecore_domain::runtime::PairStep;
    retire_workers(effects, previous, running).await?;
    effects
        .pair(PairStep::RetainSharedListeners, previous, candidate)
        .await?;
    effects
        .pair(PairStep::RetireUnusedCertificates, previous, candidate)
        .await?;
    effects
        .perform(Step::CheckpointWarning, previous, running)
        .await?;
    effects.perform(Step::WaitQuic, previous, running).await
}

pub async fn activate_replacement<E: ReplacementEffects>(
    effects: &mut E,
    prepared: &mut E::Prepared,
    running: &mut E::Running,
) -> Result<(), E::Error> {
    effects.retry_workers(prepared, running).await?;
    sequence(
        effects,
        prepared,
        running,
        &[
            Step::Publish,
            Step::ResumeControl,
            Step::StartCertificates,
            Step::AdmitConnections,
            Step::CheckNativeNetwork,
            Step::CheckTunWorkers,
            Step::CommitReadiness,
        ],
    )
    .await
    .map_err(|failure| failure.error)
}

/// Release candidate-owned resources before reactivating previous listeners.
pub async fn restore<E: ReplacementEffects>(
    effects: &mut E,
    previous: &mut E::Prepared,
    candidate: &mut E::Prepared,
    running: &mut E::Running,
) -> Result<(), E::Error> {
    use blazecore_domain::runtime::PairStep;
    retire_workers(effects, candidate, running).await?;
    effects
        .pair(PairStep::RetireUnusedCertificates, candidate, previous)
        .await?;
    effects
        .perform(Step::ShutdownCertificates, candidate, running)
        .await?;
    release_candidate(effects, previous, candidate, running).await?;
    effects
        .perform(Step::DeferAdmission, previous, running)
        .await?;
    activate_replacement(effects, previous, running).await
}

async fn release_candidate<E: ReplacementEffects>(
    effects: &mut E,
    previous: &mut E::Prepared,
    candidate: &mut E::Prepared,
    running: &mut E::Running,
) -> Result<(), E::Error> {
    use blazecore_domain::runtime::PairStep;
    effects
        .pair(PairStep::ReleaseCandidateListeners, previous, candidate)
        .await?;
    effects
        .pair(PairStep::PreserveDescriptors, previous, candidate)
        .await?;
    effects.perform(Step::WaitQuic, candidate, running).await?;
    effects
        .perform(Step::CheckpointWarning, candidate, running)
        .await
}

/// One phase recipe. Runtime adapters may wrap this call in their cancellation primitive.
pub async fn replacement_phase<E: ReplacementEffects>(
    phase: blazecore_domain::runtime::Phase,
    effects: &mut E,
    previous: &mut E::Prepared,
    candidate: &mut E::Prepared,
    running: &mut E::Running,
) -> Result<(), E::Error> {
    use blazecore_domain::runtime::Phase;
    match phase {
        Phase::Retired => retire(effects, previous, candidate, running).await,
        Phase::Activating => activate_replacement(effects, candidate, running).await,
        Phase::Restoring => restore(effects, previous, candidate, running).await,
    }
}

/// Replace a reserved generation, restoring the previous generation on activation failure.
pub async fn replace<E: ReplacementEffects>(
    effects: &mut E,
    previous: &mut E::Prepared,
    candidate: &mut E::Prepared,
    running: &mut E::Running,
) -> blazecore_domain::runtime::Replacement<E::Error> {
    use blazecore_domain::runtime::{Phase, Replacement};
    match effects
        .phase(Phase::Retired, previous, candidate, running)
        .await
    {
        PhaseResult::Cancelled => return Replacement::Cancelled,
        PhaseResult::Completed(Err(error)) => return Replacement::RetirementFailed(error),
        PhaseResult::Completed(Ok(())) => {}
    }
    let activation = match effects
        .phase(Phase::Activating, previous, candidate, running)
        .await
    {
        PhaseResult::Cancelled => return Replacement::Cancelled,
        PhaseResult::Completed(Ok(())) => return Replacement::Applied,
        PhaseResult::Completed(Err(error)) => error,
    };
    restore_after_failure(effects, previous, candidate, running, activation).await
}
async fn restore_after_failure<E: ReplacementEffects>(
    effects: &mut E,
    previous: &mut E::Prepared,
    candidate: &mut E::Prepared,
    running: &mut E::Running,
    activation: E::Error,
) -> blazecore_domain::runtime::Replacement<E::Error> {
    use blazecore_domain::runtime::{Phase, Replacement};
    match effects
        .phase(Phase::Restoring, previous, candidate, running)
        .await
    {
        PhaseResult::Cancelled => Replacement::Cancelled,
        PhaseResult::Completed(Ok(())) => Replacement::Restored(activation),
        PhaseResult::Completed(Err(restoration)) => Replacement::Failed {
            activation,
            restoration,
        },
    }
}

#[cfg(test)]
mod tests;
