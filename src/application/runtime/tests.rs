use super::*;
use blazecore_domain::runtime::{PairStep, Replacement};
use std::pin::pin;
use std::task::{Context, Poll, Waker};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Event {
    Stage(u8, Step),
    Pair(PairStep),
}
#[derive(Default)]
struct Fake {
    trace: Vec<Event>,
    failures: Vec<(u8, Step)>,
    hold: Option<Step>,
    cancel_after: Option<(u8, Step)>,
    cancelled: bool,
    pair_failure: Option<PairStep>,
}
impl Fake {
    fn position(&self, expected: Event) -> usize {
        self.trace
            .iter()
            .position(|event| *event == expected)
            .unwrap()
    }
}
impl Effects for Fake {
    type Prepared = u8;
    type Running = ();
    type Error = (u8, Step);

    async fn perform(
        &mut self,
        step: Step,
        prepared: &mut u8,
        _: &mut (),
    ) -> Result<(), Self::Error> {
        self.trace.push(Event::Stage(*prepared, step));
        if self.hold == Some(step) {
            std::future::pending::<()>().await;
        }
        let key = (*prepared, step);
        self.cancelled |= self.cancel_after == Some(key);
        if self.failures.contains(&key) {
            Err(key)
        } else {
            Ok(())
        }
    }
}
impl ReplacementEffects for Fake {
    async fn phase(
        &mut self,
        phase: blazecore_domain::runtime::Phase,
        previous: &mut u8,
        candidate: &mut u8,
        running: &mut (),
    ) -> PhaseResult<Self::Error> {
        if self.cancelled {
            return PhaseResult::Cancelled;
        }
        PhaseResult::Completed(replacement_phase(phase, self, previous, candidate, running).await)
    }
    async fn pair(&mut self, step: PairStep, _: &mut u8, _: &mut u8) -> Result<(), Self::Error> {
        self.trace.push(Event::Pair(step));
        if self.pair_failure == Some(step) {
            Err((0, Step::BeginActivation))
        } else {
            Ok(())
        }
    }
    async fn retry_workers(
        &mut self,
        prepared: &mut u8,
        running: &mut (),
    ) -> Result<(), Self::Error> {
        start_workers(Mode::Reload, self, prepared, running)
            .await
            .map_err(|failure| failure.error)
    }
}
impl RegistryCleanup for Fake {
    fn registry_count(&self, _: &u8) -> usize {
        2
    }
    async fn close_registry(
        &mut self,
        index: usize,
        step: Step,
        _: &mut u8,
    ) -> Result<(), Self::Error> {
        let mut generation = 10 + index as u8;
        self.perform(step, &mut generation, &mut ()).await
    }
}

impl StartupMonitor for bool {
    async fn shutdown_requested(&mut self) -> bool {
        *self
    }
}

fn run<T>(future: impl Future<Output = T>) -> T {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut context) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("unexpected pending effect"),
    }
}
fn stages(generation: u8, steps: &[Step]) -> Vec<Event> {
    steps
        .iter()
        .map(|&step| Event::Stage(generation, step))
        .collect()
}
const WORKERS: &[Step] = &[
    Step::ConfigureLimits,
    Step::StartClock,
    Step::BindCertificates,
    Step::StartReporting,
    Step::StartWireguard,
    Step::StartListeners,
];
const STOP_WORKERS: &[Step] = &[
    Step::StopClock,
    Step::StopListeners,
    Step::StopWireguard,
    Step::DropReporting,
];

#[test]
fn initial_publication_and_api_precede_workers_and_network_precedes_readiness() {
    let mut fake = Fake::default();
    run(before_workers(Mode::Initial, &mut fake, &mut 1, &mut ())).unwrap();
    run(start_workers(Mode::Initial, &mut fake, &mut 1, &mut ())).unwrap();
    assert!(run(finish_initial(&mut fake, &mut 1, &mut (), &mut false)).unwrap());
    let expected: Vec<_> = [Step::BeginActivation, Step::Publish, Step::StartApi]
        .into_iter()
        .chain(WORKERS.iter().copied())
        .chain([
            Step::ResumeControl,
            Step::StartCertificates,
            Step::AdmitConnections,
            Step::ActivateNetwork,
            Step::CheckNativeNetwork,
            Step::CheckTunWorkers,
            Step::CommitReadiness,
        ])
        .collect();
    assert_eq!(fake.trace, stages(1, &expected));
}

#[test]
fn initial_activation_recipes_stop_at_each_failed_stage() {
    let before = [Step::BeginActivation, Step::Publish, Step::StartApi];
    for (index, &step) in before.iter().enumerate() {
        let mut fake = Fake {
            failures: vec![(1, step)],
            ..Fake::default()
        };
        let failure = run(before_workers(Mode::Initial, &mut fake, &mut 1, &mut ())).unwrap_err();
        assert_eq!(failure.error, (1, step));
        assert_eq!(fake.trace, stages(1, &before[..=index]));
    }
}
#[test]
fn initial_readiness_stops_at_each_failed_stage() {
    let after = [
        Step::ResumeControl,
        Step::StartCertificates,
        Step::AdmitConnections,
        Step::ActivateNetwork,
        Step::CheckNativeNetwork,
        Step::CheckTunWorkers,
        Step::CommitReadiness,
    ];
    for (index, &step) in after.iter().enumerate() {
        let mut fake = Fake {
            failures: vec![(1, step)],
            ..Fake::default()
        };
        let failure = run(finish_initial(&mut fake, &mut 1, &mut (), &mut false)).unwrap_err();
        assert_eq!(failure.error, (1, step));
        assert_eq!(fake.trace, stages(1, &after[..=index]));
    }
}

#[test]
fn shutdown_at_network_activation_completion_prevents_initial_readiness() {
    let mut fake = Fake::default();
    assert!(!run(finish_initial(&mut fake, &mut 1, &mut (), &mut true)).unwrap());
    assert_eq!(
        fake.trace,
        stages(
            1,
            &[
                Step::ResumeControl,
                Step::StartCertificates,
                Step::AdmitConnections,
                Step::ActivateNetwork,
            ],
        ),
    );
}

#[test]
fn shutdown_after_native_scope_check_prevents_initial_readiness() {
    struct Monitor(bool);
    impl StartupMonitor for Monitor {
        async fn shutdown_requested(&mut self) -> bool {
            std::mem::replace(&mut self.0, true)
        }
    }

    let mut fake = Fake::default();
    let ready = run(finish_initial(
        &mut fake,
        &mut 1,
        &mut (),
        &mut Monitor(false),
    ));
    assert!(!ready.unwrap());
    assert_eq!(
        fake.trace.last(),
        Some(&Event::Stage(1, Step::CheckNativeNetwork))
    );
}

#[test]
fn mobile_recipe_preserves_prepared_resources_and_publishes_before_clock() {
    let mut fake = Fake::default();
    run(before_workers(Mode::Mobile, &mut fake, &mut 1, &mut ())).unwrap();
    run(start_workers(Mode::Mobile, &mut fake, &mut 1, &mut ())).unwrap();
    run(after_mobile_workers(&mut fake, &mut 1, &mut ())).unwrap();
    assert_eq!(
        fake.trace,
        stages(
            1,
            &[
                Step::Publish,
                Step::StartClock,
                Step::StartWireguard,
                Step::StartListeners,
                Step::StartCertificates,
            ]
        )
    );
}

#[test]
fn every_worker_failure_cleans_all_worker_stages_and_preserves_primary() {
    for &step in WORKERS {
        let mut fake = Fake {
            failures: vec![(1, step), (1, Step::StopClock)],
            ..Fake::default()
        };
        let failure = run(start_workers(Mode::Initial, &mut fake, &mut 1, &mut ())).unwrap_err();
        assert_eq!(failure.error, (1, step));
        assert_eq!(
            failure.cleanup,
            vec![(Step::StopClock, (1, Step::StopClock))]
        );
        assert!(fake.trace.ends_with(&stages(1, STOP_WORKERS)));
    }
}

#[test]
fn mobile_failed_start_retains_snapshots_and_certificates_until_return() {
    let mut fake = Fake {
        failures: vec![(1, Step::StartWireguard)],
        ..Fake::default()
    };
    let failure = run(start_workers(Mode::Mobile, &mut fake, &mut 1, &mut ())).unwrap_err();
    assert_eq!(failure.step, Step::StartWireguard);
    assert!(failure.cleanup.is_empty());
    run(cleanup_failed_start(&mut fake, &mut 1, &mut ()));
    assert!(fake.trace.ends_with(&stages(
        1,
        &[
            Step::StopClock,
            Step::StopListeners,
            Step::StopWireguard,
            Step::Checkpoint,
        ]
    )));
}

#[test]
fn cleanup_collects_every_error_without_skipping_later_resources() {
    let steps = [
        Step::StopClock,
        Step::StopListeners,
        Step::StopCertificates,
        Step::StopWireguard,
        Step::DropReporting,
        Step::Checkpoint,
    ];
    let mut fake = Fake {
        failures: steps.iter().map(|&step| (1, step)).collect(),
        ..Fake::default()
    };
    let failures = run(shutdown_mobile(&mut fake, &mut 1, &mut ()));
    let failed: Vec<_> = failures.iter().map(|failure| failure.step).collect();
    assert_eq!(failed, steps);
    assert_eq!(fake.trace, stages(1, &steps));
}

#[test]
fn process_shutdown_preserves_network_error_and_per_registry_close_order() {
    let mut fake = Fake {
        failures: vec![
            (1, Step::DeactivateNetwork),
            (10, Step::Checkpoint),
            (11, Step::Checkpoint),
        ],
        ..Fake::default()
    };
    let report = run(shutdown_process(&mut fake, &mut 1, &mut (), true));
    assert_eq!(report.network, Some((1, Step::DeactivateNetwork)));
    assert_eq!(report.workers.len(), 2);
    assert_shutdown_order(&fake);
}
fn assert_shutdown_order(fake: &Fake) {
    assert!(fake.trace.starts_with(&stages(
        1,
        &[
            Step::WithdrawReadiness,
            Step::StopClock,
            Step::DeactivateNetwork
        ],
    )));
    assert!(fake.trace.ends_with(&[
        Event::Stage(10, Step::StopCertificates),
        Event::Stage(10, Step::Checkpoint),
        Event::Stage(11, Step::StopCertificates),
        Event::Stage(11, Step::Checkpoint),
    ]));
}

mod replacement;

#[test]
fn cancellation_does_not_advance_after_incomplete_stage() {
    let mut fake = Fake {
        hold: Some(Step::StartClock),
        ..Fake::default()
    };
    let mut prepared = 1;
    let mut running = ();
    poll_start(&mut fake, &mut prepared, &mut running);
    assert_eq!(
        fake.trace,
        stages(1, &[Step::ConfigureLimits, Step::StartClock])
    );
    let shutdown = shutdown_process(&mut fake, &mut prepared, &mut running, true);
    run(shutdown);
    assert!(
        fake.trace
            .contains(&Event::Stage(1, Step::DeactivateNetwork))
    );
}

fn poll_start(fake: &mut Fake, prepared: &mut u8, running: &mut ()) {
    let future = start_workers(Mode::Initial, fake, prepared, running);
    let mut future = pin!(future);
    assert!(
        future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
}
