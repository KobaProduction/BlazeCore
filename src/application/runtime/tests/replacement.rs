use super::*;

#[test]
fn reservation_fences_before_old_runtime_retirement() {
    let mut fake = Fake::default();
    run(reserve(&mut fake, &mut 1, &mut 2, &mut ())).unwrap();
    assert_eq!(
        fake.trace,
        vec![
            Event::Pair(PairStep::ReserveListeners),
            Event::Stage(2, Step::BeginActivation)
        ]
    );
    assert!(matches!(
        run(replace(&mut fake, &mut 1, &mut 2, &mut ())),
        Replacement::Applied
    ));
    assert_retirement(&fake);
}
fn assert_retirement(fake: &Fake) {
    let retirement = fake.position(Event::Stage(1, Step::StopClock));
    let activation = fake.position(Event::Stage(2, Step::StartClock));
    assert!(retirement < activation);
    assert!(fake.trace.ends_with(&stages(
        2,
        &[
            Step::AdmitConnections,
            Step::CheckNativeNetwork,
            Step::CheckTunWorkers,
            Step::CommitReadiness
        ],
    )));
}

#[test]
fn reservation_failure_never_retires_the_previous_generation() {
    let mut fake = Fake {
        pair_failure: Some(PairStep::ReserveListeners),
        ..Fake::default()
    };
    assert!(run(reserve(&mut fake, &mut 1, &mut 2, &mut ())).is_err());
    assert_eq!(fake.trace, vec![Event::Pair(PairStep::ReserveListeners)]);
    let mut fake = Fake {
        failures: vec![(2, Step::BeginActivation)],
        ..Fake::default()
    };
    assert!(run(reserve(&mut fake, &mut 1, &mut 2, &mut ())).is_err());
    assert!(!fake.trace.contains(&Event::Stage(1, Step::StopClock)));
}

#[test]
fn retirement_failure_prevents_candidate_activation() {
    let mut fake = Fake {
        failures: vec![(1, Step::WaitQuic)],
        ..Fake::default()
    };
    assert!(matches!(
        run(replace(&mut fake, &mut 1, &mut 2, &mut ())),
        Replacement::RetirementFailed((1, Step::WaitQuic))
    ));
    assert!(!fake.trace.contains(&Event::Stage(2, Step::ConfigureLimits)));
}

const READINESS: [Step; 7] = [
    Step::Publish,
    Step::ResumeControl,
    Step::StartCertificates,
    Step::AdmitConnections,
    Step::CheckNativeNetwork,
    Step::CheckTunWorkers,
    Step::CommitReadiness,
];
#[test]
fn every_candidate_activation_failure_restores_previous_generation() {
    for &step in WORKERS.iter().chain(READINESS.iter()) {
        let mut fake = Fake {
            failures: vec![(2, step)],
            ..Fake::default()
        };
        assert!(matches!(
            run(replace(&mut fake, &mut 1, &mut 2, &mut ())),
            Replacement::Restored(error) if error == (2, step)
        ));
        assert!(fake.trace.ends_with(&stages(1, &READINESS)));
        assert_eq!(
            fake.trace.contains(&Event::Stage(2, Step::CommitReadiness)),
            step == Step::CommitReadiness,
        );
        let released = fake.position(Event::Pair(PairStep::ReleaseCandidateListeners));
        let restarted = fake.position(Event::Stage(1, Step::ConfigureLimits));
        assert!(released < restarted);
    }
}

#[test]
fn restoration_failure_retains_both_errors() {
    for (activation, restoration) in [
        ((2, Step::StartListeners), (1, Step::StartWireguard)),
        ((2, Step::CheckTunWorkers), (1, Step::CheckTunWorkers)),
    ] {
        let mut fake = Fake {
            failures: vec![activation, restoration],
            ..Fake::default()
        };
        assert_eq!(
            run(replace(&mut fake, &mut 1, &mut 2, &mut ())),
            Replacement::Failed {
                activation,
                restoration
            },
        );
        assert!(!fake.trace.contains(&Event::Stage(1, Step::CommitReadiness)));
    }
}

#[test]
fn cancellation_ready_at_retirement_completion_prevents_activation() {
    let mut fake = Fake {
        cancel_after: Some((1, Step::WaitQuic)),
        ..Fake::default()
    };
    assert!(matches!(
        run(replace(&mut fake, &mut 1, &mut 2, &mut ())),
        Replacement::Cancelled
    ));
    assert!(!fake.trace.contains(&Event::Stage(2, Step::ConfigureLimits)));
    assert!(!fake.trace.contains(&Event::Stage(2, Step::Publish)));
}

#[test]
fn cancellation_ready_at_activation_failure_prevents_restoration() {
    let mut fake = Fake {
        cancel_after: Some((2, Step::StartListeners)),
        failures: vec![(2, Step::StartListeners)],
        ..Fake::default()
    };
    assert!(matches!(
        run(replace(&mut fake, &mut 1, &mut 2, &mut ())),
        Replacement::Cancelled
    ));
    assert!(
        !fake
            .trace
            .contains(&Event::Pair(PairStep::ReleaseCandidateListeners))
    );
    assert!(!fake.trace.contains(&Event::Stage(1, Step::ConfigureLimits)));
}
