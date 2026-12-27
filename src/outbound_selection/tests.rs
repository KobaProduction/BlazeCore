use std::{cell::Cell, future::ready};

use blazecore_domain::anti_dpi::{StreamStrategy, TlsRecordVersion};

use super::*;

#[derive(Debug)]
struct NoResolution;

impl Resolver for NoResolution {
    fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
        panic!("a pinned auto-profile target must not need DNS")
    }
}

use AutoSelectionOutcome::{Fallback, Verified};
const PRIMARY: Strategy = Strategy::Stream(StreamStrategy::TlsClientHelloRecordVersion(
    TlsRecordVersion::Tls12,
));
const RESCUE: Strategy = Strategy::Stream(StreamStrategy::TlsClientHelloRecordVersion(
    TlsRecordVersion::Tls10,
));

fn plan(target: NetLocation) -> Arc<ProbePlan> {
    Arc::new(ProbePlan {
        url: "https://127.0.0.1/probe".parse().unwrap(),
        target,
        tls: Arc::new(crate::anti_dpi_probe::probe_tls_config(None).unwrap()),
        candidates: vec![NamedProfile {
            name: "primary".into(),
            strategy: PRIMARY,
        }],
        fallback: Some(NamedProfile {
            name: "rescue".into(),
            strategy: RESCUE,
        }),
        transport: ProbeTransport::Https,
        quic_version: QuicVersion::default(),
    })
}

fn verifier(
    attempts: &Cell<usize>,
    address: SocketAddr,
) -> impl Fn(Strategy, ResolvedLocation) -> std::future::Ready<io::Result<()>> + '_ {
    move |strategy: Strategy, candidate: ResolvedLocation| {
        assert_eq!(strategy, PRIMARY);
        assert_eq!(candidate.resolved_addr(), Some(address));
        let number = attempts.get() + 1;
        attempts.set(number);
        ready(match number {
            1 | 3 => Ok(()),
            2 => Err(incompatible("probe did not receive a successful response")),
            _ => panic!("unexpected probe attempt {number}"),
        })
    }
}

type Step = (
    Duration,
    &'static str,
    Strategy,
    AutoSelectionOutcome,
    usize,
);
fn steps() -> [Step; 5] {
    let tick = Duration::from_millis(1);
    let success = Duration::from_secs(300) - tick;
    let exhausted = Duration::from_secs(10) - tick;
    [
        (Duration::ZERO, "primary", PRIMARY, Verified, 1),
        (success, "primary", PRIMARY, Verified, 1),
        (tick, "rescue", RESCUE, Fallback, 2),
        (exhausted, "rescue", RESCUE, Fallback, 2),
        (tick, "primary", PRIMARY, Verified, 3),
    ]
}

fn check(
    selected: SelectedProfile<'_, &Strategy>,
    checkpoint: NetworkCheckpoint,
    address: SocketAddr,
    step: Step,
    attempts: &Cell<usize>,
) {
    let (_, name, strategy, outcome, expected_attempts) = step;
    assert_eq!(selected.checkpoint, checkpoint);
    assert_eq!(selected.target.resolved_addr(), Some(address));
    assert_eq!(selected.selection.profile.as_ref(), name);
    assert!(
        matches!(
            (selected.selection.outcome, outcome),
            (Verified, Verified) | (Fallback, Fallback)
        ),
        "expected {outcome:?}, got {:?}",
        selected.selection.outcome
    );
    assert_eq!(*selected.strategy, strategy);
    assert_eq!(attempts.get(), expected_attempts);
}

fn monitored(location: NetLocation) -> (AutoProfile, NetworkCheckpoint) {
    let plan = plan(location);
    let resources = crate::resources::test_support::new_scope(Default::default());
    resources.network_revision().monitor_started();
    let checkpoint = resources.network_revision().checkpoint();
    let profile = AutoProfile::new(plan, resources, EgressSockets::Standalone);
    (profile, checkpoint)
}

#[tokio::test(start_paused = true)]
async fn automatic_profile_cache_reprobes_at_success_and_exhaustion_deadlines() {
    let address: SocketAddr = "127.0.0.1:443".parse().unwrap();
    let location = NetLocation::from_ip_addr(address.ip(), address.port());
    let target = ResolvedLocation::with_resolved(location.clone(), address);
    let (profile, checkpoint) = monitored(location);
    let resolver: Arc<dyn Resolver> = Arc::new(NoResolution);
    let attempts = Cell::new(0);
    let verify = verifier(&attempts, address);
    for step in steps() {
        tokio::time::advance(step.0).await;
        let route = Resolution {
            resolver: &resolver,
            family: None,
        };
        let selected = profile
            .select(target.clone(), route, None, &verify)
            .await
            .unwrap();
        check(selected, checkpoint, address, step, &attempts);
    }
}

fn pinned_profile() -> (AutoProfile, ResolvedLocation) {
    let address: SocketAddr = "127.0.0.1:443".parse().unwrap();
    let location = NetLocation::from_ip_addr(address.ip(), address.port());
    let (profile, _) = monitored(location.clone());
    (profile, ResolvedLocation::with_resolved(location, address))
}

async fn reject_after_header(plan: &ProbePlan) -> io::Result<()> {
    use tokio::io::AsyncReadExt;

    let (stream, mut peer) = tokio::io::duplex(5);
    let dial = ready(Ok(TcpClientSetupResult {
        client_stream: Box::new(stream),
        early_data: None,
    }));
    let close = async move {
        let mut header = [0; 5];
        peer.read_exact(&mut header).await.unwrap();
        assert_eq!(header[0], 22);
        drop(peer);
    };
    let (result, ()) = tokio::join!(probe::request(plan, PRIMARY, dial), close);
    result
}

fn promote_fallback_to_candidate(profile: &mut AutoProfile) {
    let plan = Arc::get_mut(&mut profile.plan).unwrap();
    let second = plan.fallback.take().unwrap();
    plan.candidates.push(second);
}

#[tokio::test]
async fn broken_pipe_writing_client_hello_advances_to_the_next_candidate() {
    let (mut profile, target) = pinned_profile();
    promote_fallback_to_candidate(&mut profile);
    let plan = &profile.plan;
    let resolver: Arc<dyn Resolver> = Arc::new(NoResolution);
    let route = Resolution {
        resolver: &resolver,
        family: None,
    };
    let verify = |strategy, _| async move {
        if strategy == PRIMARY {
            return reject_after_header(plan).await;
        }
        assert_eq!(strategy, RESCUE);
        Ok(())
    };
    let selected = profile.select(target, route, None, verify).await.unwrap();
    assert_eq!(*selected.strategy, RESCUE);
    assert!(matches!(selected.selection.outcome, Verified));
}

#[tokio::test]
async fn local_and_policy_errors_during_dial_do_not_enable_fallback() {
    let resolver: Arc<dyn Resolver> = Arc::new(NoResolution);
    for kind in [
        io::ErrorKind::BrokenPipe,
        io::ErrorKind::Interrupted,
        io::ErrorKind::PermissionDenied,
        io::ErrorKind::InvalidData,
    ] {
        let (profile, target) = pinned_profile();
        let route = Resolution {
            resolver: &resolver,
            family: None,
        };
        let dial = |_| ready(Err(io::Error::from(kind)));
        let result = profile.select_tcp(target, route, None, dial).await;
        assert!(matches!(result, Err(error) if error.kind() == kind));
    }
}
