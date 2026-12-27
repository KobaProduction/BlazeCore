//! Runtime-scoped HTTPS evidence for an explicitly configured Direct route.
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use blazecore_application::outbound_selection::{Retry, Selection, Winner};
use blazecore_domain::anti_dpi::{Strategy, UdpProfiles};
use blazecore_domain::endpoint::DirectIpFamily;
use tokio::sync::{Mutex, Semaphore};
use tokio::time::{Instant, timeout};

use crate::address::{NetLocation, ResolvedLocation};
use crate::anti_dpi::TcpPrefix;
use crate::async_stream::AsyncMessageStream;
use crate::control::connection_notes::{ConnectionNotes, Phase};
use crate::control::flows::{AutoSelection, AutoSelectionOutcome};
use crate::resolver::Resolver;
use crate::resources::{NetworkCheckpoint, ResourceScope};
use crate::sniff::QuicVersion;
use crate::socket_util::EgressSockets;
use crate::tcp::tcp_handler::TcpClientSetupResult;

mod probe;
mod quic;

const ROUND_BUDGET: Duration = Duration::from_secs(6);
const ATTEMPT_BUDGET: Duration = Duration::from_millis(1200);
const MAX_PARTICIPANTS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ProbeTransport {
    #[default]
    Https,
    Http3,
}

impl ProbeTransport {
    pub(crate) fn is_https(&self) -> bool {
        *self == Self::Https
    }
}

#[derive(Debug)]
pub(crate) struct ProbePlan {
    pub(crate) url: url::Url,
    pub(crate) target: NetLocation,
    pub(crate) tls: Arc<rustls::ClientConfig>,
    pub(crate) candidates: Vec<NamedProfile>,
    pub(crate) fallback: Option<NamedProfile>,
    pub(crate) transport: ProbeTransport,
    pub(crate) quic_version: QuicVersion,
}

#[derive(Debug, Clone)]
pub(crate) struct NamedProfile {
    pub(crate) name: Arc<str>,
    pub(crate) strategy: Strategy,
}

impl ProbePlan {
    fn matches(&self, target: &NetLocation) -> bool {
        if self.target.port() != target.port() {
            return false;
        }
        match (
            self.target.address().hostname(),
            target.address().hostname(),
        ) {
            (Some(expected), Some(actual)) => matches_host(expected, actual),
            _ => self.target.address() == target.address(),
        }
    }
}

mod round;

pub(crate) struct Resolution<'a> {
    pub(crate) resolver: &'a Arc<dyn Resolver>,
    pub(crate) family: Option<DirectIpFamily>,
}

#[derive(Clone, Copy)]
struct Round<'a> {
    checkpoint: NetworkCheckpoint,
    notes: Option<&'a ConnectionNotes>,
}

enum Choice {
    Verified(Winner<SocketAddr>),
    Fallback(SocketAddr),
}

pub(crate) struct SelectedProfile<'a, S> {
    pub target: ResolvedLocation,
    pub strategy: S,
    pub checkpoint: NetworkCheckpoint,
    pub selection: SelectionRecord<'a>,
}

#[derive(Clone, Copy)]
pub(crate) struct SelectionRecord<'a> {
    profile: &'a Arc<str>,
    outcome: AutoSelectionOutcome,
}

impl SelectionRecord<'_> {
    pub(crate) fn for_tracking(self) -> AutoSelection {
        AutoSelection {
            profile: Arc::clone(self.profile),
            outcome: self.outcome,
        }
    }
}

#[derive(Default)]
struct CachedSelection {
    network: NetworkCheckpoint,
    entries: Selection<SocketAddr>,
}

impl CachedSelection {
    fn for_network(&mut self, network: NetworkCheckpoint) -> &mut Selection<SocketAddr> {
        if self.network != network {
            self.network = network;
            self.entries = Selection::default();
        }
        &mut self.entries
    }
}

pub(crate) struct AutoProfile {
    plan: Arc<ProbePlan>,
    selection: Mutex<CachedSelection>,
    participants: Semaphore,
    resources: Arc<ResourceScope>,
    egress: EgressSockets,
}

impl AutoProfile {
    pub(crate) fn new(
        plan: Arc<ProbePlan>,
        resources: Arc<ResourceScope>,
        egress: EgressSockets,
    ) -> Self {
        Self {
            plan,
            selection: Mutex::default(),
            participants: Semaphore::new(MAX_PARTICIPANTS),
            resources,
            egress,
        }
    }

    pub(crate) fn transport(&self) -> ProbeTransport {
        self.plan.transport
    }

    pub(crate) fn quic_target(&self) -> Option<(&NetLocation, QuicVersion)> {
        (self.transport() == ProbeTransport::Http3)
            .then_some((&self.plan.target, self.plan.quic_version))
    }

    pub(crate) async fn connect_current<T>(
        &self,
        checkpoint: NetworkCheckpoint,
        dial: impl Future<Output = io::Result<T>>,
    ) -> io::Result<T> {
        self.resources
            .network_revision()
            .while_current(checkpoint, dial)
            .await?
    }

    pub(crate) fn check_client_hello(&self, prefix: &TcpPrefix<'_>) -> io::Result<()> {
        if prefix.tls.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "anti_dpi_auto requires a validated TLS ClientHello",
            ));
        }
        if let Some(expected) = self.plan.target.address().hostname()
            && !crate::sniff::client_hello_server_name(prefix.bytes)
                .is_some_and(|actual| matches_host(expected, &actual))
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "TLS server name does not match the configured anti_dpi_auto authority",
            ));
        }
        Ok(())
    }

    pub(crate) async fn select_tcp<F, D>(
        &self,
        target: ResolvedLocation,
        resolution: Resolution<'_>,
        notes: Option<&ConnectionNotes>,
        dial: D,
    ) -> io::Result<SelectedProfile<'_, &Strategy>>
    where
        F: Future<Output = io::Result<TcpClientSetupResult>>,
        D: Fn(ResolvedLocation) -> F,
    {
        if self.transport() != ProbeTransport::Https {
            return Err(wrong_transport());
        }
        self.select(target, resolution, notes, |strategy, target| {
            probe::request(&self.plan, strategy, dial(target))
        })
        .await
    }

    pub(crate) async fn select_udp<F, D>(
        &self,
        target: ResolvedLocation,
        resolution: Resolution<'_>,
        info: &crate::control::flows::FlowInfo,
        dial: D,
    ) -> io::Result<SelectedProfile<'_, UdpProfiles>>
    where
        F: Future<Output = io::Result<Box<dyn AsyncMessageStream>>>,
        D: Fn(ResolvedLocation, UdpProfiles) -> F,
    {
        if self.transport() != ProbeTransport::Http3
            || info.sniff_protocol != Some(crate::rules::Protocol::Quic)
        {
            return Err(wrong_transport());
        }
        let verify = |strategy: Strategy, target: ResolvedLocation| {
            let pinned = target.resolved_addr().expect("resolved probe target");
            let profile = as_udp(&strategy);
            let connection = dial(target, profile);
            Box::pin(quic::request(&self.plan, pinned, profile, connection))
        };
        let selected = self
            .select(target, resolution, info.notes.as_deref(), verify)
            .await?;
        Ok(selected.udp())
    }

    async fn select<F, V>(
        &self,
        target: ResolvedLocation,
        resolution: Resolution<'_>,
        notes: Option<&ConnectionNotes>,
        verify: V,
    ) -> io::Result<SelectedProfile<'_, &Strategy>>
    where
        F: Future<Output = io::Result<()>>,
        V: Fn(Strategy, ResolvedLocation) -> F,
    {
        self.plan.check_target(&target)?;
        let _participant = self.participants.try_acquire().map_err(|_| probes_busy())?;
        let network = self.resources.network_revision();
        let checkpoint = network.checkpoint();
        let round = Round { checkpoint, notes };
        let selection = self.select_inner(&target, resolution, round, verify);
        let choice = self.with_deadline(round, selection).await?;
        Ok(self.selected(target, choice, round))
    }

    async fn with_deadline(
        &self,
        round: Round<'_>,
        selection: impl Future<Output = io::Result<Choice>>,
    ) -> io::Result<Choice> {
        let network = self.resources.network_revision();
        let result = network
            .while_current(round.checkpoint, timeout(ROUND_BUDGET, selection))
            .await;
        match result {
            Ok(Ok(result)) => result,
            Err(error) => Err(error),
            Ok(Err(_)) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "anti_dpi_auto selection timed out",
            )),
        }
        .inspect_err(|error| {
            note(
                round.notes,
                format_args!("anti_dpi_auto failed ({:?})", error.kind()),
            )
        })
    }

    fn selected(
        &self,
        mut target: ResolvedLocation,
        choice: Choice,
        round: Round<'_>,
    ) -> SelectedProfile<'_, &Strategy> {
        let Round { notes, checkpoint } = round;
        let (address, profile, outcome) = self.chosen_profile(choice, notes);
        target.set_resolved(address);
        SelectedProfile {
            target,
            strategy: &profile.strategy,
            checkpoint,
            selection: SelectionRecord {
                profile: &profile.name,
                outcome,
            },
        }
    }

    fn chosen_profile(
        &self,
        choice: Choice,
        notes: Option<&ConnectionNotes>,
    ) -> (SocketAddr, &NamedProfile, AutoSelectionOutcome) {
        match choice {
            Choice::Verified(winner) => self.verified(winner, notes),
            Choice::Fallback(address) => {
                let profile = self.plan.fallback.as_ref().expect("configured fallback");
                note(
                    notes,
                    format_args!(
                        "anti_dpi_auto candidates exhausted; applying explicit fallback ({})",
                        crate::anti_dpi::strategy_kind(profile.strategy)
                    ),
                );
                (address, profile, AutoSelectionOutcome::Fallback)
            }
        }
    }

    fn verified(
        &self,
        winner: Winner<SocketAddr>,
        notes: Option<&ConnectionNotes>,
    ) -> (SocketAddr, &NamedProfile, AutoSelectionOutcome) {
        let profile = &self.plan.candidates[winner.index];
        note(
            notes,
            format_args!(
                "anti_dpi_auto selected candidate {} ({})",
                winner.index + 1,
                crate::anti_dpi::strategy_kind(profile.strategy)
            ),
        );
        (winner.address, profile, AutoSelectionOutcome::Verified)
    }
}

impl ProbePlan {
    fn check_target(&self, target: &ResolvedLocation) -> io::Result<()> {
        if !self.matches(target.location()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "destination is outside the configured anti_dpi_auto authority",
            ));
        }
        Ok(())
    }
}
impl<'a> SelectedProfile<'a, &Strategy> {
    fn udp(self) -> SelectedProfile<'a, UdpProfiles> {
        SelectedProfile {
            target: self.target,
            strategy: as_udp(self.strategy),
            checkpoint: self.checkpoint,
            selection: self.selection,
        }
    }
}

#[derive(Debug)]
enum IncompatibleCandidate {
    BeforeDial,
    AfterDial(&'static str),
}

impl std::fmt::Display for IncompatibleCandidate {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BeforeDial => {
                formatter.write_str("profile does not apply to the probe TLS ClientHello")
            }
            Self::AfterDial(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for IncompatibleCandidate {}

fn incompatible(message: &'static str) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        IncompatibleCandidate::AfterDial(message),
    )
}

fn skipped_before_dial(error: &io::Error) -> bool {
    matches!(
        error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<IncompatibleCandidate>()),
        Some(IncompatibleCandidate::BeforeDial)
    )
}

fn is_exhaustible(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::TimedOut
    ) {
        return true;
    }
    error.get_ref().is_some_and(|cause| {
        cause.is::<IncompatibleCandidate>()
            || matches!(
                cause.downcast_ref::<quinn::ConnectionError>(),
                Some(quinn::ConnectionError::TimedOut | quinn::ConnectionError::Reset)
            )
    })
}

fn matches_host(expected: &str, actual: &str) -> bool {
    crate::rules::domain::normalize(actual).is_ok_and(|normalized| normalized == expected)
}

fn as_udp(strategy: &Strategy) -> UdpProfiles {
    let Strategy::Datagram(strategy) = *strategy else {
        unreachable!("configured QUIC profile")
    };
    UdpProfiles::Fixed(strategy)
}

fn wrong_transport() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "flow transport does not match the configured anti_dpi_auto transport",
    )
}

fn note(notes: Option<&ConnectionNotes>, message: std::fmt::Arguments<'_>) {
    if let Some(notes) = notes {
        notes.event(Phase::Dial, message);
    }
}

fn probes_busy() -> io::Error {
    io::Error::new(
        io::ErrorKind::WouldBlock,
        "anti_dpi_auto probe capacity is busy",
    )
}

fn no_winner() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "anti_dpi_auto has no verified profile",
    )
}

#[cfg(test)]
mod tests;
