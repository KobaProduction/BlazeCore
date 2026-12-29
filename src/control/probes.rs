//! Bounded HTTP probes for controller requests and URL-test groups.
use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use blazecore_application::probe_scheduler::{
    self, AutomaticRound, AutomaticRounds, FullBudgetLedger, History, HistorySample, ProbeKey,
    RequestOutcome, RequestRound,
};
use blazecore_domain::probe::Observation;
use futures::StreamExt;
use parking_lot::Mutex;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

#[cfg(test)]
use crate::address::NetLocation;
use crate::client_proxy_chain::ClientChainGroup;
use crate::control::catalog::Catalog;
use crate::control::runtime::{ControlRuntime, Generation};
use crate::resolver::Resolver;
use crate::socket_util::EgressSockets;
use crate::tcp::chain_builder::ClientTransportFactory;
use crate::thread_util::WorkerCount;

mod attempt;
mod executor;
pub(crate) mod profile;
pub(crate) use executor::request_handshaken_http_sample;
mod scheduler;
#[cfg(test)]
use executor::ProbeResolver;
use executor::{forbidden, request_with_tls_config};

pub use executor::HttpByteRange;
pub(crate) use executor::{
    BODY_SAMPLE_LIMIT, BodyPrefixMismatch, BodySampling, HttpSample, HttpSampleEvent, HttpVersion,
    RangeMismatch, request_http_sample,
};
pub(crate) use probe_scheduler::PROBE_CONCURRENCY;

pub(super) type ProbeMoment = chrono::DateTime<chrono::Utc>;

pub(super) fn history_json(
    samples: &std::collections::VecDeque<HistorySample<ProbeMoment>>,
) -> Value {
    Value::Array(
        samples
            .iter()
            .map(|sample| json!({"time": sample.at.to_rfc3339(), "delay": sample.delay}))
            .collect(),
    )
}

pub struct ProbeState {
    resources: Arc<crate::resources::ResourceScope>,
    workers: WorkerCount,
    clock: Arc<crate::clock::RuntimeClock>,
    egress: EgressSockets,
    connectors: Mutex<HashMap<String, Arc<ClientChainGroup>>>,
    history: Mutex<History<ProbeMoment>>,
    full_budget_attempts: Mutex<FullBudgetLedger>,
    resolver: Arc<dyn Resolver>,
    forbidden: Vec<ipnetwork::IpNetwork>,
}

impl ProbeState {
    #[cfg(test)]
    pub fn url_history(&self, name: &str, url: &str) -> Value {
        self.history
            .lock()
            .member(name)
            .and_then(|history| history.url(url))
            .map(|history| history_json(&history.samples))
            .unwrap_or_else(|| json!([]))
    }

    #[cfg(test)]
    pub fn new(
        resolver: Arc<dyn Resolver>,
        forbidden: Vec<ipnetwork::IpNetwork>,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> Self {
        Self::for_workers(
            resolver,
            forbidden,
            &ClientTransportFactory::new(
                resources,
                WorkerCount::STANDALONE,
                &Arc::default(),
                &EgressSockets::Standalone,
            ),
        )
    }

    pub(crate) fn for_workers(
        resolver: Arc<dyn Resolver>,
        forbidden: Vec<ipnetwork::IpNetwork>,
        factory: &ClientTransportFactory<'_>,
    ) -> Self {
        Self {
            resources: factory.resources().clone(),
            workers: factory.workers(),
            clock: factory.clock().clone(),
            egress: factory.egress().clone(),
            connectors: Mutex::new(HashMap::new()),
            history: Mutex::default(),
            full_budget_attempts: Mutex::default(),
            resolver,
            forbidden,
        }
    }

    pub fn decorate(&self, name: &str, object: &mut Value) {
        let histories = self.history.lock();
        let Some(history) = histories.member(name) else {
            object["alive"] = json!(true);
            object["history"] = json!([]);
            return;
        };
        object["alive"] = json!(history.alive);
        object["history"] = history_json(&history.samples);
        let mut extra = serde_json::Map::new();
        for (url, history) in history.urls() {
            let mut value = json!({"alive": history.alive});
            value["history"] = history_json(&history.samples);
            extra.insert(url.to_owned(), value);
        }
        object["extra"] = Value::Object(extra);
    }

    #[cfg(test)]
    fn record(&self, name: &str, url: &str, delay: u16, satisfied: bool) {
        self.record_observation(
            name,
            url,
            Observation {
                delay,
                satisfied,
                status: None,
            },
        );
    }

    fn record_observation(&self, name: &str, url: &str, observation: Observation) {
        self.history
            .lock()
            .record(name, url, chrono::Utc::now(), observation);
    }

    #[cfg(test)]
    fn order_members(&self, indices: &mut [usize], members: &[String], query: &ProbeQuery) {
        self.full_budget_attempts
            .lock()
            .order_members(indices, members, query.key());
    }

    fn record_full_budget_attempt(
        &self,
        name: &str,
        query: &ProbeQuery,
        automatic: &crate::control::url_test::AutomaticGroups,
    ) {
        let key = query.key();
        let configured = !key.filtered
            && automatic.0.values().any(|group| {
                group.config.url == key.url && group.members.iter().any(|member| member == name)
            });
        self.full_budget_attempts.lock().record_request(
            name,
            key,
            configured,
            tokio::time::Instant::now().into_std(),
        );
    }

    fn connector(&self, catalog: &Catalog, name: &str) -> io::Result<Arc<ClientChainGroup>> {
        if let Some(connector) = self.connectors.lock().get(name) {
            return Ok(connector.clone());
        }
        let route = catalog.route(name)?;
        let factory =
            ClientTransportFactory::new(&self.resources, self.workers, &self.clock, &self.egress);
        let chain =
            factory.build_chain(route.hops, self.resolver.clone(), self.resources.limits())?;
        let connector = Arc::new(ClientChainGroup::new(vec![chain]));
        Ok(self
            .connectors
            .lock()
            .entry(name.into())
            .or_insert(connector)
            .clone())
    }
}

pub struct ProbeQuery {
    url: url::Url,
    pub(crate) timeout: Duration,
    expected: Vec<(u16, u16)>,
}

mod query;

pub async fn probe(
    runtime: &ControlRuntime,
    generation: &Generation,
    name: &str,
    query: &ProbeQuery,
) -> io::Result<u16> {
    let epoch = request_epoch(runtime, generation)?;
    let _permit = runtime
        .probes
        .try_acquire()
        .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "probe limit reached"))?;
    let recorder = attempt::GenerationRecorder {
        runtime,
        generation,
        name,
        query,
        epoch: &epoch,
        kind: ProbeKind::Request { queued: false },
    };
    probe_until(recorder, tokio::time::Instant::now() + query.timeout).await
}
fn request_epoch(
    runtime: &ControlRuntime,
    generation: &Generation,
) -> io::Result<CancellationToken> {
    if runtime
        .activating
        .load(std::sync::atomic::Ordering::Acquire)
    {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "generation is activating",
        ));
    }
    runtime.with_probe_generation(generation.id, || runtime.probe_epoch())
}

pub async fn probe_group(
    runtime: &ControlRuntime,
    generation: &Generation,
    members: &[String],
    query: &ProbeQuery,
) -> io::Result<serde_json::Map<String, Value>> {
    let unavailable = || io::Error::new(io::ErrorKind::WouldBlock, "group probes unavailable");
    let epoch = runtime
        .with_probe_generation(generation.id, || runtime.probe_epoch())
        .map_err(|_| unavailable())?;
    let round = request_round(generation, query, members);
    let effects = scheduler::TokioRound {
        runtime,
        generation,
        members,
        query,
        epoch: &epoch,
        automatic: None,
    };
    let (outcome, successes) = run_request(round, &effects).await;
    with_probe_epoch(runtime, generation, &epoch, || {
        group_result(outcome, successes)
    })
    .map_err(|_| unavailable())?
}

fn request_round(generation: &Generation, query: &ProbeQuery, members: &[String]) -> RequestRound {
    let started_at = tokio::time::Instant::now().into_std();
    RequestRound::plan(
        started_at,
        query.timeout,
        members,
        query.key(),
        &generation.probes.full_budget_attempts.lock(),
    )
}
type Successes = serde_json::Map<String, Value>;
async fn run_request(
    round: RequestRound,
    effects: &scheduler::TokioRound<'_>,
) -> (RequestOutcome, Successes) {
    let mut successes = serde_json::Map::new();
    let outcome =
        probe_scheduler::run_request(round, &scheduler::FuturesWindow, effects, |index, delay| {
            successes.insert(effects.members[index].clone(), json!(delay));
        })
        .await;
    (outcome, successes)
}
fn group_result(outcome: RequestOutcome, successes: Successes) -> io::Result<Successes> {
    let unavailable = || io::Error::new(io::ErrorKind::WouldBlock, "group probes unavailable");
    match outcome {
        RequestOutcome::Success => Ok(successes),
        RequestOutcome::NoSuccessfulAttempt => {
            Err(io::Error::new(io::ErrorKind::TimedOut, "Timeout"))
        }
        RequestOutcome::Unavailable => Err(unavailable()),
    }
}

async fn acquire_probe(
    runtime: &ControlRuntime,
    deadline: tokio::time::Instant,
) -> io::Result<(tokio::sync::SemaphorePermit<'_>, bool)> {
    if let Ok(permit) = runtime.probes.try_acquire() {
        return Ok((permit, false));
    }
    let permit = tokio::time::timeout_at(deadline, runtime.probes.acquire())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Timeout"))?
        .map_err(|_| io::Error::new(io::ErrorKind::Interrupted, "probes stopped"))?;
    Ok((permit, true))
}

fn generation_changed() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "probe generation changed")
}

fn with_probe_epoch<T>(
    runtime: &ControlRuntime,
    generation: &Generation,
    epoch: &CancellationToken,
    apply: impl FnOnce() -> T,
) -> io::Result<T> {
    runtime.with_probe_generation(generation.id, || {
        if epoch.is_cancelled() {
            return Err(generation_changed());
        }
        Ok(apply())
    })?
}

enum ProbeKind<'a> {
    Request { queued: bool },
    Automatic(&'a super::url_test::AutomaticGroup),
}

impl ProbeKind<'_> {
    fn attempt_kind(&self) -> blazecore_application::probe::AttemptKind {
        match self {
            ProbeKind::Request { queued } => {
                blazecore_application::probe::AttemptKind::Request { queued: *queued }
            }
            ProbeKind::Automatic(_) => blazecore_application::probe::AttemptKind::Automatic,
        }
    }
}
async fn probe_until(
    recorder: attempt::GenerationRecorder<'_>,
    deadline: tokio::time::Instant,
) -> io::Result<u16> {
    let executor = executor::HttpProbe {
        generation: recorder.generation,
        name: recorder.name,
        query: recorder.query,
    };
    let boundary = attempt::TokioBoundary {
        runtime: recorder.runtime,
        epoch: recorder.epoch,
    };
    let request = blazecore_application::probe::AttemptRequest {
        kind: recorder.kind.attempt_kind(),
        deadline: deadline.into_std(),
        statuses: blazecore_domain::probe::StatusPolicy::new(&recorder.query.expected),
    };
    blazecore_application::probe::run_attempt(request, &executor, &boundary, &recorder).await
}

pub(crate) fn local_failure(error: &io::Error) -> bool {
    if crate::resources::is_exhausted(error) {
        return true;
    }
    is_local_cause(error)
}
fn is_local_cause(mut error: &(dyn std::error::Error + 'static)) -> bool {
    loop {
        if policy_failure(error) {
            return true;
        }
        let source = if let Some(error) = error.downcast_ref::<io::Error>() {
            if local_io_failure(error) {
                return true;
            }
            // io::Error::source can skip the wrapped error itself.
            error.get_ref().map(|inner| inner as &dyn std::error::Error)
        } else if let Some(error) = error.downcast_ref::<h2::Error>() {
            return error.get_io().is_some_and(local_failure);
        } else {
            error.source()
        };
        let Some(source) = source else { return false };
        error = source;
    }
}
fn policy_failure(error: &(dyn std::error::Error + 'static)) -> bool {
    error.is::<ProbePolicyDenied>()
        || error.is::<crate::dns::SyntheticDnsAnswer>()
        || error.is::<super::catalog::RouteCapacity>()
}
fn local_io_failure(error: &io::Error) -> bool {
    if os_failure(error) {
        return true;
    }
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::Unsupported
            | io::ErrorKind::Interrupted
            | io::ErrorKind::AddrInUse
            | io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::OutOfMemory
            | io::ErrorKind::ResourceBusy
    )
}

fn os_failure(error: &io::Error) -> bool {
    #[cfg(unix)]
    if error.raw_os_error().is_some_and(|code| {
        matches!(
            code,
            libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM
        )
    }) {
        return true;
    }
    // Protocol handlers can use these same kinds for remote rejections.
    error.raw_os_error().is_some()
        && matches!(
            error.kind(),
            io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidInput | io::ErrorKind::NotFound
        )
}

#[derive(Debug)]
struct ProbePolicyDenied;

impl std::fmt::Display for ProbePolicyDenied {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("probe destination is not allowed")
    }
}

impl std::error::Error for ProbePolicyDenied {}

mod automatic;
pub(crate) use automatic::run_automatic;
#[cfg(test)]
use automatic::run_automatic_round;

pub(crate) async fn request(
    generation: &Generation,
    name: &str,
    query: &ProbeQuery,
) -> io::Result<Observation> {
    request_with_tls_config(generation, name, query, || {
        crate::rustls_config_util::create_dns_client_config_at(
            generation.probes.clock.time_provider(),
        )
    })
    .await
}

#[cfg(test)]
mod tests;
