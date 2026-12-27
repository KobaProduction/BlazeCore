use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use instant_acme::{
    Account, AuthorizationStatus, ChallengeStatus, ChallengeType, Identifier, NewOrder, OrderStatus,
};
use parking_lot::Mutex;
use rustls::pki_types::pem::PemObject;
use rustls::time_provider::{DefaultTimeProvider, TimeProvider};

use crate::dns::RuntimeDns;
use crate::resolver::Resolver;
use serde::{Deserialize, Serialize};

use super::{AcmeConfig, ChallengeConfig, Material, Source, challenge, invalid, now, read_text};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const ORDER_TIMEOUT: Duration = Duration::from_secs(600);
const POLL_INTERVAL: Duration = Duration::from_secs(5);
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(6 * 3600);
const MAX_RESPONSE: usize = 1024 * 1024;
// Keep instant-acme's unchecked deadline arithmetic far from clock limits.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(100 * 365 * 24 * 3600);

#[cfg(test)]
#[path = "acme_tests.rs"]
mod tests;

pub(super) fn validate_url(value: &str) -> io::Result<url::Url> {
    validate_absolute_uri(value)?;
    let url = url::Url::parse(value).map_err(|_| invalid("invalid ACME URL"))?;
    let loopback = url.host_str().is_some_and(|host| {
        host.trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    });
    if !(url.scheme() == "https" || (url.scheme() == "http" && loopback))
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid(
            "ACME requires HTTPS (HTTP is allowed only for a numeric loopback test CA), without credentials or fragments",
        ));
    }
    Ok(url)
}
fn validate_absolute_uri(value: &str) -> io::Result<()> {
    // instant-acme builds requests from the original string, not Url's normalized form.
    let uri: http::Uri = value.parse().map_err(|_| invalid("invalid ACME URL"))?;
    if uri.scheme().is_none() || uri.authority().is_none() {
        return Err(invalid("invalid ACME URL"));
    }
    Ok(())
}
pub(super) fn client_tls(ca: Option<&Path>) -> io::Result<Arc<rustls::ClientConfig>> {
    client_tls_at(ca, Arc::new(DefaultTimeProvider))
}

fn client_tls_at(
    ca: Option<&Path>,
    time: Arc<dyn TimeProvider>,
) -> io::Result<Arc<rustls::ClientConfig>> {
    let mut config = crate::rustls_config_util::create_dns_client_config_at(time.clone());
    if let Some(path) = ca {
        let roots = read_roots(path).map_err(|error: io::Error| {
            io::Error::new(
                error.kind(),
                format!("ACME ca_cert '{}': {error}", path.display()),
            )
        })?;
        config = rustls::ClientConfig::builder_with_details(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
            time,
        )
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    }
    Ok(Arc::new(config))
}

fn read_roots(path: &Path) -> io::Result<rustls::RootCertStore> {
    let pem = read_text(path)?;
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()) {
        roots
            .add(cert.map_err(|_| invalid("invalid ACME CA certificate"))?)
            .map_err(|_| invalid("invalid ACME CA certificate"))?;
    }
    if roots.is_empty() {
        return Err(invalid("empty ACME CA certificate file"));
    }
    Ok(roots)
}
#[derive(Clone)]
struct HttpClient {
    runtime: Arc<RuntimeDns>,
    tls: Arc<rustls::ClientConfig>,
    directory: String,
    terms: Option<String>,
    last: Arc<Mutex<Option<ResponseMetadata>>>,
}

#[derive(Clone, Debug)]
struct ResponseMetadata {
    url: String,
    status: http::StatusCode,
    retry_after: Option<Instant>,
}

fn parse_retry_after(headers: &http::HeaderMap) -> io::Result<Option<Instant>> {
    let Some(value) = headers
        .get(http::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
    else {
        return Ok(None);
    };
    let Some(delay) = retry_delay(value) else {
        return Ok(None);
    };
    if delay > MAX_RETRY_AFTER || SystemTime::now().checked_add(delay).is_none() {
        return Err(invalid("ACME Retry-After exceeds supported range"));
    }
    let deadline = Instant::now()
        .checked_add(delay)
        .ok_or_else(|| invalid("ACME Retry-After exceeds supported range"))?;
    Ok(Some(deadline))
}

fn retry_delay(value: &str) -> Option<Duration> {
    value
        .parse::<u64>()
        .ok()
        .map(Duration::from_secs)
        .or_else(|| {
            httpdate::parse_http_date(value)
                .ok()
                .and_then(|date| date.duration_since(SystemTime::now()).ok())
        })
}
fn validate_directory(
    status: http::StatusCode,
    body: &[u8],
    accepted_terms: Option<&str>,
) -> io::Result<()> {
    if !status.is_success() {
        return Err(io::Error::other(format!(
            "ACME directory returned HTTP {}",
            status.as_u16()
        )));
    }
    let directory: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| invalid("invalid ACME directory"))?;
    validate_terms(&directory, accepted_terms)?;
    // instant-acme's nonce request builder can panic before it reaches our HTTP adapter.
    let nonce_url = directory
        .get("newNonce")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| invalid("invalid ACME directory"))?;
    validate_url(nonce_url).map_err(|_| invalid("invalid ACME directory"))?;
    Ok(())
}

fn validate_terms(directory: &serde_json::Value, accepted_terms: Option<&str>) -> io::Result<()> {
    let terms = match directory.pointer("/meta/termsOfService") {
        Some(serde_json::Value::String(terms)) => Some(terms.as_str()),
        None | Some(serde_json::Value::Null) => None,
        _ => return Err(invalid("invalid ACME terms URL metadata")),
    };
    if terms != accepted_terms {
        return Err(invalid(
            "ACME terms URL differs from explicitly accepted terms_of_service",
        ));
    }
    Ok(())
}
#[derive(Debug)]
struct Failure {
    error: Box<instant_acme::Error>,
    response: Option<ResponseMetadata>,
}

impl From<instant_acme::Error> for Failure {
    fn from(error: instant_acme::Error) -> Self {
        Self {
            error: Box::new(error),
            response: None,
        }
    }
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        instant_acme::Error::Other(Box::new(error)).into()
    }
}

impl HttpClient {
    #[cfg(test)]
    fn new(tls: Arc<rustls::ClientConfig>, config: &AcmeConfig) -> Self {
        Self::with_runtime(tls, config, test_runtime())
    }

    fn with_runtime(
        tls: Arc<rustls::ClientConfig>,
        config: &AcmeConfig,
        runtime: Arc<RuntimeDns>,
    ) -> Self {
        Self {
            runtime,
            tls,
            directory: config.directory_url.clone(),
            terms: config.terms_of_service.clone(),
            last: Arc::new(Mutex::new(None)),
        }
    }

    async fn perform<T>(
        &self,
        deadline: tokio::time::Instant,
        operation: impl std::future::Future<Output = Result<T, instant_acme::Error>>,
    ) -> Result<(T, Option<ResponseMetadata>), Failure> {
        self.last.lock().take();
        if deadline <= tokio::time::Instant::now() {
            return Err(instant_acme::Error::Timeout(None).into());
        }
        let result = tokio::time::timeout_at(deadline, operation)
            .await
            .unwrap_or(Err(instant_acme::Error::Timeout(None)));
        let response = self.last.lock().take();
        match result {
            Ok(value) => Ok((value, response)),
            Err(error) => Err(Failure {
                error: Box::new(error),
                response,
            }),
        }
    }
}

mod client;
mod storage;
use storage::{initial_state, load, persist};
pub(super) use storage::{load_cached, lock_state, state_error, validate_state};

// Never derive Debug: this record includes account and certificate private keys.
#[derive(Deserialize, Serialize)]
struct State {
    directory_url: String,
    domains: Vec<String>,
    account_key: String,
    credentials: Option<instant_acme::AccountCredentials>,
    certificate: Option<String>,
    private_key: Option<String>,
    order_url: Option<String>,
    order_key: Option<String>,
    #[serde(default)]
    retry_at: i64,
    #[serde(default)]
    contacts: Vec<String>,
    #[serde(default)]
    ari_retry_at: i64,
    #[serde(default)]
    ari_renew_at: i64,
}

fn account_key(
    state: &State,
) -> Result<rustls::pki_types::PrivatePkcs8KeyDer<'static>, instant_acme::Error> {
    rustls::pki_types::PrivatePkcs8KeyDer::from_pem_slice(state.account_key.as_bytes())
        .map_err(|_| instant_acme::Error::Str("invalid persisted account key"))
}

async fn account(
    config: &AcmeConfig,
    state: &mut State,
    client: HttpClient,
) -> Result<Account, instant_acme::Error> {
    let builder = Account::builder_with_http(Box::new(client));
    let account = if let Some(credentials) = state.credentials.take() {
        // from_credentials consumes its input; keep the serialized record for persistence.
        let bytes = serde_json::to_vec(&credentials)?;
        state.credentials = Some(serde_json::from_slice(&bytes)?);
        builder.from_credentials(credentials).await?
    } else {
        let key = account_key(state)?;
        let signing_key = instant_acme::Key::from_pkcs8_der(key.clone_key())?;
        let (account, credentials) = builder
            .create_from_key((signing_key, key.into()), config.directory_url.clone())
            .await?;
        state.credentials = Some(credentials);
        persist(config, state).map_err(|error| instant_acme::Error::Other(Box::new(error)))?;
        account
    };
    update_contacts(config, state, &account).await?;
    Ok(account)
}
async fn update_contacts(
    config: &AcmeConfig,
    state: &mut State,
    account: &Account,
) -> Result<(), instant_acme::Error> {
    if config.contacts != state.contacts {
        account
            .update_contacts(
                &config
                    .contacts
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
            )
            .await?;
        state.contacts = config.contacts.clone();
        persist(config, state).map_err(|error| instant_acme::Error::Other(Box::new(error)))?;
    }
    Ok(())
}

fn renewal_time(source: &Source) -> i64 {
    source.material.read().as_ref().map_or(0, |material| {
        material.not_after - ((material.not_after - material.not_before) / 3).max(60)
    })
}

fn retry_time(delay: Duration) -> i64 {
    // Both timestamps truncate fractional seconds; round up to avoid early polling.
    now()
        .saturating_add(delay.as_secs().min(i64::MAX as u64) as i64)
        .saturating_add(2)
}

fn clear_order(
    source: &Source,
    config: &AcmeConfig,
    state: &mut State,
) -> Result<(), instant_acme::Error> {
    source.challenges.write().clear();
    state.order_url = None;
    state.order_key = None;
    persist(config, state).map_err(|error| instant_acme::Error::Other(Box::new(error)))
}

#[derive(Debug, PartialEq, Eq)]
enum Progress {
    Deferred,
    Idle,
    Pending,
    Installed,
}

#[derive(Debug)]
struct Turn {
    wake_at: i64,
    outcome: Result<Progress, instant_acme::Error>,
}

struct Scheduler {
    runtime: Arc<RuntimeDns>,
    client: Option<HttpClient>,
    account: Option<(Account, Instant)>,
    backoff: u64,
}

fn defer(config: &AcmeConfig, state: &mut State, at: i64) -> io::Result<()> {
    state.retry_at = at;
    persist(config, state)
}

fn response_deadline(response: &Option<ResponseMetadata>) -> i64 {
    response
        .as_ref()
        .and_then(|response| response.retry_after)
        .map_or(0, |deadline| {
            retry_time(deadline.saturating_duration_since(Instant::now()))
        })
}

mod order;
mod schedule;

#[cfg(test)]
pub(super) fn test_runtime() -> Arc<RuntimeDns> {
    RuntimeDns::standalone(&crate::resources::test_support::new_scope(
        Default::default(),
    ))
}

pub(super) async fn run(source: Arc<Source>, config: &AcmeConfig, runtime: Arc<RuntimeDns>) {
    let _cleanup = challenge::Cleanup(source.clone());
    let mut scheduler = Scheduler::with_runtime(runtime);
    let mut first_turn = true;
    loop {
        let turn = scheduler.turn(&source, config).await;
        if first_turn && matches!(turn.outcome, Ok(Progress::Deferred)) {
            log::error!(
                "Certificate source {} ACME retry deferred until Unix time {} (state_dir '{}'); waiting {} seconds",
                source.name,
                turn.wake_at,
                config.state_dir.display(),
                turn.wake_at.saturating_sub(now())
            );
        }
        first_turn = false;
        let delay = Duration::from_secs(turn.wake_at.saturating_sub(now()).max(0) as u64);
        tokio::time::sleep(delay.min(MAINTENANCE_INTERVAL)).await;
    }
}

fn failure_message(error: &instant_acme::Error) -> String {
    use instant_acme::Error;
    match error {
        Error::Api(problem) => problem_message(problem),
        Error::Other(error) => match error.downcast_ref::<io::Error>() {
            Some(error) => error.to_string(),
            None => "ACME protocol operation failed".to_owned(),
        },
        Error::Json(_) => "invalid ACME JSON or account credentials".to_owned(),
        Error::Str(_)
        | Error::Unsupported(_)
        | Error::Timeout(_)
        | Error::Crypto
        | Error::KeyRejected
        | Error::Http(_)
        | Error::InvalidUri(_) => error.to_string(),
        _ => "ACME request failed".to_owned(),
    }
}
fn problem_message(problem: &instant_acme::Problem) -> String {
    // CA detail/subproblems and JSON errors can echo submitted data. Log only
    // recognized problem codes and numeric status, never remote free text.
    let code = problem
        .r#type
        .as_deref()
        .and_then(|kind| kind.strip_prefix("urn:ietf:params:acme:error:"))
        .filter(|code| KNOWN_PROBLEMS.contains(code))
        .unwrap_or("unrecognized problem");
    format!("CA rejected request: {code} (status {:?})", problem.status)
}
const KNOWN_PROBLEMS: &[&str] = &[
    "accountDoesNotExist",
    "alreadyRevoked",
    "badCSR",
    "badNonce",
    "badPublicKey",
    "badRevocationReason",
    "badSignatureAlgorithm",
    "caa",
    "compound",
    "connection",
    "dns",
    "externalAccountRequired",
    "incorrectResponse",
    "invalidContact",
    "malformed",
    "orderNotReady",
    "rateLimited",
    "rejectedIdentifier",
    "serverInternal",
    "tls",
    "unauthorized",
    "unsupportedContact",
    "unsupportedIdentifier",
    "userActionRequired",
];
