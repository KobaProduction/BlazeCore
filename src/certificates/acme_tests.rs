//! Bounded local ACME fixture, not a claim of interoperability with a public CA.
//! Checks JWS signatures/nonces, performs challenges over real sockets, verifies
//! CSRs, and signs leaf certificates with a private test CA.
use super::*;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

thread_local! {
    pub(super) static FAIL_STATE_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[path = "acme_tests/metadata.rs"]
mod metadata;
#[test]
fn prebuilt_acme_tls_configs_track_clock_publication() {
    metadata::clock();
}
#[test]
fn retry_after_parsing_preserves_supported_and_ignored_headers() {
    metadata::retries();
}
#[test]
fn directory_nonce_metadata_requires_an_absolute_request_url() {
    metadata::nonce();
}

// Protocol/persistence tests skip short poll waits, but still enter the worker's
// due-selection path. Scheduling tests use turn() or run() without this shortcut.
async fn drive(
    source: &Arc<Source>,
    config: &AcmeConfig,
    client: HttpClient,
) -> Result<Turn, instant_acme::Error> {
    let mut scheduler = Scheduler::new();
    scheduler.client = Some(client);
    for _ in 0..10 {
        let turn = scheduler.turn(source, config).await;
        match turn.outcome {
            Err(error) => return Err(error),
            Ok(Progress::Pending) if turn.wake_at <= now() + POLL_INTERVAL.as_secs() as i64 + 3 => {
                expire_retry(config);
            }
            Ok(Progress::Idle) if turn.wake_at <= now() => {}
            _ => return Ok(turn),
        }
    }
    panic!("fixture did not finish within ten worker turns");
}

struct Case {
    fixture: Fixture,
    config: AcmeConfig,
    source: Arc<Source>,
    _lock: File,
    _directory: tempfile::TempDir,
}
impl Case {
    async fn new(tls_alpn: bool) -> (Self, TcpListener) {
        let directory = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fixture = Fixture::new(listener.local_addr().unwrap(), tls_alpn).await;
        let config = fixture.config(directory.path(), tls_alpn);
        let lock = lock_state(&config).unwrap();
        let source = fixture_source(&config);
        (
            Self {
                fixture,
                config,
                source,
                _lock: lock,
                _directory: directory,
            },
            listener,
        )
    }
    async fn serving() -> (Self, JoinSet<()>) {
        let (case, listener) = Self::new(false).await;
        let serving = serve_challenges(
            listener,
            case.source.clone(),
            false,
            Arc::new(AtomicUsize::new(0)),
        );
        (case, serving)
    }
    fn client(&self) -> HttpClient {
        HttpClient::new(
            client_tls(self.config.ca_cert.as_deref()).unwrap(),
            &self.config,
        )
    }
    fn state(&self) -> State {
        load(&self.config).unwrap().unwrap()
    }
    async fn turn(&self, scheduler: &mut Scheduler) -> Turn {
        scheduler.turn(&self.source, &self.config).await
    }
    async fn drive(&self, client: HttpClient) -> Turn {
        drive(&self.source, &self.config, client).await.unwrap()
    }
}
fn fixture_source(config: &AcmeConfig) -> Arc<Source> {
    Source::new("fixture".into(), super::super::Spec::Acme(config.clone())).unwrap()
}
fn expire_retry(config: &AcmeConfig) {
    let mut state = load(config).unwrap().unwrap();
    state.retry_at = 0;
    persist(config, &state).unwrap();
}

struct Order {
    status: &'static str,
    challenge_status: &'static str,
    token: String,
    certificate: Option<String>,
}

struct CaState {
    base: String,
    nonce_url: Option<String>,
    kind: &'static str,
    challenge_address: SocketAddr,
    issuer: rcgen::CertifiedIssuer<'static, rcgen::KeyPair>,
    jwk: Option<Value>,
    accounts: usize,
    orders: Vec<Order>,
    nonces: HashSet<String>,
    ari_requests: usize,
    order_requests: usize,
    challenge_requests: usize,
    behavior: Behavior,
}
#[derive(Default)]
struct Behavior {
    ari_window: Option<(i64, i64)>,
    ari_failure: bool,
    ari_stall: bool,
    ari_retry_after: u64,
    break_state: Option<std::path::PathBuf>,
    order_retry_after: Option<u64>,
    new_order_retry_after: Option<u64>,
    finalize_retry_after: Option<u64>,
    authorization_retry_after: Option<u64>,
    challenge_retry_after: Option<u64>,
    challenge_stall: bool,
    defer_validation: bool,
    missing_order_status: Option<u16>,
    invalidate_on_poll: bool,
    invalid_authorization: bool,
    failure_retry_after: Option<u64>,
    nonce_failure: bool,
    bad_nonces: usize,
    fail_state_sync_on: Option<&'static str>,
}

struct Fixture {
    state: Arc<Mutex<CaState>>,
    fail: Arc<AtomicBool>,
    requests: Arc<AtomicUsize>,
    tasks: JoinSet<()>,
    ca_pem: String,
}

#[path = "acme_tests/fixture.rs"]
mod fixture;

#[path = "acme_tests/orders.rs"]
mod orders;
#[path = "acme_tests/requests.rs"]
mod requests;
use orders::{order_json, order_response};
use requests::{handle, response};

#[path = "acme_tests/validation.rs"]
mod validation;
use validation::{ChallengeVerifier, serve_challenges, validate_challenge, validate_tls_challenge};
#[path = "acme_tests/issuance.rs"]
mod issuance;
use issuance::issuance_roundtrip;

#[tokio::test]
async fn http01_issuance_renewal_restart_and_outage() {
    tokio::time::timeout(Duration::from_secs(30), issuance_roundtrip(false))
        .await
        .unwrap();
}

#[tokio::test]
async fn tls_alpn01_issuance_renewal_restart_and_outage() {
    tokio::time::timeout(Duration::from_secs(30), issuance_roundtrip(true))
        .await
        .unwrap();
}

#[path = "acme_tests/renewal.rs"]
mod renewal;
#[tokio::test]
async fn ari_window_and_retry_after_survive_restart() {
    renewal::restart().await;
}
#[tokio::test]
async fn malformed_directory_nonce_url_backs_off_and_recovers() {
    renewal::malformed().await;
}
#[tokio::test]
async fn worker_renews_despite_failed_ari_deadline_with_and_without_restart() {
    renewal::worker().await;
}
#[tokio::test]
async fn optional_ari_setup_timeout_and_unsupported_leave_mandatory_policy_untouched() {
    renewal::optional().await;
}

#[path = "acme_tests/hints.rs"]
mod hints;
#[tokio::test]
async fn order_metadata_is_operation_local_and_nonce_404_does_not_delete_order() {
    hints::nonce().await;
}
#[tokio::test]
async fn pending_authorization_and_challenge_hints_survive_restart() {
    hints::pending().await;
}
#[tokio::test]
async fn authorization_hint_is_durable_before_challenge_submission_completes() {
    hints::stalled().await;
}
#[tokio::test]
async fn order_hints_survive_persistence_and_challenge_preparation_failures() {
    hints::failures().await;
}

#[path = "acme_tests/retry.rs"]
mod retry;
#[tokio::test]
async fn retry_after_overflow_does_not_stop_issuance_or_ari() {
    retry::overflow().await;
}
#[tokio::test]
async fn successful_order_retry_after_is_persisted_and_respected_on_restart() {
    retry::persisted().await;
}
#[tokio::test]
async fn finalize_and_restored_order_retry_after_prevent_early_polls() {
    retry::finalize().await;
}
#[tokio::test]
async fn pending_order_deferral_keeps_challenges_until_cancelled() {
    retry::cancelled().await;
}

#[path = "acme_tests/recovery.rs"]
mod recovery;
#[tokio::test]
async fn missing_orders_and_invalid_authorizations_recover_without_an_extra_failure_cycle() {
    recovery::terminal().await;
}
#[tokio::test]
async fn resumed_processing_challenges_are_served_without_resubmission() {
    recovery::processing().await;
}
#[tokio::test]
async fn untrusted_ca_and_unaccepted_terms_never_register() {
    recovery::trust().await;
}
#[tokio::test]
async fn deferred_retries_do_not_reset_failure_backoff() {
    recovery::backoff().await;
}

#[path = "acme_tests/selection.rs"]
mod selection;
#[tokio::test]
async fn tls_challenge_selection_never_dispatches_or_changes_normal_certificate() {
    selection::tls().await;
}

#[path = "acme_tests/bounds.rs"]
mod bounds;
#[tokio::test]
async fn ca_http_client_bounds_response_size_headers_and_time() {
    bounds::response_limits().await;
}

#[path = "acme_tests/durable.rs"]
mod durable;
#[test]
fn durable_state_errors_do_not_disclose_keys() {
    durable::secret();
}
#[test]
fn cached_identity_validation_is_read_only() {
    durable::identity();
}
#[cfg(unix)]
#[test]
fn nonregular_acme_state_is_rejected_by_check_and_load() {
    durable::nonregular();
}
#[cfg(unix)]
#[test]
#[ignore = "requires root to create state owned by the service user"]
fn root_config_check_accepts_service_owned_state_without_relaxing_runtime_checks() {
    durable::service();
}

#[test]
fn acme_diagnostics_omit_remote_details_and_json_values() {
    let secret = "PRIVATE KEY MUST NOT APPEAR";
    let problem = instant_acme::Problem {
        r#type: Some("urn:ietf:params:acme:error:rateLimited".into()),
        detail: Some(secret.into()),
        status: Some(429),
        subproblems: vec![],
    };
    let message = failure_message(&instant_acme::Error::Api(problem));
    assert!(message.contains("rateLimited") && message.contains("429"));
    assert!(!message.contains(secret));
    let error = serde_json::from_str::<u64>(&format!("\"{secret}\"")).unwrap_err();
    assert!(!failure_message(&instant_acme::Error::Json(error)).contains(secret));
}
