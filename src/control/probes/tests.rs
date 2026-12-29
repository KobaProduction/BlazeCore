use super::*;
use crate::control::catalog::CatalogNode;
use crate::option_util::OneOrSome;
use indexmap::IndexMap;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn publish_for_api_probes(runtime: &ControlRuntime, generation: &Arc<Generation>) {
    runtime.publish(generation.clone()).await.unwrap();
    // Resume would also start periodic probes.
    runtime
        .activating
        .store(false, std::sync::atomic::Ordering::Release);
}

fn automatic_round_fixture(
    group: &crate::control::url_test::AutomaticGroup,
) -> AutomaticRound<'_, crate::control::url_test::AutomaticGroup> {
    let mut rounds = AutomaticRounds::new(1);
    let groups = [group];
    let mut due = rounds.due(&groups, tokio::time::Instant::now().into_std());
    due.next().expect("test group has a due round")
}

mod policy;
#[tokio::test]
async fn automatic_probes_use_declared_chains_not_callers_and_keep_group_settings_separate() {
    policy::declared().await;
}
#[tokio::test]
async fn review_reject_probe_preserves_history() {
    policy::rejected().await;
}
#[tokio::test]
async fn probe_epoch_fence_preserves_errors_and_skips_stale_writes() {
    policy::fence().await;
}
#[test]
fn url_test_remote_authentication_failures_are_not_local_policy_denials() {
    policy::authentication();
}
mod fixtures;
use fixtures::*;
mod scheduling;
#[tokio::test(start_paused = true)]
async fn url_test_filtered_api_attempts_do_not_defer_automatic_health_checks() {
    scheduling::filtered().await;
}
#[tokio::test(start_paused = true)]
async fn url_test_other_url_eviction_does_not_change_admission() {
    scheduling::eviction().await;
}
#[tokio::test(start_paused = true)]
async fn url_test_expansion_limits_preserve_health_without_dialing() {
    scheduling::expansion().await;
}
#[tokio::test(start_paused = true)]
async fn url_test_partial_capacity_eventually_admits_every_member() {
    scheduling::partial().await;
}
#[tokio::test(start_paused = true)]
async fn url_test_different_intervals_do_not_starve_a_due_group() {
    scheduling::intervals().await;
}
#[tokio::test(start_paused = true)]
async fn url_test_concurrent_rounds_eventually_check_all_members() {
    scheduling::concurrent().await;
}
#[tokio::test(start_paused = true)]
async fn url_test_slow_group_does_not_block_short_intervals() {
    scheduling::slow().await;
}
#[tokio::test(start_paused = true)]
async fn url_test_queued_group_gets_a_full_timeout_in_the_same_round() {
    scheduling::queued().await;
}
mod buffering;
#[tokio::test]
async fn url_test_real_dns_policy_denial_preserves_health_and_history() {
    buffering::denied().await;
}
#[tokio::test(start_paused = true)]
async fn url_test_unchecked_groups_use_catalog_order_for_admission_ties() {
    buffering::ties().await;
}
#[tokio::test(start_paused = true)]
async fn url_test_buffered_timeouts_get_a_full_budget_on_a_later_round() {
    buffering::timeouts().await;
}
#[tokio::test(start_paused = true)]
async fn url_test_canceled_api_group_cannot_adopt_a_resumed_epoch() {
    buffering::canceled().await;
}
mod epoch;
#[tokio::test]
async fn manual_group_probe_rejects_partial_result_after_epoch_changes() {
    epoch::partial().await;
}
#[tokio::test(start_paused = true)]
async fn url_test_canceled_round_stops_waiting_for_admission_and_can_restart() {
    epoch::restart().await;
}
mod admission;
#[tokio::test(start_paused = true)]
async fn url_test_waiting_checks_use_current_choices_and_fence_inflight_results() {
    admission::waiting().await;
}
#[tokio::test]
async fn queued_api_success_uses_admitted_selection_but_cannot_restore_stale_health() {
    admission::queued().await;
}
mod timing;
#[tokio::test(start_paused = true)]
async fn url_test_late_admission_has_a_full_automatic_timeout_but_a_shared_api_deadline() {
    timing::late_admission().await;
}
mod budgets;
#[test]
fn url_test_quic_budget_rejection_preserves_health_in_a_fresh_process() {
    budgets::isolated();
}
#[tokio::test]
async fn url_test_hyper_wrapped_errors_preserve_local_remote_classification() {
    budgets::hyper_failure().await;
}
#[tokio::test]
async fn url_test_h2_wrapped_errors_preserve_local_remote_classification() {
    budgets::h2_failure().await;
}
#[tokio::test]
async fn url_test_xhttp_session_budget_rejection_preserves_health() {
    budgets::xhttp().await;
}
#[derive(Debug, Default)]
struct TrackedAnswers {
    started: Arc<std::sync::atomic::AtomicUsize>,
    active: Arc<std::sync::atomic::AtomicUsize>,
    changed: Arc<tokio::sync::Notify>,
}

impl TrackedAnswers {
    async fn wait(&self, started: usize, active: usize) {
        use std::sync::atomic::Ordering::Relaxed;
        tokio::time::timeout(Duration::from_secs(2), async {
            while self.started.load(Relaxed) != started || self.active.load(Relaxed) != active {
                self.changed.notified().await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "expected started={started}, active={active}; got {}, {}",
                self.started.load(Relaxed),
                self.active.load(Relaxed)
            )
        });
    }
}

impl Resolver for TrackedAnswers {
    fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
        let started = self.started.clone();
        let active = self.active.clone();
        let changed = self.changed.clone();
        Box::pin(async move {
            use std::sync::atomic::Ordering::Relaxed;

            active.fetch_add(1, Relaxed);
            let _guard = PendingGuard(active, changed.clone());
            started.fetch_add(1, Relaxed);
            changed.notify_one();
            std::future::pending().await
        })
    }
}
struct PendingGuard(
    Arc<std::sync::atomic::AtomicUsize>,
    Arc<tokio::sync::Notify>,
);
impl Drop for PendingGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        self.1.notify_one();
    }
}

mod cancellation;
#[tokio::test]
async fn real_probe_cancellation_drops_io_before_releasing_admission_without_publication() {
    cancellation::check().await;
}
mod lifecycle;
#[tokio::test(start_paused = true)]
async fn url_test_automatic_round_gives_every_batch_a_full_timeout_with_bounded_concurrency() {
    lifecycle::batch().await;
}
#[tokio::test(start_paused = true)]
async fn url_test_midround_invalidation_rechecks_only_after_the_active_round_finishes() {
    lifecycle::invalidate().await;
}
#[tokio::test(start_paused = true)]
async fn url_test_automatic_capacity_exhaustion_is_not_remote_failure() {
    lifecycle::capacity().await;
}
#[tokio::test]
async fn url_test_automatic_connector_errors_distinguish_local_and_remote_failures() {
    lifecycle::errors().await;
}
#[tokio::test(start_paused = true)]
async fn url_test_automatic_generation_commit_removal_and_shutdown_cancel_every_probe() {
    lifecycle::generations().await;
}
#[tokio::test(start_paused = true)]
async fn url_test_automatic_resume_after_abandoned_activation_uses_committed_generation() {
    lifecycle::abandoned().await;
}
mod recovery;
#[tokio::test]
async fn url_test_automatic_real_proxy_probes_select_fast_sticky_recovered_member_without_listener()
{
    recovery::check().await;
}
mod history;
#[test]
fn query_validation_preserves_url_timeout_and_status_boundaries() {
    history::validation();
}
#[test]
fn full_budget_order_is_url_scoped_bounded_and_independent_of_health() {
    history::url_scope();
}
#[test]
fn configured_attempt_urls_survive_filtered_and_unfiltered_api_eviction() {
    history::eviction();
}
#[test]
fn history_bounds_samples_and_urls_without_conflating_reachability_with_status() {
    history::retention();
}
#[test]
fn destination_policy_preserves_ipv4_and_ipv6_boundaries() {
    history::addresses();
}
#[derive(Debug)]
struct Answers(Vec<SocketAddr>);
impl Resolver for Answers {
    fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
        let addresses = self.0.clone();
        Box::pin(async move { Ok(addresses) })
    }
}

fn generation(catalog: Catalog, resolver: Arc<dyn Resolver>) -> Generation {
    let resources = crate::resources::test_support::new_scope(Default::default());
    generation_with_resources(catalog, resolver, &resources)
}

fn generation_with_resources(
    catalog: Catalog,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> Generation {
    Generation {
        id: 1,
        managed_inbounds: None,
        #[cfg(all(
            any(unix, windows),
            any(feature = "flow-stack", not(target_os = "linux")),
            any(feature = "wireguard", feature = "amneziawg")
        ))]
        wireguard_servers: Default::default(),
        catalog,
        rules: Vec::new(),
        probes: ProbeState::new(resolver, Vec::new(), resources),
        shared_inbounds: Default::default(),
        leaf_udp_support: HashMap::new(),
    }
}

fn catalog() -> Catalog {
    Catalog {
        nodes: IndexMap::from([("DIRECT".into(), CatalogNode::Leaf(Box::default()))]),
        selection: Default::default(),
    }
}

fn query() -> ProbeQuery {
    ProbeQuery::parse(
        &HashMap::from([
            ("url".into(), "http://probe.invalid/".into()),
            ("timeout".into(), "1000".into()),
        ]),
        false,
    )
    .unwrap()
}

#[derive(Debug, Default)]
struct PendingAnswers(std::sync::atomic::AtomicUsize);

impl Resolver for PendingAnswers {
    fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Box::pin(std::future::pending())
    }
}

mod capacity;
#[tokio::test(start_paused = true)]
async fn group_deadline_includes_members_waiting_for_capacity() {
    capacity::deadline().await;
}
#[tokio::test(start_paused = true)]
async fn group_capacity_exhaustion_does_not_record_probe_failures() {
    capacity::exhaustion().await;
}
#[cfg(all(unix, feature = "wireguard"))]
mod inactive;
#[cfg(all(unix, feature = "wireguard"))]
#[tokio::test]
async fn inactive_wireguard_member_only_fails_when_selected() {
    inactive::probe_selected().await;
}
mod https;
#[tokio::test]
async fn trusted_https_probe_sends_head_and_checks_status_without_following_redirects() {
    https::trusted().await;
}
#[tokio::test]
async fn https_probe_rejects_untrusted_certificates_through_proxy() {
    https::untrusted().await;
}
mod resolution;
#[tokio::test]
async fn review_forbidden_literals_do_not_construct_or_cache_probe_transports() {
    resolution::literal_policy().await;
}
#[tokio::test]
async fn cached_connectors_reject_forbidden_hostname_candidates() {
    resolution::cached_policy().await;
}
#[tokio::test]
async fn carrier_probe_checks_http_hostname_before_connecting() {
    resolution::carrier_policy().await;
}
#[tokio::test]
async fn cached_http2_reuse_checks_each_requests_resolver() {
    resolution::http2_policy().await;
}
#[tokio::test]
async fn guarded_direct_resolution_keeps_fallback_candidates() {
    resolution::fallback().await;
}
#[tokio::test]
async fn guarded_resolution_rejects_any_forbidden_candidate() {
    let target = NetLocation::from_str("probe.invalid:80", None).unwrap();
    let resolver = ProbeResolver {
        inner: Arc::new(Answers(vec![
            "192.0.2.1:80".parse().unwrap(),
            "127.0.0.1:80".parse().unwrap(),
        ])),
        target: target.clone(),
        forbidden_ranges: Vec::new(),
        denied: forbidden,
    };
    assert_eq!(
        resolver.resolve_location(&target).await.unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
}
