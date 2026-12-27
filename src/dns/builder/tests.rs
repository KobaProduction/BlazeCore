use super::*;
use crate::config::ExpandedDnsSpec;
use crate::dns::parsed::{IpStrategy, ParsedDnsServer};
use crate::resolver::NativeResolver;
use crate::tcp::chain_builder::build_direct_chain_group;

/// Helper to build a shared chain group and bootstrap resolver for tests.
fn shared_test_deps(
    resources: &Arc<crate::resources::ResourceScope>,
) -> (
    Arc<crate::client_proxy_chain::ClientChainGroup>,
    Arc<dyn Resolver>,
) {
    let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    let chain = Arc::new(build_direct_chain_group(resolver.clone(), resources));
    (chain, resolver)
}

fn make_entry(
    server: ParsedDnsServer,
    chain: &Arc<crate::client_proxy_chain::ClientChainGroup>,
    bootstrap: &Arc<dyn Resolver>,
) -> ParsedDnsServerEntry {
    ParsedDnsServerEntry {
        server,
        client_chain: chain.clone(),
        bootstrap_resolver: bootstrap.clone(),
        ip_strategy: IpStrategy::default(),
        timeout_secs: 5,
        connect_timeout_secs: 5,
        attempts: 1,
        native_cache_secs: 0,
    }
}

pub(super) fn make_spec(url: &str) -> ExpandedDnsSpec {
    ExpandedDnsSpec {
        policy: Default::default(),
        url: url.to_string(),
        server_name: None,
        client_chains: vec![],
        bootstrap_url: None,
        ip_strategy: IpStrategy::default(),
        timeout_secs: 5,
        connect_timeout_secs: 5,
        attempts: 1,
        native_cache_secs: 0,
    }
}

mod routes;
#[tokio::test]
async fn dns_client_chain_resolves_proxy_through_configured_bootstrap() {
    routes::bootstrap().await;
}

#[tokio::test]
async fn dns_whole_path_choices_pin_connections_and_reselect_on_reconnect() {
    routes::reconnect().await;
}

pub(super) fn fake_groups(enabled: bool) -> Vec<ExpandedDnsGroup> {
    vec![ExpandedDnsGroup {
        policy: Default::default(),
        hosts: Default::default(),
        name: "fake".into(),
        specs: vec![make_spec("system")],
        fake_ip: enabled.then(FakeIpOptions::default),
        use_default_resolver: false,
    }]
}

mod native;
#[tokio::test]
async fn native_cache_policy_distinguishes_implicit_and_explicit_system() {
    native::policy().await;
}

#[tokio::test]
async fn rule_system_bootstrap_checks_current_and_retained_forbidden_upstreams() {
    native::rules().await;
}

#[test]
fn system_bootstrap_dependencies_preserve_named_group_precedence() {
    native::precedence();
}

#[tokio::test]
async fn explicit_proxy_bootstrap_does_not_require_native_dns_preflight() {
    native::explicit().await;
}

mod reload;
#[tokio::test]
async fn omitted_servers_keeps_default_cache_and_retired_pools_freeze_on_shutdown() {
    reload::retired().await;
}

#[tokio::test]
async fn failed_pool_checkpoint_does_not_skip_other_pools() {
    reload::checkpoint().await;
}

#[test]
fn snapshot_task_needs_persistent_pools() {
    reload::snapshot();
}

#[tokio::test]
async fn disabling_and_removing_contexts_retains_real_only_guards() {
    reload::guards().await;
}

#[tokio::test]
async fn literal_upstreams_cannot_target_tun_endpoints_outside_the_pool() {
    reload::endpoints().await;
}

#[tokio::test]
async fn real_only_tun_endpoints_are_guarded_only_when_intercepting() {
    reload::intercept().await;
}

#[tokio::test]
async fn fake_context_reload_sharing_disable_and_reenable_keep_pool_identity() {
    reload::identity().await;
}

#[tokio::test]
async fn equivalent_pool_ranges_reuse_live_mappings_on_reload() {
    reload::ranges().await;
}

#[cfg(unix)]
#[tokio::test]
async fn equivalent_snapshot_parent_paths_reuse_the_open_store_on_reload() {
    reload::paths().await;
}

mod answers;
#[tokio::test]
async fn named_fake_dns_fallback_uses_configured_exchange_and_refresh_wrapper() {
    answers::fallback().await;
}

#[tokio::test]
async fn heterogeneous_group_retries_truncated_udp_over_configured_tcp() {
    answers::heterogeneous().await;
}

#[tokio::test]
async fn pooled_group_waits_for_full_reply_from_separate_tcp_upstream() {
    answers::pooled().await;
}
mod admission;
#[tokio::test]
async fn dns_bootstrap_uses_live_quic_admission_before_activation() {
    admission::live().await;
}

#[tokio::test]
async fn prepared_dns_chains_use_candidate_quic_windows() {
    admission::prepared().await;
}
mod pooling;
#[test]
fn test_compatible_servers_are_pooled() {
    pooling::compatible();
}

#[test]
fn test_incompatible_timeout_prevents_pooling() {
    pooling::timeout();
}

#[test]
fn test_incompatible_attempts_prevents_pooling() {
    pooling::attempts();
}

#[test]
fn test_incompatible_ip_strategy_prevents_pooling() {
    pooling::strategy();
}

#[test]
fn test_different_chain_groups_prevent_pooling() {
    pooling::groups();
}

#[test]
fn test_different_bootstrap_resolvers_prevent_pooling() {
    pooling::bootstrap();
}

#[test]
fn test_system_resolver_prevents_pooling() {
    pooling::system();
}

#[test]
fn test_single_entry_not_pooled() {
    pooling::single();
}

#[test]
fn test_three_compatible_servers_pooled() {
    pooling::three();
}

#[test]
fn test_incompatible_connect_timeout_prevents_pooling() {
    pooling::connect();
}
mod plan_cases;
#[tokio::test]
async fn test_plan_group_pools_equivalent_specs_with_distinct_runtime_objects() {
    plan_cases::equivalent().await;
}

#[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
#[tokio::test]
async fn selector_identity_prevents_dns_pooling_of_identical_members() {
    plan_cases::selector().await;
}

#[tokio::test]
async fn test_plan_group_falls_back_for_incompatible_specs() {
    plan_cases::fallback().await;
}
