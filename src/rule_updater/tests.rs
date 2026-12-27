use super::install::{FAIL_RENAME, Outcome};
use super::*;
use crate::resources::{ResourceScope, test_support::new_scope};
use std::fs::{File, Metadata};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const STAGE_SUFFIX: &str = ".blazecore-update.tmp";
const MAX_HEADERS: usize = 32 * 1024;

fn stamp(m: &Metadata) -> (u64, u64, u64, i64, i64) {
    (m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec())
}

fn c_name(name: &std::ffi::OsStr) -> io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(name.as_bytes()).map_err(io::Error::other)
}

const VALID: &[u8] = include_bytes!("../../tests/fixtures/rule_sets/singbox.json");
const OLD: &[u8] = br#"{"version":1,"rules":[{"domain":["old.example"]}]}"#;

async fn bootstrap(
    configs: Vec<Config>,
    ranges: &[ipnetwork::IpNetwork],
    resources: &Arc<ResourceScope>,
) -> io::Result<Vec<Config>> {
    super::bootstrap(configs, ranges, Default::default(), None, resources)
        .await
        .map(|(configs, _)| configs)
}

async fn refresh_once(
    source: &ResolvedRuleSource,
    configs: &[Config],
    memory: &mut MemorySources,
    lease: Option<Arc<CacheLease>>,
    resources: &Arc<ResourceScope>,
) -> io::Result<bool> {
    RefreshContext {
        configs,
        transfer: Transfer::new(&DnsRegistry::new(resources), GlobalLimits::default()),
        options: RefreshOptions {
            cache_lease: lease,
            ..Default::default()
        },
    }
    .refresh_source(source, memory, &mut http::DownloadState::default())
    .await
}

mod budget;
mod routes;
#[test]
fn bootstrap_routes_are_inline_tcp_and_preserve_dns_name_precedence() {
    routes::inline();
}

#[tokio::test]
async fn bootstrap_refetches_invalid_caches_and_preflights_all_required_routes() {
    routes::refetch().await;
}

#[tokio::test]
async fn bootstrap_budget_counts_retained_cached_and_downloaded_sources_before_saving() {
    budget::aggregate().await;
}
#[tokio::test]
async fn remote_decode_scratch_counts_retained_sources_before_cache_or_memory_changes() {
    budget::remote().await;
}

#[tokio::test]
async fn local_decode_counts_remote_indexes_before_their_first_reference() {
    budget::local().await;
}

#[tokio::test]
async fn refresh_decode_excludes_replaced_indexes_and_reuses_identical_bytes_near_budget() {
    budget::replacement().await;
}

mod preflight;
#[tokio::test]
async fn bootstrap_can_replace_a_safe_cache_created_while_downloading() {
    preflight::race().await;
}
#[tokio::test]
async fn bootstrap_preserves_inline_tls_names_and_loads_local_pems() {
    preflight::tls().await;
}
#[tokio::test]
async fn bootstrap_preflights_later_synthetic_endpoints_before_any_download() {
    preflight::synthetic().await;
}
#[cfg(target_os = "linux")]
#[tokio::test]
async fn bootstrap_preflights_managed_system_dns_before_any_download() {
    preflight::managed().await;
}
#[tokio::test]
async fn bootstrap_rejects_retained_synthetic_addresses_before_connecting() {
    preflight::retained().await;
}
#[tokio::test]
async fn resolved_synthetic_targets_and_downstream_proxies_are_rejected_before_connecting() {
    preflight::resolved().await;
}

fn directory() -> tempfile::TempDir {
    blazecore_test_support::isolated::private_temp_dir().unwrap()
}

fn write_rule(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn cached_sources<C>(sources: &[RuleSource<C>]) -> MemorySources {
    sources
        .iter()
        .map(|source| (source.path.clone(), load_cached(source, None, 0).unwrap()))
        .collect()
}

fn source(url: &str, path: &Path) -> RuleSource {
    let mut source = RuleSource::from_path(path.into());
    source.url = Some(url.into());
    source.format = Some(crate::rule_set::Format::SingboxJson);
    source.download = Some(Box::new(crate::rule_set::Download {
        client_chain: crate::config::ClientChain::default(),
        bootstrap_url: "system".into(),
    }));
    source
}

fn inline_source(source: &RuleSource) -> ResolvedRuleSource {
    source
        .clone()
        .map_chain(|chain| Ok(crate::config::test_support::chain(chain)))
        .unwrap()
}

fn cache_config(path: PathBuf) -> Config {
    Config::GlobalSettings(crate::config::GlobalSettings {
        rule_cache_dir: Some(path),
        ..Default::default()
    })
}

fn configs(source: &RuleSource) -> Vec<Config> {
    serde_json::from_value(
        serde_json::json!([{"global_settings": {"rule_cache_dir": source.path.parent()}}, {
            "address": "127.0.0.1:0", "protocol": {"type": "socks"},
            "rules": [{"masks": source, "action": "block"}]
        }]),
    )
    .unwrap()
}

fn memory_configs(source: &RuleSource) -> Vec<Config> {
    serde_json::from_value(serde_json::json!([{
        "address": "127.0.0.1:0", "protocol": {"type": "socks"},
        "rules": [{"masks": source, "action": "block"}]
    }]))
    .unwrap()
}

fn predicates(validated: &ValidatedConfigs) -> Vec<Arc<crate::rules::Predicate>> {
    let crate::config::ResolvedConfig::Server(server) = &validated.configs[0] else {
        panic!("expected server")
    };
    server
        .rules
        .iter()
        .map(|rule| rule.criteria.compiled.as_ref().unwrap().clone())
        .collect()
}

mod memory;
#[tokio::test]
async fn memory_bootstrap_reuses_compiled_sources_and_invalidates_changed_urls() {
    memory::reuse().await;
}
#[tokio::test]
async fn memory_refresh_validates_changed_candidates_without_replacing_on_failure() {
    memory::validation().await;
}
#[tokio::test]
async fn retained_sources_do_not_read_a_replaced_cache_namespace() {
    memory::replaced().await;
}
#[tokio::test]
async fn memory_refresh_validates_new_source_and_preserves_other_sources() {
    memory::additional().await;
}
#[tokio::test]
async fn pathless_cached_sources_get_stable_names_and_restart_offline() {
    memory::pathless().await;
}

mod persistence;
#[tokio::test]
async fn cache_save_failure_keeps_validated_rules_and_identical_download_retries_saving() {
    persistence::retry().await;
}
#[tokio::test]
async fn bootstrap_can_use_downloaded_rules_when_the_cache_cannot_be_saved() {
    persistence::unavailable().await;
}
#[tokio::test]
async fn refresh_after_lease_loss_updates_only_memory() {
    persistence::lost().await;
}
#[tokio::test]
async fn memory_inputs_share_predicates_across_references_and_reloads_without_replacing_local_files()
 {
    persistence::shared().await;
}

mod fixtures;
use fixtures::*;

mod responses;
#[tokio::test]
async fn validated_fixture_replaces_atomically_and_unchanged_does_not_rename() {
    responses::atomic().await;
}
#[tokio::test]
async fn rejects_http_and_parser_failures_without_touching_last_good() {
    responses::errors().await;
}
#[tokio::test]
async fn empty_download_keeps_the_validation_error_and_last_good_file() {
    responses::empty().await;
}
#[tokio::test]
async fn future_mtime_is_not_freshness_and_offline_fetch_preserves_bytes() {
    responses::offline().await;
}

mod installation;
#[test]
fn ownership_lock_stale_stage_and_unsafe_paths() {
    installation::ownership();
}
#[tokio::test]
async fn cancelled_download_never_opens_a_stage_or_update_lock() {
    installation::cancelled().await;
}
#[tokio::test]
async fn idle_header_body_connect_and_overall_trickle_deadlines() {
    installation::deadlines().await;
}
#[tokio::test]
async fn rejects_untrusted_tls_certificate() {
    installation::tls().await;
}
#[test]
fn installation_failure_and_concurrent_replacement_preserve_current_file() {
    installation::failure();
}
#[test]
fn post_rename_sync_failure_reports_replacement_not_retention() {
    installation::sync_error();
}
#[test]
fn replaced_sidecars_are_not_installed_or_removed_by_previous_owner() {
    installation::sidecars();
}
#[test]
fn directory_descriptor_survives_ancestor_rename_without_following_symlink() {
    installation::ancestor();
}

mod formats;
#[test]
fn remote_format_precedence_and_strict_metadata() {
    formats::metadata();
}
#[tokio::test]
async fn every_existing_decoder_validates_downloads() {
    formats::decoders().await;
}

mod candidates;
#[tokio::test]
async fn stalled_url_address_does_not_block_another_guarded_candidate() {
    candidates::stalled().await;
}
#[test]
fn dangling_sidecar_aliases_and_symlink_cycles_are_rejected() {
    candidates::aliases();
}
#[tokio::test]
async fn ipv6_literal_download_reaches_the_exact_url_port() {
    candidates::ipv6().await;
}

mod selectors;
#[tokio::test]
async fn named_download_chain_is_used_and_failure_never_falls_back_to_direct() {
    selectors::named().await;
}
#[tokio::test]
async fn url_test_downloads_stay_background_after_success_and_failure() {
    selectors::background().await;
}

mod schedule;
#[tokio::test]
async fn refresh_noop_remembers_check_time_and_removal_drops_download() {
    schedule::noop().await;
}

mod rotation;
#[tokio::test]
async fn refresh_routes_rotate_after_success_failure_and_generation_replacement() {
    rotation::check().await;
}

#[test]
fn refresh_inherits_schedule_and_backoff_only_for_identical_deliveries() {
    schedule::inherit();
}

#[tokio::test]
async fn changed_download_chain_shape_resets_rotation_before_the_next_attempt() {
    schedule::shape().await;
}

#[test]
fn cached_source_age_is_preserved_when_the_refresh_interval_changes() {
    schedule::age();
}

#[tokio::test]
async fn refresh_validates_the_whole_candidate_only_for_changed_bytes() {
    schedule::candidate().await;
}

#[tokio::test]
async fn runtime_validation_uses_retained_sources_and_never_falls_back_to_disk() {
    schedule::runtime().await;
}

mod proxies;
#[tokio::test]
async fn explicit_bootstrap_resolves_target_without_system_dns() {
    proxies::explicit().await;
}

#[tokio::test]
async fn multihop_download_pins_bootstrap_answers_and_preserves_proxy_tls_names() {
    proxies::multihop().await;
}

mod streaming;
#[tokio::test]
async fn streaming_body_limit_preserves_last_good_cache() {
    streaming::limit().await;
}
#[tokio::test]
async fn chunked_body_is_bounded_and_validated() {
    streaming::chunked().await;
}

#[tokio::test]
async fn first_download_proxy_retains_bootstrap_address_fallback() {
    proxies::fallback().await;
}

mod policies;
#[test]
fn cache_conflicts_and_unknown_download_routes_are_rejected_offline() {
    policies::conflicts();
}
#[test]
fn remote_bootstrap_literals_reject_active_and_retained_synthetic_ranges() {
    policies::literals();
}
#[tokio::test]
async fn remote_bootstrap_group_names_take_precedence_over_url_syntax() {
    policies::groups().await;
}
#[test]
fn remote_sources_work_in_source_groups_policies_and_flat_overrides() {
    policies::overrides();
}
#[test]
fn local_source_reuse_does_not_accept_an_empty_remote_cache() {
    policies::empty();
}
#[tokio::test]
async fn existing_remote_cache_errors_and_local_aliases_redact_payloads() {
    policies::redaction().await;
}

mod namespace;
#[test]
fn source_identity_resolves_existing_paths_and_missing_leaf_parents() {
    namespace::identity();
}
#[tokio::test]
async fn namespace_preflight_rejects_unresolved_parent_traversal_before_creating_resources() {
    namespace::traversal().await;
}
#[test]
#[cfg(target_os = "linux")]
fn managed_tun_state_cannot_be_used_as_a_rule_cache() {
    namespace::managed();
}
#[test]
fn cache_namespace_is_reserved_even_without_remote_sources() {
    namespace::reserved();
}
#[test]
fn remote_declarations_require_one_root_and_direct_unreserved_children() {
    namespace::declarations();
}
#[test]
fn managed_root_cannot_intersect_acme_state_in_either_direction() {
    namespace::acme();
}
#[tokio::test]
async fn normalized_sources_preserve_url_format_hints_without_retaining_delivery_secrets() {
    namespace::normalized().await;
}
#[test]
fn bootstrap_guards_include_declared_and_retained_ranges_without_runtime_state() {
    namespace::guards();
}
#[tokio::test]
async fn caches_cannot_overwrite_config_pem_state_or_other_source_files() {
    namespace::protection().await;
}
