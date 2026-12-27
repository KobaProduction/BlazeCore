use super::*;
use crate::tun::TunTask;
use serde_json::json;

mod config;
mod fallback;
mod outbound_profile;
use config::{TABLE, checked_nft_bytes};
mod loopback;
mod namespace;
use loopback::*;
mod kernel;
use kernel::*;
mod capture;
use capture::*;
mod readiness;
use readiness::*;
mod resolved_service;
use resolved_service::*;
mod managed_dns;
use managed_dns::*;
mod resolved_integration;
use resolved_integration::*;
mod protection;
use protection::*;
mod redirect;
use redirect::*;
mod process;
use process::*;
mod native;
use native::*;
mod ownership;
use ownership::*;
mod cleanup_checks;
use cleanup_checks::*;
const KERNEL_TEST_ARGS: [&str; 5] = [
    "--exact",
    "desktop::linux::tests::managed_kernel_capture_and_cleanup",
    "--ignored",
    "--nocapture",
    "--test-threads=1",
];

async fn stop_fixture_tasks(tasks: &mut Vec<TunTask>) {
    for task in tasks.iter_mut() {
        task.request_stop();
    }
    for task in tasks.drain(..) {
        let _ = task.wait().await;
    }
}

fn configuration(redirect: bool) -> crate::config::TunConfig {
    serde_json::from_value(json!({
        "device_name":"blazecore0", "auto_route":true, "auto_redirect":redirect,
        "auto_dns":false, "dns_hijack":false, "addresses":["10.233.0.1/30", "fd73::1/126"],
        "bootstrap_dns":["192.0.2.53:53"], "rules":"allow-all-direct"
    }))
    .unwrap()
}

fn spec(redirect: bool) -> Spec {
    Spec::from_configs(&[crate::config::Config::TunServer(configuration(redirect))])
        .unwrap()
        .unwrap()
}

fn validated_configuration(
    config: crate::config::TunConfig,
) -> io::Result<(crate::config::ResolvedTunConfig, Spec)> {
    let mut validated =
        crate::config::create_server_configs(vec![crate::config::Config::TunServer(config)])?;
    let spec = Spec::from_resolved_configs(&validated.configs)?.unwrap();
    let crate::config::ResolvedConfig::TunServer(config) = validated.configs.remove(0) else {
        unreachable!()
    };
    Ok((config, spec))
}

fn uncompiled_redirect_configuration() -> crate::config::ResolvedTunConfig {
    crate::config::test_support::from_json(json!({
        "device_name":"unused", "rules":[{"masks":"0.0.0.0/0","action":"allow"}]
    }))
    .unwrap()
}

#[test]
fn redirect_short_circuit_fixture_rejects_selector_construction() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let config = uncompiled_redirect_configuration();
    let error = crate::tun::proxy_selector_for_workers(
        &config,
        Arc::new(crate::resolver::NativeResolver::new()),
        &crate::tcp::chain_builder::ClientTransportFactory::new(
            &resources,
            crate::thread_util::WorkerCount::STANDALONE,
            &Arc::new(crate::clock::RuntimeClock::default()),
            &crate::socket_util::EgressSockets::Standalone,
        ),
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(
        error.to_string(),
        "routing predicates must be compiled during config preparation"
    );
}

#[test]
fn managed_configuration_is_explicit_dual_stack_and_restart_identifiable() {
    config::dual_stack();
}

#[test]
fn managed_configuration_accepts_at_most_one_address_per_family() {
    config::address_families();
}

#[test]
fn managed_firewall_omits_unavailable_redirect_families_not_capture() {
    config::redirect_families();
}

#[test]
fn managed_firewall_schema_preserves_masks_and_reply_exemption() {
    let mut spec = spec(true);
    spec.auto_dns = true;
    spec.dns_hijack = true;
    let policy = nft::install(
        &spec,
        TABLE,
        &[
            "192.0.2.0/24".parse().unwrap(),
            "192.0.2.64/26".parse().unwrap(),
        ],
        [Some(12345), Some(12346)],
        true,
    );
    let text = String::from_utf8(checked_nft_bytes(policy)).unwrap();
    assert!(text.contains("reply"));
    assert!(text.contains(&(!spec.linux.mark_mask).to_string()));
    assert!(!text.contains("192.0.2.64"));
}

#[test]
fn managed_firewall_batches_preserve_json_and_match_schema() {
    config::batches();
}

#[test]
fn managed_routing_rule_matches_bypass_never_even_after_native_lookup_fails() {
    config::bypass();
}

#[test]
fn managed_fallback_rule_is_local_zero_mark_and_dump_stable() {
    config::fallback_rule();
}

#[test]
fn managed_mark_reservation_checks_masks_including_zero_and_inverted_values() {
    config::mask_reservation();
}

#[test]
fn managed_default_route_comparison_preserves_selectors_and_attributes() {
    config::default_routes();
}

#[test]
fn redirect_gateways_are_reserved_in_every_native_next_hop_form() {
    config::gateways();
}

fn run(program: &str, arguments: &[&str]) -> io::Result<String> {
    let output = std::process::Command::new(program)
        .args(arguments)
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "{program} {arguments:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[test]
#[ignore = "requires sudo, nft, iproute2, util-linux and /dev/net/tun; runs only inside disposable namespaces"]
fn managed_kernel_capture_and_cleanup() -> io::Result<()> {
    namespace::exercise()
}
