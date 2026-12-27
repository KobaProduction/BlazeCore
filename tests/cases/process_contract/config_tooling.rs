use std::io::ErrorKind;
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;

fn diagnostic_contains_path(diagnostic: &str, path: &Path) -> bool {
    let path = path.to_str().unwrap();
    diagnostic.contains(path) || diagnostic.contains(&format!("{path:?}"))
}

#[test]
fn check_enforces_xhttp_native_download_position_inside_choices() {
    validation::download()
}

#[tokio::test]
async fn outbound_capabilities_reports_native_support_without_loading_config() {
    capabilities::report().await
}

#[tokio::test]
async fn outbound_capabilities_reserves_only_the_leading_argument() {
    capabilities::leading_argument().await
}

#[test]
fn legacy_global_limits_is_rejected_and_canonical_settings_validate() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("settings.json");
    for (name, valid) in [("settings", true), ("global_limits", false)] {
        let config = serde_json::json!({"version":1,name:{"max_connections":42}});
        std::fs::write(&path, config.to_string()).unwrap();
        for mode in ["check", "--dry-run"] {
            let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
                .env("RUST_LOG", "warn")
                .args([mode, "-t", "1"])
                .arg(&path)
                .output()
                .unwrap();
            let diagnostic = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.success(), valid, "{diagnostic}");
        }
    }
}

#[test]
fn conditions_and_existing_mask_forms_validate_without_deprecation_warnings() {
    validation::conditions()
}

#[test]
fn check_diagnostic_paths_accept_display_and_debug_formats() {
    for path in [
        r"C:\tmp\nested.json",
        r"/tmp/with\backslash/nested.json",
        "/tmp/with\"quote/nested.json",
    ] {
        assert!(diagnostic_contains_path(
            &format!("Could not parse config file {path}"),
            Path::new(path)
        ));
        assert!(diagnostic_contains_path(
            &format!("Could not validate config files {:?}", [path]),
            Path::new(path)
        ));
        assert!(!diagnostic_contains_path("other.json", Path::new(path)));
    }
}

#[test]
fn check_rejects_legacy_proxy_fields_in_named_policies() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("legacy.json");
    for field in ["client_proxy", "client_proxies"] {
        let config = serde_json::json!({
            "version":1,
            "routing":{"main":{"rules":[{
                "match":{"any_destination":true},
                "action":{"type":"route","target":"direct"},
                field:["direct","direct"]
            }],"default":{"type":"reject"}}}
        });
        std::fs::write(&path, config.to_string()).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
            .args(["check", "-t", "1"])
            .arg(&path)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains("/routing/main/rules/0"));
    }
}

#[test]
fn check_diagnostics_include_file_and_nested_context_without_credentials() {
    validation::diagnostics()
}

#[test]
fn removed_fallback_groups_fail_before_runtime_side_effects() {
    validation::fallback()
}

#[test]
fn check_dry_run_validates_all_files_without_forwarding_or_state_writes() {
    dry_run::side_effects()
}

#[cfg(target_os = "linux")]
#[test]
fn managed_check_requires_literal_listener_addresses() {
    dry_run::managed()
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires sudo and util-linux; isolates cleanup dispatch from host networking"]
fn check_dry_run_does_not_dispatch_cleanup() {
    dry_run::cleanup()
}

#[cfg(unix)]
async fn config_pipe_writer(path: &Path) -> std::fs::File {
    use std::os::unix::fs::OpenOptionsExt;
    use std::time::Duration;

    let mut options = std::fs::OpenOptions::new();
    options.write(true).custom_flags(libc::O_NONBLOCK);
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            match options.open(path) {
                Ok(writer) => break writer,
                Err(error) if error.raw_os_error() == Some(libc::ENXIO) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(error) => panic!("open configuration pipe: {error}"),
            }
        }
    })
    .await
    .expect("configuration reader did not open the pipe")
}

#[cfg(unix)]
#[tokio::test]
async fn check_dry_run_keeps_default_signal_actions() {
    signals::signal_actions().await
}

#[cfg(unix)]
#[tokio::test]
async fn startup_reads_configuration_once_and_remains_interruptible() {
    signals::interrupt().await
}

#[cfg(unix)]
#[tokio::test]
async fn startup_keeps_configuration_changes_queued_during_initial_read() {
    signals::queued().await
}
#[test]
fn native_config_requires_versioned_json_and_rejects_duplicate_keys() {
    validation::native()
}

#[path = "config_tooling/capabilities.rs"]
mod capabilities;

#[path = "config_tooling/validation.rs"]
mod validation;

#[path = "config_tooling/dry_run.rs"]
mod dry_run;

#[cfg(unix)]
#[path = "config_tooling/signals.rs"]
mod signals;
