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
    use serde_json::{Value, json};

    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("config.blazecore.json");
    let native = json!({
        "name": "split", "address": "127.0.0.1:443", "protocol": {
            "type": "xhttp", "http_version": "h1", "mode": "packet-up",
            "download_settings": {"address": "127.0.0.1:444", "tcp_settings": {}},
            "protocol": {"type": "socks"}
        }
    });
    let mut shared = native.clone();
    shared["protocol"]["download_settings"]
        .as_object_mut()
        .unwrap()
        .remove("tcp_settings");

    let group = |member: Value| {
        json!({"client_group":"download","client_chains":[member,
            {"address":"127.0.0.1:1081","protocol":{"type":"socks"}}]})
    };
    let check = |group: Value, route: Value, valid: bool| {
        let server = json!({"address":"127.0.0.1:0","protocol":{"type":"socks"},
            "rules":[{"mask":"0.0.0.0/0","client_chain":route}]});
        std::fs::write(
            &config,
            blazecore_test_support::config::to_string(&[group, server]).unwrap(),
        )
        .unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
            .arg("check")
            .arg(&config)
            .output()
            .unwrap();
        assert_eq!(output.status.success(), valid, "{output:?}");
        if !valid {
            let diagnostic = String::from_utf8_lossy(&output.stderr);
            assert!(
                diagnostic.contains(
                    "XHTTP download transport or socket overrides are only supported at hop 0"
                ),
                "{diagnostic}"
            );
        }
    };
    check(group(native.clone()), json!("download"), true);
    check(group(native.clone()), json!(["direct", "download"]), false);
    check(
        group(json!({"chain":["direct",native]})),
        json!("direct"),
        false,
    );
    check(
        group(json!({"chain":["direct",shared]})),
        json!("download"),
        true,
    );
}

#[tokio::test]
async fn outbound_capabilities_reports_native_support_without_loading_config() {
    use blazecore::outbound_capabilities::{
        ManualProbeMode, OutboundCapabilities, TcpInspectionCapabilities, snapshot,
    };
    use serde_json::{Value, json};
    use std::time::Duration;

    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("config.blazecore.json");
    let invalid_config = br#"{"version":1,"settings":["#;
    std::fs::write(&config, invalid_config).unwrap();

    let output = tokio::time::timeout(
        Duration::from_secs(8),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_blazecore"))
            .arg("outbound-capabilities")
            .current_dir(directory.path())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("outbound-capabilities did not exit")
    .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let stdout = std::str::from_utf8(&output.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    let report: Value = serde_json::from_str(stdout).unwrap();
    let typed: OutboundCapabilities = snapshot();
    assert_eq!(typed.schema_version, 1);
    assert_eq!(typed.target, env!("BLAZECORE_TARGET"));
    assert_eq!(typed.anti_dpi.protocol_maps.tcp, ["tls", "http"]);
    assert_eq!(
        typed.anti_dpi.protocol_maps.udp,
        ["quic", "discord", "stun", "wireguard", "dtls"]
    );
    assert_eq!(typed.anti_dpi.protocol_maps.actions, ["pass", "reject"]);
    let inspection: TcpInspectionCapabilities = typed.anti_dpi.tcp_inspection;
    assert_eq!(inspection.tcp_inspection_timeout_ms.default, 300);
    assert_eq!(inspection.tcp_inspection_max_bytes.default, 65_536);
    assert!(!inspection.tcp_reject_before_dial.default);
    assert_eq!(
        typed.manual_probe.modes,
        [ManualProbeMode::Compare, ManualProbeMode::Single]
    );
    let ffi_available = cfg!(any(
        target_os = "android",
        target_os = "ios",
        feature = "ffi"
    ));
    let c_abi_modes = if ffi_available {
        json!(["compare", "single"])
    } else {
        json!([])
    };
    let serialized = serde_json::to_string(&typed).unwrap();
    assert_eq!(stdout.strip_suffix('\n'), Some(serialized.as_str()));

    #[cfg(feature = "ffi")]
    {
        use std::ffi::{CStr, c_char};

        let query: extern "C" fn() -> *const c_char =
            blazecore::ffi::blazecore_get_outbound_capabilities_json;
        let pointer = query();
        assert!(!pointer.is_null());
        assert_eq!(pointer, query());
        // SAFETY: the ABI guarantees a readable NUL-terminated static string.
        let native = unsafe { CStr::from_ptr(pointer) };
        assert_eq!(native.to_bytes(), serialized.as_bytes());
        assert_eq!(native.to_bytes_with_nul().len(), serialized.len() + 1);
    }

    let mut mss = json!({
        "available": cfg!(target_os = "linux"),
        "min_bytes": 88,
        "max_bytes": 32767,
    });
    let mut window = json!({
        "available": cfg!(target_os = "linux"),
        "min_bytes": 4096,
        "max_bytes": 65535,
    });
    let mut tcp_user_timeout = json!({
        "available": cfg!(target_os = "linux"),
        "min": 1,
        "max": 2147483647,
        "default": null,
    });
    let mut tcp_notsent_lowat = json!({
        "available": cfg!(target_os = "linux"),
        "min": 1,
        "max": 4294967295u32,
        "default": null,
    });
    if !cfg!(target_os = "linux") {
        mss["reason"] = json!("requires_linux_build");
        window["reason"] = json!("requires_linux_build");
        tcp_user_timeout["reason"] = json!("requires_linux_build");
        tcp_notsent_lowat["reason"] = json!("requires_linux_build");
    }
    let mut udp_fragmentation = json!({
        "available": cfg!(any(target_os = "linux", windows)),
        "default": false,
    });
    let mut hop_limit = json!({
        "available": cfg!(any(target_os = "linux", windows)),
        "min": 1,
        "max": 255,
        "default": null,
    });
    let mut ipv4_padding = json!({
        "available": cfg!(any(target_os = "linux", windows)),
        "min": 4,
        "max": 40,
        "step": 4,
        "default": null,
    });
    if !cfg!(any(target_os = "linux", windows)) {
        udp_fragmentation["reason"] = json!("requires_linux_or_windows_build");
        hop_limit["reason"] = json!("requires_linux_or_windows_build");
        ipv4_padding["reason"] = json!("requires_linux_or_windows_build");
    }
    assert_eq!(
        report,
        json!({
            "schema_version": 1,
            "target": env!("BLAZECORE_TARGET"),
            "anti_dpi": {
                "tcp": [
                    "http_host_case", "tcp_client_hello_chunk", "tcp_hostname_split",
                    "tcp_pipeline", "tcp_write_split", "tls_client_hello_coalesce",
                    "tls_client_hello_record_version",
                    "tls_record_split",
                ],
                "udp": ["discord_discovery_repeat", "dtls_client_hello_repeat", "quic_initial_reorder", "quic_initial_repeat", "stun_binding_repeat", "udp_initial_repeat", "wireguard_initiation_repeat"],
                "protocol_maps": {
                    "tcp": ["tls", "http"],
                    "udp": ["quic", "discord", "stun", "wireguard", "dtls"],
                    "actions": ["pass", "reject"],
                },
                "tcp_inspection": {
                    "tcp_inspection_timeout_ms": {"min": 1, "max": 300, "default": 300},
                    "tcp_inspection_max_bytes": {"min": 1, "max": 65536, "default": 65536},
                    "tcp_reject_before_dial": {"default": false},
                },
                "tcp_write": {
                    "max_boundaries": 8,
                    "inter_write_delay_ms": {"min": 0, "max": 100, "default": 0},
                },
                "http_host_case": {
                    "host_padding_bytes": {"min": 1, "max": 2048, "default": null},
                    "host_trailing_dot": {"default": false},
                    "host_trailing_tab": {"default": false},
                    "move_host_space_to_user_agent": {"default": false},
                },
                "tls_record_split": {
                    "max_boundaries": 8,
                    "client_hello_chunk_bytes": {"min": 1, "max": 16383, "default": null},
                },
                "split_markers": {
                    "names": [
                        {"name": "start", "tls_record_split": true},
                        {"name": "middle", "tls_record_split": true},
                        {"name": "end", "tls_record_split": true},
                        {"name": "sni_extension_data_start", "tls_record_split": true},
                        {"name": "tls_client_hello_start", "tls_record_split": true},
                        {"name": "tls_client_hello_end", "tls_record_split": true},
                        {"name": "tls_cipher_suites_start", "tls_record_split": true},
                        {"name": "tls_extensions_start", "tls_record_split": true},
                        {"name": "http_method_end", "tls_record_split": false},
                        {"name": "http_request_target_start", "tls_record_split": false},
                        {"name": "http_request_target_end", "tls_record_split": false},
                        {"name": "http_host_header_start", "tls_record_split": false},
                    ],
                    "max_offset_magnitude": 65535,
                    "tls_extension_id": {"prefix": "tls_extension_start:", "min": 0, "max": 65535},
                    "dns_label": {
                        "prefixes": ["dns_label_start:", "dns_label_middle:", "dns_label_end:"],
                        "min": 1,
                        "max": 127,
                    },
                },
                "quic_reorder": {
                    "hold_ms": {"min": 1, "max": 100, "default": 20},
                    "max_initial_datagrams": {"min": 2, "max": 4, "default": 2},
                    "initial_order": true,
                    "inter_send_delay_ms": {"min": 1, "max": 50, "default": null},
                },
                "dtls_repeat": {
                    "max_initial_datagrams": {"min": 1, "max": 4, "default": 1},
                    "default_flight_window_ms": 300,
                    "repeat_after_cookie": true,
                },
                "quic_repeat": {
                    "max_initial_datagrams": {"min": 1, "max": 4, "default": 4},
                    "repeat_window_ms": {"min": 1, "max": 300, "default": 300},
                    "repeat_delay_ms": {"min": 1, "max": 100, "default": null},
                    "repeat_copies": {"min": 1, "max": 2, "default": 1},
                    "max_repeat_payload_bytes": {"min": 1, "max": 32768, "default": null},
                },
                "one_shot_repeat": {
                    "repeat_delay_ms": {"min": 1, "max": 100, "default": null},
                    "repeat_window_ms": {"min": 1, "max": 300, "default": null},
                    "max_repeat_payload_bytes": {"min": 1, "max": 32768, "default": null},
                },
                "repeat_hop_limit": hop_limit,
            },
            "direct": {
                "max_segment_size": mss,
                "receive_window_clamp": window,
                "tcp_hop_limit": hop_limit,
                "tcp_user_timeout_ms": tcp_user_timeout,
                "tcp_notsent_lowat_bytes": tcp_notsent_lowat,
                "udp_dont_fragment": udp_fragmentation,
                "udp_allow_ipv4_fragmentation": udp_fragmentation,
                "udp_ipv4_option_padding_bytes": ipv4_padding,
                "udp_hop_limit": hop_limit,
                "udp_hop_limit_datagrams": {"min": 1, "max": 65535, "default": null},
                "ip_family": {"values": ["ipv4_only", "ipv6_only"], "default": null},
            },
            "manual_probe": {
                "transports": ["https", "http2", "http3", "discord_discovery", "discord_gateway"],
                "modes": ["compare", "single"],
                "c_abi_schema_version": ffi_available.then_some(1),
                "c_abi_modes": c_abi_modes,
                "http_get_body_prefix": {"min_bytes": 1, "max_bytes": 4096},
                "http_get_range": {"min_bytes": 1, "max_bytes": 4096},
            },
        })
    );
    assert_eq!(std::fs::read(&config).unwrap().as_slice(), invalid_config);
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
}

#[tokio::test]
async fn outbound_capabilities_reserves_only_the_leading_argument() {
    let directory = tempfile::tempdir().unwrap();
    let config_name = "outbound-capabilities";
    let config = directory.path().join(config_name);
    let contents = br#"{"version":1,"settings":{"max_connections":42}}"#;
    std::fs::write(&config, contents).unwrap();

    let run = |args: &[&str]| {
        tokio::time::timeout(
            std::time::Duration::from_secs(8),
            tokio::process::Command::new(env!("CARGO_BIN_EXE_blazecore"))
                .args(args)
                .current_dir(directory.path())
                .kill_on_drop(true)
                .env("RUST_LOG", "warn")
                .output(),
        )
    };

    let validation = run(&["check", config_name]).await.unwrap().unwrap();
    assert!(validation.status.success(), "{validation:?}");
    assert!(validation.stderr.is_empty(), "{validation:?}");
    assert!(String::from_utf8_lossy(&validation.stdout).contains("Starting dry run."));

    let rejection = run(&[config_name, "--log-file", "unexpected.log"])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rejection.status.code(), Some(2), "{rejection:?}");
    assert!(rejection.stdout.is_empty(), "{rejection:?}");
    assert_eq!(
        String::from_utf8_lossy(&rejection.stderr).trim_end(),
        "outbound-capabilities expects no options or arguments"
    );
    assert_eq!(std::fs::read(&config).unwrap().as_slice(), contents);
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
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
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("conditions.json");
    std::fs::write(
        &path,
        r#"{
            "version":1,
            "inbounds":{"entry":{"listen":"127.0.0.1:0","protocol":{"type":"socks"},"routing":"main"}},
            "routing":{"main":{"rules":[
                {"match":"example.com","action":{"type":"route","target":"direct"}},
                {"match":["example.com","192.0.2.0/24"],"action":{"type":"route","target":"direct"}},
                {"match":{"domain_suffix":["example.com"]},"action":{"type":"route","target":"direct"}},
                {"match":{"all":[{"domain_suffix":["example.com"]},{"destination_port":[443]}]},
                 "action":{"type":"route","target":"direct"}},
                {"match":{"all":[{"masks":["example.com","192.0.2.0/24"]},{"destination_port":[443]}]},
                 "action":{"type":"route","target":"direct"}}
            ],"default":{"type":"reject"}}}
        }"#,
    )
    .unwrap();
    for mode in ["check", "--dry-run"] {
        let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
            .env("RUST_LOG", "warn")
            .args([mode, "-t", "1"])
            .arg(&path)
            .output()
            .unwrap();
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{mode}: {diagnostic}");
        assert!(!diagnostic.contains("deprecated"), "{mode}: {diagnostic}");
    }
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
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("nested.json");
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    use serde_json::json;
    let valid = json!({
        "version":1,
        "inbounds":{"entry":{"listen":occupied.local_addr().unwrap(),
                             "protocol":{"type":"socks","password":"PASSWORD_SECRET_SENTINEL"},
                             "routing":"main"}},
        "routing":{"main":{"default":{"type":"route","target":"direct"}}}
    });
    let cases = [
        (
            "/inbounds/entry/protocol/password",
            json!(7315802492301441u64),
            "/inbounds/entry",
        ),
        (
            "/inbounds/entry/protocol/type",
            json!("VALUE_SECRET_SENTINEL"),
            "/inbounds/entry",
        ),
        (
            "/routing/main/default/target",
            json!("VALUE_SECRET_SENTINEL"),
            "/routing/main/default",
        ),
    ];
    let malformed = (r#"{"version":1,"inbounds":["#.to_owned(), "invalid_json");
    let documents = cases.into_iter().map(|(pointer, value, context)| {
        let mut config = valid.clone();
        *config.pointer_mut(pointer).unwrap() = value;
        (config.to_string(), context)
    });
    for (source, context) in std::iter::once(malformed).chain(documents) {
        std::fs::write(&path, source).unwrap();
        for mode in ["check", "--dry-run", "--no-reload"] {
            let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
                .args([mode, "-t", "1"])
                .arg(&path)
                .output()
                .unwrap();
            let diagnostic = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(output.status.code(), Some(1), "{mode}: {diagnostic}");
            assert!(diagnostic.contains(context), "{diagnostic}");
            if context == "invalid_json" {
                assert!(diagnostic_contains_path(&diagnostic, &path), "{diagnostic}");
            }
            assert!(!diagnostic.contains("SECRET_SENTINEL"), "{diagnostic}");
            assert!(!diagnostic.contains("7315802492301441"), "{diagnostic}");
            assert!(!diagnostic.contains("Servers ready"), "{diagnostic}");
        }
    }
}

#[test]
fn removed_fallback_groups_fail_before_runtime_side_effects() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("removed.json");
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    upstream.set_nonblocking(true).unwrap();
    let base = serde_json::json!([
        {"cache_file_path": directory.path().join("selectors.db")},
        {"address": occupied.local_addr().unwrap().to_string(), "protocol": {"type": "socks"}},
        {"client_group": "removed", "type": "fallback", "client_proxies": ["direct"]}
    ]);
    for check in [
        None,
        Some(serde_json::json!({
            "url": format!("http://{}/", upstream.local_addr().unwrap()),
            "interval_secs": 1
        })),
    ] {
        let mut config = base.clone();
        if let Some(check) = check {
            config[2]["health_check"] = check;
        }
        let expected = "invalid_config_field at /groups/removed";
        std::fs::write(
            &path,
            blazecore_test_support::config::to_string(&config).unwrap(),
        )
        .unwrap();
        for mode in ["check", "--dry-run", "--no-reload"] {
            let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
                .args([mode, "-t", "1"])
                .arg(&path)
                .output()
                .unwrap();
            let diagnostic = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(1), "{mode}: {diagnostic}");
            assert!(diagnostic.contains(expected), "{mode}: {diagnostic}");
            assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
            assert_eq!(upstream.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
        }
    }
}

#[test]
fn check_dry_run_validates_all_files_without_forwarding_or_state_writes() {
    let directory = tempfile::Builder::new()
        .prefix("config'OConnor-")
        .tempdir()
        .unwrap();
    let groups = directory.path().join("groups.json");
    let server = directory.path().join("server.json");
    let cache = directory.path().join("selectors.db");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    upstream.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    std::fs::write(
        &groups,
        blazecore_test_support::config::to_string(&serde_json::json!([
            {"cache_file_path": cache},
            {
                "client_group": "outbound",
                "type": "selector",
                "default": "upstream",
                "client_chains": [{
                    "name": "upstream",
                    "address": upstream.local_addr().unwrap().to_string(),
                    "protocol": {"type": "socks"}
                }]
            }
        ]))
        .unwrap(),
    )
    .unwrap();
    for mode in ["check", "--dry-run"] {
        for (chain, expected) in [("outbound", 0), ("missing-group", 1)] {
            std::fs::write(
                &server,
                serde_json::json!({
                    "version":1,
                    "inbounds":{"entry":{"listen":address, "protocol":{"type":"socks"},"routing":"main"}},
                    "routing":{"main":{"default":{"type":"route","target":chain}}}
                }).to_string(),
            )
            .unwrap();
            let mut command = Command::new(env!("CARGO_BIN_EXE_blazecore"));
            command.args([mode, "-t", "1"]);
            if mode == "check" {
                command.arg("--config").arg(&groups).arg("-c").arg(&server);
            } else {
                command.args([&groups, &server]);
            }
            let output = command.output().unwrap();
            let diagnostic = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(expected), "{diagnostic}");
            if expected == 1 {
                assert!(diagnostic.contains("/routing/main/default"), "{diagnostic}");
            }
            assert!(!cache.exists());
            assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 2);
            assert_eq!(upstream.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn managed_check_requires_literal_listener_addresses() {
    use serde_json::json;
    let directory = tempfile::tempdir().unwrap();
    let managed = directory.path().join("managed.json");
    std::fs::write(&managed, include_str!("../../../examples/tun_desktop.json")).unwrap();
    let listener = directory.path().join("listener.json");
    let inbound = |listen| {
        json!({"version":1,"inbounds":{"extra":{
        "listen":listen,"protocol":{"type":"socks"},"routing":"extra"
    }},"routing":{"extra":{"default":{"type":"reject"}}}})
    };
    let management = |binding: serde_json::Value| {
        let mut listener = binding;
        listener["secret"] = "test".into();
        json!({"version":1,"management":{"listeners":{"extra":listener}}})
    };
    for mode in ["check", "--dry-run"] {
        for (document, valid) in [
            (json!({"version":1}), true),
            (inbound(json!("localhost:1080")), false),
            (inbound(json!(["127.0.0.1:1080", "localhost:1081"])), false),
            (management(json!({"listen":"localhost:9090"})), false),
            (
                inbound(json!([
                    "127.0.0.1:1080-1081",
                    "[::1]:1080",
                    "[fe80::1%2]:1080"
                ])),
                true,
            ),
            (management(json!({"listen":"127.0.0.1:9090"})), true),
            (
                management(json!({"path":directory.path().join("api.sock")})),
                true,
            ),
        ] {
            std::fs::write(&listener, document.to_string()).unwrap();
            let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
                .args([mode, "-t", "1"])
                .args([&managed, &listener])
                .output()
                .unwrap();
            let diagnostic = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(output.status.success(), valid, "{diagnostic}");
            if !valid {
                assert!(
                    diagnostic.contains("managed TUN requires literal listener addresses"),
                    "{diagnostic}"
                );
                let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
                    .args([mode, "-t", "1"])
                    .arg(&listener)
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "manual listeners must still accept hostnames"
                );
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires sudo and util-linux; isolates cleanup dispatch from host networking"]
fn check_dry_run_does_not_dispatch_cleanup() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("cleanup-tun");
    for mode in ["check", "--dry-run"] {
        for (config, expected) in [
            (
                r#"{"version":1,"inbounds":{"entry":{"listen":"127.0.0.1:12345","protocol":{"type":"socks"},"routing":"main"}},"routing":{"main":{"default":{"type":"route","target":"direct"}}}}"#,
                0,
            ),
            ("invalid configuration", 1),
        ] {
            std::fs::write(&path, config).unwrap();
            let output = Command::new("sudo")
                .current_dir(directory.path())
                .args([
                    "-n", "--", "unshare", "--net", "--mount", "--propagation", "private",
                    "--", "/bin/sh", "-ec",
                    "mount -t tmpfs -o size=1m,mode=755 tmpfs /run\nstatus=0\n\"$@\" || status=$?\ntest ! -e /run/blazecore || exit 99\nexit \"$status\"",
                    "sh",
                    env!("CARGO_BIN_EXE_blazecore"), mode, "-t", "1", "cleanup-tun",
                ])
                .output()
                .unwrap();
            assert_eq!(
                output.status.code(),
                Some(expected),
                "{mode}: {}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
        }
    }
}

#[cfg(unix)]
async fn config_pipe_writer(path: &Path) -> std::fs::File {
    use std::os::unix::fs::OpenOptionsExt;
    use std::time::Duration;

    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            match std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(path)
            {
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
    use std::os::unix::{ffi::OsStrExt, process::ExitStatusExt};

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("blocked.json");
    let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    for mode in ["check", "--dry-run"] {
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            let child = Command::new(env!("CARGO_BIN_EXE_blazecore"))
                .args([mode, "-t", "1"])
                .arg(&path)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let mut process = super::Process::from_child(child);
            process.wait_for("Starting dry run.").await;
            // Opening the writer proves validation reached the blocking configuration read.
            let writer = config_pipe_writer(&path).await;
            process.signal(signal);
            assert_eq!(process.exit().await.signal(), Some(signal), "{mode}");
            drop(writer);
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn startup_reads_configuration_once_and_remains_interruptible() {
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("startup.json");
    let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    for signal in [Some(libc::SIGINT), Some(libc::SIGTERM), None] {
        let mut process = super::Process::start(&path, &["--no-reload"]);
        let mut writer = config_pipe_writer(&path).await;
        if let Some(signal) = signal {
            process.signal(signal);
            assert!(process.exit().await.success());
            drop(writer);
        } else {
            writer
                .write_all(br#"{"version":1,"inbounds":{"entry":{"listen":"127.0.0.1:0","protocol":{"type":"socks"},"routing":"main"}},"routing":{"main":{"default":{"type":"route","target":"direct"}}}}"#)
                .unwrap();
            drop(writer);
            process.wait_for("Servers ready").await;
            process.signal(libc::SIGTERM);
            assert!(process.exit().await.success());
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn startup_keeps_configuration_changes_queued_during_initial_read() {
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;

    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("server.json");
    std::fs::write(
        &config,
        r#"{"version":1,"inbounds":{"entry":{"listen":"127.0.0.1:0","protocol":{"type":"socks"},"routing":"main"}},"routing":{"main":{"default":{"type":"route","target":"direct"}}}}"#,
    )
    .unwrap();
    let pipe = directory.path().join("blocked.json");
    let name = std::ffi::CString::new(pipe.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    let mut process = super::Process::start(&pipe, &[config.to_str().unwrap()]);
    let mut writer = config_pipe_writer(&pipe).await;

    // The second read holds startup open after the first config has been loaded.
    std::fs::write(&config, "invalid configuration").unwrap();
    writer.write_all(br#"{"version":1}"#).unwrap();
    let replacement = directory.path().join("replacement.json");
    std::fs::write(&replacement, r#"{"version":1}"#).unwrap();
    std::fs::rename(&replacement, &pipe).unwrap();
    drop(writer);

    process.wait_for("Servers ready").await;
    process.wait_for("Reload rejected").await;
    process.signal(libc::SIGTERM);
    assert!(process.exit().await.success());
}
#[test]
fn native_config_requires_versioned_json_and_rejects_duplicate_keys() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    for (input, failure) in [
        (
            r#"{"version":1,"inbounds":{"fixture\uD83D\uDE00":{"listen":"127.0.0.1:0","protocol":{"type":"socks"},"routing":"main"}},"routing":{"main":{"default":{"type":"reject"}}}}"#,
            None,
        ),
        (r#"{"version":1,}"#, Some("invalid_json")),
        (r#"{"version":1,"version":1}"#, Some("duplicate")),
        (
            r#"[{"address":"127.0.0.1:0","protocol":{"type":"socks"}}]"#,
            Some("expected"),
        ),
        ("version: 1", Some("invalid_json")),
        (
            r#"{"version":1,"inbounds":{"entry":{"listen":"127.0.0.1:0","protocol":{"type":"unknown"},"routing":"main"}},"routing":{"main":{"default":{"type":"reject"}}}}"#,
            Some("/inbounds/entry"),
        ),
        (
            r#"{"version":1,"inbounds":{"entry":{"listen":"127.0.0.1:0","protocol":{"type":"vless","managed_users":true,"udp_enabeld":false},"routing":"main"}},"routing":{"main":{"default":{"type":"reject"}}}}"#,
            Some("/inbounds/entry"),
        ),
        (
            r#"{"version":1,"inbounds":{"entry":{"listen":"127.0.0.1:0","protocol":{"type":"trojan","password":"fixture","managed_user":true},"routing":"main"}},"routing":{"main":{"default":{"type":"reject"}}}}"#,
            Some("/inbounds/entry"),
        ),
    ] {
        std::fs::write(&path, input).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
            .arg("check")
            .arg(&path)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.success(), failure.is_none(), "{stderr}");
        if let Some(expected) = failure {
            assert!(stderr.contains(expected), "{stderr}");
        }
    }
}
