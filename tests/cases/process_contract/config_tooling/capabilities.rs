pub(super) async fn report() {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("config.blazecore.json");
    let invalid_config = br#"{"version":1,"settings":["#;
    std::fs::write(&config, invalid_config).unwrap();
    let output = capabilities(&directory).await;
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let stdout = std::str::from_utf8(&output.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    let report: Value = serde_json::from_str(stdout).unwrap();
    assert_eq!(report, expected());
    check_snapshot(stdout);

    assert_eq!(std::fs::read(&config).unwrap().as_slice(), invalid_config);
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
}

async fn capabilities(directory: &tempfile::TempDir) -> std::process::Output {
    tokio::time::timeout(
        Duration::from_secs(8),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_blazecore"))
            .arg("outbound-capabilities")
            .current_dir(directory.path())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("outbound-capabilities did not exit")
    .unwrap()
}

fn check_snapshot(stdout: &str) {
    let typed: OutboundCapabilities = snapshot();
    assert_eq!(typed.schema_version, 1);
    assert_eq!(typed.target, env!("BLAZECORE_TARGET"));
    assert_eq!(typed.anti_dpi.protocol_maps.tcp, ["tls", "http"]);
    assert_eq!(
        typed.anti_dpi.protocol_maps.udp,
        ["quic", "discord", "stun", "wireguard", "dtls"]
    );
    assert_eq!(typed.anti_dpi.protocol_maps.actions, ["pass", "reject"]);
    check_inspection(typed.anti_dpi.tcp_inspection);
    assert_eq!(
        typed.manual_probe.modes,
        [ManualProbeMode::Compare, ManualProbeMode::Single]
    );
    let serialized = serde_json::to_string(&typed).unwrap();
    assert_eq!(stdout.strip_suffix('\n'), Some(serialized.as_str()));
    #[cfg(feature = "ffi")]
    check_ffi(&serialized);
}

fn check_inspection(inspection: TcpInspectionCapabilities) {
    assert_eq!(inspection.tcp_inspection_timeout_ms.default, 300);
    assert_eq!(inspection.tcp_inspection_max_bytes.default, 65_536);
    assert!(!inspection.tcp_reject_before_dial.default);
}

#[cfg(feature = "ffi")]
fn check_ffi(serialized: &str) {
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
}

pub(super) async fn leading_argument() {
    let directory = tempfile::tempdir().unwrap();
    let config_name = "outbound-capabilities";
    let config = directory.path().join(config_name);
    let contents = br#"{"version":1,"settings":{"max_connections":42}}"#;
    std::fs::write(&config, contents).unwrap();

    let validation = run(&directory, &["check", config_name]).await;
    assert!(validation.status.success(), "{validation:?}");
    assert!(validation.stderr.is_empty(), "{validation:?}");
    assert!(String::from_utf8_lossy(&validation.stdout).contains("Starting dry run."));

    let rejection = run(&directory, &[config_name, "--log-file", "unexpected.log"]).await;
    assert_eq!(rejection.status.code(), Some(2), "{rejection:?}");
    assert!(rejection.stdout.is_empty(), "{rejection:?}");
    assert_eq!(
        String::from_utf8_lossy(&rejection.stderr).trim_end(),
        "outbound-capabilities expects no options or arguments"
    );
    assert_eq!(std::fs::read(&config).unwrap().as_slice(), contents);
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
}

use blazecore::outbound_capabilities::{
    ManualProbeMode, OutboundCapabilities, TcpInspectionCapabilities, snapshot,
};
use serde_json::{Value, json};
use std::time::Duration;

fn expected() -> Value {
    json!({
        "schema_version": 1,
        "target": env!("BLAZECORE_TARGET"),
        "anti_dpi": anti_dpi(),
        "direct": direct(),
        "manual_probe": manual_probe(),
    })
}

fn manual_probe() -> Value {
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
    json!({
        "transports": ["https", "http2", "http3", "discord_discovery", "discord_gateway"],
        "modes": ["compare", "single"],
        "c_abi_schema_version": ffi_available.then_some(1),
        "c_abi_modes": c_abi_modes,
        "http_get_body_prefix": {"min_bytes": 1, "max_bytes": 4096},
        "http_get_range": {"min_bytes": 1, "max_bytes": 4096},
    })
}

fn anti_dpi() -> Value {
    json!({
        "tcp": tcp(),
        "udp": ["discord_discovery_repeat", "dtls_client_hello_repeat", "quic_initial_reorder", "quic_initial_repeat", "stun_binding_repeat", "udp_initial_repeat", "wireguard_initiation_repeat"],
        "protocol_maps": protocol_maps(),
        "tcp_inspection": tcp_inspection(),
        "tcp_write": tcp_write(),
        "http_host_case": http_host_case(),
        "tls_record_split": tls_record_split(),
        "split_markers": split_markers(),
        "quic_reorder": quic_reorder(),
        "dtls_repeat": dtls_repeat(),
        "quic_repeat": quic_repeat(),
        "one_shot_repeat": one_shot_repeat(),
        "repeat_hop_limit": hop_limit(),
    })
}

fn direct() -> Value {
    json!({
        "max_segment_size": mss(),
        "receive_window_clamp": window(),
        "tcp_hop_limit": hop_limit(),
        "tcp_user_timeout_ms": tcp_user_timeout(),
        "tcp_notsent_lowat_bytes": tcp_notsent_lowat(),
        "udp_dont_fragment": udp_fragmentation(),
        "udp_allow_ipv4_fragmentation": udp_fragmentation(),
        "udp_ipv4_option_padding_bytes": ipv4_padding(),
        "udp_hop_limit": hop_limit(),
        "udp_hop_limit_datagrams": {"min": 1, "max": 65535, "default": null},
        "ip_family": {"values": ["ipv4_only", "ipv6_only"], "default": null},
    })
}

fn tcp() -> Value {
    json!([
        "http_host_case",
        "tcp_client_hello_chunk",
        "tcp_hostname_split",
        "tcp_pipeline",
        "tcp_write_split",
        "tls_client_hello_coalesce",
        "tls_client_hello_record_version",
        "tls_record_split",
    ])
}

fn protocol_maps() -> Value {
    json!({
        "tcp": ["tls", "http"],
        "udp": ["quic", "discord", "stun", "wireguard", "dtls"],
        "actions": ["pass", "reject"],
    })
}

fn tcp_inspection() -> Value {
    json!({
        "tcp_inspection_timeout_ms": {"min": 1, "max": 300, "default": 300},
        "tcp_inspection_max_bytes": {"min": 1, "max": 65536, "default": 65536},
        "tcp_reject_before_dial": {"default": false},
    })
}

fn tcp_write() -> Value {
    json!({
        "max_boundaries": 8,
        "inter_write_delay_ms": {"min": 0, "max": 100, "default": 0},
    })
}

fn http_host_case() -> Value {
    json!({
        "host_padding_bytes": {"min": 1, "max": 2048, "default": null},
        "host_trailing_dot": {"default": false},
        "host_trailing_tab": {"default": false},
        "move_host_space_to_user_agent": {"default": false},
    })
}

fn tls_record_split() -> Value {
    json!({
        "max_boundaries": 8,
        "client_hello_chunk_bytes": {"min": 1, "max": 16383, "default": null},
    })
}

fn split_markers() -> Value {
    json!({
        "names": marker_names(),
        "max_offset_magnitude": 65535,
        "tls_extension_id": {"prefix": "tls_extension_start:", "min": 0, "max": 65535},
        "dns_label": {
            "prefixes": ["dns_label_start:", "dns_label_middle:", "dns_label_end:"],
            "min": 1,
            "max": 127,
        },
    })
}

fn quic_reorder() -> Value {
    json!({
        "hold_ms": {"min": 1, "max": 100, "default": 20},
        "max_initial_datagrams": {"min": 2, "max": 4, "default": 2},
        "initial_order": true,
        "inter_send_delay_ms": {"min": 1, "max": 50, "default": null},
    })
}

fn dtls_repeat() -> Value {
    json!({
        "max_initial_datagrams": {"min": 1, "max": 4, "default": 1},
        "default_flight_window_ms": 300,
        "repeat_after_cookie": true,
    })
}

fn quic_repeat() -> Value {
    json!({
        "max_initial_datagrams": {"min": 1, "max": 4, "default": 4},
        "repeat_window_ms": {"min": 1, "max": 300, "default": 300},
        "repeat_delay_ms": {"min": 1, "max": 100, "default": null},
        "repeat_copies": {"min": 1, "max": 2, "default": 1},
        "max_repeat_payload_bytes": {"min": 1, "max": 32768, "default": null},
    })
}

fn one_shot_repeat() -> Value {
    json!({
        "repeat_delay_ms": {"min": 1, "max": 100, "default": null},
        "repeat_window_ms": {"min": 1, "max": 300, "default": null},
        "max_repeat_payload_bytes": {"min": 1, "max": 32768, "default": null},
    })
}

fn marker_names() -> Value {
    json!([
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
    ])
}

fn mss() -> Value {
    let mut mss = json!({
        "available": cfg!(target_os = "linux"),
        "min_bytes": 88,
        "max_bytes": 32767,
    });
    if !cfg!(target_os = "linux") {
        mss["reason"] = json!("requires_linux_build");
    }
    mss
}

fn window() -> Value {
    let mut window = json!({
        "available": cfg!(target_os = "linux"),
        "min_bytes": 4096,
        "max_bytes": 65535,
    });
    if !cfg!(target_os = "linux") {
        window["reason"] = json!("requires_linux_build");
    }
    window
}

fn tcp_user_timeout() -> Value {
    let mut tcp_user_timeout = json!({
        "available": cfg!(target_os = "linux"),
        "min": 1,
        "max": 2147483647,
        "default": null,
    });
    if !cfg!(target_os = "linux") {
        tcp_user_timeout["reason"] = json!("requires_linux_build");
    }
    tcp_user_timeout
}

fn tcp_notsent_lowat() -> Value {
    let mut tcp_notsent_lowat = json!({
        "available": cfg!(target_os = "linux"),
        "min": 1,
        "max": 4294967295u32,
        "default": null,
    });
    if !cfg!(target_os = "linux") {
        tcp_notsent_lowat["reason"] = json!("requires_linux_build");
    }
    tcp_notsent_lowat
}

fn udp_fragmentation() -> Value {
    let mut udp_fragmentation = json!({
        "available": cfg!(any(target_os = "linux", windows)),
        "default": false,
    });
    if !cfg!(any(target_os = "linux", windows)) {
        udp_fragmentation["reason"] = json!("requires_linux_or_windows_build");
    }
    udp_fragmentation
}

fn hop_limit() -> Value {
    let mut hop_limit = json!({
        "available": cfg!(any(target_os = "linux", windows)),
        "min": 1,
        "max": 255,
        "default": null,
    });
    if !cfg!(any(target_os = "linux", windows)) {
        hop_limit["reason"] = json!("requires_linux_or_windows_build");
    }
    hop_limit
}

fn ipv4_padding() -> Value {
    let mut ipv4_padding = json!({
        "available": cfg!(any(target_os = "linux", windows)),
        "min": 4,
        "max": 40,
        "step": 4,
        "default": null,
    });
    if !cfg!(any(target_os = "linux", windows)) {
        ipv4_padding["reason"] = json!("requires_linux_or_windows_build");
    }
    ipv4_padding
}

async fn run(directory: &tempfile::TempDir, args: &[&str]) -> std::process::Output {
    tokio::time::timeout(
        std::time::Duration::from_secs(8),
        tokio::process::Command::new(env!("CARGO_BIN_EXE_blazecore"))
            .args(args)
            .current_dir(directory.path())
            .kill_on_drop(true)
            .env("RUST_LOG", "warn")
            .output(),
    )
    .await
    .unwrap()
    .unwrap()
}
