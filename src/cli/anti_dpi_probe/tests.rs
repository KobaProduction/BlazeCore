use super::*;

struct BrokenOutput {
    fail_on_write: bool,
}

impl Write for BrokenOutput {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.fail_on_write {
            Err(io::ErrorKind::BrokenPipe.into())
        } else {
            Ok(buf.len())
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::BrokenPipe.into())
    }
}

fn discovery_report(reachable: bool) -> ProbeReport {
    ProbeReport::SingleDiscordDiscovery(SingleDiscordDiscoveryReport {
        transport: "discord_discovery",
        sample: crate::anti_dpi_probe::DiscordDiscoverySample {
            reachable,
            elapsed_ms: 0,
            error: None,
            failed_phase: None,
            failure_reason: None,
            socks_traffic: Default::default(),
        },
    })
}

#[test]
fn probe_report_write_and_flush_errors_use_error_status() {
    for fail_on_write in [true, false] {
        let mut diagnostic = Vec::new();
        let status = write_result(
            Ok(Some(discovery_report(true))),
            BrokenOutput { fail_on_write },
            &mut diagnostic,
        );
        assert_eq!(status, 2);
        assert_eq!(diagnostic, b"Anti-DPI probe: could not write report\n");
    }
}

#[test]
fn probe_status_survives_diagnostic_io_errors() {
    let mut output = Vec::new();
    for fail_on_write in [true, false] {
        let interrupted = write_result(Ok(None), &mut output, BrokenOutput { fail_on_write });
        assert_eq!(interrupted, 130);
        let invalid = write_result(
            Err(invalid("invalid option")),
            &mut output,
            BrokenOutput { fail_on_write },
        );
        assert_eq!(invalid, 2);
    }
    assert!(output.is_empty());
}

#[test]
fn probe_report_preserves_reachability_status_and_json_line() {
    for (reachable, expected_status) in [(true, 0), (false, 1)] {
        let mut output = Vec::new();
        let mut diagnostic = Vec::new();
        let status = write_result(
            Ok(Some(discovery_report(reachable))),
            &mut output,
            &mut diagnostic,
        );
        assert_eq!(status, expected_status);
        assert!(diagnostic.is_empty());
        let json_line = output.strip_suffix(b"\n").unwrap();
        assert!(!json_line.contains(&b'\n'));
        let report: serde_json::Value = serde_json::from_slice(json_line).unwrap();
        assert_eq!(report["sample"]["reachable"], reachable);
    }
}

#[test]
fn probe_ca_rejects_an_oversized_file_without_exposing_its_path() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private-ca.pem");
    std::fs::File::create(&path)
        .unwrap()
        .set_len(crate::config::input::MAX_PEM_BYTES + 1)
        .unwrap();

    let error = read_ca(&[path.into_os_string().into_string().unwrap()]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(
        error.to_string(),
        "could not read CA PEM: PEM file exceeds 1 MiB"
    );
}

#[test]
fn probe_timeout_and_mode_options_can_appear_in_either_prefix_order() {
    check_http_options();

    for prefix in [
        ["--timeout-ms", "30000", "--discord-discovery"],
        ["--discord-discovery", "--timeout-ms", "30000"],
    ] {
        let args = prefix.map(str::to_owned);
        let (parsed, rest) = options(&args).unwrap();
        assert!(parsed.mode == ProbeMode::DiscordDiscovery);
        assert!(rest.is_empty());
    }
}

#[test]
fn probe_preserves_a_positional_ca_path_starting_with_dashes() {
    let args = [
        "https://example.test",
        "127.0.0.1:1080",
        "127.0.0.1:1081",
        "--test-ca.pem",
    ]
    .map(str::to_owned);
    let (_, positional) = options(&args).unwrap();
    assert_eq!(positional, args.as_slice());
}

#[test]
fn invalid_timeout_and_mode_options_are_rejected_before_io() {
    check_invalid_options(INVALID_TIMEOUT);
    check_invalid_options(INVALID_MODE);
    check_invalid_options(INVALID_PREFIX);
}
const INVALID_TIMEOUT: &[&[&str]] = &[
    &["--timeout-ms"],
    &["--timeout-ms", "0"],
    &["--timeout-ms", "30001"],
    &["--timeout-ms", "1.5"],
    &["--timeout-ms", "+10"],
    &["--timeout-ms=10"],
    &["--timeout-ms", "1", "--timeout-ms", "2"],
];
const INVALID_MODE: &[&[&str]] = &[
    &["--get", "--discord-discovery"],
    &["--discord-discovery", "--http3"],
    &[
        "--discord-discovery",
        "--http2",
        "127.0.0.1:5000",
        "42",
        "127.0.0.1:1080",
        "127.0.0.1:1081",
    ],
    &["--http2", "--http3"],
    &["--http3", "--http2"],
    &["--http2", "--http2"],
    &["--discord-discovery", "--discord-discovery"],
];
const INVALID_PREFIX: &[&[&str]] = &[
    &["--expect-body-prefix"],
    &[
        "--get",
        "--expect-body-prefix",
        "x",
        "--expect-body-prefix",
        "y",
    ],
];
fn check_invalid_options(cases: &[&[&str]]) {
    for case in cases {
        let args: Vec<_> = case.iter().map(|arg| (*arg).to_owned()).collect();
        assert_eq!(run(&args).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }
}

#[test]
fn range_option_is_validated_before_ca_io() {
    for flags in [
        &["--range", "0-1"][..],
        &["--get", "--range", "3-1"],
        &["--get", "--range", "0-4096"],
        &["--get", "--range", "0-1", "--range", "2-3"],
        &["--get", "--range", "0-1", "--expect-body-prefix", "long"],
        &["--discord-gateway", "--range", "0-1"],
        &["--discord-discovery", "--range", "0-1"],
    ] {
        reject_before_ca(flags, "https://example.test/gateway");
    }
}

#[test]
fn discord_gateway_rejects_incompatible_flags_and_urls_before_ca_io() {
    for flags in [
        &["--discord-gateway", "--http2"][..],
        &["--http3", "--discord-gateway"],
        &["--discord-gateway", "--get"],
        &["--discord-gateway", "--expect-body-prefix", "x"],
        &["--discord-gateway", "--discord-discovery"],
        &["--discord-gateway", "--discord-gateway"],
    ] {
        reject_before_ca(flags, "wss://example.test/gateway");
    }
    reject_gateway_urls();
}

fn reject_gateway_urls() {
    for url in [
        "ws://example.test/gateway",
        "wss://user:password@example.test/gateway",
        "wss://example.test/gateway#fragment",
        "wss://example.test:0/gateway",
    ] {
        let args = ["--discord-gateway", "--single", url, "127.0.0.1:1080", "."].map(str::to_owned);
        let error = run(&args).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("expected a WSS URL"));
    }
}

#[test]
fn body_prefix_option_requires_http_get_and_checks_byte_length_before_ca() {
    let oversized = "x".repeat(4097);
    for (prefix, expected) in [
        (
            &["--expect-body-prefix", "x"][..],
            "an expected HTTP body prefix requires GET",
        ),
        (
            &["--get", "--expect-body-prefix", ""],
            "expected HTTP body prefix must be 1 to 4096 bytes",
        ),
        (
            &["--get", "--expect-body-prefix", oversized.as_str()],
            "expected HTTP body prefix must be 1 to 4096 bytes",
        ),
    ] {
        let error = reject_before_ca(prefix, "https://example.test");
        assert_eq!(error.to_string(), expected);
    }

    reject_discovery_prefix();
}

#[test]
fn invalid_probe_is_rejected_before_opening_ca_path() {
    let args = [
        "http://example.test",
        "127.0.0.1:1080",
        "127.0.0.1:1081",
        ".",
    ]
    .map(str::to_owned);
    let error = run(&args).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(
        error
            .to_string()
            .contains("expected an HTTPS URL without credentials or a fragment")
    );
}
fn check_http_options() {
    let http = [
        "--get",
        "--timeout-ms",
        "1",
        "--http3",
        "https://example.test",
    ];
    let args = http.map(str::to_owned);
    let (parsed, rest) = options(&args).unwrap();
    assert_eq!(parsed.transport, Transport::Http3);
    assert!(parsed.get_body);
    assert_eq!(rest, &args[4..]);
}
fn reject_discovery_prefix() {
    let args = [
        "--expect-body-prefix",
        "x",
        "--discord-discovery",
        "127.0.0.1:5000",
        "42",
        "127.0.0.1:1080",
        "127.0.0.1:1081",
    ]
    .map(str::to_owned);
    let error = run(&args).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(
        error.to_string(),
        "--expect-body-prefix is only valid for HTTP GET probes"
    );
}
fn reject_before_ca(flags: &[&str], url: &str) -> io::Error {
    let args: Vec<_> = flags
        .iter()
        .copied()
        .chain([url, "127.0.0.1:1080", "127.0.0.1:1081", "."])
        .map(str::to_owned)
        .collect();
    let error = run(&args).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    error
}
