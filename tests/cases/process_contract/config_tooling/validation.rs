use super::*;
use serde_json::{Value, json};

pub(super) fn download() {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("config.blazecore.json");
    let native = native_member();
    let mut shared = native.clone();
    shared["protocol"]["download_settings"]
        .as_object_mut()
        .unwrap()
        .remove("tcp_settings");
    check_download(&config, group(native.clone()), json!("download"), true);
    check_download(
        &config,
        group(native.clone()),
        json!(["direct", "download"]),
        false,
    );
    check_chains(&config, native, shared);
}

fn check_chains(config: &std::path::Path, native: Value, shared: Value) {
    check_download(
        config,
        group(json!({"chain":["direct",native]})),
        json!("direct"),
        false,
    );
    check_download(
        config,
        group(json!({"chain":["direct",shared]})),
        json!("download"),
        true,
    );
}

pub(super) fn conditions() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("conditions.json");
    write_conditions(&path);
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

fn write_conditions(path: &std::path::Path) {
    std::fs::write(
        path,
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
}

pub(super) fn diagnostics() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("nested.json");
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();

    let valid = valid_config(&occupied);
    let cases = invalid_fields();
    let malformed = (r#"{"version":1,"inbounds":["#.to_owned(), "invalid_json");
    let documents = cases.into_iter().map(|(pointer, value, context)| {
        let mut config = valid.clone();
        *config.pointer_mut(pointer).unwrap() = value;
        (config.to_string(), context)
    });
    for (source, context) in std::iter::once(malformed).chain(documents) {
        std::fs::write(&path, source).unwrap();
        for mode in ["check", "--dry-run", "--no-reload"] {
            check_diagnostic(&path, mode, context);
        }
    }
}

pub(super) fn fallback() {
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
        reject_fallback(&path, &directory, &upstream, &base, check);
    }
}

pub(super) fn native() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    for (input, failure) in NATIVE_CASES {
        check_native(&path, input, failure);
    }
}

fn check_download(config: &std::path::Path, group: Value, route: Value, valid: bool) {
    write_download(config, group, route);
    let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .arg("check")
        .arg(config)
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
}

fn write_download(config: &std::path::Path, group: Value, route: Value) {
    let server = json!({"address":"127.0.0.1:0","protocol":{"type":"socks"},
            "rules":[{"mask":"0.0.0.0/0","client_chain":route}]});
    std::fs::write(
        config,
        blazecore_test_support::config::to_string(&[group, server]).unwrap(),
    )
    .unwrap();
}

fn group(member: Value) -> Value {
    json!({"client_group":"download","client_chains":[member,
            {"address":"127.0.0.1:1081","protocol":{"type":"socks"}}]})
}

fn native_member() -> Value {
    json!({
        "name": "split", "address": "127.0.0.1:443", "protocol": {
            "type": "xhttp", "http_version": "h1", "mode": "packet-up",
            "download_settings": {"address": "127.0.0.1:444", "tcp_settings": {}},
            "protocol": {"type": "socks"}
        }
    })
}

fn valid_config(occupied: &std::net::TcpListener) -> Value {
    json!({
        "version":1,
        "inbounds":{"entry":{"listen":occupied.local_addr().unwrap(),
                             "protocol":{"type":"socks","password":"PASSWORD_SECRET_SENTINEL"},
                             "routing":"main"}},
        "routing":{"main":{"default":{"type":"route","target":"direct"}}}
    })
}

fn invalid_fields() -> [(&'static str, Value, &'static str); 3] {
    [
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
    ]
}

fn check_diagnostic(path: &std::path::Path, mode: &str, context: &str) {
    let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .args([mode, "-t", "1"])
        .arg(path)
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
        assert!(diagnostic_contains_path(&diagnostic, path), "{diagnostic}");
    }
    assert!(!diagnostic.contains("SECRET_SENTINEL"), "{diagnostic}");
    assert!(!diagnostic.contains("7315802492301441"), "{diagnostic}");
    assert!(!diagnostic.contains("Servers ready"), "{diagnostic}");
}

fn reject_fallback(
    path: &std::path::Path,
    directory: &tempfile::TempDir,
    upstream: &std::net::TcpListener,
    base: &Value,
    check: Option<Value>,
) {
    let mut config = base.clone();
    if let Some(check) = check {
        config[2]["health_check"] = check;
    }
    reject_removed_group(path, directory, upstream, &config);
}

fn reject_removed_group(
    path: &std::path::Path,
    directory: &tempfile::TempDir,
    upstream: &TcpListener,
    config: &Value,
) {
    let expected = "invalid_config_field at /groups/removed";
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(config).unwrap(),
    )
    .unwrap();
    for mode in ["check", "--dry-run", "--no-reload"] {
        let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
            .args([mode, "-t", "1"])
            .arg(path)
            .output()
            .unwrap();
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{mode}: {diagnostic}");
        assert!(diagnostic.contains(expected), "{mode}: {diagnostic}");
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
        assert_eq!(upstream.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
    }
}

fn check_native(path: &std::path::Path, input: &str, failure: Option<&str>) {
    std::fs::write(path, input).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .arg("check")
        .arg(path)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.success(), failure.is_none(), "{stderr}");
    if let Some(expected) = failure {
        assert!(stderr.contains(expected), "{stderr}");
    }
}

const NATIVE_CASES: [(&str, Option<&str>); 7] = [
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
];
