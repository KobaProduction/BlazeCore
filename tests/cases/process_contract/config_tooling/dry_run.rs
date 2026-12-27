use super::*;
#[cfg(target_os = "linux")]
use serde_json::json;

pub(super) fn side_effects() {
    let directory = tempfile::Builder::new()
        .prefix("config'OConnor-")
        .tempdir()
        .unwrap();
    let groups = directory.path().join("groups.json");
    let server = directory.path().join("server.json");
    let cache = directory.path().join("selectors.db");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream = nonblocking_upstream();
    let address = listener.local_addr().unwrap();
    write_groups(&groups, &cache, &upstream);
    for mode in ["check", "--dry-run"] {
        for (chain, expected) in [("outbound", 0), ("missing-group", 1)] {
            write_server(&server, address, chain);
            assert_status(&groups, &server, mode, expected);
            assert!(!cache.exists());
            assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 2);
            assert_eq!(upstream.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
        }
    }
}

fn nonblocking_upstream() -> std::net::TcpListener {
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    upstream.set_nonblocking(true).unwrap();
    upstream
}

fn write_groups(
    groups: &std::path::Path,
    cache: &std::path::Path,
    upstream: &std::net::TcpListener,
) {
    std::fs::write(
        groups,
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
}

#[cfg(target_os = "linux")]
pub(super) fn managed() {
    let directory = tempfile::tempdir().unwrap();
    let managed = directory.path().join("managed.json");
    std::fs::write(
        &managed,
        include_str!("../../../../examples/tun_desktop.json"),
    )
    .unwrap();
    let listener = directory.path().join("listener.json");
    for mode in ["check", "--dry-run"] {
        for (document, valid) in managed_cases(&directory) {
            validate_managed(&managed, &listener, mode, document, valid);
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) fn cleanup() {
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
            check_cleanup(&directory, &path, mode, config, expected);
        }
    }
}

fn write_server(server: &std::path::Path, address: std::net::SocketAddr, chain: &str) {
    std::fs::write(
        server,
        serde_json::json!({
            "version":1,
            "inbounds":{"entry":{"listen":address, "protocol":{"type":"socks"},"routing":"main"}},
            "routing":{"main":{"default":{"type":"route","target":chain}}}
        })
        .to_string(),
    )
    .unwrap();
}

fn assert_status(groups: &std::path::Path, server: &std::path::Path, mode: &str, expected: i32) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_blazecore"));
    command.args([mode, "-t", "1"]);
    if mode == "check" {
        command.arg("--config").arg(groups).arg("-c").arg(server);
    } else {
        command.args([groups, server]);
    }
    let output = command.output().unwrap();
    let diagnostic = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(expected), "{diagnostic}");
    if expected == 1 {
        assert!(diagnostic.contains("/routing/main/default"), "{diagnostic}");
    }
}

#[cfg(target_os = "linux")]
fn validate_managed(
    managed: &std::path::Path,
    listener: &std::path::Path,
    mode: &str,
    document: serde_json::Value,
    valid: bool,
) {
    std::fs::write(listener, document.to_string()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .args([mode, "-t", "1"])
        .args([managed, listener])
        .output()
        .unwrap();
    let diagnostic = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.status.success(), valid, "{diagnostic}");
    if !valid {
        check_manual(listener, mode, &diagnostic);
    }
}

#[cfg(target_os = "linux")]
fn management(binding: serde_json::Value) -> serde_json::Value {
    let mut listener = binding;
    listener["secret"] = "test".into();
    json!({"version":1,"management":{"listeners":{"extra":listener}}})
}

#[cfg(target_os = "linux")]
fn inbound(listen: serde_json::Value) -> serde_json::Value {
    json!({"version":1,"inbounds":{"extra":{
        "listen":listen,"protocol":{"type":"socks"},"routing":"extra"
    }},"routing":{"extra":{"default":{"type":"reject"}}}})
}

#[cfg(target_os = "linux")]
fn check_cleanup(
    directory: &tempfile::TempDir,
    path: &std::path::Path,
    mode: &str,
    config: &str,
    expected: i32,
) {
    std::fs::write(path, config).unwrap();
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

#[cfg(target_os = "linux")]
fn check_manual(listener: &std::path::Path, mode: &str, diagnostic: &str) {
    assert!(
        diagnostic.contains("managed TUN requires literal listener addresses"),
        "{diagnostic}"
    );
    let output = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .args([mode, "-t", "1"])
        .arg(listener)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "manual listeners must still accept hostnames"
    );
}

#[cfg(target_os = "linux")]
fn managed_cases(directory: &tempfile::TempDir) -> [(serde_json::Value, bool); 7] {
    [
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
    ]
}
