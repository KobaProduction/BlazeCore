use super::*;
use blazecore_test_support::test_servers::start_tcp_stream_echo_server;
use serde_json::Value;

pub(super) async fn recover() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.json");
    let list = dir.path().join("list.json");
    let echo = start_tcp_stream_echo_server("0.0.0.0", 0).await.unwrap();
    let address = available_address();
    let config = recovery_config(address, echo.local_addr());
    source(&list, false);
    save(&config_path, &config);
    let mut process = Process::start(&config_path, &[]);
    process.wait_for("Servers ready").await;
    let mut established = TcpStream::connect(address).await.unwrap();
    roundtrip(&mut established).await;
    corrupt(&list, &mut process, &mut established, address, &config_path).await;
    missing(config, &config_path, &mut process, address, &dir).await;
    roundtrip(&mut established).await;
    process.signal(libc::SIGTERM);
    assert!(process.exit().await.success());
}

async fn corrupt(
    list: &std::path::Path,
    process: &mut Process,
    established: &mut tokio::net::TcpStream,
    address: std::net::SocketAddr,
    config_path: &std::path::Path,
) {
    source(list, true);
    process.wait_for("Servers ready").await;
    blocked(address).await;
    roundtrip(established).await;

    std::fs::write(list, "corrupt").unwrap();
    process.wait_for("Reload rejected").await;
    blocked(address).await;
    roundtrip(established).await;
    check_config(config_path, Some("rule source group deny"));
}

async fn missing(
    mut config: serde_json::Value,
    config_path: &std::path::Path,
    process: &mut Process,
    address: std::net::SocketAddr,
    dir: &tempfile::TempDir,
) {
    config[1]["rules"] = json!(["missing/new.json"]);
    save(config_path, &config);
    process.wait_for("Reload rejected").await;
    blocked(address).await;
    std::fs::create_dir(dir.path().join("missing")).unwrap();
    source(&dir.path().join("missing/new.json"), false);
    process.wait_for("Servers ready").await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
}

pub(super) async fn symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.json");
    let (denied, link) = prepare_links(&dir);
    let echo = start_tcp_stream_echo_server("0.0.0.0", 0).await.unwrap();
    let address = available_address();
    let config = symlink_config(address, echo.local_addr());
    save(&config_path, &config);
    let mut process = Process::start(&config_path, &[]);
    process.wait_for("Servers ready").await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    retarget(&dir, &denied, &link, &mut process, address).await;
    process.signal(libc::SIGTERM);
    assert!(process.exit().await.success());
}

fn prepare_links(dir: &tempfile::TempDir) -> (std::path::PathBuf, std::path::PathBuf) {
    let allowed = dir.path().join("allowed.json");
    let denied = dir.path().join("denied.json");
    let link = dir.path().join("list.json");
    source(&allowed, false);
    source(&denied, true);
    std::os::unix::fs::symlink(&allowed, &link).unwrap();
    (denied, link)
}

async fn retarget(
    dir: &tempfile::TempDir,
    denied: &std::path::Path,
    link: &std::path::Path,
    process: &mut Process,
    address: std::net::SocketAddr,
) {
    std::os::unix::fs::symlink(denied, dir.path().join("next")).unwrap();
    std::fs::rename(dir.path().join("next"), link).unwrap();
    process.wait_for("Servers ready").await;
    blocked(address).await;
    source(&dir.path().join("replacement"), false);
    std::fs::rename(dir.path().join("replacement"), denied).unwrap();
    process.wait_for("Servers ready").await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
}

pub(super) async fn nested() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.json");
    let list = dir.path().join("list.json");
    source(&list, false);
    let echo = start_tcp_stream_echo_server("0.0.0.0", 0).await.unwrap();
    let (listener, address) = reserve_address();
    let (nested_listener, nested_address) = reserve_address();
    let (client_listener, client_address) = reserve_address();
    let config = nested_config(address, nested_address, client_address, echo.local_addr());
    save(&config_path, &config);
    drop(listener);
    drop(nested_listener);
    drop(client_listener);
    let mut process = start_nested(&config_path, address, client_address, &list).await;
    reject_nested(config, &config_path, &mut process, address, client_address).await;
    repair_nested(&dir, &list, &mut process, address, client_address).await;
}

async fn start_nested(
    config_path: &std::path::Path,
    address: std::net::SocketAddr,
    client_address: std::net::SocketAddr,
    list: &std::path::Path,
) -> Process {
    let mut process = Process::start(config_path, &[]);
    process.wait_for("Servers ready").await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    blocked(client_address).await;
    source(list, true);
    process.wait_for("Servers ready").await;
    blocked(address).await;
    roundtrip(&mut TcpStream::connect(client_address).await.unwrap()).await;
    process
}

async fn reject_nested(
    mut config: serde_json::Value,
    config_path: &std::path::Path,
    process: &mut Process,
    address: std::net::SocketAddr,
    client_address: std::net::SocketAddr,
) {
    config[1]["protocol"]["targets"][0]["override_rules"][0]["masks"]["not"]["path"] =
        json!("missing/nested.json");
    save(config_path, &config);
    process.wait_for("Reload rejected").await;
    blocked(address).await;
    roundtrip(&mut TcpStream::connect(client_address).await.unwrap()).await;
    check_config(config_path, Some("nested.json"));
}

async fn repair_nested(
    dir: &tempfile::TempDir,
    list: &std::path::Path,
    process: &mut Process,
    address: std::net::SocketAddr,
    client_address: std::net::SocketAddr,
) {
    std::fs::create_dir(dir.path().join("missing")).unwrap();
    source(&dir.path().join("missing/nested.json"), false);
    process.wait_for("Servers ready").await;
    blocked(address).await;
    blocked(client_address).await;
    source(list, false);
    process.wait_for("Servers ready").await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    blocked(client_address).await;
    source(&dir.path().join("missing/nested.json"), true);
    process.wait_for("Servers ready").await;
    roundtrip(&mut TcpStream::connect(client_address).await.unwrap()).await;
    process.signal(libc::SIGTERM);
    assert!(process.exit().await.success());
}

pub(super) async fn cyclic_source_recovers(with_remote: bool) {
    let dir = tempfile::tempdir().unwrap();
    let candidate_dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.json");
    let list = dir.path().join("list.json");
    source(&list, true);
    let loop_path = create_loop(&candidate_dir);
    let echo = start_tcp_stream_echo_server("0.0.0.0", 0).await.unwrap();
    let address = available_address();
    let mut config = cycle_config(address, &list, echo.local_addr());
    let cache_dir = write_cycle(&dir, with_remote, &mut config, &config_path);
    let mut process = start_cycle(&config_path, address).await;
    config[0]["rules"][0]["path"] = json!(loop_path);
    add_remote(&cache_dir, with_remote, &mut config, &dir);
    save(&config_path, &config);
    repair_loop(&mut process, address, &candidate_dir, &loop_path).await;
}

fn create_loop(candidate_dir: &tempfile::TempDir) -> std::path::PathBuf {
    let loop_path = candidate_dir.path().join("loop.json");
    let other = candidate_dir.path().join("other");
    std::os::unix::fs::symlink(&other, &loop_path).unwrap();
    std::os::unix::fs::symlink(&loop_path, &other).unwrap();
    loop_path
}

fn write_cycle(
    dir: &tempfile::TempDir,
    with_remote: bool,
    config: &mut serde_json::Value,
    config_path: &std::path::Path,
) -> std::path::PathBuf {
    let cache_dir = dir.path().canonicalize().unwrap().join("cache");
    if with_remote {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir(&cache_dir).unwrap();
        std::fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        config
            .as_array_mut()
            .unwrap()
            .push(json!({"global_settings": {"rule_cache_dir": cache_dir}}));
    }
    save(config_path, config);
    cache_dir
}

async fn start_cycle(config_path: &std::path::Path, address: std::net::SocketAddr) -> Process {
    let mut process = Process::start(config_path, &[]);
    process.wait_for("Servers ready").await;
    blocked(address).await;
    process
}

fn add_remote(
    cache_dir: &std::path::Path,
    with_remote: bool,
    config: &mut serde_json::Value,
    dir: &tempfile::TempDir,
) {
    if with_remote {
        use std::os::unix::fs::PermissionsExt;
        let cache = cache_dir.join("remote.json");
        source(&cache, true);
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o600)).unwrap();
        config.as_array_mut().unwrap().push(json!({
            "rule_source_group": "remote", "rules": [{
                "url": "http://127.0.0.1:1/rules.json", "path": cache,
                "download": {"client_chain": "direct", "bootstrap_url": "system"}
            }]
        }));
    }
}

async fn repair_loop(
    process: &mut Process,
    address: std::net::SocketAddr,
    candidate_dir: &tempfile::TempDir,
    loop_path: &std::path::Path,
) {
    process.wait_for("Reload rejected").await;
    blocked(address).await;
    let replacement = candidate_dir.path().join("replacement");
    source(&replacement, false);
    std::fs::rename(&replacement, loop_path).unwrap();
    process.wait_for("Servers ready").await;
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    process.signal(libc::SIGTERM);
    assert!(process.exit().await.success());
}

fn recovery_config(address: std::net::SocketAddr, target: std::net::SocketAddr) -> Value {
    json!([
        {"global_settings": {"reload_grace_secs": 60}},
        {"rule_source_group": "deny", "rules": ["list.json"]},
        {"address": address.to_string(), "protocol": {"type": "forward", "target": format!("127.0.0.1:{}", target.port())},
         "rules": [{"masks": {"rule_source_group": "deny"}, "action": "block"}, {"masks": {"any_destination": true}, "action": "allow"}]}
    ])
}

fn symlink_config(address: std::net::SocketAddr, target: std::net::SocketAddr) -> Value {
    json!([
        {"rule_source_group": "deny", "rules": [{"path": "list.json", "format": "singbox_json"}]},
        {"address": address.to_string(), "protocol": {"type": "forward", "target": format!("127.0.0.1:{}", target.port())},
         "rules": [{"masks": {"rule_source_group": "deny"}, "action": "block"}, {"masks": "0.0.0.0/0", "action": "allow"}]}
    ])
}

fn nested_config(
    address: std::net::SocketAddr,
    nested_address: std::net::SocketAddr,
    client_address: std::net::SocketAddr,
    target: std::net::SocketAddr,
) -> Value {
    json!([
        {"address": address.to_string(), "protocol": {"type": "forward", "target": format!("127.0.0.1:{}", target.port())},
         "rules": [{"masks": {"all": [{"path": "list.json"}, {"any_destination": true}]}, "action": "block"},
                   {"masks": "0.0.0.0/0"}]},
        {"address": nested_address.to_string(), "protocol": {"type": "websocket", "targets": [{
            "protocol": {"type": "socks"},
            "override_rules": [{"masks": {"not": {"path": "list.json"}}, "action": "block"}, "allow-all-direct"]
        }]}},
        {"address": client_address.to_string(),
         "protocol": {"type": "forward", "target": format!("127.0.0.1:{}", target.port())},
         "rules": [{"mask": "0.0.0.0/0", "client_chain": {
            "address": nested_address.to_string(),
            "protocol": {"type": "websocket", "protocol": {"type": "socks"}}
         }}]}
    ])
}

fn cycle_config(
    address: std::net::SocketAddr,
    list: &std::path::Path,
    target: std::net::SocketAddr,
) -> Value {
    json!([
        {"rule_source_group": "deny", "rules": [{"path": list, "format": "singbox_json"}]},
        {"address": address.to_string(), "protocol": {"type": "forward", "target": format!("127.0.0.1:{}", target.port())},
         "rules": [{"masks": {"rule_source_group": "deny"}, "action": "block"}, {"masks": {"any_destination": true}, "action": "allow"}]}
    ])
}
