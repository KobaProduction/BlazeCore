use super::*;

pub(super) async fn verified() {
    let expected = include_str!("../../../fixtures/rule_sets/singbox.json").replace("\r\n", "\n");
    for refresh in [false, true] {
        check_source(refresh, &expected).await;
    }
}

const URL: &str = "https://raw.githubusercontent.com/KobaProduction/BlazeCore/000be9209a0956522cba7531de270bbca9a4032e/tests/fixtures/rule_sets/singbox.json";

async fn check_source(refresh: bool, expected: &str) {
    let dir = directory();
    let path = dir.path().join("config.json");
    let cache = dir.path().join("cache/rules.json");
    let echo = blazecore_test_support::test_servers::start_tcp_stream_echo_server("127.0.0.1", 0)
        .await
        .unwrap();
    let (hit_reservation, hit) = crate::reserve_address();
    let (miss_reservation, miss) = crate::reserve_address();
    write_source(&path, hit, miss, echo.local_addr());
    prepare_cache(&cache, refresh);
    drop((hit_reservation, miss_reservation));
    let mut child = start_verified(&path, refresh).await;
    assert_installed(&cache, expected, &dir);
    roundtrip(&mut TcpStream::connect(hit).await.unwrap()).await;
    blocked(miss).await;
    child.signal(libc::SIGTERM);
    assert!(child.exit().await.success());
    assert!(command(&path, &["--dry-run"]).await.status.success());
}

fn write_source(
    path: &std::path::Path,
    hit: std::net::SocketAddr,
    miss: std::net::SocketAddr,
    echo: std::net::SocketAddr,
) {
    let mut value = vec![serde_json::json!({"global_settings": {"rule_cache_dir": "./cache"}})];
    for (address, target) in [(hit, "192.0.2.1:443"), (miss, "198.51.100.1:443")] {
        value.push(serde_json::json!({
            "address": address.to_string(),
            "protocol": {"type": "forward", "target": target},
            "rules": [
                {"masks": {"url": URL, "path": "cache/rules.json", "update_interval": "7d",
                 "download": {"client_chain": "direct", "bootstrap_url": "system"}},
                 "no_resolve": true, "override_address": echo.to_string()},
                "block-all"
            ]
        }));
    }
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(&value).unwrap(),
    )
    .unwrap();
}

fn prepare_cache(cache: &std::path::Path, refresh: bool) {
    if refresh {
        cached(cache, BLOCK);
        std::fs::File::open(cache)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(8 * 86400))
            .unwrap();
    }
}

async fn start_verified(path: &std::path::Path, refresh: bool) -> Process {
    let mut child = Process::start(path, &["--no-reload"]);
    if refresh {
        child.wait_for("Servers ready").await;
    }
    child
        .wait_for_timeout("Servers ready", Duration::from_secs(130))
        .await;
    child
}

fn assert_installed(cache: &std::path::Path, expected: &str, dir: &tempfile::TempDir) {
    assert_eq!(std::fs::read(cache).unwrap(), expected.as_bytes());
    assert_eq!(std::fs::metadata(cache).unwrap().mode() & 0o777, 0o600);
    assert!(
        !dir.path()
            .join("cache/rules.json.blazecore-update.tmp")
            .exists()
    );
}
