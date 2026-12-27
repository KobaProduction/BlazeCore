use super::*;
use crate::config::test_support::tun_config_for_platform;
pub(super) async fn collisions() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let paths = [path.to_str().unwrap().to_owned()];
    let live = live(&path, &paths).await;
    let context = live
        .dns
        .get_by_name("fake")
        .unwrap()
        .fake_dns_context()
        .unwrap();
    let ip = context.allocate("before.example", false).unwrap();
    check_retained(&path, &paths, &live).await;
    assert_eq!(
        context.restore(ip).unwrap().as_deref(),
        Some("before.example")
    );
    context.allocate("after.example", false).unwrap();
}
async fn live(path: &Path, paths: &[String]) -> PreparedServers {
    let tun = tun_config_for_platform(
        json!({"device_name": "tun0", "device_fd": 42, "address": "10.99.0.1"}),
    );
    let mut document = inbound_document(json!({"tun": tun}), direct_policy(json!([])));
    document["dns"] = json!({"groups": {"fake": {"servers": "udp://127.0.0.1:9", "fake_ip": {
        "ipv4_range": "198.18.0.0/29", "ipv6_range": "2001:2::/125", "max_entries": 5
    }}}});
    std::fs::write(path, document.to_string()).unwrap();
    prepare(paths, None).await.unwrap()
}
async fn check_retained(path: &Path, paths: &[String], live: &PreparedServers) {
    for config in [
        json!({"version": 1, "dns": {"groups": {"fake": {"servers": "udp://127.0.0.1:9", "fake_ip": false}}}}),
        json!({"version": 1}),
    ] {
        std::fs::write(path, config.to_string()).unwrap();
        let retained = prepare(paths, Some(live)).await.unwrap();
        for field in ["address", "destination"] {
            check_field(path, paths, &retained, field).await;
        }
    }
}
async fn check_field(path: &Path, paths: &[String], retained: &PreparedServers, field: &str) {
    for (endpoint, allowed) in [
        ("198.18.0.5", false),
        ("::ffff:198.18.0.5", false),
        ("2001:2::5", false),
        ("198.18.0.1", true),
        ("::ffff:198.18.0.1", true),
        ("2001:2::1", true),
        ("10.99.0.1", true),
    ] {
        if cfg!(windows) && (field == "destination" || endpoint.starts_with("::ffff:")) {
            continue;
        }
        check_address(path, paths, retained, field, endpoint, allowed).await;
    }
}
async fn check_address(
    path: &Path,
    paths: &[String],
    retained: &PreparedServers,
    field: &str,
    endpoint: &str,
    allowed: bool,
) {
    let mut fields = json!({"device_name":"tun0", "device_fd":42});
    fields[field] = endpoint.into();
    let tun = tun_config_for_platform(fields);
    let document = inbound_document(json!({"tun": tun}), direct_policy(json!([])));
    std::fs::write(path, document.to_string()).unwrap();
    load_validated(paths, &mut |_, _, _| {}).await.unwrap();
    let result = prepare(paths, Some(retained)).await;
    if allowed {
        result.unwrap();
    } else {
        let error = result.err().expect("retained TUN collision accepted");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(
            error.to_string().contains("TUN interface/gateway"),
            "{error}"
        );
    }
}
