use super::*;
use crate::resources::ResourceScope;
use serde_json::json;
use tokio::net::UdpSocket;

pub(super) async fn live() {
    if std::env::var_os("BLAZECORE_DNS_ADMISSION_TEST_CHILD").is_none() {
        blazecore_test_support::isolated::run_isolated(
            "dns::builder::tests::dns_bootstrap_uses_live_quic_admission_before_activation",
            "BLAZECORE_DNS_ADMISSION_TEST_CHILD",
            "1",
        );
        return;
    }
    exercise().await;
}
async fn exercise() {
    let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = blackhole.local_addr().unwrap();
    let live = GlobalLimits {
        quic_memory_bytes: Some(1),
        ..Default::default()
    };
    let candidate = GlobalLimits {
        quic_memory_bytes: Some(64 << 20),
        ..live
    };
    let resources = crate::resources::test_support::new_scope(live);
    for server in cases(address) {
        check(server, candidate, &resources).await;
        assert_eq!(resources.limits().quic_memory_bytes, live.quic_memory_bytes);
        assert!(blackhole.try_recv(&mut [0; 1500]).is_err());
    }
}
fn cases(address: std::net::SocketAddr) -> [serde_json::Value; 2] {
    [
        json!({"url": format!("h3://{address}/dns-query")}),
        json!({"url": "tcp://127.0.0.1", "client_chain": {
            "address": address.to_string(), "transport": "quic", "protocol": {"type": "socks"}
        }}),
    ]
}
fn groups(mut server: serde_json::Value) -> Vec<ExpandedDnsGroup> {
    server["timeout_secs"] = json!(1);
    server["attempts"] = json!(1);
    let document = json!({"version": 1, "dns": {"groups": {
        "bootstrap": {"servers": [server]},
        "candidate": {"servers": [{"url": "https://candidate.test/dns-query",
            "bootstrap_url": "bootstrap"}]}
    }}});
    let config = crate::config::load_config_str(&document.to_string()).unwrap();
    let validated = crate::config::create_server_configs(config).unwrap();
    validated.dns_groups
}
async fn check(server: serde_json::Value, candidate: GlobalLimits, resources: &Arc<ResourceScope>) {
    let groups = groups(server);
    let rejected = resources.snapshot().quic_buffer_bytes.rejected;
    let registry = build_dns_registry_with_limits(groups, candidate, resources)
        .await
        .unwrap();
    assert_eq!(resources.snapshot().quic_buffer_bytes.rejected, rejected);
    let resolver = registry.get_by_name("candidate").unwrap();
    let target = crate::address::NetLocation::from_str("app.test:80", None).unwrap();
    let query = resolver.resolve_location(&target);
    assert!(
        tokio::time::timeout(Duration::from_secs(5), query)
            .await
            .unwrap()
            .is_err()
    );
    assert!(resources.snapshot().quic_buffer_bytes.rejected > rejected);
    assert_eq!(resources.snapshot().quic_buffer_bytes.active, 0);
}
pub(super) async fn prepared() {
    if std::env::var_os("BLAZECORE_DNS_CANDIDATE_TEST_CHILD").is_none() {
        blazecore_test_support::isolated::run_isolated(
            "dns::builder::tests::prepared_dns_chains_use_candidate_quic_windows",
            "BLAZECORE_DNS_CANDIDATE_TEST_CHILD",
            "1",
        );
        return;
    }
    let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let config = config(&blackhole);
    let resources = crate::resources::test_support::new_scope(GlobalLimits {
        quic_memory_bytes: Some(1 << 20),
        ..Default::default()
    });
    for window in [65536, 131072] {
        inspect(&blackhole, &config, &resources, window).await;
    }
}
fn config(blackhole: &UdpSocket) -> String {
    serde_json::json!({"version": 1, "dns": {"groups": {
        "candidate": {"servers": [{
            "url": "tcp://127.0.0.1",
            "client_chain": {"address": blackhole.local_addr().unwrap().to_string(),
                "transport": "quic", "protocol": {"type": "socks"}}
        }]}
    }}})
    .to_string()
}
async fn inspect(
    blackhole: &UdpSocket,
    config: &str,
    resources: &Arc<ResourceScope>,
    window: usize,
) {
    let previous = resources.limits();
    let candidate = GlobalLimits {
        quic_receive_window: window,
        quic_send_window: window,
        quic_stream_window: 16384,
        ..previous
    };
    let registry = registry(config, resources, candidate).await;
    assert_eq!(
        resources.limits().quic_receive_window,
        previous.quic_receive_window
    );
    look_up(&registry, blackhole, resources, window).await;
    drop(registry);
    wait_release(resources).await;
    resources.configure(candidate).unwrap();
    while blackhole.try_recv(&mut [0; 1500]).is_ok() {}
}
async fn registry(
    config: &str,
    resources: &Arc<ResourceScope>,
    candidate: GlobalLimits,
) -> DnsRegistry {
    let configs =
        crate::config::create_server_configs(crate::config::load_config_str(config).unwrap())
            .unwrap();
    build_dns_registry_with_limits(configs.dns_groups, candidate, resources)
        .await
        .unwrap()
}
async fn look_up(
    registry: &DnsRegistry,
    blackhole: &UdpSocket,
    resources: &Arc<ResourceScope>,
    window: usize,
) {
    let resolver = registry.get_by_name("candidate").unwrap();
    let target = crate::address::NetLocation::from_str("candidate.test:80", None).unwrap();
    let lookup = resolver.resolve_location(&target);
    tokio::pin!(lookup);
    let mut packet = [0; 1500];
    tokio::select! {
        _result = &mut lookup => panic!("lookup completed before QUIC packet: {_result:?}"),
        _result = tokio::time::timeout(std::time::Duration::from_secs(2), blackhole.recv(&mut packet)) => { _result.unwrap().unwrap(); }
    }
    assert_eq!(
        resources.snapshot().quic_buffer_bytes.active,
        window * 2 + (512 << 10)
    );
}
async fn wait_release(resources: &Arc<ResourceScope>) {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while resources.snapshot().quic_buffer_bytes.active != 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}
