use super::*;
use crate::config::ValidatedConfigs;
use crate::resources::ResourceScope;
use crate::socket_util::EgressSockets;
use serde_json::Value;
use tokio::net::UdpSocket;
use tokio::time::{Duration, timeout};

fn scope() -> Arc<ResourceScope> {
    crate::resources::test_support::new_scope(Default::default())
}

async fn socket() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").await.unwrap()
}

fn url(socket: &UdpSocket) -> String {
    format!("udp://{}", socket.local_addr().unwrap())
}

async fn respond(socket: &UdpSocket, name: &str, id: u8) {
    let mut buffer = [0; 2048];
    let (size, peer) = socket.recv_from(&mut buffer).await.unwrap();
    let data = &buffer[..size];
    let request = message::decode(data).unwrap();
    assert_eq!(request.queries[0].name.to_ascii(), name);
    socket
        .send_to(&reply(id, data).unwrap(), peer)
        .await
        .unwrap();
}

fn split_tun() -> ValidatedConfigs {
    let mut document = fixture(document());
    let tun = crate::config::test_support::tun_config_for_platform(json!({
        "device_fd":42, "address":"10.233.0.1", "dns_hijack":true
    }));
    document["inbounds"] = json!({"vpn":{"tun":tun,"routing":"main"}});
    let raw = crate::config::load_config_str(&document.to_string()).unwrap();
    let config = crate::config::create_server_configs(raw).unwrap();
    let [crate::config::ResolvedConfig::TunServer(tun)] = config.configs.as_slice() else {
        panic!("expected one TUN inbound");
    };
    assert_eq!(tun.dns_hijack, Some(true));
    assert!(tun.dns.is_none());
    config
}

#[tokio::test]
async fn complete_split_tun_does_not_require_system_discovery_during_start_or_reload() {
    let resources = scope();
    let mut previous = None;
    for _ in 0..2 {
        let config = split_tun();
        let groups = config.dns_groups;
        assert!(!builder::uses_system(None, &groups));
        check_interception(&config.configs, &groups, &EgressSockets::Standalone)
            .await
            .unwrap();
        let registry =
            build_dns_registry_reusing(groups, config.global_limits, previous.as_ref(), &resources)
                .await
                .unwrap();
        previous = Some(registry);
    }
}

#[test]
fn missing_role_or_reachable_system_still_requires_discovery() {
    for role in [DnsRole::Direct, DnsRole::Routing, DnsRole::Proxy] {
        let mut groups = split_tun().dns_groups;
        for group in &mut groups {
            group.policy.roles.retain(|entry| *entry != role);
        }
        assert!(builder::uses_system(None, &groups));
    }
    let mut dns = document();
    dns["groups"]["a"]["servers"] = json!("system");
    let groups = compile(dns).unwrap().dns_groups;
    assert!(builder::uses_system(None, &groups));
}

fn failover_dns(bootstrap: &UdpSocket, good: &UdpSocket, bad_first: bool) -> Value {
    let bad = json!({"url":"udp://unavailable.example", "bootstrap_url":"bootstrap"});
    let ok = json!({"url":url(good)});
    let servers = if bad_first {
        vec![bad, ok]
    } else {
        vec![ok, bad]
    };
    json!({"groups":{
        "bootstrap":{"servers":{"url":url(bootstrap),"ip_strategy":"ipv4_only"}},
        "applications":{"servers":servers}
    }})
}

#[tokio::test]
async fn upstream_bootstrap_failure_is_local_to_the_selected_candidate() {
    timeout(Duration::from_secs(8), exercise_fallback())
        .await
        .unwrap();
}

async fn exercise_fallback() {
    let bootstrap = socket().await;
    let good = socket().await;
    let resources = scope();
    let mut previous = None;
    for bad_first in [false, true] {
        let config = compile(failover_dns(&bootstrap, &good, bad_first)).unwrap();
        let groups = config.dns_groups;
        let registry =
            build_dns_registry_reusing(groups, config.global_limits, previous.as_ref(), &resources)
                .await
                .unwrap();
        let resolver = registry.get_by_name("applications").unwrap();
        assert!(bootstrap.try_recv(&mut [0; 512]).is_err());
        exchange(&resolver, &bootstrap, &good, bad_first).await;
        previous = Some(registry);
    }
}

async fn exchange(resolver: &Handle, bootstrap: &UdpSocket, good: &UdpSocket, bad_first: bool) {
    let query = resolver.exchange(request("service.example", RecordType::A));
    let service = async {
        if bad_first {
            respond(bootstrap, "unavailable.example.", 0).await;
        }
        respond(good, "service.example.", 31).await;
    };
    let (result, ()) = tokio::join!(query, service);
    let response = message::decode(&result.unwrap()).unwrap();
    assert_eq!(response.answers[0].data, ip_data(RecordType::A, 31));
    assert!(bootstrap.try_recv(&mut [0; 512]).is_err());
}

#[tokio::test]
async fn invalid_backup_url_still_fails_prepare() {
    let mut groups = compile(document()).unwrap().dns_groups;
    let mut broken = groups[0].specs[0].clone();
    broken.url = "bad://invalid".to_string();
    groups[0].specs.push(broken);
    assert!(build_dns_registry(groups, &scope()).await.is_err());
}

#[cfg(all(any(unix, windows), any(feature = "wireguard", feature = "amneziawg")))]
mod wireguard {
    use super::*;
    use crate::tcp::chain_builder::ClientTransportFactory;
    use crate::thread_util::WorkerCount;

    async fn resolver(peer: &UdpSocket, edge: &UdpSocket) -> Handle {
        let mut config = compile(json!({
            "proxy_bootstrap":"edge",
            "groups":{"edge":{"servers":{"url":url(edge),"ip_strategy":"ipv4_only"}}}
        }))
        .unwrap();
        config.wireguard_bootstrap_dns = Some(peer.local_addr().unwrap());
        let resources = scope();
        let clock = Arc::default();
        let factory = ClientTransportFactory::new(
            &resources,
            WorkerCount::STANDALONE,
            &clock,
            &EgressSockets::Standalone,
        );
        wireguard_endpoint_resolver(&config, &[], &factory)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn wireguard_peer_and_carrier_use_independent_bootstraps() {
        timeout(Duration::from_secs(5), check_answers())
            .await
            .unwrap();
    }

    async fn check_answers() {
        let peer = socket().await;
        let edge = socket().await;
        let wireguard = resolver(&peer, &edge).await;
        let carrier = wireguard.proxy_bootstrap().unwrap();
        let name = NetLocation::from_str("edge.test:443", None).unwrap();
        let (ips, ()) = tokio::join!(
            carrier.resolve_location(&name),
            respond(&edge, "edge.test.", 42)
        );
        assert_eq!(ips.unwrap(), [address(42, 443)]);
        assert!(peer.try_recv(&mut [0; 512]).is_err());
        let replies = async {
            respond(&peer, "edge.test.", 41).await;
            respond(&peer, "edge.test.", 41).await;
        };
        let (ips, ()) = tokio::join!(wireguard.resolve_location(&name), replies);
        assert!(ips.unwrap().contains(&address(41, 443)));
        assert!(edge.try_recv(&mut [0; 512]).is_err());
    }
}
