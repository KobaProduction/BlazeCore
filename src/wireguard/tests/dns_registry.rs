use super::*;
use serde_json::{Value, json};
async fn inactive(
    raw: &Value,
    peer: &UdpSocket,
    running: &mut Running,
    resources: &Arc<ResourceScope>,
) {
    let mut configs = validate(&serde_json::to_string(raw).unwrap()).unwrap();
    assert!(configs.wireguard_endpoints.is_empty());
    let prepared = Prepared::new(&mut configs, resources).await.unwrap();
    let mut dns = crate::dns::build_dns_registry(configs.dns_groups, resources)
        .await
        .unwrap();

    prepared.start(&mut dns, running).await.unwrap();
    let mut packet = [0; 2048];
    assert!(
        tokio::time::timeout(Duration::from_millis(1100), peer.recv(&mut packet))
            .await
            .is_err()
    );
    running.stop().await;
}
async fn active(
    raw: &Value,
    peer: &UdpSocket,
    running: &mut Running,
    resources: &Arc<ResourceScope>,
) {
    let mut packet = [0; 2048];
    let mut configs = validate(&serde_json::to_string(raw).unwrap()).unwrap();
    let prepared = Prepared::new(&mut configs, resources).await.unwrap();
    let mut dns = crate::dns::build_dns_registry(configs.dns_groups, resources)
        .await
        .unwrap();
    prepared.start(&mut dns, running).await.unwrap();
    let length = tokio::time::timeout(Duration::from_secs(3), peer.recv(&mut packet))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(length, 148);
    assert_eq!(&packet[..4], &[1, 0, 0, 0]);
    running.stop().await;
}
#[tokio::test]
async fn wireguard_unused_dns_groups_do_not_contact_peers() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    tokio::time::timeout(Duration::from_secs(10), async {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut client = config::client(peer.local_addr().unwrap().port());
        client["client_chains"][0]["protocol"]["persistent_keepalive"] = json!(1);
        let mut raw = json!([
            client,
            {"dns_group": "tunnel", "dns_servers": [{"url": "tcp://192.0.2.53", "client_chain": "wg"}]},
            {"address": "0.0.0.0:1080", "protocol": {"type": "socks"}},
        ]);
let mut running=Running::default();
inactive(&raw,&peer,&mut running,&resources).await;
        raw[2]["dns"] = json!({"servers": "tunnel"});
active(&raw,&peer,&mut running,&resources).await;
    })
    .await
    .unwrap();
}

fn registry_config(port: u16, dns_port: u16) -> ValidatedConfigs {
    let mut raw: serde_json::Value = serde_json::from_str(&pair_config(port)).unwrap();
    raw[2]["dns"] = json!({"servers": "tunnel"});
    raw.as_array_mut().unwrap().push(json!({
        "dns_group": "tunnel",
        "dns_servers": [{
            "url": format!("tcp://127.0.0.1:{dns_port}"),
            "ip_strategy": "ipv4_only",
            "client_chain": "client",
        }],
    }));
    validate(&raw.to_string()).unwrap()
}
async fn serve(listener: TcpListener) {
    loop {
        let (mut stream, _) = listener.accept().await.unwrap();
        let length = stream.read_u16().await.unwrap() as usize;
        let mut bytes = vec![0; length];
        stream.read_exact(&mut bytes).await.unwrap();
        let bytes = dns_answer(&bytes);
        stream.write_u16(bytes.len() as u16).await.unwrap();
        stream.write_all(&bytes).await.unwrap();
        stream.shutdown().await.unwrap();
    }
}
async fn check_live(registry: DnsRegistry) {
    let resolver = registry.get_by_name("tunnel").unwrap();
    let answer = resolver
        .resolve_location(&NetLocation::from_str("registry.test:443", None).unwrap())
        .await
        .unwrap();
    assert_eq!(answer[0], "192.0.2.42:443".parse().unwrap());
}
async fn check_stopped(configs: ValidatedConfigs, resources: &Arc<ResourceScope>) {
    let dns = crate::dns::build_dns_registry(configs.dns_groups, resources)
        .await
        .unwrap();
    assert!(
        dns.get_by_name("tunnel")
            .unwrap()
            .resolve_location(&NetLocation::from_str("after-stop.test:443", None).unwrap())
            .await
            .is_err()
    );
}
async fn check_generation(
    prepared: &Prepared,
    mut dns: DnsRegistry,
    configs: ValidatedConfigs,
    resources: &Arc<ResourceScope>,
) {
    let mut running = Running::default();
    prepared.start(&mut dns, &mut running).await.unwrap();
    check_live(dns).await;
    let next = crate::dns::build_dns_registry(configs.dns_groups.clone(), resources)
        .await
        .unwrap();
    check_live(next).await;
    running.stop().await;
    check_stopped(configs, resources).await;
}
async fn registry(resources: &Arc<ResourceScope>) {
    let reservation = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let port = reservation.local_addr().unwrap().port();
    let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let dns_port = listener.local_addr().unwrap().port();
    let mut configs = registry_config(port, dns_port);
    let prepared = Prepared::new(&mut configs, resources).await.unwrap();
    let dns = crate::dns::build_dns_registry(configs.dns_groups.clone(), resources)
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err()
    );
    let mut servers = JoinSet::new();
    servers.spawn(serve(listener));
    drop(reservation);
    check_generation(&prepared, dns, configs, resources).await;
}
#[tokio::test]
async fn wireguard_dns_registry_prepares_inactive_generation_handles() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    tokio::time::timeout(Duration::from_secs(10), registry(&resources))
        .await
        .unwrap();
}
