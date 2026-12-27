use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use blazecore_test_support::certs::generate_test_cert_files;
use blazecore_test_support::port_helper::PortHelper;
use blazecore_test_support::socks5::{Socks5UdpAssociation, SocksDestination, encode_udp_datagram};
use blazecore_test_support::test_fixture::start_blazecore_server;
#[cfg(feature = "optional-peer-tests")]
use blazecore_test_support::test_fixture::start_singbox_server;
use blazecore_test_support::test_servers::start_udp_echo_server_with_suffix;
use hickory_resolver::proto::op::{Message, Query, ResponseCode};
use hickory_resolver::proto::rr::{Name, RData, RecordType};
use serde_json::json;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const UUID: &str = "b85798ef-e9dc-46a4-9a87-8da4499d36d0";

fn question(name: &str, kind: RecordType) -> Vec<u8> {
    let mut query = Message::query();
    query.metadata.id = 42;
    query.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
    query.to_vec().unwrap()
}

async fn send(
    association: &Socks5UdpAssociation,
    target: SocksDestination,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let request = encode_udp_datagram(&target, payload)?;
    association
        .socket()
        .send_to(&request, association.relay_addr())
        .await?;
    let mut bytes = [0; 65536];
    let (len, relay) = tokio::time::timeout(
        Duration::from_secs(5),
        association.socket().recv_from(&mut bytes),
    )
    .await??;
    assert_eq!(relay, association.relay_addr());
    let header = encode_udp_datagram(&target, b"")?;
    assert!(
        bytes[..len].starts_with(&header),
        "reply identity differs from wire destination {target:?}"
    );
    Ok(bytes[header.len()..len].to_vec())
}

async fn udp_case(protocol: &str) -> Result<()> {
    let mut tasks = tokio::task::JoinSet::new();
    let upstream = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
    let upstream_port = upstream.local_addr()?.port();
    let exchanges = Arc::new(AtomicUsize::new(0));
    let calls = exchanges.clone();
    tasks.spawn(upstream_server(upstream, calls));
    start_dns_case(protocol, upstream_port, &exchanges).await
}

async fn verify_udp_fake_dns(
    protocol: &str,
    client_port: u16,
    shared_port: u16,
    first_port: u16,
    exchanges: &AtomicUsize,
) -> Result<()> {
    let association = Socks5UdpAssociation::connect("127.0.0.1", client_port).await?;
    let initial = SocksDestination::Ip(SocketAddr::from(([127, 0, 0, 1], first_port)));
    assert_eq!(
        send(&association, initial, b"initial").await?,
        b"initial [FIRST]"
    );
    let shared = Socks5UdpAssociation::connect("127.0.0.1", shared_port).await?;
    let fake_addresses = assert_shared_fake_dns_mappings(&association, &shared).await?;
    check_upstream(&association, exchanges).await?;
    if protocol == "native" {
        assert_native_hostname_destinations(&association, &fake_addresses[0]).await?;
    }
    assert_eq!(exchanges.load(Ordering::SeqCst), 1);
    Ok(())
}

async fn check_upstream(
    association: &blazecore_test_support::socks5::Socks5UdpAssociation,
    exchanges: &AtomicUsize,
) -> Result<()> {
    use ResponseCode::{NXDomain, NoError, Refused};

    let target = SocksDestination::Ip("192.0.2.1:53".parse()?);
    for (name, kind, expected, calls) in [
        ("txt.example.", RecordType::TXT, Refused, 0),
        ("blocked.example.", RecordType::HTTPS, Refused, 0),
        ("first.example.", RecordType::TXT, NoError, 0),
        ("first.example.", RecordType::HTTPS, NXDomain, 1),
    ] {
        let reply = send(association, target.clone(), &question(name, kind)).await?;
        let message = Message::from_vec(&reply)?;
        assert_eq!(message.metadata.response_code, expected, "{name} {kind:?}");
        assert!(message.answers.is_empty());
        assert_eq!(exchanges.load(Ordering::SeqCst), calls);
    }
    Ok(())
}

#[cfg(feature = "optional-peer-tests")]
fn fake_dns_outbound(protocol: &str, ingress_port: u16) -> serde_json::Value {
    let mut outbound = json!({
        "type": if protocol.starts_with("uot") { "socks" } else if protocol == "h2mux" { "vless" } else { protocol },
        "tag":"out", "server":"127.0.0.1", "server_port":ingress_port
    });
    match protocol {
        "uot1" | "uot2" => {
            outbound["udp_over_tcp"] =
                json!({"enabled":true, "version":if protocol == "uot1" {1} else {2}})
        }
        "vless" | "vmess" | "h2mux" => configure_multiplexing(protocol, &mut outbound),
        "hysteria2" | "tuic" | "anytls" => configure_tls(protocol, &mut outbound),
        _ => unreachable!(),
    }
    outbound
}

#[cfg(feature = "optional-peer-tests")]
fn fake_dns_client_config(
    protocol: &str,
    ingress_port: u16,
    client_port: u16,
) -> serde_json::Value {
    let outbound = fake_dns_outbound(protocol, ingress_port);
    json!({
        "log":{"level":"warn"},
        "inbounds":[{"type":"socks", "listen":"0.0.0.0", "listen_port":client_port}],
        "outbounds":[outbound], "route":{"final":"out"}
    })
}

async fn assert_shared_fake_dns_mappings(
    association: &Socks5UdpAssociation,
    shared: &Socks5UdpAssociation,
) -> Result<Vec<SocksDestination>> {
    let mut fake_addresses = Vec::new();
    for name in ["first.example.", "second.example."] {
        let query = question(name, RecordType::A);
        let target = SocksDestination::Ip("198.18.0.1:53".parse()?);
        let reply = send(association, target, &query).await?;
        let response = Message::from_vec(&reply)?;
        assert_eq!(response.metadata.id, 42);
        let RData::A(address) = response.answers[0].data else {
            panic!("missing fake A answer")
        };
        let fake = SocksDestination::Ip(SocketAddr::new(IpAddr::V4(address.0), 9999));
        fake_addresses.push(fake);
    }
    check_mappings(association, shared, &fake_addresses).await?;
    Ok(fake_addresses)
}

async fn check_mappings(
    association: &Socks5UdpAssociation,
    shared: &Socks5UdpAssociation,
    fake_addresses: &[SocksDestination],
) -> Result<()> {
    for association in [association, shared] {
        for _ in 0..2 {
            for (target, suffix) in fake_addresses.iter().zip([" [FIRST]", " [SECOND]"]) {
                assert_eq!(
                    send(association, target.clone(), b"mapped").await?,
                    format!("mapped{suffix}").as_bytes()
                );
            }
        }
    }
    Ok(())
}

async fn assert_native_hostname_destinations(
    association: &Socks5UdpAssociation,
    first: &SocksDestination,
) -> Result<()> {
    // SOCKS itself must retain a hostname DNS destination without trying native DNS first.
    let SocksDestination::Ip(first) = first else {
        unreachable!()
    };
    assert_eq!(
        send(
            association,
            SocksDestination::Hostname(first.ip().to_string(), first.port()),
            b"encoded"
        )
        .await?,
        b"encoded [FIRST]"
    );
    bad_hostname_recovery(association).await
}

async fn bad_hostname_recovery(association: &Socks5UdpAssociation) -> Result<()> {
    let mut invalid = vec![0, 0, 0, 3, 0, 0, 53];
    invalid.extend_from_slice(&question("first.example.", RecordType::A));
    association
        .socket()
        .send_to(&invalid, association.relay_addr())
        .await?;
    let reply = send(
        association,
        SocksDestination::Hostname("unresolvable.invalid".into(), 53),
        &question("first.example.", RecordType::A),
    )
    .await?;
    assert_eq!(Message::from_vec(&reply)?.answers.len(), 1);
    Ok(())
}

#[tokio::test]
async fn native_udp_fake_dns() -> Result<()> {
    udp_case("native").await
}
#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn uot_v1_fake_dns() -> Result<()> {
    udp_case("uot1").await
}
#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn uot_v2_fake_dns() -> Result<()> {
    udp_case("uot2").await
}
#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn vless_xudp_fake_dns() -> Result<()> {
    udp_case("vless").await
}
#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn vmess_xudp_fake_dns() -> Result<()> {
    udp_case("vmess").await
}
#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn hysteria2_udp_fake_dns() -> Result<()> {
    udp_case("hysteria2").await
}
#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn tuic_udp_fake_dns() -> Result<()> {
    udp_case("tuic").await
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn anytls_udp_fake_dns() -> Result<()> {
    udp_case("anytls").await
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn h2mux_udp_fake_dns() -> Result<()> {
    udp_case("h2mux").await
}

#[tokio::test]
async fn port_53_interception_does_not_probe_or_forward_non_dns() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(20), async {
        for (enabled, payload) in [
            (false, vec![0, 3, 1, 2, 3]),
            (true, vec![0, 3, 1, 2, 3]),
            (
                true,
                b"GET / HTTP/1.1\r\nHost: sniff.invalid\r\n\r\n".to_vec(),
            ),
        ] {
            non_dns_case(enabled, &payload).await?;
        }
        Result::Ok(())
    })
    .await?
}

async fn upstream_server(upstream: tokio::net::UdpSocket, calls: Arc<AtomicUsize>) {
    let mut bytes = [0; 4096];
    loop {
        let (len, peer) = upstream.recv_from(&mut bytes).await.unwrap();
        calls.fetch_add(1, Ordering::SeqCst);
        let mut response = Message::from_vec(&bytes[..len]).unwrap().into_response();
        let name = Name::from_ascii("first.example.").unwrap();
        assert_eq!(response.queries.len(), 1);
        assert_eq!(response.queries[0], Query::query(name, RecordType::HTTPS));
        response.metadata.response_code = ResponseCode::NXDomain;
        upstream
            .send_to(&response.to_vec().unwrap(), peer)
            .await
            .unwrap();
    }
}
async fn echo_pair(
    first_port: u16,
    second_port: u16,
) -> Result<[blazecore_test_support::test_servers::TestServer; 2]> {
    let _first = start_udp_echo_server_with_suffix("0.0.0.0", first_port, b" [FIRST]").await?;
    let _second = start_udp_echo_server_with_suffix("0.0.0.0", second_port, b" [SECOND]").await?;
    Ok([_first, _second])
}
fn echo_rules(first_port: u16, second_port: u16) -> serde_json::Value {
    json!([
        {"mask":"first.example", "action":"allow", "override_address":format!("127.0.0.1:{first_port}")},
        {"mask":"second.example", "action":"allow", "override_address":format!("127.0.0.1:{second_port}")},
        {"mask":"127.0.0.1", "action":"allow"},
        {"mask":"0.0.0.0/0", "action":"block"}
    ])
}
fn server_settings(
    protocol: &str,
    certificate: &std::path::Path,
    key: &std::path::Path,
) -> serde_json::Value {
    match protocol {
        "native" | "uot1" | "uot2" => json!({"type":"socks", "udp_enabled":true}),
        "vless" | "h2mux" => json!({"type":"vless", "user_id":UUID, "udp_enabled":true}),
        "vmess" => {
            json!({"type":"vmess", "user_id":UUID, "cipher":"chacha20-poly1305", "udp_enabled":true})
        }
        "hysteria2" => json!({"type":"hysteria2", "password":"fake-dns-test", "udp_enabled":true}),
        "tuic" => json!({"type":"tuic", "uuid":UUID, "password":"fake-dns-test"}),
        "anytls" => json!({"type":"tls", "tls_targets":{"test.local":{
            "cert":certificate.display().to_string(),
            "key":key.display().to_string(),
            "protocol":{"type":"anytls", "users":[{"name":"test","password":"fake-dns-test"}]}
        }}}),
        _ => unreachable!(),
    }
}
fn ingress_config(
    protocol: &str,
    ingress_port: u16,
    rules: &serde_json::Value,
    (certificate, key): (&std::path::Path, &std::path::Path),
) -> serde_json::Value {
    let quic = matches!(protocol, "hysteria2" | "tuic");
    let server_protocol = server_settings(protocol, certificate, key);
    let mut ingress = json!({
        "address":format!("0.0.0.0:{ingress_port}"),
        "protocol":server_protocol,
        "dns":{"servers":"shared"},
        "rules":rules
    });
    if quic {
        ingress["transport"] = "quic".into();
        ingress["quic_settings"] = json!({
            "cert":certificate.display().to_string(), "key":key.display().to_string(), "num_endpoints":1, "alpn_protocols":["h3"]
        });
    }
    ingress
}
fn shared_config(
    upstream_port: u16,
    shared_port: u16,
    ingress: serde_json::Value,
    rules: serde_json::Value,
) -> serde_json::Value {
    json!([
        {"dns_group":"shared", "dns_servers":format!("udp://127.0.0.1:{upstream_port}"),
         "fake_ip":{"https_records":"forward"}},
        ingress,
        {"address":format!("0.0.0.0:{shared_port}"), "protocol":{"type":"socks"},
         "dns":{"servers":"shared"}, "rules":rules}
    ])
}

async fn start_dns_case(protocol: &str, upstream_port: u16, exchanges: &AtomicUsize) -> Result<()> {
    let mut ports = PortHelper::new();
    let (ingress_port, shared_port, first_port, second_port) = dns_ports(&mut ports, protocol);
    let _echoes = echo_pair(first_port, second_port).await?;
    let rules = echo_rules(first_port, second_port);
    let (certificate, key) = generate_test_cert_files()?;
    let ingress = ingress_config(protocol, ingress_port, &rules, (&certificate, &key));
    let config = shared_config(upstream_port, shared_port, ingress, rules);
    let (_blazecore, _config) = start_blazecore_server(&config.to_string())?;
    run_client(
        protocol,
        &mut ports,
        ingress_port,
        exchanges,
        (shared_port, first_port),
    )
    .await
}

fn dns_ports(ports: &mut PortHelper, protocol: &str) -> (u16, u16, u16, u16) {
    let quic = matches!(protocol, "hysteria2" | "tuic");
    let (_, ingress_port) = if quic {
        ports.get_quic_listener_port()
    } else {
        ports.get_localhost_listener_port()
    };
    let (_, shared_port) = ports.get_localhost_listener_port();
    let (_, first_port) = ports.get_port();
    let (_, second_port) = ports.get_port();
    (ingress_port, shared_port, first_port, second_port)
}

async fn run_client(
    protocol: &str,
    ports: &mut PortHelper,
    ingress_port: u16,
    exchanges: &AtomicUsize,
    (shared_port, first_port): (u16, u16),
) -> Result<()> {
    let client_port = ingress_port;
    #[cfg(feature = "optional-peer-tests")]
    let (client_port, _client_guard) = if protocol == "native" {
        (client_port, None)
    } else {
        let (_, port) = ports.get_localhost_listener_port();
        let config = fake_dns_client_config(protocol, ingress_port, port);
        (port, Some(start_singbox_server(&config.to_string())?))
    };
    ports.wait_for_all_ports().await?;
    verify_udp_fake_dns(protocol, client_port, shared_port, first_port, exchanges).await?;
    Ok(())
}

#[cfg(feature = "optional-peer-tests")]
fn configure_multiplexing(protocol: &str, outbound: &mut serde_json::Value) {
    outbound["uuid"] = UUID.into();
    if protocol == "h2mux" {
        outbound["multiplex"] =
            json!({"enabled":true, "protocol":"h2mux", "max_connections":1, "padding":true});
    } else {
        outbound["packet_encoding"] = "xudp".into();
    }
    if protocol == "vmess" {
        outbound["security"] = "chacha20-poly1305".into();
    }
}

#[cfg(feature = "optional-peer-tests")]
fn configure_tls(protocol: &str, outbound: &mut serde_json::Value) {
    outbound["password"] = "fake-dns-test".into();
    outbound["tls"] = if protocol == "anytls" {
        json!({"enabled":true, "insecure":true, "server_name":"test.local"})
    } else {
        json!({"enabled":true, "insecure":true, "alpn":["h3"]})
    };
    if protocol == "tuic" {
        outbound["uuid"] = UUID.into();
    }
}

#[path = "fake_dns/interception.rs"]
mod interception;
use interception::*;
