use super::*;
use crate::address::NetLocation;
use crate::config::{ResolvedRuleConfig, Transport};
use crate::option_util::{NoneOrSome, OneOrSome};
use crate::resolver::NativeResolver;
use std::time::Duration;

async fn assert_partial_startup_cleanup(protocol: ResolvedServerProxyConfig) {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let first = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let first_addr = first.local_addr().unwrap();
    let occupied = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let occupied_addr = occupied.local_addr().unwrap();
    let config = config(protocol, [first_addr, occupied_addr]);
    drop(first);
    let error = start_quic_servers(config, Arc::new(NativeResolver::new()), &resources)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
    wait_for_release(first_addr).await;
}
async fn wait_for_release(first_addr: SocketAddr) {
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if let Ok(socket) = std::net::UdpSocket::bind(first_addr) {
                break socket;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("partial startup left the first QUIC address bound");
}
fn config(protocol: Protocol, addresses: [SocketAddr; 2]) -> ResolvedServerConfig {
    let mut rule = ResolvedRuleConfig::default();
    rule.compile(&mut crate::rules::Compiler::default())
        .unwrap();
    ResolvedServerConfig {
        name: None,
        sniff: false,
        bind_location: BindLocation::Address(OneOrSome::Some(
            addresses
                .into_iter()
                .map(|addr| NetLocation::from_ip_addr(addr.ip(), addr.port()).into())
                .collect(),
        )),
        protocol,
        transport: Transport::Quic,
        tcp_settings: None,
        quic_settings: Some(settings()),
        rules: NoneOrSome::One(rule),
        dns: None,
    }
}
fn settings() -> ServerQuicConfig {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    ServerQuicConfig {
        certificate_source: None,
        certificate_binding: None,
        key_exchange_groups: Default::default(),
        cert: cert.cert.pem(),
        key: cert.signing_key.serialize_pem(),
        alpn_protocols: NoneOrSome::One("h3".into()),
        client_ca_certs: NoneOrSome::None,
        client_fingerprints: NoneOrSome::None,
        num_endpoints: 2,
    }
}
#[tokio::test]
async fn partial_hysteria2_startup_releases_earlier_listeners() {
    assert_partial_startup_cleanup(ResolvedServerProxyConfig::Hysteria2 {
        password: Some("password".into()),
        managed_users: false,
        udp_enabled: true,
    })
    .await;
}

#[tokio::test]
async fn partial_tuic_startup_releases_earlier_listeners() {
    assert_partial_startup_cleanup(ResolvedServerProxyConfig::TuicV5 {
        uuid: Some("550e8400-e29b-41d4-a716-446655440000".into()),
        password: Some("password".into()),
        managed_users: false,
        zero_rtt_handshake: false,
    })
    .await;
}

#[tokio::test]
async fn partial_generic_quic_startup_releases_earlier_listeners() {
    assert_partial_startup_cleanup(ResolvedServerProxyConfig::Http {
        username: None,
        password: None,
    })
    .await;
}
