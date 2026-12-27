use super::support::{start, target};
use crate::wireguard_support as config;
use blazecore_test_support::test_fixture::vless_protocol;
use blazecore_test_support::{port_helper::PortHelper, wireguard::EchoTargets};
use serde_json::{Value, json};
use std::{io, time::Duration};

const INNER_MTU: u16 = 1280;

#[tokio::test]
async fn named_outer_chains_carry_wireguard_over_each_supported_stream_protocol() -> io::Result<()>
{
    tokio::time::timeout(Duration::from_secs(90), async {
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        for mode in ["tls-vless", "vmess", "shadowsocks", "tls-anytls"] {
            let protocols = outer_protocols(
                mode,
                &certificate.cert.pem(),
                &certificate.signing_key.serialize_pem(),
            );
            check_outer(protocols).await?;
        }
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn nested_endpoints_start_in_dependency_order_in_a_real_process() -> io::Result<()> {
    check_nested_endpoints(None, None).await
}

#[cfg(feature = "amneziawg")]
#[tokio::test]
async fn amnezia_encrypted_datagrams_travel_through_a_wireguard_carrier() -> io::Result<()> {
    check_nested_endpoints(Some(super::amnezia_profile()), None).await
}

#[cfg(feature = "amneziawg")]
#[tokio::test]
async fn amnezia_datagrams_fit_the_exact_wireguard_carrier_mtu() -> io::Result<()> {
    const S4: u16 = 37;
    // AWG transport header and authentication tag, S4, then carrier IPv4 and UDP headers.
    const CARRIER_MTU: u16 = INNER_MTU + 32 + S4 + 28;
    let mut profile = super::amnezia_profile();
    profile["s4"] = json!(S4);
    profile["random_trailers"] = json!(false);
    check_nested_endpoints(Some(profile), Some(CARRIER_MTU)).await
}

async fn check_nested_endpoints(
    amnezia: Option<Value>,
    carrier_mtu: Option<u16>,
) -> io::Result<()> {
    tokio::time::timeout(Duration::from_secs(30), async {
        let carrier_socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
        let inner_socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
        let carrier_port = carrier_socket.local_addr()?.port();
        let inner_port = inner_socket.local_addr()?.port();
        let mut ports = PortHelper::new();
        let (_, entry) = ports.get_localhost_listener_port();
        let (carrier, inner, inner_server, carrier_server, bypass_probe) =
            nested_configs(carrier_port, inner_port, amnezia, carrier_mtu)?;
        drop((carrier_socket, inner_socket));
        let _carrier = start(&json!([carrier_server]))?;
        let _inner = start(&json!([inner_server]))?;
        let _client = start(&json!([inner, config::socks(entry), carrier]))?;
        ports.wait_for_all_ports().await?;
        check_nested_flow(entry, bypass_probe).await
    })
    .await?
}

async fn check_boundary_datagrams(entry: u16, bypass_probe: std::net::UdpSocket) -> io::Result<()> {
    use blazecore_test_support::socks5::Socks5UdpAssociation;

    // Keep both ports reserved so a late IPv4 retry cannot reach the IPv6 association.
    let ipv4_association = Socks5UdpAssociation::connect("127.0.0.1", entry).await?;
    let ipv6_association = Socks5UdpAssociation::connect("127.0.0.1", entry).await?;
    boundary_exchange(&ipv4_association, &ipv6_association).await?;
    check_bypass(bypass_probe);
    Ok(())
}

fn check_bypass(bypass_probe: std::net::UdpSocket) {
    assert!(
        matches!(bypass_probe.recv_from(&mut [0; 2048]), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
        "AWG traffic reached the native address of the virtual peer endpoint",
    );
}

#[tokio::test]
async fn outer_pool_reconnects_through_an_alternate_member_without_restarting_flows()
-> io::Result<()> {
    tokio::time::timeout(Duration::from_secs(90), async {
        let reservation = std::net::UdpSocket::bind("0.0.0.0:0")?;
        let port = reservation.local_addr()?.port();
        let mut ports = PortHelper::new();
        let (_, entry) = ports.get_localhost_listener_port();
        let (_, primary) = ports.get_localhost_listener_port();
        let backup_socket = tokio::net::TcpSocket::new_v4()?;
        backup_socket.bind("127.0.0.1:0".parse().unwrap())?;
        let backup = backup_socket.local_addr()?.port();
        drop(reservation);
        let _server = start(&json!([config::server(port)]))?;
        let primary_process = start(&proxy(primary))?;
        let _client = start(&pool_client(port, entry, primary, backup))?;
        ports.wait_for_all_ports().await?;
        switch_to_backup(entry, primary_process, backup_socket, backup).await
    })
    .await?
}

fn outer_protocol(mode: &str) -> Value {
    match mode {
        "tls-vless" => vless_protocol(),
        "vmess" => {
            json!({"type": "vmess", "user_id": blazecore_test_support::test_fixture::TEST_UUID, "cipher": "aes-128-gcm"})
        }
        "shadowsocks" => {
            json!({"type": "shadowsocks", "cipher": "aes-256-gcm", "password": "wireguard-test"})
        }
        "tls-anytls" => json!({"type": "anytls", "password": "wireguard-test"}),
        _ => unreachable!(),
    }
}
fn outer_protocols(mode: &str, cert: &str, key: &str) -> (Value, Value) {
    let protocol = outer_protocol(mode);
    let server_protocol = if mode == "tls-anytls" {
        json!({"type": "anytls", "users": [{"password": "wireguard-test"}]})
    } else {
        protocol.clone()
    };
    let (server_protocol, client_protocol) = if mode.starts_with("tls-") {
        (
            json!({"type": "tls", "tls_targets": {"localhost": {
                "cert": cert, "key": key, "protocol": server_protocol,
            }}}),
            json!({"type": "tls", "sni_hostname": "localhost", "verify": false, "protocol": protocol}),
        )
    } else {
        (protocol.clone(), protocol)
    };
    (server_protocol, client_protocol)
}
async fn check_outer((server_protocol, client_protocol): (Value, Value)) -> io::Result<()> {
    let reservation = std::net::UdpSocket::bind("0.0.0.0:0")?;
    let port = reservation.local_addr()?.port();
    let mut ports = PortHelper::new();
    let (_, entry) = ports.get_localhost_listener_port();
    let (_, outer) = ports.get_localhost_listener_port();
    let (server, client) = outer_settings(port, outer, server_protocol);
    drop(reservation);
    let _server = start(&server)?;
    let _client = start(&json!([
        {"client_group": "outer", "client_chains": [{"address": format!("127.0.0.1:{outer}"), "protocol": client_protocol}]},
        client, config::socks(entry),
    ]))?;
    ports.wait_for_all_ports().await?;
    check_families(entry).await
}

fn outer_settings(port: u16, outer: u16, server_protocol: serde_json::Value) -> (Value, Value) {
    let mut client = config::client(port);
    client["client_chains"][0]["address"] = json!(format!("192.0.2.200:{port}"));
    client["client_chains"][0]["protocol"]["peer_client_chain"] = json!("outer");
    let server = json!([
        config::server(port),
        {"address": format!("0.0.0.0:{outer}"), "protocol": server_protocol,
         "rules": [{"masks": "192.0.2.200/32", "action": "allow", "override_address": "127.0.0.1:0"}]},
    ]);
    (server, client)
}

async fn check_families(entry: u16) -> io::Result<()> {
    for ipv6 in [false, true] {
        EchoTargets::new(ipv6)
            .await?
            .check(entry, Some(target(ipv6, 0).ip()))
            .await?;
    }
    Ok(())
}

type Nested = (Value, Value, Value, Value, Option<std::net::UdpSocket>);
fn nested_configs(
    carrier_port: u16,
    inner_port: u16,
    amnezia: Option<Value>,
    carrier_mtu: Option<u16>,
) -> io::Result<Nested> {
    let mut carrier = config::client(carrier_port);
    carrier["client_group"] = json!("carrier");
    let mut inner = config::client(inner_port);
    inner["client_chains"][0]["protocol"]["mtu"] = json!(INNER_MTU);
    inner["client_chains"][0]["address"] = json!(format!("198.18.0.1:{inner_port}"));
    inner["client_chains"][0]["protocol"]["peer_client_chain"] = json!("carrier");
    let mut inner_server = config::server(inner_port);
    let mut carrier_server = config::server(carrier_port);
    let bypass_probe = configure_mtu(
        carrier_mtu,
        inner_port,
        (&mut carrier, &mut carrier_server),
        (&mut inner, &mut inner_server),
    )?;
    if let Some(profile) = amnezia {
        inner_server["protocol"]["amnezia"] = profile.clone();
        inner["client_chains"][0]["protocol"]["amnezia"] = profile;
    }
    Ok((carrier, inner, inner_server, carrier_server, bypass_probe))
}
fn configure_mtu(
    carrier_mtu: Option<u16>,
    inner_port: u16,
    (carrier, carrier_server): (&mut Value, &mut Value),
    (inner, inner_server): (&mut Value, &mut Value),
) -> io::Result<Option<std::net::UdpSocket>> {
    let bypass_probe = if let Some(mtu) = carrier_mtu {
        carrier["client_chains"][0]["protocol"]["mtu"] = json!(mtu);
        carrier_server["protocol"]["mtu"] = json!(mtu);
        inner_server["protocol"]["mtu"] = json!(INNER_MTU);

        // The configured endpoint accepts no handshake on the native network.
        // Only the WireGuard inbound maps it to the real AWG listener.
        let probe = std::net::UdpSocket::bind("127.0.0.1:0")?;
        probe.set_nonblocking(true)?;
        inner["client_chains"][0]["address"] = json!(probe.local_addr()?.to_string());
        carrier_server["rules"] = json!([{
            "masks": "127.0.0.1/32",
            "action": "allow",
            "override_address": format!("127.0.0.1:{inner_port}"),
        }]);
        Some(probe)
    } else {
        None
    };
    Ok(bypass_probe)
}
async fn check_nested_flow(
    entry: u16,
    bypass_probe: Option<std::net::UdpSocket>,
) -> io::Result<()> {
    if let Some(probe) = bypass_probe {
        check_boundary_datagrams(entry, probe).await?;
    } else {
        for ipv6 in [false, true] {
            EchoTargets::new(ipv6)
                .await?
                .check(entry, Some(target(ipv6, 0).ip()))
                .await?;
        }
    }
    Ok(())
}

fn proxy(port: u16) -> Value {
    json!([{
        "address": format!("0.0.0.0:{port}"), "protocol": vless_protocol(),
        "rules": [{"masks": "192.0.2.200/32", "action": "allow", "override_address": "127.0.0.1:0"}],
    }])
}
fn pool_client(port: u16, entry: u16, primary: u16, backup: u16) -> Value {
    let mut client = config::client(port);
    client["client_chains"][0]["address"] = json!(format!("192.0.2.200:{port}"));
    client["client_chains"][0]["protocol"]["peer_client_chain"] =
        json!([{"pool": ["primary", "backup"]}]);
    let group = |name, port| {
        json!({"client_group": name, "client_chains": [{
            "address": format!("127.0.0.1:{port}"), "protocol": vless_protocol(),
        }]})
    };
    json!([
        group("primary", primary),
        group("backup", backup),
        client,
        config::socks(entry),
    ])
}
async fn switch_to_backup(
    entry: u16,
    primary_process: super::support::Process,
    backup_socket: tokio::net::TcpSocket,
    backup: u16,
) -> io::Result<()> {
    use super::support::{exchange, udp_echo};
    use blazecore_test_support::{socks5::Socks5UdpAssociation, wireguard::connect};
    let echo = EchoTargets::new(false).await?;
    let mut tcp = connect(entry, target(false, echo.tcp().port())).await?;
    exchange(&mut tcp, b"primary").await?;
    let udp = Socks5UdpAssociation::connect("127.0.0.1", entry).await?;
    udp_echo(&udp, target(false, echo.udp().port()), b"pool").await?;
    drop(primary_process);
    drop(backup_socket);
    let _backup = start(&proxy(backup))?;
    wait_for_pool(&udp, &echo).await?;
    exchange(&mut tcp, b"backup, same TCP connection").await?;
    EchoTargets::new(true)
        .await?
        .check(entry, Some(target(true, 0).ip()))
        .await?;
    Ok(())
}

async fn wait_for_pool(
    udp: &blazecore_test_support::socks5::Socks5UdpAssociation,
    echo: &EchoTargets,
) -> io::Result<()> {
    use super::support::udp_echo;
    // An encrypted association is rebuilt, not the inner TCP/UDP connections.
    tokio::time::timeout(Duration::from_secs(45), async {
        loop {
            if udp_echo(udp, target(false, echo.udp().port()), b"pool")
                .await
                .is_ok()
            {
                break;
            }
        }
    })
    .await?;
    Ok(())
}

async fn boundary_exchange(
    ipv4_association: &blazecore_test_support::socks5::Socks5UdpAssociation,
    ipv6_association: &blazecore_test_support::socks5::Socks5UdpAssociation,
) -> io::Result<()> {
    use super::support::udp_echo;
    let payload = [0x5a; INNER_MTU as usize];
    for (association, ipv6, overhead) in
        [(ipv4_association, false, 28), (ipv6_association, true, 48)]
    {
        let echo = EchoTargets::new(ipv6).await?;
        let destination = target(ipv6, echo.udp().port());
        udp_echo(
            association,
            destination,
            &payload[..payload.len() - overhead],
        )
        .await?;
    }
    Ok(())
}
