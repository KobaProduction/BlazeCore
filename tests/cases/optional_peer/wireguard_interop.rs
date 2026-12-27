use crate::wireguard_support as config;
use blazecore_test_support::test_fixture::vless_protocol;
use blazecore_test_support::{
    port_helper::PortHelper, process::start_singbox_server_with_binary,
    test_fixture::start_blazecore_server, wireguard::EchoTargets,
};
use gotatun::packet::{Packet, WgKind};
use serde_json::{Value, json};
use std::{io, path::PathBuf, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn singbox_server(port: u16) -> Value {
    json!({
        "log": {"level": "warn"},
        "endpoints": [{
            "type": "wireguard", "tag": "wg", "system": false,
            "address": ["10.77.0.1/32", "fd77::1/128"],
            "private_key": config::key(41), "listen_port": port, "mtu": 1408,
            "peers": [{
                "public_key": config::public(42), "pre_shared_key": config::key(43),
                "allowed_ips": ["10.77.0.2/32", "fd77::2/128"]
            }]
        }],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"final": "direct", "rules": [
            {"ip_cidr": ["0.0.0.0/0"], "action": "route", "outbound": "direct", "override_address": "127.0.0.1"},
            {"ip_cidr": ["::/0"], "action": "route", "outbound": "direct", "override_address": "::1"}
        ]}
    })
}

#[tokio::test]
#[ignore = "Requires Xray 26.10.31; set BLAZECORE_TEST_XRAY_BIN"]
async fn wireguard_xray_both_roles_tcp_udp_ipv4_ipv6() -> io::Result<()> {
    tokio::time::timeout(Duration::from_secs(90), async {
        for blazecore_is_server in [false, true] {
            xray_case(blazecore_is_server).await?;
        }
        Ok(())
    })
    .await?
}

#[tokio::test]
#[ignore = "Requires sing-box with WireGuard and gVisor; set BLAZECORE_TEST_SING_BOX_BIN"]
async fn wireguard_singbox_both_roles_tcp_udp_ipv4_ipv6() -> io::Result<()> {
    let binary = PathBuf::from(
        std::env::var_os("BLAZECORE_TEST_SING_BOX_BIN").expect("set BLAZECORE_TEST_SING_BOX_BIN"),
    );
    tokio::time::timeout(Duration::from_secs(90), async {
        for blazecore_is_server in [false, true] {
            singbox_case(blazecore_is_server, &binary).await?;
        }
        Ok(())
    })
    .await?
}

#[tokio::test]
#[ignore = "Requires sing-box with WireGuard and gVisor; set BLAZECORE_TEST_SING_BOX_BIN"]
async fn wireguard_singbox_lazy_whole_path_carrier_tracks_demand_and_reconnects() -> io::Result<()>
{
    lazy::run().await
}

#[tokio::test]
#[ignore = "Requires sing-box and a real WireGuard rekey (about two minutes)"]
async fn wireguard_singbox_tcp_survives_real_rekey_without_psk() -> io::Result<()> {
    run_rekey(false).await
}

#[tokio::test]
#[ignore = "Requires sing-box and a real WireGuard rekey (about two minutes)"]
async fn wireguard_singbox_detoured_tcp_survives_real_rekey_without_psk() -> io::Result<()> {
    run_rekey(true).await
}

async fn run_rekey(detour: bool) -> io::Result<()> {
    tokio::time::timeout(Duration::from_secs(180), rekey(detour)).await?
}

#[path = "wireguard_interop/lazy.rs"]
mod lazy;

async fn xray_case(blazecore_is_server: bool) -> io::Result<()> {
    let reservation = std::net::UdpSocket::bind("0.0.0.0:0")?;
    let port = reservation.local_addr()?.port();
    let mut ports = PortHelper::new();
    let (_, entry) = ports.get_localhost_listener_port();
    let (blazecore, peer) = xray_configs(blazecore_is_server, port, entry);
    let peer_reservation = (!blazecore_is_server).then_some(reservation);
    let _blazecore = start_blazecore_server(&serde_json::to_string(&blazecore).unwrap())?;
    if !blazecore_is_server {
        // Xray allocates a readiness listener; bind BlazeCore' SOCKS port first.
        blazecore_test_support::xray::wait_socks(([127, 0, 0, 1], entry).into()).await?;
    }
    drop(peer_reservation);
    let _peer = blazecore_test_support::xray::start(peer).await?;
    ports.wait_for_all_ports().await?;
    check_addresses(entry).await
}

async fn singbox_case(blazecore_is_server: bool, binary: &std::path::Path) -> io::Result<()> {
    let reservation = std::net::UdpSocket::bind("0.0.0.0:0")?;
    let port = reservation.local_addr()?.port();
    let mut ports = PortHelper::new();
    let (_, entry) = ports.get_localhost_listener_port();
    let (blazecore, peer) = if blazecore_is_server {
        (json!([config::server(port)]), singbox_client(port, entry))
    } else {
        (
            json!([config::client(port), config::socks(entry)]),
            singbox_server(port),
        )
    };
    drop(reservation);
    let _blazecore = start_blazecore_server(&serde_json::to_string(&blazecore).unwrap())?;
    let _peer =
        start_singbox_server_with_binary(&peer.to_string(), binary, &[("GOMAXPROCS", "1")])?;
    ports.wait_for_all_ports().await?;
    check_addresses(entry).await
}

async fn rekey(detour: bool) -> io::Result<()> {
    let binary = PathBuf::from(
        std::env::var_os("BLAZECORE_TEST_SING_BOX_BIN").expect("set BLAZECORE_TEST_SING_BOX_BIN"),
    );
    let reservation = std::net::UdpSocket::bind("0.0.0.0:0")?;
    let peer_port = reservation.local_addr()?.port();
    let (relay_port, sessions, mut tasks) = start_observer(peer_port).await?;
    let mut ports = PortHelper::new();
    let (_, entry) = ports.get_localhost_listener_port();
    let blazecore_config = rekey_config(relay_port, detour, &mut ports, entry);
    let _peer = start_rekey_peer(peer_port, reservation, &binary)?;
    let _blazecore = start_blazecore_server(&serde_json::to_string(&blazecore_config).unwrap())?;
    ports.wait_for_all_ports().await?;
    check_rekey(entry, &mut tasks, &sessions).await?;
    tasks.shutdown().await;
    Ok(())
}

fn xray_client(port: u16, entry: u16) -> Value {
    json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "protocol": "socks", "listen": "0.0.0.0", "port": entry,
            "settings": {"auth": "noauth", "udp": true}
        }],
        "outbounds": [{"protocol": "wireguard", "settings": {
            "noKernelTun": true, "address": ["10.77.0.2/32", "fd77::2/128"],
            "secretKey": config::key(42), "mtu": 1408,
            "peers": [{
                "publicKey": config::public(41), "preSharedKey": config::key(43),
                "endpoint": format!("127.0.0.1:{port}"),
                "allowedIPs": ["0.0.0.0/0", "::/0"]
            }]
        }}]
    })
}

fn xray_outbounds() -> Value {
    // Xray blocks private destinations from WireGuard inbounds unless explicitly allowed.
    json!([
        {"protocol": "freedom", "tag": "direct4", "settings": {
            "redirect": "127.0.0.1:0",
            "finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]
        }},
        {"protocol": "freedom", "tag": "direct6", "settings": {
            "redirect": "[::1]:0",
            "finalRules": [{"action": "allow", "ip": ["::1/128"]}]
        }}
    ])
}

fn xray_server(port: u16) -> Value {
    json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "protocol": "wireguard", "listen": "0.0.0.0", "port": port,
            "settings": {
                "noKernelTun": true, "address": ["10.77.0.1/32", "fd77::1/128"],
                "secretKey": config::key(41), "mtu": 1408,
                "peers": [{
                    "publicKey": config::public(42), "preSharedKey": config::key(43),
                    "allowedIPs": ["10.77.0.2/32", "fd77::2/128"]
                }]
            }
        }],
        "outbounds": xray_outbounds(),
        "routing": {"rules": [{"type": "field", "ip": ["::/0"], "outboundTag": "direct6"}]}
    })
}

async fn check_addresses(entry: u16) -> io::Result<()> {
    for ipv6 in [false, true] {
        let target = Some(if ipv6 { "fd88::1" } else { "198.18.0.1" }.parse().unwrap());
        EchoTargets::new(ipv6).await?.check(entry, target).await?;
    }

    Ok(())
}

fn singbox_client(port: u16, entry: u16) -> Value {
    json!({
        "log": {"level": "warn"},
        "inbounds": [{"type": "socks", "listen": "0.0.0.0", "listen_port": entry}],
        "endpoints": [{
            "type": "wireguard", "tag": "wg", "system": false,
            "address": ["10.77.0.2/32", "fd77::2/128"],
            "private_key": config::key(42), "mtu": 1408,
            "peers": [{
                "public_key": config::public(41), "pre_shared_key": config::key(43),
                "address": "127.0.0.1", "port": port,
                "allowed_ips": ["0.0.0.0/0", "::/0"]
            }]
        }],
        "route": {"final": "wg"}
    })
}

type Sessions = std::sync::Arc<std::sync::Mutex<std::collections::HashSet<u32>>>;
type Observer = tokio::task::JoinSet<io::Result<()>>;
type Process = (
    blazecore_test_support::process::ProcessGuard,
    tempfile::NamedTempFile,
);

async fn observe(
    front: tokio::net::UdpSocket,
    back: tokio::net::UdpSocket,
    observed: Sessions,
) -> io::Result<()> {
    let mut outbound = [0; 65536];
    let mut inbound = [0; 65536];
    let mut client = None;
    loop {
        tokio::select! {
            _packet = front.recv_from(&mut outbound) => {
                let (len, source) = _packet?;
                client = Some(source);
                forward_outbound(&observed, &back, &outbound[..len]).await?;
            }
            _packet = back.recv(&mut inbound) => {
                forward_inbound(&front,client,_packet,&inbound).await?;
            }
        }
    }
}

async fn start_observer(peer_port: u16) -> io::Result<(u16, Sessions, Observer)> {
    let front = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
    let relay_port = front.local_addr()?.port();
    let back = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
    back.connect(("127.0.0.1", peer_port)).await?;
    let sessions = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
    let observed = sessions.clone();
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(observe(front, back, observed));
    Ok((relay_port, sessions, tasks))
}

fn rekey_config(relay_port: u16, detour: bool, ports: &mut PortHelper, entry: u16) -> Vec<Value> {
    let mut client = config::client(relay_port);
    client["client_chains"][0]["protocol"]["mtu"] = json!(1280);
    client["client_chains"][0]["protocol"]
        .as_object_mut()
        .unwrap()
        .remove("pre_shared_key");
    let mut blazecore_config = Vec::new();
    configure_detour(
        detour,
        relay_port,
        ports,
        &mut client,
        &mut blazecore_config,
    );
    blazecore_config.extend([client, config::socks(entry)]);
    blazecore_config
}

fn configure_detour(
    detour: bool,
    relay_port: u16,
    ports: &mut PortHelper,
    client: &mut Value,
    blazecore_config: &mut Vec<Value>,
) {
    if !detour {
        return;
    }
    let (_, outer_port) = ports.get_localhost_listener_port();
    let protocol = vless_protocol();
    client["client_chains"][0]["address"] = json!(format!("192.0.2.200:{relay_port}"));
    client["client_chains"][0]["protocol"]["peer_client_chain"] =
        json!([{"address": format!("127.0.0.1:{outer_port}"), "protocol": protocol}]);
    blazecore_config.push(json!({
                "address": format!("0.0.0.0:{outer_port}"), "protocol": protocol,
                "rules": [{"masks": "192.0.2.200/32", "action": "allow", "override_address": "127.0.0.1:0"}],
            }));
}

fn start_rekey_peer(
    peer_port: u16,
    reservation: std::net::UdpSocket,
    binary: &std::path::Path,
) -> io::Result<Process> {
    let mut peer = singbox_server(peer_port);
    peer["endpoints"][0]["mtu"] = json!(1280);
    peer["endpoints"][0]["peers"][0]
        .as_object_mut()
        .unwrap()
        .remove("pre_shared_key");
    drop(reservation);
    start_singbox_server_with_binary(&peer.to_string(), binary, &[("GOMAXPROCS", "1")])
}

async fn check_rekey(entry: u16, tasks: &mut Observer, sessions: &Sessions) -> io::Result<()> {
    let echoes = EchoTargets::new(false).await?;
    let mut target = echoes.tcp();
    target.set_ip("198.18.0.1".parse().unwrap());
    let stream = tokio::select! {
        _result = blazecore_test_support::wireguard::connect(entry, target) => _result?,
        _result = tasks.join_next() => {
            return Err(io::Error::other(format!("WireGuard observer stopped before connection: {_result:?}")));
        }
    };
    let udp =
        blazecore_test_support::socks5::Socks5UdpAssociation::connect("127.0.0.1", entry).await?;
    let udp_target = std::net::SocketAddr::new(target.ip(), echoes.udp().port());
    assert_eq!(
        udp.send_to(udp_target, b"before rekey").await?,
        b"before rekey"
    );
    check_rotation(sessions, stream, udp, udp_target).await?;
    Ok(())
}

async fn check_rotation(
    sessions: &Sessions,
    mut stream: tokio::net::TcpStream,
    udp: blazecore_test_support::socks5::Socks5UdpAssociation,
    udp_target: std::net::SocketAddr,
) -> io::Result<()> {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut sequence = 0u64;
    loop {
        tick.tick().await;
        let rekeyed = sessions.lock().unwrap().len() > 1;
        let payload = sequence.to_be_bytes();
        let exchange = rotation_echo(&mut stream, &udp, udp_target, payload);
        tokio::time::timeout(Duration::from_secs(5), exchange).await??;
        if rekeyed {
            break;
        }
        sequence += 1;
    }
    assert!(sequence >= 100, "unexpectedly early key rotation");
    stream.shutdown().await?;
    Ok(())
}

async fn forward_outbound(
    observed: &Sessions,
    back: &tokio::net::UdpSocket,
    payload: &[u8],
) -> io::Result<()> {
    if let Ok(WgKind::Data(packet)) = Packet::copy_from(payload).try_into_wg() {
        observed
            .lock()
            .unwrap()
            .insert(packet.header.receiver_idx.get());
    }
    if let Err(error) = back.send(payload).await
        && error.kind() != io::ErrorKind::ConnectionRefused
    {
        return Err(error);
    }
    Ok(())
}

fn xray_configs(blazecore_is_server: bool, port: u16, entry: u16) -> (Value, Value) {
    if blazecore_is_server {
        (json!([config::server(port)]), xray_client(port, entry))
    } else {
        (
            json!([config::client(port), config::socks(entry)]),
            xray_server(port),
        )
    }
}

async fn forward_inbound(
    front: &tokio::net::UdpSocket,
    client: Option<std::net::SocketAddr>,
    packet: io::Result<usize>,
    inbound: &[u8],
) -> io::Result<()> {
    // The first handshake can precede the peer's UDP bind.
    let len = match packet {
        Ok(len) => len,
        Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => return Ok(()),
        Err(error) => return Err(error),
    };
    front.send_to(&inbound[..len], client.unwrap()).await?;
    Ok(())
}

async fn rotation_echo(
    stream: &mut tokio::net::TcpStream,
    udp: &blazecore_test_support::socks5::Socks5UdpAssociation,
    udp_target: std::net::SocketAddr,
    payload: [u8; 8],
) -> io::Result<()> {
    stream.write_all(&payload).await?;
    let mut received = [0; 8];
    stream.read_exact(&mut received).await?;
    assert_eq!(received, payload);
    assert_eq!(udp.send_to(udp_target, &payload).await?, payload);
    Ok::<_, io::Error>(())
}
