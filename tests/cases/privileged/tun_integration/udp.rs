use super::*;

pub(super) async fn vless_echo() -> Result<(), Box<dyn std::error::Error>> {
    let mut port_helper = PortHelper::new();
    let vless = port_helper.get_listener_port();
    let (_, echo_port) = port_helper.get_port();
    let tun = Tun {
        name: "blazecore_udp",
        ip: "10.200.250.1",
        target: "10.200.250.2",
    };
    log_endpoints(tun, &vless, echo_port);

    // 1. Start UDP echo server on loopback
    let _echo_server = start_udp_echo_server_with_suffix(ECHO_IP, echo_port, b" [ECHO]").await?;
    eprintln!(
        "[TEST] Started UDP echo server on {}:{}",
        ECHO_IP, echo_port
    );
    let _tunnel = tunnel(&mut port_helper, tun, vless, Echo::Routing(echo_port)).await?;
    exchange_echo(tun, echo_port).await
}

pub(super) async fn multi_local() -> Result<(), Box<dyn std::error::Error>> {
    let mut port_helper = PortHelper::new();
    let vless = port_helper.get_listener_port();
    let (_, echo_port) = port_helper.get_port();
    let tun = Tun {
        name: "blazecore_mloc",
        ip: "10.200.252.1",
        target: "10.200.252.2",
    };

    eprintln!(
        "[TEST] Multi-Local-Address UDP Test: VLESS={}:{}, Echo={}:{}",
        vless.0, vless.1, ECHO_IP, echo_port
    );
    let _echo_server = start_tagged_echo(echo_port).await?;
    let _tunnel = tunnel(&mut port_helper, tun, vless, Echo::Single(echo_port)).await?;
    exchange_local(tun, echo_port).await?;

    eprintln!("[TEST] ✓ SUCCESS: Multi-local-address UDP routing works!");
    eprintln!("[TEST] Multi-local-address UDP routing validated.");
    Ok(())
}

pub(super) async fn multi_target() -> Result<(), Box<dyn std::error::Error>> {
    let mut port_helper = PortHelper::new();
    let vless = port_helper.get_listener_port();
    let tun = Tun {
        name: "blazecore_mdst",
        ip: "10.200.253.1",
        target: "10.200.253.2",
    };
    let echo_ports = destination_ports(&mut port_helper);
    let _echo_servers = start_destinations(echo_ports).await?;
    let _tunnel = tunnel(&mut port_helper, tun, vless, Echo::Multi(echo_ports)).await?;
    let test_socket = bind_socket(tun.ip)?;
    let local_addr = test_socket.local_addr()?;
    eprintln!("[TEST] Client bound to {}", local_addr);
    send_targets(&test_socket, tun, echo_ports).await?;
    verify_targets(&test_socket, echo_ports).await;

    eprintln!("[TEST] ✓ SUCCESS: Multi-destination UDP routing works!");
    Ok(())
}

pub(super) async fn stress() -> Result<(), Box<dyn std::error::Error>> {
    let mut port_helper = PortHelper::new();
    let vless = port_helper.get_listener_port();
    let (_, echo_port) = port_helper.get_port();
    let tun = Tun {
        name: "blazecore_strs",
        ip: "10.200.255.1",
        target: "10.200.255.2",
    };
    log_stress();

    // 1. Start echo server
    let echo_counter = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let _echo_server = start_stress_echo(echo_port, &echo_counter).await?;
    let _tunnel = tunnel(&mut port_helper, tun, vless, Echo::Single(echo_port)).await?;
    exercise_flows(tun, echo_port, &echo_counter).await
}

fn log_stress() {
    eprintln!(
        "[TEST] Stress Test: {} flows x {} packets = {} total",
        NUM_FLOWS,
        PACKETS_PER_FLOW,
        NUM_FLOWS * PACKETS_PER_FLOW
    );
}

use std::{collections::HashSet, io, net::SocketAddr};
type Server = (common::process::ProcessGuard, tempfile::NamedTempFile);
type Certs = (tempfile::TempPath, tempfile::TempPath);
struct Tunnel {
    _route: common::test_fixture::RouteGuard,
    _tun: Server,
    _vless: Server,
    _certs: Certs,
}
#[derive(Clone, Copy)]
struct Tun {
    name: &'static str,
    ip: &'static str,
    target: &'static str,
}
enum Echo {
    Routing(u16),
    Single(u16),
    Multi([u16; 3]),
}
const ECHO_IP: &str = "127.0.0.1";
async fn tunnel(
    ports: &mut PortHelper,
    tun: Tun,
    vless: (String, u16),
    echo: Echo,
) -> Result<Tunnel, Box<dyn std::error::Error>> {
    let certs = common::certs::generate_test_cert_files()?;
    let config = vless_config(&vless, &certs, tun.target, &echo);
    let server = start_blazecore_server(&config)?;
    let routing = matches!(echo, Echo::Routing(_));
    wait_vless(ports, &vless, routing).await?;
    let client = start_tun(tun, &vless, routing)?;
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let route = route(tun, routing).await?;
    Ok(Tunnel {
        _route: route,
        _tun: client,
        _vless: server,
        _certs: certs,
    })
}
async fn route(tun: Tun, routing: bool) -> io::Result<common::test_fixture::RouteGuard> {
    let destination = format!("{}/32", tun.target);
    let route = add_route_via_device(&destination, tun.name)?;
    if routing {
        eprintln!("[TEST] Added route for {} via {}", tun.target, tun.name);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    Ok(route)
}
fn start_tun(tun: Tun, (host, port): &(String, u16), routing: bool) -> io::Result<Server> {
    let config = if routing {
        let config = format!(
            include_str!("tun_udp_vless_echo_tun_server.json.in"),
            tun.name, tun.ip, host, port
        );
        eprintln!("[TEST] TUN config:\n{}", config);
        config
    } else {
        format!(
            include_str!("tun_udp_stress_tun.json.in"),
            tun.name, tun.ip, host, port
        )
    };
    start_blazecore_server_with_sudo(&config)
}
// The test client and server share a routing table. Override each TUN
// destination with loopback so server traffic cannot re-enter the TUN.
fn vless_config((ip, port): &(String, u16), certs: &Certs, target: &str, echo: &Echo) -> String {
    let cert = serde_json::json!(AsRef::<Path>::as_ref(&certs.0));
    let key = serde_json::json!(AsRef::<Path>::as_ref(&certs.1));
    match echo {
        Echo::Single(p) | Echo::Routing(p) => format!(
            include_str!("tun_udp_stress_vless.json.in"),
            ip, port, cert, key, target, ECHO_IP, p
        ),
        Echo::Multi([a, b, c]) => format!(
            include_str!("tun_udp_multi_destination_vless.json.in"),
            ip = ip,
            port = port,
            cert = cert,
            key = key,
            target = target,
            echo = ECHO_IP,
            a = a,
            b = b,
            c = c
        ),
    }
}
fn bind_socket(ip: &str) -> io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    let bind_addr: SocketAddr = format!("{}:0", ip)
        .parse()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    socket.bind(&bind_addr.into())?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

fn log_endpoints(tun: Tun, vless: &(String, u16), echo_port: u16) {
    // Where echo server actually listens

    eprintln!(
        "[TEST] Ports: VLESS={}:{}, Echo={}:{}",
        vless.0, vless.1, ECHO_IP, echo_port
    );
    eprintln!(
        "[TEST] TUN: {} ({}), Target: {} -> Echo: {}",
        tun.name, tun.ip, tun.target, ECHO_IP
    );
}

async fn exchange_echo(tun: Tun, echo_port: u16) -> Result<(), Box<dyn std::error::Error>> {
    // 6. Send UDP packet through TUN and verify response
    eprintln!(
        "[TEST] Sending UDP packet through TUN to {}:{}...",
        tun.target, echo_port
    );
    let test_socket = bind_socket(tun.ip)?;
    let local_addr = test_socket.local_addr()?;
    eprintln!("[TEST] Test client bound to {}", local_addr);

    let test_message = b"Hello TUN UDP!";
    let dest_addr: SocketAddr = format!("{}:{}", tun.target, echo_port).parse()?;
    test_socket.send_to(test_message, dest_addr).await?;
    eprintln!("[TEST] Sent: {:?}", String::from_utf8_lossy(test_message));
    receive_echo(&test_socket).await
}

async fn receive_echo(test_socket: &UdpSocket) -> Result<(), Box<dyn std::error::Error>> {
    // Wait for response
    let mut response_buf = vec![0u8; 65536];
    let recv_result = tokio::time::timeout(
        Duration::from_secs(10),
        test_socket.recv_from(&mut response_buf),
    )
    .await;

    match recv_result {
        Ok(Ok((n, addr))) => assert_echo(&response_buf[..n], addr),
        Ok(Err(e)) => {
            eprintln!("[TEST] ✗ FAILED: Recv error: {}", e);
            return Err(e.into());
        }
        Err(_) => {
            eprintln!("[TEST] ✗ FAILED: Timeout waiting for UDP response");
            return Err("Timeout waiting for UDP response".into());
        }
    }

    Ok(())
}

async fn start_tagged_echo(echo_port: u16) -> io::Result<common::test_servers::TestServer> {
    // 1. Start UDP echo server that includes source info in response
    let _echo_server = start_udp_response_server(ECHO_IP, echo_port, |payload, peer| {
        format!(
            "{} [FROM:{}]",
            String::from_utf8_lossy(payload),
            peer.port()
        )
        .into_bytes()
    })
    .await?;
    eprintln!(
        "[TEST] Started UDP echo server on {}:{}",
        ECHO_IP, echo_port
    );
    Ok(_echo_server)
}

async fn exchange_local(tun: Tun, echo_port: u16) -> Result<(), Box<dyn std::error::Error>> {
    let mut sockets = Vec::new();

    for i in 0..3 {
        let udp_socket = bind_socket(tun.ip)?;
        let local_addr = udp_socket.local_addr()?;
        eprintln!("[TEST] App {} bound to {}", i, local_addr);
        sockets.push(udp_socket);
    }

    // 5. All apps send to the SAME destination (this is the key test case!)
    let dest_addr: SocketAddr = format!("{}:{}", tun.target, echo_port).parse()?;

    for (i, socket) in sockets.iter().enumerate() {
        let msg = format!("App{}", i);
        socket.send_to(msg.as_bytes(), dest_addr).await?;
        eprintln!("[TEST] App {} sent: {}", i, msg);
    }
    verify_apps(&sockets).await;
    Ok(())
}

async fn verify_apps(sockets: &[UdpSocket]) {
    // 6. Each app should receive its OWN response (not mixed up)
    let mut received = [false; 3];
    let mut response_buf = vec![0u8; 65536];

    for _ in 0..3 {
        // Try to receive from any socket that has data
        for (i, socket) in sockets.iter().enumerate() {
            receive_app(i, socket, &mut response_buf, &mut received).await;
        }
    }

    // Verify all apps received their responses
    for (i, r) in received.iter().enumerate() {
        assert!(r, "App {} did not receive its response", i);
    }
}

async fn start_destinations(
    echo_ports: [u16; 3],
) -> io::Result<Vec<common::test_servers::TestServer>> {
    let mut echo_servers = Vec::new();
    for (i, &port) in echo_ports.iter().enumerate() {
        let suffix = format!(" [PORT:{port}]");
        echo_servers
            .push(start_udp_echo_server_with_suffix(ECHO_IP, port, suffix.as_bytes()).await?);
        eprintln!("[TEST] Echo server {} on port {}", i, port);
    }
    Ok(echo_servers)
}

async fn send_targets(
    test_socket: &UdpSocket,
    tun: Tun,
    echo_ports: [u16; 3],
) -> Result<(), Box<dyn std::error::Error>> {
    // 5. Send to each destination
    for (i, &port) in echo_ports.iter().enumerate() {
        let dest: SocketAddr = format!("{}:{}", tun.target, port).parse()?;
        let msg = format!("Dest{}", i);
        test_socket.send_to(msg.as_bytes(), dest).await?;
        eprintln!("[TEST] Sent to dest {}: {}", i, msg);
    }
    Ok(())
}

async fn verify_targets(test_socket: &UdpSocket, echo_ports: [u16; 3]) {
    // 6. Receive responses from all destinations
    let mut received_ports = std::collections::HashSet::new();
    let mut response_buf = vec![0u8; 65536];

    for _ in 0..3 {
        receive_target(test_socket, &mut response_buf, &mut received_ports).await;
    }

    // Verify we got responses from all destinations
    for &port in &echo_ports {
        assert!(
            received_ports.contains(&port),
            "Did not receive response from port {}",
            port
        );
    }
}

const NUM_FLOWS: usize = 10;
const PACKETS_PER_FLOW: usize = 5;

async fn start_stress_echo(
    echo_port: u16,
    echo_counter: &Counter,
) -> io::Result<common::test_servers::TestServer> {
    let echo_counter_clone = echo_counter.clone();
    let _echo_server = start_udp_response_server(ECHO_IP, echo_port, move |payload, _| {
        echo_counter_clone.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        [payload, b" [STRESS]"].concat()
    })
    .await?;
    eprintln!("[TEST] Echo server on {}:{}", ECHO_IP, echo_port);
    Ok(_echo_server)
}

type Counter = std::sync::Arc<std::sync::atomic::AtomicUsize>;

fn assert_echo(payload: &[u8], addr: std::net::SocketAddr) {
    let response = String::from_utf8_lossy(payload);
    eprintln!(
        "[TEST] Received {} bytes from {}: {:?}",
        payload.len(),
        addr,
        response
    );

    assert!(
        response.contains("Hello TUN UDP!"),
        "Response should contain original message"
    );
    assert!(
        response.ends_with(" [ECHO]"),
        "Response should have echo suffix"
    );

    eprintln!("[TEST] ✓ SUCCESS: TUN UDP routing through VLESS works!");
}

fn assert_app(i: usize, payload: &[u8]) {
    let response = String::from_utf8_lossy(payload);
    eprintln!("[TEST] App {} received: {}", i, response);

    // Verify response contains correct app ID
    let expected_msg = format!("App{}", i);
    assert!(
        response.contains(&expected_msg),
        "App {} received wrong response: {} (expected to contain {})",
        i,
        response,
        expected_msg
    );
}

async fn receive_app(
    i: usize,
    socket: &UdpSocket,
    response_buf: &mut [u8],
    received: &mut [bool; 3],
) {
    match tokio::time::timeout(Duration::from_secs(5), socket.recv_from(response_buf)).await {
        Ok(Ok((n, _addr))) => {
            assert_app(i, &response_buf[..n]);
            received[i] = true;
        }
        Ok(Err(e)) => {
            eprintln!("[TEST] App {} recv error: {}", i, e);
        }
        Err(_) => {
            // Timeout, try next socket
        }
    }
}

fn record_port(addr: std::net::SocketAddr, payload: &[u8], received_ports: &mut HashSet<u16>) {
    let response = String::from_utf8_lossy(payload);
    eprintln!("[TEST] Received from {}: {}", addr, response);

    // Extract port from response
    if let Some(port_str) = response.split("[PORT:").nth(1)
        && let Some(port_str) = port_str.split(']').next()
        && let Ok(port) = port_str.parse::<u16>()
    {
        received_ports.insert(port);
    }
}

async fn receive_target(
    test_socket: &UdpSocket,
    response_buf: &mut [u8],
    received_ports: &mut HashSet<u16>,
) {
    match tokio::time::timeout(Duration::from_secs(5), test_socket.recv_from(response_buf)).await {
        Ok(Ok((n, addr))) => {
            record_port(addr, &response_buf[..n], received_ports);
        }
        Ok(Err(e)) => eprintln!("[TEST] Recv error: {}", e),
        Err(_) => eprintln!("[TEST] Timeout waiting for response"),
    }
}

#[path = "udp/flows.rs"]
mod flows;
use flows::*;

fn destination_ports(port_helper: &mut PortHelper) -> [u16; 3] {
    let (_, echo_port1) = port_helper.get_port();
    let (_, echo_port2) = port_helper.get_port();
    let (_, echo_port3) = port_helper.get_port();

    eprintln!(
        "[TEST] Multi-Destination UDP Test: Echo ports={},{},{}",
        echo_port1, echo_port2, echo_port3
    );
    [echo_port1, echo_port2, echo_port3]
}

async fn wait_vless(
    ports: &mut PortHelper,
    vless: &(String, u16),
    routing: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if routing {
        eprintln!(
            "[TEST] Started blazecore VLESS server on {}:{}",
            vless.0, vless.1
        );
    }
    ports.wait_for_all_ports().await?;
    tokio::time::sleep(Duration::from_millis(200)).await;
    Ok(())
}
