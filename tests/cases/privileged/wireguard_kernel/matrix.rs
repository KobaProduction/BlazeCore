use super::*;

pub(super) async fn run_cases(
    KernelTopology {
        blazecore_server,
        detour,
    }: KernelTopology,
) -> io::Result<()> {
    for mtu in [1280, 1408] {
        for psk in [false, true] {
            run_variants(
                KernelTopology {
                    blazecore_server,
                    detour,
                },
                KernelLink { mtu, psk },
            )
            .await?;
        }
    }
    Ok(())
}

async fn run_variants(topology: KernelTopology, link: KernelLink) -> io::Result<()> {
    for chain in [false, true] {
        for ipv6 in [false, true] {
            let case = kernel_case(topology, link, (chain, ipv6));
            log_case(case);
            timeout(Duration::from_secs(20), run_case(case)).await??;
        }
    }
    Ok(())
}

async fn run_case(case: KernelCase) -> io::Result<()> {
    let echo = EchoTargets::new(case.ipv6).await?;
    let mut ports = PortHelper::new();
    let (listeners, reservation) = reserve(&mut ports)?;
    let kernel = KernelPeer::start(case.blazecore_server, case.link(), listeners.blazecore_port)?;
    let ips = addresses(case.ipv6, echo.tcp().ip());
    let blazecore_config = case_config(case, &listeners, &kernel, &mut ports, &ips)?;
    drop(reservation);
    let _blazecore = start_blazecore_server(&serde_json::to_string(&blazecore_config).unwrap())?;
    ports.wait_for_all_ports().await?;
    if case.detour {
        // Inbound tests need the initiated association before the kernel sends its first flow.
        kernel.wait_for_handshake().await?;
    }
    case_exchange(case, &kernel, &echo, ips, listeners.socks_port).await
}

fn addresses(ipv6: bool, echo: IpAddr) -> Addresses {
    let server = if ipv6 { "fd77::1" } else { "10.77.0.1" }.parse().unwrap();
    // Only the VLESS server can translate this unroutable destination to the echo target.
    let chained = if ipv6 { "2001:db8::77" } else { "192.0.2.77" }
        .parse()
        .unwrap();
    Addresses {
        server,
        chained,
        echo,
    }
}

fn kernel_transfer_target(
    TransferRoute {
        blazecore_server,
        ipv6,
        chain,
    }: TransferRoute,
    chained_target_ip: IpAddr,
    kernel_server_ip: IpAddr,
) -> IpAddr {
    let inbound_target_ip = if ipv6 { "fd88::1" } else { "10.88.0.1" }.parse().unwrap();
    if blazecore_server {
        inbound_target_ip
    } else if chain {
        chained_target_ip
    } else {
        kernel_server_ip
    }
}

fn reserve(ports: &mut PortHelper) -> io::Result<(Listeners, std::net::UdpSocket)> {
    let (_, socks_port) = ports.get_localhost_listener_port();
    let (_, vless_port) = ports.get_localhost_listener_port();
    let reservation = std::net::UdpSocket::bind("0.0.0.0:0")?;
    let blazecore_port = reservation.local_addr()?.port();
    Ok((
        Listeners {
            socks_port,
            vless_port,
            blazecore_port,
        },
        reservation,
    ))
}

fn extend_outer(
    configs: &mut Vec<Value>,
    ports: &mut PortHelper,
    kernel: &KernelPeer,
    family: TransferFamily,
    prefix_length: u8,
) -> io::Result<()> {
    let outer = configure_kernel_outer_chain(
        &mut configs[0],
        ports,
        kernel,
        family,
        (&vless_protocol(), prefix_length),
    )?;
    configs.extend(outer);
    Ok(())
}

fn configure_chain(
    case: KernelCase,
    endpoint: &mut Value,
    socks: &mut Value,
    ips: &Addresses,
    vless_port: u16,
) {
    if case.chain {
        let proxy_ip = if case.blazecore_server {
            ips.echo
        } else {
            ips.server
        };
        let hop = json!({
            "address": SocketAddr::new(proxy_ip, vless_port).to_string(),
            "protocol": vless_protocol(),
        });
        configure_inner_vless_hop(endpoint, socks, case.blazecore_server, hop, ips.chained);
    }
}

fn vless_server(ips: &Addresses, vless_port: u16, prefix_length: u8) -> Value {
    let chained_target_ip = ips.chained;
    json!({
        "address": format!("[::]:{vless_port}"),
        "protocol": vless_protocol(),
        "rules": [{
            "masks": [format!("{chained_target_ip}/{prefix_length}")],
            "action": "allow",
            "override_address": SocketAddr::new(ips.echo, 0).to_string(),
        }],
    })
}

fn case_config(
    case: KernelCase,
    listeners: &Listeners,
    kernel: &KernelPeer,
    ports: &mut PortHelper,
    ips: &Addresses,
) -> io::Result<Vec<Value>> {
    let blazecore_server = case.blazecore_server;
    let vless_port = listeners.vless_port;
    let mut endpoint = kernel_endpoint_config(
        kernel,
        blazecore_server,
        case.link(),
        listeners.blazecore_port,
    )?;
    // The SOCKS listener also provides readiness for inbound-only exchanges.
    let mut socks = readiness_socks(listeners.socks_port, blazecore_server);
    configure_chain(case, &mut endpoint, &mut socks, ips, vless_port);
    let prefix_length = if case.ipv6 { 128 } else { 32 };
    let vless_server = vless_server(ips, vless_port, prefix_length);
    let mut configs = vec![endpoint, socks, vless_server];
    if case.detour {
        extend_outer(&mut configs, ports, kernel, case.family(), prefix_length)?;
    }
    Ok(configs)
}

async fn case_exchange(
    case: KernelCase,
    kernel: &KernelPeer,
    echo: &EchoTargets,
    ips: Addresses,
    socks_port: u16,
) -> io::Result<()> {
    let target = kernel_transfer_target(case.route(), ips.chained, ips.server);
    let tcp = SocketAddr::new(target, echo.tcp().port());
    let udp = SocketAddr::new(target, echo.udp().port());
    check_kernel_tcp_transfer(kernel, tcp, socks_port, case.family()).await?;
    check_kernel_udp_transfer(kernel, udp, socks_port, case.route(), case.mtu).await
}

fn kernel_endpoint_config(
    kernel: &KernelPeer,
    blazecore_server: bool,
    KernelLink { mtu, psk }: KernelLink,
    blazecore_port: u16,
) -> io::Result<Value> {
    let mut endpoint = if blazecore_server {
        config::server(blazecore_port)
    } else {
        config::client(kernel.port()?)
    };
    let protocol = if blazecore_server {
        &mut endpoint["protocol"]
    } else {
        &mut endpoint["client_chains"][0]["protocol"]
    };
    protocol["mtu"] = json!(mtu);
    if !psk {
        let settings = if blazecore_server {
            &mut protocol["peers"][0]
        } else {
            protocol
        };
        settings.as_object_mut().unwrap().remove("pre_shared_key");
    }
    Ok(endpoint)
}

fn configure_inner_vless_hop(
    endpoint: &mut Value,
    socks: &mut Value,
    blazecore_server: bool,
    hop: Value,
    chained_target_ip: IpAddr,
) {
    if blazecore_server {
        for rule in endpoint["rules"].as_array_mut().unwrap() {
            rule["client_chain"] = json!([hop]);
            rule["override_address"] = json!(SocketAddr::new(chained_target_ip, 0).to_string());
        }
    } else {
        socks["rules"][0]["client_chain"]
            .as_array_mut()
            .unwrap()
            .push(hop);
    }
}

fn configure_kernel_outer_chain(
    endpoint: &mut Value,
    ports: &mut PortHelper,
    kernel: &KernelPeer,
    TransferFamily {
        blazecore_server,
        ipv6,
    }: TransferFamily,
    (vless_protocol, prefix_length): (&Value, u8),
) -> io::Result<[Value; 2]> {
    let (_, outer_socks_port) = ports.get_localhost_listener_port();
    let (_, outer_vless_port) = ports.get_localhost_listener_port();
    let ports = (outer_socks_port, outer_vless_port);
    let outer_ip = outer_target(ipv6);
    let peer_address = SocketAddr::new(outer_ip.parse().unwrap(), kernel.port()?).to_string();
    assign_outer(
        endpoint,
        blazecore_server,
        peer_address,
        vless_protocol,
        ports,
    );
    Ok(outer_servers(
        ports,
        ipv6,
        outer_ip,
        vless_protocol,
        prefix_length,
    ))
}

fn outer_target(ipv6: bool) -> &'static str {
    // The isolated namespace has no route to this address. Only the proxy rewrites it.
    let outer_ip = if ipv6 { "2001:db8::200" } else { "192.0.2.200" };
    let family = if ipv6 { "-6" } else { "-4" };
    assert!(run("ip", &[family, "route", "get", outer_ip]).is_err());
    outer_ip
}

fn assign_outer(
    endpoint: &mut Value,
    blazecore_server: bool,
    peer_address: String,
    vless_protocol: &Value,
    (outer_socks_port, outer_vless_port): (u16, u16),
) {
    let protocol = if blazecore_server {
        endpoint.as_object_mut().unwrap().remove("address");
        endpoint["protocol"]["peers"][0]["endpoint"] = json!(peer_address);
        endpoint["protocol"]["peers"][0]["persistent_keepalive"] = json!(1);
        &mut endpoint["protocol"]
    } else {
        endpoint["client_chains"][0]["address"] = json!(peer_address);
        endpoint["client_chains"][0]["protocol"]["persistent_keepalive"] = json!(1);
        &mut endpoint["client_chains"][0]["protocol"]
    };
    protocol["peer_client_chain"] = json!([
        {"address": format!("127.0.0.1:{outer_socks_port}"), "protocol": {"type": "socks"}},
        {"address": format!("127.0.0.1:{outer_vless_port}"), "protocol": vless_protocol},
    ]);
}

fn readiness_socks(port: u16, server: bool) -> Value {
    let mut socks = config::socks(port);
    if server {
        socks["rules"] = json!("allow-all-direct");
    }
    socks
}

fn outer_servers(
    (outer_socks_port, outer_vless_port): (u16, u16),
    ipv6: bool,
    outer_ip: &str,
    vless_protocol: &Value,
    prefix_length: u8,
) -> [Value; 2] {
    let socks = json!({
        "address": format!("0.0.0.0:{outer_socks_port}"), "protocol": {"type": "socks"},
        "rules": [{"masks": "127.0.0.1/32", "action": "allow"}],
    });
    let outer_override = if ipv6 { "[::1]:0" } else { "127.0.0.1:0" };
    let vless = json!({
        "address": format!("0.0.0.0:{outer_vless_port}"), "protocol": vless_protocol,
        "rules": [{"masks": format!("{outer_ip}/{prefix_length}"), "action": "allow", "override_address": outer_override}],
    });
    [socks, vless]
}

fn kernel_case(
    topology: KernelTopology,
    link: KernelLink,
    (chain, ipv6): (bool, bool),
) -> KernelCase {
    KernelCase {
        blazecore_server: topology.blazecore_server,
        detour: topology.detour,
        psk: link.psk,
        mtu: link.mtu,
        chain,
        ipv6,
    }
}

fn log_case(case: KernelCase) {
    let KernelCase {
        blazecore_server,
        mtu,
        psk,
        chain,
        ipv6,
        detour,
    } = case;
    eprintln!(
        "kernel WireGuard: blazecore_server={blazecore_server} detour={detour} mtu={mtu} psk={psk} chain={chain} ipv6={ipv6}"
    );
}
