use super::*;

pub(super) async fn start_vless_tcp_basic()
-> blazecore_test_support::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_localhost_listener_port();
    let peer_socks = port_helper.get_listener_port();
    let tcp_target = port_helper.get_port();
    let tcp_echo_server = start_tcp_eof_echo_server(&tcp_target.0, tcp_target.1).await?;
    let (cert_path, key_path) = generate_test_cert_files()?;
    let blazecore_config = vless_server_settings(&core_addr, (&cert_path, &key_path));
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox_config = vless_tcp_basic_singbox_settings(&peer_socks, &core_addr);
    let singbox = start_singbox_server(&singbox_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![singbox, blazecore],
        _certs: vec![key_path, cert_path],
        _echoes: vec![tcp_echo_server],
    };
    Ok((servers, peer_socks, tcp_target))
}

pub(super) async fn start_vless_tcp_concurrent()
-> blazecore_test_support::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_localhost_listener_port();
    let peer_socks = port_helper.get_listener_port();
    let tcp_target = port_helper.get_port();
    let tcp_echo_server = start_tcp_eof_echo_server(&tcp_target.0, tcp_target.1).await?;
    let (cert_path, key_path) = generate_test_cert_files()?;
    let blazecore_config =
        vless_tcp_concurrent_blazecore_settings(&core_addr, (&cert_path, &key_path));
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox_config = vless_mixed_tcp_udp_singbox_settings(&peer_socks, &core_addr);
    let singbox = start_singbox_server(&singbox_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![singbox, blazecore],
        _certs: vec![key_path, cert_path],
        _echoes: vec![tcp_echo_server],
    };
    Ok((servers, peer_socks, tcp_target))
}

pub(super) async fn start_vless_udp_basic()
-> blazecore_test_support::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_localhost_listener_port();
    let peer_socks = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let (cert_path, key_path) = generate_test_cert_files()?;
    let blazecore_config =
        vless_tcp_concurrent_blazecore_settings(&core_addr, (&cert_path, &key_path));
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox_config = vless_udp_disabled_singbox_settings(&peer_socks, &core_addr);
    let singbox = start_singbox_server(&singbox_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![singbox, blazecore],
        _certs: vec![key_path, cert_path],
        _echoes: vec![echo_server],
    };
    Ok((servers, peer_socks, udp_target))
}

fn start_concurrent(
    core: &RelayAddress,
    socks: &RelayAddress,
    settings: fn(&RelayAddress, &RelayAddress) -> String,
    echoes: Vec<blazecore_test_support::test_servers::TestServer>,
) -> blazecore_test_support::TestResult<Servers> {
    let (cert_path, key_path) = generate_test_cert_files()?;
    let blazecore_config = vless_tcp_concurrent_blazecore_settings(core, (&cert_path, &key_path));
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox = start_singbox_server(&settings(socks, core))?;
    Ok(Servers {
        _proxies: vec![singbox, blazecore],
        _certs: vec![key_path, cert_path],
        _echoes: echoes,
    })
}

pub(super) async fn start_vless_udp_hostname_destination()
-> blazecore_test_support::TestResult<(Servers, RelayAddress, u16)> {
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_localhost_listener_port();
    let peer_socks = port_helper.get_listener_port();
    let udp_echo_port = port_helper.get_port().1;
    let echo_server4 = start_udp_echo_server("127.0.0.1", udp_echo_port).await?;
    let echo_server6 = start_udp_echo_server("::1", udp_echo_port).await?;
    let servers = start_concurrent(
        &core_addr,
        &peer_socks,
        vless_udp_disabled_singbox_settings,
        vec![echo_server6, echo_server4],
    )?;
    port_helper.wait_for_all_ports().await?;
    Ok((servers, peer_socks, udp_echo_port))
}

pub(super) async fn start_vless_udp_multi_destination()
-> blazecore_test_support::TestResult<(Servers, RelayAddress, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_localhost_listener_port();
    let peer_socks = port_helper.get_listener_port();
    let udp_target1 = port_helper.get_port();
    let udp_target2 = port_helper.get_port();
    let echo_server1 = start_udp_echo_server(&udp_target1.0, udp_target1.1).await?;
    let echo_server2 = start_udp_echo_server(&udp_target2.0, udp_target2.1).await?;
    let servers = start_concurrent(
        &core_addr,
        &peer_socks,
        vless_udp_disabled_singbox_settings,
        vec![echo_server2, echo_server1],
    )?;
    port_helper.wait_for_all_ports().await?;
    Ok((servers, peer_socks, udp_target1, udp_target2))
}

pub(super) async fn start_vless_mixed_tcp_udp()
-> blazecore_test_support::TestResult<(Servers, RelayAddress, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_localhost_listener_port();
    let peer_socks = port_helper.get_listener_port();
    let tcp_target = port_helper.get_port();
    let udp_target = port_helper.get_port();
    let tcp_echo_server = start_tcp_eof_echo_server(&tcp_target.0, tcp_target.1).await?;
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let servers = start_concurrent(
        &core_addr,
        &peer_socks,
        vless_mixed_tcp_udp_singbox_settings,
        vec![echo_server, tcp_echo_server],
    )?;
    port_helper.wait_for_all_ports().await?;
    Ok((servers, peer_socks, tcp_target, udp_target))
}

pub(super) async fn start_vless_udp_disabled()
-> blazecore_test_support::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_localhost_listener_port();
    let peer_socks = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let (cert_path, key_path) = generate_test_cert_files()?;
    let blazecore_config =
        vless_udp_disabled_blazecore_settings(&core_addr, (&cert_path, &key_path));
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox_config = vless_udp_disabled_singbox_settings(&peer_socks, &core_addr);
    let singbox = start_singbox_server(&singbox_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![singbox, blazecore],
        _certs: vec![key_path, cert_path],
        _echoes: vec![echo_server],
    };
    Ok((servers, peer_socks, udp_target))
}

pub(super) async fn start_shadowsocks_tcp_basic()
-> blazecore_test_support::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_localhost_listener_port();
    let peer_socks = port_helper.get_listener_port();
    let tcp_target = port_helper.get_port();
    let tcp_echo_server = start_tcp_eof_echo_server(&tcp_target.0, tcp_target.1).await?;
    let blazecore_config = shadowsocks_udp_basic_blazecore_settings(&core_addr);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox_config = shadowsocks_udp_basic_singbox_settings(&peer_socks, &core_addr);
    let singbox = start_singbox_server(&singbox_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![singbox, blazecore],
        _echoes: vec![tcp_echo_server],
        _certs: Vec::new(),
    };
    Ok((servers, peer_socks, tcp_target))
}

pub(super) async fn start_shadowsocks_udp_basic()
-> blazecore_test_support::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_localhost_listener_port();
    let peer_socks = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let blazecore_config = shadowsocks_udp_basic_blazecore_settings(&core_addr);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox_config = shadowsocks_udp_basic_singbox_settings(&peer_socks, &core_addr);
    let singbox = start_singbox_server(&singbox_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![singbox, blazecore],
        _echoes: vec![echo_server],
        _certs: Vec::new(),
    };
    Ok((servers, peer_socks, udp_target))
}

pub(super) async fn start_trojan_tcp_basic()
-> blazecore_test_support::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_localhost_listener_port();
    let peer_socks = port_helper.get_listener_port();
    let tcp_target = port_helper.get_port();
    let tcp_echo_server = start_tcp_eof_echo_server(&tcp_target.0, tcp_target.1).await?;
    let (cert_path, key_path) = generate_test_cert_files()?;
    let blazecore_config = trojan_tcp_basic_blazecore_settings(&core_addr, (&cert_path, &key_path));
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox_config = trojan_tcp_basic_singbox_settings(&peer_socks, &core_addr);
    let singbox = start_singbox_server(&singbox_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![singbox, blazecore],
        _certs: vec![key_path, cert_path],
        _echoes: vec![tcp_echo_server],
    };
    Ok((servers, peer_socks, tcp_target))
}

pub(super) async fn start_vless_tcp_with_padding()
-> blazecore_test_support::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_localhost_listener_port();
    let peer_socks = port_helper.get_listener_port();
    let tcp_target = port_helper.get_port();
    let tcp_echo_server = start_tcp_eof_echo_server(&tcp_target.0, tcp_target.1).await?;
    let (cert_path, key_path) = generate_test_cert_files()?;
    let blazecore_config =
        vless_tcp_concurrent_blazecore_settings(&core_addr, (&cert_path, &key_path));
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox_config = vless_udp_padded_singbox_settings(&peer_socks, &core_addr);
    let singbox = start_singbox_server(&singbox_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![singbox, blazecore],
        _certs: vec![key_path, cert_path],
        _echoes: vec![tcp_echo_server],
    };
    Ok((servers, peer_socks, tcp_target))
}

pub(super) async fn start_vless_udp_with_padding()
-> blazecore_test_support::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_localhost_listener_port();
    let peer_socks = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let (cert_path, key_path) = generate_test_cert_files()?;
    let blazecore_config =
        vless_tcp_concurrent_blazecore_settings(&core_addr, (&cert_path, &key_path));
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox_config = vless_udp_padded_singbox_settings(&peer_socks, &core_addr);
    let singbox = start_singbox_server(&singbox_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![singbox, blazecore],
        _certs: vec![key_path, cert_path],
        _echoes: vec![echo_server],
    };
    Ok((servers, peer_socks, udp_target))
}

pub(super) async fn associate(
    proxy: &RelayAddress,
    echo: &RelayAddress,
) -> blazecore_test_support::TestResult<(Socks5UdpAssociation, SocketAddr)> {
    let association = Socks5UdpAssociation::connect(&proxy.0, proxy.1).await?;
    let target = format!("{}:{}", echo.0, echo.1).parse()?;
    Ok((association, target))
}
pub(super) async fn check_datagram(
    association: &Socks5UdpAssociation,
    target: SocketAddr,
    msg: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let response = association.send_to(target, msg.as_bytes()).await?;
    let received = std::str::from_utf8(&response)?;
    assert!(received.contains(msg));
    assert!(received.ends_with(" [ECHO]"));
    Ok(())
}
