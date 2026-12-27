use super::*;

pub(super) async fn start_to_blazecore_server()
-> blazecore_test_support::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let server_a_addr = port_helper.get_localhost_listener_port();
    let server_b_addr = port_helper.get_localhost_listener_port();
    let tcp_target = port_helper.get_localhost_listener_port();
    let tcp_echo_server = start_tcp_eof_echo_server(&tcp_target.0, tcp_target.1).await?;
    let (cert_path, key_path) = generate_test_cert_files()?;
    let server_a_config = local_server_a_settings(&server_a_addr, (&cert_path, &key_path));
    let server_b_config = native_server_b_settings(&server_b_addr, &server_a_addr);
    let server_a = start_blazecore_server(&server_a_config)?;
    let server_b = start_blazecore_server(&server_b_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![server_b, server_a],
        _certs: vec![key_path, cert_path],
        _echoes: vec![tcp_echo_server],
    };
    Ok((servers, server_b_addr, tcp_target))
}

pub(super) async fn start_client_concurrent_streams()
-> blazecore_test_support::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let server_a_addr = port_helper.get_localhost_listener_port();
    let server_b_addr = port_helper.get_localhost_listener_port();
    let tcp_target = port_helper.get_localhost_listener_port();
    let tcp_echo_server = start_tcp_eof_echo_server(&tcp_target.0, tcp_target.1).await?;
    let (cert_path, key_path) = generate_test_cert_files()?;
    let server_a_config = local_server_a_settings(&server_a_addr, (&cert_path, &key_path));
    let server_b_config =
        client_concurrent_streams_server_b_settings(&server_b_addr, &server_a_addr);
    let server_a = start_blazecore_server(&server_a_config)?;
    let server_b = start_blazecore_server(&server_b_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![server_b, server_a],
        _certs: vec![key_path, cert_path],
        _echoes: vec![tcp_echo_server],
    };
    Ok((servers, server_b_addr, tcp_target))
}

pub(super) async fn start_to_blazecore_server_with_padding()
-> blazecore_test_support::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let server_a_addr = port_helper.get_localhost_listener_port();
    let server_b_addr = port_helper.get_localhost_listener_port();
    let tcp_target = port_helper.get_localhost_listener_port();
    let tcp_echo_server = start_tcp_eof_echo_server(&tcp_target.0, tcp_target.1).await?;
    let (cert_path, key_path) = generate_test_cert_files()?;
    let server_a_config = local_server_a_settings(&server_a_addr, (&cert_path, &key_path));
    let server_b_config = peer_padded_blazecore_settings(&server_b_addr, &server_a_addr);
    let server_a = start_blazecore_server(&server_a_config)?;
    let server_b = start_blazecore_server(&server_b_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![server_b, server_a],
        _certs: vec![key_path, cert_path],
        _echoes: vec![tcp_echo_server],
    };
    Ok((servers, server_b_addr, tcp_target))
}

#[cfg(feature = "optional-peer-tests")]
pub(super) async fn start_to_singbox_server()
-> blazecore_test_support::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let peer_server = port_helper.get_localhost_listener_port();
    let core_proxy = port_helper.get_localhost_listener_port();
    let tcp_target = port_helper.get_localhost_listener_port();
    let tcp_echo_server = start_tcp_stream_echo_server(&tcp_target.0, tcp_target.1).await?;
    let (cert_path, key_path) = generate_test_cert_files()?;
    let singbox_config = peer_singbox_settings(&peer_server, (&cert_path, &key_path));
    let blazecore_config = peer_blazecore_settings(&core_proxy, &peer_server);
    let singbox = start_singbox_server(&singbox_config)?;
    let blazecore = start_blazecore_server(&blazecore_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![blazecore, singbox],
        _certs: vec![key_path, cert_path],
        _echoes: vec![tcp_echo_server],
    };
    Ok((servers, core_proxy, tcp_target))
}

#[cfg(feature = "optional-peer-tests")]
pub(super) async fn start_to_singbox_server_with_padding()
-> blazecore_test_support::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let peer_server = port_helper.get_localhost_listener_port();
    let core_proxy = port_helper.get_localhost_listener_port();
    let tcp_target = port_helper.get_localhost_listener_port();
    let tcp_echo_server = start_tcp_stream_echo_server(&tcp_target.0, tcp_target.1).await?;
    let (cert_path, key_path) = generate_test_cert_files()?;
    let singbox_config = peer_padded_singbox_settings(&peer_server, (&cert_path, &key_path));
    let blazecore_config = to_singbox_server_padded_blazecore_settings(&core_proxy, &peer_server);
    let singbox = start_singbox_server(&singbox_config)?;
    let blazecore = start_blazecore_server(&blazecore_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![blazecore, singbox],
        _certs: vec![key_path, cert_path],
        _echoes: vec![tcp_echo_server],
    };
    Ok((servers, core_proxy, tcp_target))
}
