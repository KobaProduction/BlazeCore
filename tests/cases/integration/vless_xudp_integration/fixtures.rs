use super::*;

pub(super) async fn start_vless_vision_xudp_udp_echo()
-> common::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = common::port_helper::PortHelper::new();
    let core_vless = port_helper.get_listener_port();
    let peer_vless = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let (cert_temp_path, key_temp_path) = generate_test_cert()?;
    let blazecore_config =
        vision_tls_server_settings(&core_vless, (&cert_temp_path, &key_temp_path));
    let singbox_config = vision_udp_echo_singbox_settings(&peer_vless, &core_vless);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox = start_singbox_server(&singbox_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![singbox, blazecore],
        _certs: vec![key_temp_path, cert_temp_path],
        _echoes: vec![echo_server],
    };
    Ok((servers, peer_vless, udp_target))
}

pub(super) async fn start_vless_xudp_multiple_packets()
-> common::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = common::port_helper::PortHelper::new();
    let core_vless = port_helper.get_listener_port();
    let peer_vless = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let (cert_temp_path, key_temp_path) = generate_test_cert()?;
    let blazecore_config =
        vision_tls_server_settings(&core_vless, (&cert_temp_path, &key_temp_path));
    let singbox_config = xudp_singbox_settings(&peer_vless, &core_vless);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox = start_singbox_server(&singbox_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![singbox, blazecore],
        _certs: vec![key_temp_path, cert_temp_path],
        _echoes: vec![echo_server],
    };
    Ok((servers, peer_vless, udp_target))
}

pub(super) async fn start_vless_xudp_large_payloads()
-> common::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = common::port_helper::PortHelper::new();
    let core_vless = port_helper.get_listener_port();
    let peer_vless = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let echo_server = start_udp_echo_server_with_suffix(&udp_target.0, udp_target.1, b"").await?;
    let (cert_temp_path, key_temp_path) = generate_test_cert()?;
    let blazecore_config =
        vision_tls_server_settings(&core_vless, (&cert_temp_path, &key_temp_path));
    let singbox_config = xudp_singbox_settings(&peer_vless, &core_vless);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox = start_singbox_server(&singbox_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![singbox, blazecore],
        _certs: vec![key_temp_path, cert_temp_path],
        _echoes: vec![echo_server],
    };
    Ok((servers, peer_vless, udp_target))
}

pub(super) async fn start_vless_xudp_multiple_destinations() -> common::TestResult<RelayBatch> {
    let mut port_helper = common::port_helper::PortHelper::new();
    let core_vless = port_helper.get_listener_port();
    let peer_vless = port_helper.get_listener_port();
    let [target1, target2, target3] = std::array::from_fn(|_| port_helper.get_port());
    let echoes = udp_echoes(&target1, &target2, &target3).await?;
    let (cert_temp_path, key_temp_path) = generate_test_cert()?;
    let blazecore_config =
        vision_tls_server_settings(&core_vless, (&cert_temp_path, &key_temp_path));
    let singbox_config = xudp_singbox_settings(&peer_vless, &core_vless);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox = start_singbox_server(&singbox_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![singbox, blazecore],
        _certs: vec![key_temp_path, cert_temp_path],
        _echoes: echoes,
    };
    Ok((servers, peer_vless, [target1, target2, target3]))
}

pub(super) async fn start_vless_non_vision_mux()
-> common::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = common::port_helper::PortHelper::new();
    let core_vless = port_helper.get_listener_port();
    let peer_vless = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let (cert_temp_path, key_temp_path) = generate_test_cert()?;
    let blazecore_config =
        vision_tls_server_settings(&core_vless, (&cert_temp_path, &key_temp_path));
    let singbox_config = vless_non_vision_mux_singbox_settings(&peer_vless, &core_vless);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox = start_singbox_server(&singbox_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![singbox, blazecore],
        _certs: vec![key_temp_path, cert_temp_path],
        _echoes: vec![echo_server],
    };
    Ok((servers, peer_vless, udp_target))
}

pub(super) async fn start_reality_vision_xudp_udp_echo()
-> common::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let (decoy, reality_destination) = start_reality_decoy().await?;
    let mut port_helper = common::port_helper::PortHelper::new();
    let core_reality = port_helper.get_listener_port();
    let peer_vless = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let (blazecore_config, singbox_config) =
        echo_configs(&core_reality, &peer_vless, &reality_destination);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox = start_singbox_server(&singbox_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![singbox, blazecore],
        _echoes: vec![echo_server, decoy],
        _certs: Vec::new(),
    };
    Ok((servers, peer_vless, udp_target))
}

pub(super) async fn start_reality_vision_xudp_multiple_packets()
-> common::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let (decoy, reality_destination) = start_reality_decoy().await?;
    let mut port_helper = common::port_helper::PortHelper::new();
    let core_reality = port_helper.get_listener_port();
    let peer_vless = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let (blazecore_config, singbox_config) =
        relay_configs(&core_reality, &peer_vless, &reality_destination);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox = start_singbox_server(&singbox_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![singbox, blazecore],
        _echoes: vec![echo_server, decoy],
        _certs: Vec::new(),
    };
    Ok((servers, peer_vless, udp_target))
}

pub(super) async fn start_reality_vision_xudp_large_payloads()
-> common::TestResult<(Servers, RelayAddress, RelayAddress)> {
    let (decoy, reality_destination) = start_reality_decoy().await?;
    let mut port_helper = common::port_helper::PortHelper::new();
    let core_reality = port_helper.get_listener_port();
    let peer_vless = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let echo_server = start_udp_echo_server_with_suffix(&udp_target.0, udp_target.1, b"").await?;
    let (blazecore_config, singbox_config) =
        relay_configs(&core_reality, &peer_vless, &reality_destination);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    let singbox = start_singbox_server(&singbox_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![singbox, blazecore],
        _echoes: vec![echo_server, decoy],
        _certs: Vec::new(),
    };
    Ok((servers, peer_vless, udp_target))
}

async fn udp_echoes(
    one: &RelayAddress,
    two: &RelayAddress,
    three: &RelayAddress,
) -> std::io::Result<Vec<common::test_servers::TestServer>> {
    let echo_server_1 = start_udp_echo_server_with_suffix(&one.0, one.1, b" [ECHO-1]").await?;
    let echo_server_2 = start_udp_echo_server_with_suffix(&two.0, two.1, b" [ECHO-2]").await?;
    let echo_server_3 = start_udp_echo_server_with_suffix(&three.0, three.1, b" [ECHO-3]").await?;
    Ok(vec![echo_server_3, echo_server_2, echo_server_1])
}

fn echo_configs(
    core_reality: &RelayAddress,
    peer_vless: &RelayAddress,
    reality_destination: &str,
) -> (String, String) {
    let (private_key, public_key) = generate_reality_keypair();
    let short_id = "0123456789abcdef";
    let server_name = "test.local";
    let blazecore_config = reality_vision_xudp_blazecore_settings(
        core_reality,
        server_name,
        &private_key,
        short_id,
        reality_destination,
    );
    let singbox_config = reality_vision_xudp_udp_echo_singbox_settings(
        peer_vless,
        core_reality,
        server_name,
        &public_key,
        short_id,
    );
    (blazecore_config, singbox_config)
}

fn relay_configs(
    core_reality: &RelayAddress,
    peer_vless: &RelayAddress,
    reality_destination: &str,
) -> (String, String) {
    let (private_key, public_key) = generate_reality_keypair();
    let short_id = "0123456789abcdef";
    let server_name = "test.local";
    let blazecore_config = reality_vision_xudp_blazecore_settings(
        core_reality,
        server_name,
        &private_key,
        short_id,
        reality_destination,
    );
    let singbox_config = reality_vision_xudp_singbox_settings(
        peer_vless,
        core_reality,
        server_name,
        &public_key,
        short_id,
    );
    (blazecore_config, singbox_config)
}

type RelayBatch = (Servers, RelayAddress, [RelayAddress; 3]);
