use super::*;

pub(super) async fn start_basic()
-> blazecore_test_support::SendTestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let blazecore_config = blazecore_settings(&core_addr);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![blazecore],
        _echoes: vec![echo_server],
    };
    Ok((servers, core_addr, udp_target))
}

pub(super) async fn start_with_auth()
-> blazecore_test_support::SendTestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let blazecore_config = with_auth_blazecore_settings(&core_addr);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![blazecore],
        _echoes: vec![echo_server],
    };
    Ok((servers, core_addr, udp_target))
}

pub(super) async fn start_multi_destination() -> blazecore_test_support::SendTestResult<RelayBatch>
{
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_listener_port();
    let [udp_target1, udp_target2, udp_target3] = std::array::from_fn(|_| port_helper.get_port());
    let echo_server1 =
        start_udp_echo_server_with_suffix(&udp_target1.0, udp_target1.1, b" [SERVER-1]").await?;
    let echo_server2 =
        start_udp_echo_server_with_suffix(&udp_target2.0, udp_target2.1, b" [SERVER-2]").await?;
    let echo_server3 =
        start_udp_echo_server_with_suffix(&udp_target3.0, udp_target3.1, b" [SERVER-3]").await?;
    let blazecore_config = blazecore_settings(&core_addr);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![blazecore],
        _echoes: vec![echo_server3, echo_server2, echo_server1],
    };
    Ok((servers, core_addr, [udp_target1, udp_target2, udp_target3]))
}

pub(super) async fn start_disabled()
-> blazecore_test_support::SendTestResult<(Servers, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_listener_port();
    let blazecore_config = disabled_blazecore_settings(&core_addr);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![blazecore],
        _echoes: Vec::new(),
    };
    Ok((servers, core_addr))
}

pub(super) async fn start_wrong_auth()
-> blazecore_test_support::SendTestResult<(Servers, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_listener_port();
    let blazecore_config = wrong_auth_blazecore_settings(&core_addr);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![blazecore],
        _echoes: Vec::new(),
    };
    Ok((servers, core_addr))
}

pub(super) async fn start_mixed_server_udp_associate()
-> blazecore_test_support::SendTestResult<(Servers, RelayAddress, RelayAddress)> {
    let mut port_helper = PortHelper::new();
    let core_addr = port_helper.get_listener_port();
    let udp_target = port_helper.get_port();
    let echo_server = start_udp_echo_server(&udp_target.0, udp_target.1).await?;
    let blazecore_config = mixed_server_udp_associate_blazecore_settings(&core_addr);
    let blazecore = start_blazecore_server(&blazecore_config)?;
    port_helper.wait_for_all_ports().await?;
    let servers = Servers {
        _proxies: vec![blazecore],
        _echoes: vec![echo_server],
    };
    Ok((servers, core_addr, udp_target))
}

type RelayBatch = (Servers, RelayAddress, [RelayAddress; 3]);
