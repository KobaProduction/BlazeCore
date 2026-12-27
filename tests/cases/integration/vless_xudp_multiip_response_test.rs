use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use blazecore_test_support::certs::generate_test_cert_files;
use blazecore_test_support::port_helper::PortHelper;
use blazecore_test_support::test_fixture::{
    TEST_UUID, start_blazecore_server, start_singbox_server,
};
use blazecore_test_support::test_servers::start_udp_asymmetric_echo_server;
use blazecore_test_support::vless::{VlessDestination, VlessUdpClient, parse_uuid};
use tokio::net::TcpStream;

#[tokio::test]
async fn test_xudp_accepts_response_from_alternate_source() -> Result<(), Box<dyn std::error::Error>>
{
    let mut ports = PortHelper::new();
    let (blazecore_ip, blazecore_port) = ports.get_listener_port();
    let (singbox_ip, singbox_port) = ports.get_listener_port();
    let (primary_ip, primary_port) = ports.get_port();
    let (_echo, primary_address) = start_echo(&mut ports, primary_ip, primary_port).await?;

    let (certificate, key) = generate_test_cert_files()?;
    let blazecore_config = core_config(&blazecore_ip, blazecore_port, &certificate, &key);
    let singbox_config = peer_config(&blazecore_ip, blazecore_port, &singbox_ip, singbox_port);

    let (_blazecore_guard, _blazecore_config) = start_blazecore_server(&blazecore_config)?;
    let (_singbox_guard, _singbox_config) = start_singbox_server(&singbox_config)?;
    ports.wait_for_all_ports().await?;
    check_response(singbox_ip, singbox_port, primary_address).await
}

fn core_config(
    blazecore_ip: &str,
    blazecore_port: u16,
    certificate: &tempfile::TempPath,
    key: &tempfile::TempPath,
) -> String {
    format!(
        include_str!("vless_xudp_hostname_test/xudp_tls_blazecore.json.in"),
        serde_json::json!(AsRef::<Path>::as_ref(certificate)),
        serde_json::json!(AsRef::<Path>::as_ref(key)),
        blazecore_ip = blazecore_ip,
        blazecore_port = blazecore_port,
        TEST_UUID = TEST_UUID,
    )
}

fn peer_config(
    blazecore_ip: &str,
    blazecore_port: u16,
    singbox_ip: &str,
    singbox_port: u16,
) -> String {
    format!(
        include_str!(
            "vless_xudp_multiip_response_test/xudp_accepts_response_from_alternate_source_singbox.json.in"
        ),
        singbox_ip = singbox_ip,
        singbox_port = singbox_port,
        TEST_UUID = TEST_UUID,
        blazecore_ip = blazecore_ip,
        blazecore_port = blazecore_port,
    )
}

async fn start_echo(
    ports: &mut PortHelper,
    primary_ip: String,
    primary_port: u16,
) -> blazecore_test_support::TestResult<(
    blazecore_test_support::test_servers::TestServer,
    SocketAddr,
)> {
    let (response_ip, response_port) = loop {
        let candidate = ports.get_port();
        if candidate.0 != primary_ip {
            break candidate;
        }
    };
    let primary_address: SocketAddr = format!("{primary_ip}:{primary_port}").parse()?;
    let (echo_server, response_address) = start_udp_asymmetric_echo_server(
        &primary_ip,
        primary_port,
        &response_ip,
        response_port,
        b" [ALTERNATE_SOURCE]",
    )
    .await?;
    assert_eq!(echo_server.local_addr(), primary_address);
    assert_ne!(response_address.ip(), primary_address.ip());
    Ok((echo_server, primary_address))
}

async fn check_response(
    singbox_ip: String,
    singbox_port: u16,
    primary_address: std::net::SocketAddr,
) -> Result<(), Box<dyn std::error::Error>> {
    let stream = TcpStream::connect((singbox_ip.as_str(), singbox_port)).await?;
    let mut client = VlessUdpClient::connect(
        stream,
        parse_uuid(TEST_UUID)?,
        VlessDestination::Ip(primary_address),
    )
    .await?;
    client.send_packet(b"asymmetric response").await?;
    assert_eq!(
        client.recv_packet(Duration::from_secs(5)).await?,
        b"asymmetric response [ALTERNATE_SOURCE]"
    );
    Ok(())
}
