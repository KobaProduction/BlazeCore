//! VLESS XUDP hostname interoperability coverage.

use std::error::Error;
use std::path::Path;
use std::time::Duration;

use blazecore_test_support as common;
use tokio::net::TcpStream;

use common::certs::generate_test_cert_files;
use common::test_fixture::{TEST_UUID, start_blazecore_server, start_singbox_server};
use common::test_servers::start_udp_echo_server_with_suffix;
use common::vless::{VlessDestination, VlessUdpClient, parse_uuid};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

#[tokio::test]
async fn xudp_preserves_a_domain_destination_across_the_proxy_chain() -> TestResult {
    let mut ports = common::port_helper::PortHelper::new();
    let (blazecore_ip, blazecore_port) = ports.get_listener_port();
    let (singbox_ip, singbox_port) = ports.get_listener_port();

    let ipv6_echo = start_udp_echo_server_with_suffix("::1", 0, b" [ECHO]").await?;
    let echo_port = ipv6_echo.local_addr().port();
    let _ipv4_echo = start_udp_echo_server_with_suffix("127.0.0.1", echo_port, b" [ECHO]").await?;

    let (cert_path, key_path) = generate_test_cert_files()?;
    let blazecore_config = core_config(&blazecore_ip, blazecore_port, &cert_path, &key_path);
    let singbox_config = peer_config(&blazecore_ip, blazecore_port, &singbox_ip, singbox_port);

    let (_blazecore, _blazecore_config) = start_blazecore_server(&blazecore_config)?;
    let (_singbox, _singbox_config) = start_singbox_server(&singbox_config)?;
    ports.wait_for_all_ports().await?;
    check_hostname(singbox_ip, singbox_port, echo_port).await
}

fn core_config(
    blazecore_ip: &str,
    blazecore_port: u16,
    cert_path: &tempfile::TempPath,
    key_path: &tempfile::TempPath,
) -> String {
    format!(
        include_str!("vless_xudp_hostname_test/xudp_tls_blazecore.json.in"),
        serde_json::json!(AsRef::<Path>::as_ref(cert_path)),
        serde_json::json!(AsRef::<Path>::as_ref(key_path)),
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
        include_str!("vless_xudp_hostname_test/xudp_tls_singbox.json.in"),
        singbox_ip = singbox_ip,
        singbox_port = singbox_port,
        TEST_UUID = TEST_UUID,
        blazecore_ip = blazecore_ip,
        blazecore_port = blazecore_port
    )
}

async fn check_hostname(singbox_ip: String, singbox_port: u16, echo_port: u16) -> TestResult {
    let stream = TcpStream::connect((singbox_ip.as_str(), singbox_port)).await?;
    let mut client = VlessUdpClient::connect(
        stream,
        parse_uuid(TEST_UUID)?,
        VlessDestination::Domain("localhost".to_string(), echo_port),
    )
    .await?;
    client.send_packet(b"hostname destination").await?;

    assert_eq!(
        client.recv_packet(Duration::from_secs(5)).await?,
        b"hostname destination [ECHO]"
    );
    Ok(())
}
