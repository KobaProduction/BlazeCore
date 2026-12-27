//! Shadowsocks UDP-over-TCP interoperability coverage.

use std::error::Error;
use std::net::SocketAddr;
use std::time::Duration;

use blazecore_test_support as common;
use tempfile::NamedTempFile;

use common::process::ProcessGuard;
use common::socks5::Socks5UdpAssociation;
use common::test_fixture::{start_blazecore_server, start_singbox_server};
use common::test_servers::{TestServer, start_udp_echo_server};

const TEST_PASSWORD: &str = "test-shadowsocks-uot-password";
const TEST_PASSWORD_2022_AES128: &str = "AAAAAAAAAAAAAAAAAAAAAA==";
const TEST_PASSWORD_2022_AES256: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

struct UotFixture {
    association: Socks5UdpAssociation,
    destination: SocketAddr,
    _echo: TestServer,
    _blazecore: ProcessGuard,
    _blazecore_config: NamedTempFile,
    _singbox: ProcessGuard,
    _singbox_config: NamedTempFile,
}

impl UotFixture {
    async fn send(&self, payload: &[u8]) -> TestResult<Vec<u8>> {
        Ok(self
            .association
            .send_to_with_timeout(
                common::socks5::SocksDestination::Ip(self.destination),
                payload,
                Duration::from_secs(5),
            )
            .await?)
    }
}

async fn start_uot_fixture(method: &str, password: &str, version: u8) -> TestResult<UotFixture> {
    start_uot_fixture_with_server_udp(method, password, version, None).await
}

async fn start_uot_fixture_with_server_udp(
    method: &str,
    password: &str,
    version: u8,
    udp_enabled: Option<bool>,
) -> TestResult<UotFixture> {
    let mut ports = common::port_helper::PortHelper::new();
    let core_addr = ports.get_listener_port();
    let peer_addr = ports.get_listener_port();
    let echo = start_udp_echo_server("127.0.0.1", 0).await?;
    let core = start_core(&core_addr, method, password, udp_enabled)?;
    let peer = start_peer(&peer_addr, &core_addr, method, password, version)?;
    ports.wait_for_all_ports().await?;
    let association = Socks5UdpAssociation::connect(&peer_addr.0, peer_addr.1).await?;
    Ok(running(core, peer, echo, association))
}

async fn assert_uot_round_trip(
    method: &str,
    password: &str,
    version: u8,
    payload: &[u8],
) -> TestResult {
    let fixture = start_uot_fixture(method, password, version).await?;
    assert_eq!(fixture.send(payload).await?, [payload, b" [ECHO]"].concat());
    Ok(())
}

#[tokio::test]
async fn test_shadowsocks_uot_v1_aes256gcm() -> TestResult {
    assert_uot_round_trip("aes-256-gcm", TEST_PASSWORD, 1, b"Hello UoT V1!").await
}

#[tokio::test]
async fn test_shadowsocks_uot_v2_connect_chacha20() -> TestResult {
    assert_uot_round_trip("chacha20-ietf-poly1305", TEST_PASSWORD, 2, b"Hello UoT V2!").await
}

#[tokio::test]
async fn test_shadowsocks_uot_v1_2022_blake3_aes128() -> TestResult {
    assert_uot_round_trip(
        "2022-blake3-aes-128-gcm",
        TEST_PASSWORD_2022_AES128,
        1,
        b"Hello 2022 UoT!",
    )
    .await
}

#[tokio::test]
async fn test_shadowsocks_uot_v2_2022_blake3_aes256() -> TestResult {
    assert_uot_round_trip(
        "2022-blake3-aes-256-gcm",
        TEST_PASSWORD_2022_AES256,
        2,
        b"Hello 2022-256 V2!",
    )
    .await
}

#[tokio::test]
async fn test_shadowsocks_uot_v1_multiple_packets() -> TestResult {
    let fixture = start_uot_fixture("aes-128-gcm", TEST_PASSWORD, 1).await?;
    for index in 0..3 {
        let request = format!("Packet #{index}");
        assert_eq!(
            fixture.send(request.as_bytes()).await?,
            format!("{request} [ECHO]").into_bytes()
        );
    }
    Ok(())
}

#[tokio::test]
async fn test_shadowsocks_uot_v1_multi_destination() -> TestResult {
    let fixture = start_uot_fixture("aes-256-gcm", TEST_PASSWORD, 1).await?;
    let second_echo = start_udp_echo_server("127.0.0.1", 0).await?;
    let cases = [
        (fixture.destination, b"Hello Server 1!".as_slice()),
        (second_echo.local_addr(), b"Hello Server 2!".as_slice()),
    ];

    for (destination, payload) in cases {
        let response = fixture
            .association
            .send_to_with_timeout(
                common::socks5::SocksDestination::Ip(destination),
                payload,
                Duration::from_secs(5),
            )
            .await?;
        assert_eq!(response, [payload, b" [ECHO]"].concat());
    }
    Ok(())
}

#[tokio::test]
async fn test_shadowsocks_uot_config_parses() -> TestResult {
    let mut ports = common::port_helper::PortHelper::new();
    let (ip, port) = ports.get_listener_port();
    let config = format!(
        include_str!("shadowsocks_uot_integration/shadowsocks_uot_config_parses.json.in"),
        ip = ip,
        port = port,
        TEST_PASSWORD = TEST_PASSWORD
    );
    let (_blazecore, _config) = start_blazecore_server(&config)?;
    ports.wait_for_all_ports().await?;
    Ok(())
}

#[tokio::test]
async fn test_shadowsocks_server_rejects_uot_when_disabled() -> TestResult {
    let enabled = start_uot_fixture_with_server_udp("aes-256-gcm", TEST_PASSWORD, 1, None).await?;
    assert_eq!(
        enabled.send(b"control").await?,
        b"control [ECHO]".as_slice()
    );
    drop(enabled);

    let disabled =
        start_uot_fixture_with_server_udp("aes-256-gcm", TEST_PASSWORD, 1, Some(false)).await?;
    let error = disabled
        .association
        .send_to_with_timeout(
            common::socks5::SocksDestination::Ip(disabled.destination),
            b"must not arrive",
            Duration::from_secs(2),
        )
        .await
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    Ok(())
}

type Address = (String, u16);
type Service = (ProcessGuard, NamedTempFile);
fn start_core(
    (blazecore_ip, blazecore_port): &Address,
    method: &str,
    password: &str,
    udp_enabled: Option<bool>,
) -> TestResult<Service> {
    let mut protocol =
        serde_json::json!({"type":"shadowsocks","cipher":method,"password":password});
    if let Some(enabled) = udp_enabled {
        protocol["udp_enabled"] = enabled.into();
    }
    let blazecore_config = blazecore_test_support::config::to_string(&serde_json::json!([{
        "address":format!("{blazecore_ip}:{blazecore_port}"), "protocol":protocol
    }]))?;
    Ok(start_blazecore_server(&blazecore_config)?)
}

fn start_peer(
    (singbox_ip, singbox_port): &Address,
    (blazecore_ip, blazecore_port): &Address,
    method: &str,
    password: &str,
    version: u8,
) -> TestResult<Service> {
    let singbox_config = format!(
        include_str!(
            "shadowsocks_uot_integration/start_uot_fixture_with_server_udp_singbox.json.in"
        ),
        singbox_ip = singbox_ip,
        singbox_port = singbox_port,
        blazecore_ip = blazecore_ip,
        blazecore_port = blazecore_port,
        method = method,
        password = password,
        version = version
    );
    Ok(start_singbox_server(&singbox_config)?)
}

fn running(
    core: Service,
    peer: Service,
    echo: TestServer,
    association: Socks5UdpAssociation,
) -> UotFixture {
    let destination = echo.local_addr();
    UotFixture {
        association,
        destination,
        _echo: echo,
        _blazecore: core.0,
        _blazecore_config: core.1,
        _singbox: peer.0,
        _singbox_config: peer.1,
    }
}
