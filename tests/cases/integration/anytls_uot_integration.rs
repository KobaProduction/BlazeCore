//! AnyTLS UDP-over-TCP interoperability coverage using sing-box.

use std::error::Error;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use blazecore_test_support as common;
use tempfile::NamedTempFile;

use common::certs::generate_test_cert_files;
use common::process::ProcessGuard;
use common::socks5::{Socks5UdpAssociation, SocksDestination};
use common::test_fixture::{start_blazecore_server, start_singbox_server};
use common::test_servers::{TestServer, start_udp_echo_server};

const PASSWORD: &str = "testpassword123";
type TestResult<T = ()> = Result<T, Box<dyn Error>>;

struct AnyTlsUotFixture {
    association: Socks5UdpAssociation,
    destination: SocketAddr,
    _echo: TestServer,
    _blazecore: ProcessGuard,
    _blazecore_config: NamedTempFile,
    _singbox: ProcessGuard,
    _singbox_config: NamedTempFile,
}

impl AnyTlsUotFixture {
    async fn send(&self, payload: &[u8]) -> TestResult<Vec<u8>> {
        Ok(self
            .association
            .send_to_with_timeout(
                SocksDestination::Ip(self.destination),
                payload,
                Duration::from_secs(5),
            )
            .await?)
    }
}

async fn start_fixture(udp_enabled: Option<bool>) -> TestResult<AnyTlsUotFixture> {
    let mut ports = common::port_helper::PortHelper::new();
    let core_addr = ports.get_listener_port();
    let peer_addr = ports.get_listener_port();
    let echo = start_udp_echo_server("127.0.0.1", 0).await?;
    let (cert_path, key_path) = generate_test_cert_files()?;
    let core = start_core(&core_addr, udp_enabled, &cert_path, &key_path)?;
    let peer = start_peer(&peer_addr, &core_addr)?;
    ports.wait_for_all_ports().await?;
    let association = Socks5UdpAssociation::connect(&peer_addr.0, peer_addr.1).await?;
    Ok(running(core, peer, echo, association))
}

#[tokio::test]
async fn test_anytls_uot_basic() -> TestResult {
    let fixture = start_fixture(Some(true)).await?;
    assert_eq!(
        fixture.send(b"AnyTLS UoT Test").await?,
        b"AnyTLS UoT Test [ECHO]"
    );
    Ok(())
}

#[tokio::test]
async fn test_anytls_uot_multiple_packets() -> TestResult {
    let fixture = start_fixture(Some(true)).await?;
    for index in 0..5 {
        let payload = format!("AnyTLS packet {index}");
        assert_eq!(
            fixture.send(payload.as_bytes()).await?,
            format!("{payload} [ECHO]").into_bytes()
        );
    }
    Ok(())
}

#[tokio::test]
async fn test_anytls_uot_multiple_destinations() -> TestResult {
    let fixture = start_fixture(Some(true)).await?;
    let second_echo = start_udp_echo_server("127.0.0.1", 0).await?;
    let cases = [
        (fixture.destination, b"first destination".as_slice()),
        (second_echo.local_addr(), b"second destination".as_slice()),
    ];

    for (destination, payload) in cases {
        let response = fixture
            .association
            .send_to_with_timeout(
                SocksDestination::Ip(destination),
                payload,
                Duration::from_secs(5),
            )
            .await?;
        assert_eq!(response, [payload, b" [ECHO]"].concat());
    }
    Ok(())
}

#[tokio::test]
async fn test_anytls_uot_various_sizes() -> TestResult {
    let fixture = start_fixture(Some(true)).await?;
    for size in [1, 10, 100, 500, 1000, 2000, 4000, 8000] {
        let payload: Vec<_> = (0..size).map(|index| (index % 256) as u8).collect();
        assert_eq!(
            fixture.send(&payload).await?,
            [payload.as_slice(), b" [ECHO]"].concat()
        );
    }
    Ok(())
}

#[tokio::test]
async fn test_anytls_uot_defaults_to_enabled() -> TestResult {
    let fixture = start_fixture(None).await?;
    assert_eq!(
        fixture.send(b"default enabled").await?,
        b"default enabled [ECHO]"
    );
    Ok(())
}

#[tokio::test]
async fn test_anytls_uot_can_be_disabled() -> TestResult {
    let healthy = start_fixture(Some(true)).await?;
    assert_eq!(healthy.send(b"control").await?, b"control [ECHO]");
    drop(healthy);

    let disabled = start_fixture(Some(false)).await?;
    let result = disabled
        .association
        .send_to_with_timeout(
            SocksDestination::Ip(disabled.destination),
            b"must not arrive",
            Duration::from_secs(2),
        )
        .await;
    assert!(
        result.is_err(),
        "UDP reached an AnyTLS listener with UDP disabled"
    );
    Ok(())
}

type Address = (String, u16);
type Service = (ProcessGuard, NamedTempFile);
fn start_core(
    (blazecore_ip, blazecore_port): &Address,
    udp_enabled: Option<bool>,
    cert_path: &tempfile::TempPath,
    key_path: &tempfile::TempPath,
) -> TestResult<Service> {
    let protocol = anytls_protocol(udp_enabled);
    let blazecore_config = blazecore_test_support::config::to_string(&serde_json::json!([{
        "address": format!("{blazecore_ip}:{blazecore_port}"),
        "protocol": {
            "type":"tls",
            "tls_targets":{
                "test.local":{
                    "cert":AsRef::<Path>::as_ref(cert_path),
                    "key":AsRef::<Path>::as_ref(key_path),
                    "protocol":protocol
                }
            }
        }
    }]))?;
    Ok(start_blazecore_server(&blazecore_config)?)
}

fn anytls_protocol(udp_enabled: Option<bool>) -> serde_json::Value {
    let mut protocol = serde_json::json!({
        "type":"anytls",
        "users":[{"name":"testuser","password":PASSWORD}]
    });
    if let Some(enabled) = udp_enabled {
        protocol["udp_enabled"] = enabled.into();
    }
    protocol
}

fn start_peer(
    (singbox_ip, singbox_port): &Address,
    (blazecore_ip, blazecore_port): &Address,
) -> TestResult<Service> {
    let singbox_config = format!(
        include_str!("anytls_uot_integration/start_fixture_singbox.json.in"),
        singbox_ip = singbox_ip,
        singbox_port = singbox_port,
        blazecore_ip = blazecore_ip,
        blazecore_port = blazecore_port,
        PASSWORD = PASSWORD
    );
    Ok(start_singbox_server(&singbox_config)?)
}

fn running(
    core: Service,
    peer: Service,
    echo: TestServer,
    association: Socks5UdpAssociation,
) -> AnyTlsUotFixture {
    let destination = echo.local_addr();
    AnyTlsUotFixture {
        association,
        destination,
        _echo: echo,
        _blazecore: core.0,
        _blazecore_config: core.1,
        _singbox: peer.0,
        _singbox_config: peer.1,
    }
}
