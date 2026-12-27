//! AnyTLS UDP-over-TCP interoperability coverage using Mihomo.

use std::error::Error;
use std::net::SocketAddr;

use std::time::Duration;

use blazecore_test_support as common;
use tempfile::NamedTempFile;

use common::certs::generate_test_cert_files;
use common::process::{ProcessGuard, start_mihomo_server};
use common::socks5::{Socks5UdpAssociation, SocksDestination};
use common::test_fixture::start_blazecore_server;
use common::test_servers::{TestServer, start_udp_echo_server};

const PASSWORD: &str = "testpassword123";
type TestResult<T = ()> = Result<T, Box<dyn Error>>;

struct MihomoFixture {
    association: Socks5UdpAssociation,
    destination: SocketAddr,
    _echo: TestServer,
    _blazecore: ProcessGuard,
    _blazecore_config: NamedTempFile,
    _mihomo: ProcessGuard,
    _mihomo_config: NamedTempFile,
}

impl MihomoFixture {
    async fn send_to(&self, destination: SocketAddr, payload: &[u8]) -> TestResult<Vec<u8>> {
        Ok(self
            .association
            .send_to_with_timeout(
                SocksDestination::Ip(destination),
                payload,
                Duration::from_secs(5),
            )
            .await?)
    }
}

async fn start_fixture() -> TestResult<MihomoFixture> {
    let mut ports = common::port_helper::PortHelper::new();
    let (blazecore_ip, blazecore_port) = ports.get_listener_port();
    let (mihomo_ip, mihomo_port) = ports.get_localhost_listener_port();
    let echo = start_udp_echo_server("127.0.0.1", 0).await?;
    let destination = echo.local_addr();
    let (cert_path, key_path) = generate_test_cert_files()?;
    let blazecore_config = server_config(&blazecore_ip, blazecore_port, &cert_path, &key_path);
    let mihomo_config = client_config(&blazecore_ip, blazecore_port, mihomo_port);

    let blazecore = start_blazecore_server(&blazecore_config)?;
    let mihomo = start_mihomo_server(&mihomo_config).await?;
    ports.wait_for_all_ports().await?;
    let association = Socks5UdpAssociation::connect(&mihomo_ip, mihomo_port).await?;
    Ok(fixture(association, destination, echo, blazecore, mihomo))
}

fn fixture(
    association: Socks5UdpAssociation,
    destination: SocketAddr,
    echo: TestServer,
    (blazecore, blazecore_config): (ProcessGuard, NamedTempFile),
    (mihomo, mihomo_config): (ProcessGuard, NamedTempFile),
) -> MihomoFixture {
    MihomoFixture {
        association,
        destination,
        _echo: echo,
        _blazecore: blazecore,
        _blazecore_config: blazecore_config,
        _mihomo: mihomo,
        _mihomo_config: mihomo_config,
    }
}

#[tokio::test]
async fn test_anytls_uot_mihomo_basic() -> TestResult {
    let fixture = start_fixture().await?;
    assert_eq!(
        fixture
            .send_to(fixture.destination, b"Mihomo AnyTLS UoT")
            .await?,
        b"Mihomo AnyTLS UoT [ECHO]"
    );
    Ok(())
}

#[tokio::test]
async fn test_anytls_uot_mihomo_multiple_packets() -> TestResult {
    let fixture = start_fixture().await?;
    for index in 0..5 {
        let payload = format!("Mihomo packet {index}");
        assert_eq!(
            fixture
                .send_to(fixture.destination, payload.as_bytes())
                .await?,
            format!("{payload} [ECHO]").into_bytes()
        );
    }
    Ok(())
}

#[tokio::test]
async fn test_anytls_uot_mihomo_multi_destination() -> TestResult {
    let fixture = start_fixture().await?;
    let second_echo = start_udp_echo_server("127.0.0.1", 0).await?;
    for (destination, payload) in [
        (fixture.destination, b"Mihomo first".as_slice()),
        (second_echo.local_addr(), b"Mihomo second".as_slice()),
    ] {
        assert_eq!(
            fixture.send_to(destination, payload).await?,
            [payload, b" [ECHO]"].concat()
        );
    }
    Ok(())
}

#[tokio::test]
async fn test_anytls_uot_mihomo_various_sizes() -> TestResult {
    let fixture = start_fixture().await?;
    for size in [1, 10, 100, 500, 1000, 2000, 4000, 8000] {
        let payload: Vec<_> = (0..size).map(|index| (index % 256) as u8).collect();
        assert_eq!(
            fixture.send_to(fixture.destination, &payload).await?,
            [payload.as_slice(), b" [ECHO]"].concat()
        );
    }
    Ok(())
}

fn server_config(
    blazecore_ip: &str,
    blazecore_port: u16,
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) -> String {
    serde_json::json!({
        "version":1,
        "inbounds":{"tls":{
            "listen":format!("{blazecore_ip}:{blazecore_port}"),"routing":"main",
            "protocol":{"type":"tls","tls_targets":{"test.local":{
                "cert":cert_path,
                "key":key_path,
                "protocol":{"type":"anytls","udp_enabled":true,
                            "users":[{"name":"testuser","password":PASSWORD}]}
            }}}
        }},
        "routing":{"main":{"default":{"type":"route","target":"direct"}}}
    })
    .to_string()
}

fn client_config(blazecore_ip: &str, blazecore_port: u16, mihomo_port: u16) -> String {
    format!(
        include_str!("anytls_uot_mihomo/start_fixture_mihomo.yaml.in"),
        mihomo_port = mihomo_port,
        blazecore_ip = blazecore_ip,
        blazecore_port = blazecore_port,
        PASSWORD = PASSWORD
    )
}
