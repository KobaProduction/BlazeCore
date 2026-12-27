use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use blazecore_test_support::certs::generate_test_cert_files;
use blazecore_test_support::port_helper::PortHelper;
use blazecore_test_support::process::ProcessGuard;
use blazecore_test_support::test_fixture::{
    TEST_UUID, start_blazecore_server, start_singbox_server,
};
use blazecore_test_support::test_servers::{TestServer, start_udp_echo_server_with_suffix};
use blazecore_test_support::vless::{VlessDestination, VlessUdpClient, parse_uuid};
use tempfile::{NamedTempFile, TempPath};
use tokio::net::TcpStream;
use tokio::time::sleep;

struct StressFixture {
    client: VlessUdpClient<TcpStream>,
    _servers: Servers,
}
struct Servers {
    _echo_server: TestServer,
    _blazecore_guard: ProcessGuard,
    _blazecore_config: NamedTempFile,
    _singbox_guard: ProcessGuard,
    _singbox_config: NamedTempFile,
    _certificate: TempPath,
    _key: TempPath,
}

impl StressFixture {
    async fn start(echo_suffix: &[u8]) -> Result<Self, Box<dyn std::error::Error>> {
        let mut ports = PortHelper::new();
        let (servers, echo_address, singbox_ip, singbox_port) =
            Self::start_servers(&mut ports, echo_suffix).await?;

        let stream = TcpStream::connect((singbox_ip.as_str(), singbox_port)).await?;
        let client = VlessUdpClient::connect(
            stream,
            parse_uuid(TEST_UUID)?,
            VlessDestination::Ip(echo_address),
        )
        .await?;

        Ok(Self {
            client,
            _servers: servers,
        })
    }

    async fn start_servers(
        ports: &mut PortHelper,
        echo_suffix: &[u8],
    ) -> blazecore_test_support::TestResult<(Servers, SocketAddr, String, u16)> {
        let (blazecore_ip, blazecore_port) = ports.get_listener_port();
        let (singbox_ip, singbox_port) = ports.get_listener_port();
        let (echo_ip, echo_port) = ports.get_port();
        let echo_address: SocketAddr = format!("{echo_ip}:{echo_port}").parse()?;
        let echo_server =
            start_udp_echo_server_with_suffix(&echo_ip, echo_port, echo_suffix).await?;
        let servers = launch(
            (&blazecore_ip, blazecore_port),
            (&singbox_ip, singbox_port),
            echo_server,
        )?;
        ports.wait_for_all_ports().await?;
        Ok((servers, echo_address, singbox_ip, singbox_port))
    }
}

#[tokio::test]
#[ignore = "manual 60-second sustained traffic test"]
async fn test_sustained_traffic_500_packets() -> Result<(), Box<dyn std::error::Error>> {
    const TOTAL_PACKETS: u32 = 500;
    let mut fixture = StressFixture::start(b" [ECHO]").await?;
    let delay = Duration::from_secs(60) / TOTAL_PACKETS;

    for index in 1..=TOTAL_PACKETS {
        let request = format!("Long-lived-{index:04}");
        fixture.client.send_packet(request.as_bytes()).await?;
        let response = fixture.client.recv_packet(Duration::from_secs(5)).await?;
        assert_eq!(response, format!("{request} [ECHO]").as_bytes());
        sleep(delay).await;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "manual 1000-packet stress test, up to 64 packets in flight"]
async fn test_high_volume_burst_1000_packets() -> Result<(), Box<dyn std::error::Error>> {
    const TOTAL_PACKETS: u32 = 1000;
    const BURST_SIZE: u32 = 64;
    let mut fixture = StressFixture::start(b" [ECHO]").await?;
    let mut expected = HashSet::with_capacity(BURST_SIZE as usize);

    // The final hop uses kernel UDP, whose receive queue can drop a single 1,000-packet burst.
    for first in (1..=TOTAL_PACKETS).step_by(BURST_SIZE as usize) {
        let last = (first + BURST_SIZE - 1).min(TOTAL_PACKETS);
        exchange_burst(&mut fixture, &mut expected, first, last).await?;
    }
    Ok(())
}

#[tokio::test]
async fn test_content_integrity_varying_sizes() -> Result<(), Box<dyn std::error::Error>> {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut fixture = StressFixture::start(b"").await?;
        let test_sizes = [1, 7, 16, 100, 255, 256, 512, 1024, 1400, 2048, 4096, 8192];

        for size in test_sizes {
            let payload: Vec<u8> = (0..size)
                .map(|index| ((index * 17 + 42) % 256) as u8)
                .collect();
            fixture.client.send_packet(&payload).await?;
            let response = fixture.client.recv_packet(Duration::from_secs(5)).await?;
            assert_eq!(response, payload, "payload mismatch at {size} bytes");
        }
        Ok(())
    })
    .await?
}

async fn exchange_burst(
    fixture: &mut StressFixture,
    expected: &mut HashSet<Vec<u8>>,
    first: u32,
    last: u32,
) -> Result<(), Box<dyn std::error::Error>> {
    for index in first..=last {
        let request = format!("Burst-{index:04}");
        fixture.client.send_packet(request.as_bytes()).await?;
        expected.insert(format!("{request} [ECHO]").into_bytes());
    }
    for _ in first..=last {
        let response = fixture.client.recv_packet(Duration::from_secs(10)).await?;
        assert!(
            expected.remove(&response),
            "duplicate or unexpected response"
        );
    }
    assert!(expected.is_empty(), "missing {} responses", expected.len());
    Ok(())
}

fn launch(
    (blazecore_ip, blazecore_port): (&str, u16),
    (singbox_ip, singbox_port): (&str, u16),
    echo_server: TestServer,
) -> Result<Servers, Box<dyn std::error::Error>> {
    let (certificate, key) = generate_test_cert_files()?;
    let blazecore_config = blazecore_config(blazecore_ip, blazecore_port, &certificate, &key);
    let singbox_config = singbox_config(blazecore_ip, blazecore_port, singbox_ip, singbox_port);

    let (blazecore_guard, blazecore_config) = start_blazecore_server(&blazecore_config)?;
    let (singbox_guard, singbox_config) = start_singbox_server(&singbox_config)?;
    Ok(Servers {
        _echo_server: echo_server,
        _blazecore_guard: blazecore_guard,
        _blazecore_config: blazecore_config,
        _singbox_guard: singbox_guard,
        _singbox_config: singbox_config,
        _certificate: certificate,
        _key: key,
    })
}

fn blazecore_config(
    blazecore_ip: &str,
    blazecore_port: u16,
    certificate: &TempPath,
    key: &TempPath,
) -> String {
    format!(
        include_str!("vless_xudp_long_lived/start_blazecore.json.in"),
        serde_json::json!(AsRef::<Path>::as_ref(certificate)),
        serde_json::json!(AsRef::<Path>::as_ref(key)),
        blazecore_ip = blazecore_ip,
        blazecore_port = blazecore_port,
        TEST_UUID = TEST_UUID,
    )
}

fn singbox_config(
    blazecore_ip: &str,
    blazecore_port: u16,
    singbox_ip: &str,
    singbox_port: u16,
) -> String {
    format!(
        include_str!("vless_xudp_long_lived/start_singbox.json.in"),
        singbox_ip = singbox_ip,
        singbox_port = singbox_port,
        TEST_UUID = TEST_UUID,
        blazecore_ip = blazecore_ip,
        blazecore_port = blazecore_port,
    )
}
