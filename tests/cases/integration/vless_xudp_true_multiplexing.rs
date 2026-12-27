//! Multiple-destination coverage through one SOCKS5 UDP association.

use std::collections::HashSet;
use std::error::Error;
use std::path::Path;
use std::time::Duration;

use blazecore_test_support as common;
use tokio::time::{Instant, timeout_at};

use common::certs::generate_test_cert_files;
use common::socks5::{
    Socks5UdpAssociation, SocksDestination, decode_udp_datagram, encode_udp_datagram,
};
use common::test_fixture::{TEST_UUID, start_blazecore_server, start_singbox_server};
use common::test_servers::start_udp_echo_server_with_suffix;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

#[tokio::test]
async fn one_socks_association_reaches_multiple_xudp_destinations() -> TestResult {
    let mut ports = common::port_helper::PortHelper::new();
    let (blazecore_ip, blazecore_port) = ports.get_listener_port();
    let (singbox_ip, singbox_port) = ports.get_listener_port();
    let echoes = start_echoes().await?;

    let (cert_path, key_path) = generate_test_cert_files()?;
    let blazecore_config = core_config(&blazecore_ip, blazecore_port, &cert_path, &key_path);
    let singbox_config = peer_config(&blazecore_ip, blazecore_port, &singbox_ip, singbox_port);

    let (_blazecore, _blazecore_config) = start_blazecore_server(&blazecore_config)?;
    let (_singbox, _singbox_config) = start_singbox_server(&singbox_config)?;
    ports.wait_for_all_ports().await?;

    let association = Socks5UdpAssociation::connect(&singbox_ip, singbox_port).await?;
    let cases = requests(&echoes);
    send_requests(&association, cases).await?;
    receive_responses(&association, cases).await?;
    repeat_reverse(association, cases).await
}

async fn start_echoes() -> TestResult<[common::test_servers::TestServer; 3]> {
    let echoes = [
        start_udp_echo_server_with_suffix("127.0.0.1", 0, b" [SERVER-1]").await?,
        start_udp_echo_server_with_suffix("127.0.0.1", 0, b" [SERVER-2]").await?,
        start_udp_echo_server_with_suffix("127.0.0.1", 0, b" [SERVER-3]").await?,
    ];
    Ok(echoes)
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
        include_str!(
            "vless_xudp_true_multiplexing/one_socks_association_reaches_multiple_xudp_destinations_singbox.json.in"
        ),
        singbox_ip = singbox_ip,
        singbox_port = singbox_port,
        blazecore_ip = blazecore_ip,
        blazecore_port = blazecore_port,
        TEST_UUID = TEST_UUID
    )
}

fn requests(echoes: &[common::test_servers::TestServer; 3]) -> Requests {
    [
        (
            echoes[0].local_addr(),
            b"request-1".as_slice(),
            b" [SERVER-1]".as_slice(),
        ),
        (
            echoes[1].local_addr(),
            b"request-2".as_slice(),
            b" [SERVER-2]".as_slice(),
        ),
        (
            echoes[2].local_addr(),
            b"request-3".as_slice(),
            b" [SERVER-3]".as_slice(),
        ),
    ]
}

async fn send_requests(
    association: &blazecore_test_support::socks5::Socks5UdpAssociation,
    cases: Requests,
) -> TestResult {
    for (destination, request, _) in cases {
        let datagram = encode_udp_datagram(&SocksDestination::Ip(destination), request)?;
        association
            .socket()
            .send_to(&datagram, association.relay_addr())
            .await?;
    }
    Ok(())
}

async fn receive_responses(
    association: &blazecore_test_support::socks5::Socks5UdpAssociation,
    cases: Requests,
) -> TestResult {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut responses = HashSet::new();
    for _ in cases {
        let mut buffer = [0; 65_536];
        let (length, source) =
            timeout_at(deadline, association.socket().recv_from(&mut buffer)).await??;
        assert_eq!(source, association.relay_addr());
        responses.insert(decode_udp_datagram(&buffer[..length])?.to_vec());
    }
    let expected: HashSet<_> = cases
        .iter()
        .map(|(_, request, suffix)| [*request, *suffix].concat())
        .collect();
    assert_eq!(responses, expected);
    Ok(())
}

async fn repeat_reverse(
    association: blazecore_test_support::socks5::Socks5UdpAssociation,
    cases: Requests,
) -> TestResult {
    for (destination, _, suffix) in cases.iter().rev() {
        let response = association
            .send_to_with_timeout(
                SocksDestination::Ip(*destination),
                b"repeat",
                Duration::from_secs(5),
            )
            .await?;
        assert_eq!(response, [b"repeat".as_slice(), *suffix].concat());
    }
    Ok(())
}

type DatagramRequest = (std::net::SocketAddr, &'static [u8], &'static [u8]);
type Requests = [DatagramRequest; 3];
