use super::support::{Pair, exchange, target};
use blazecore_test_support::{
    socks5::{Socks5UdpAssociation, SocksDestination},
    test_servers::{start_tcp_stream_echo_server, start_udp_response_server},
    wireguard::connect,
};
use serde_json::json;
use std::{io, time::Duration};
use tokio::time::timeout;

#[tokio::test]
async fn udp_boundaries_asymmetric_mtu_and_oversized_responses_preserve_the_flow() -> io::Result<()>
{
    timeout(Duration::from_secs(45), async {
        for detour in [false, true] {
            for bind in ["0.0.0.0", "::"] {
                for (server_mtu, client_mtu) in [(1280, 1420), (1420, 1280)] {
                    check_flow(detour, (server_mtu, client_mtu), bind).await?;
                }
            }
        }
        Ok(())
    })
    .await?
}

async fn check_flow(
    detour: bool,
    (server_mtu, client_mtu): (usize, usize),
    bind: &str,
) -> io::Result<()> {
    let ipv6 = bind == "::";
    let pair = Pair::start(detour, |server, client| {
        server["protocol"]["mtu"] = json!(server_mtu);
        client["client_chains"][0]["protocol"]["mtu"] = json!(client_mtu);
    })
    .await?;

    let echo = start_udp_response_server(bind, 0, respond).await?;
    let destination = target(ipv6, echo.local_addr().port());
    let ready = start_tcp_stream_echo_server(bind, 0).await?;
    let mut tcp = connect(pair.entry, target(ipv6, ready.local_addr().port())).await?;
    exchange(&mut tcp, b"ready").await?;
    let association = Socks5UdpAssociation::connect("127.0.0.1", pair.entry).await?;
    let overhead = if ipv6 { 48 } else { 28 };
    let maximum = server_mtu.min(client_mtu) - overhead;
    eprintln!("datagram: detour={detour}, ipv6={ipv6}, mtu={server_mtu}/{client_mtu}");
    check_sizes(&association, destination, maximum).await?;
    check_drops(&association, destination, maximum).await
}

async fn check_sizes(
    association: &Socks5UdpAssociation,
    destination: std::net::SocketAddr,
    maximum: usize,
) -> io::Result<()> {
    // Empty SOCKS datagrams are discarded before reaching WireGuard; raw TUN tests cover them.
    for size in [1, maximum - 1, maximum] {
        let payload = vec![0x5a; size];
        eprintln!("size={size}");
        let response = association.send_to(destination, &payload).await?;
        assert_eq!(response, payload);
    }
    Ok(())
}
async fn check_drops(
    association: &Socks5UdpAssociation,
    destination: std::net::SocketAddr,
    maximum: usize,
) -> io::Result<()> {
    for payload in [
        vec![0xff; maximum + 1],
        b"oversized response".to_vec(),
        vec![0xff; 1500],
    ] {
        let error = association
            .send_to_with_timeout(
                SocksDestination::Ip(destination),
                &payload,
                Duration::from_millis(250),
            )
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let reply = association.send_to(destination, b"after drop").await?;
        assert_eq!(reply, b"after drop");
    }
    Ok(())
}

fn respond(data: &[u8], _: std::net::SocketAddr) -> Vec<u8> {
    if data == b"oversized response" {
        vec![0xab; 1500]
    } else {
        data.to_vec()
    }
}
