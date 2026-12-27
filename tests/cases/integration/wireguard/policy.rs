use super::support::{Pair, target};
use blazecore_test_support::{
    socks5::Socks5UdpAssociation,
    wireguard::{EchoTargets, connect},
};
use serde_json::json;
use std::{io, net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    time::timeout,
};

#[tokio::test]
async fn denied_routes_families_and_unavailable_peers_never_reach_local_targets() -> io::Result<()>
{
    timeout(Duration::from_secs(180), async {
        for failure in ["rule", "route", "family", "peer", "inbound"] {
            for ipv6 in [false, true] {
                check_failure(failure, ipv6).await?;
            }
        }
        Ok(())
    })
    .await?
}

async fn check_failure(failure: &str, ipv6: bool) -> io::Result<()> {
    let bind = if ipv6 { "[::]:0" } else { "0.0.0.0:0" };
    let protected_tcp = TcpListener::bind(bind).await?;
    let protected_udp = UdpSocket::bind(bind).await?;
    let ip = if ipv6 { "::1" } else { "127.0.0.1" }.parse().unwrap();
    let tcp = SocketAddr::new(ip, protected_tcp.local_addr()?.port());
    let udp = SocketAddr::new(ip, protected_udp.local_addr()?.port());
    let blackhole = UdpSocket::bind("0.0.0.0:0").await?;
    let pair = start_blocked(failure, tcp, udp, &blackhole).await?;
    check_rule_exception(failure, ipv6, &pair).await?;
    let (_accepted, _probe) =
        direct_control(&protected_tcp, &protected_udp, tcp, udp, bind).await?;
    let targets = (tcp, udp);
    watch_for_leaks(pair.entry, failure, targets, &protected_tcp, &protected_udp).await
}

async fn check_rule_exception(failure: &str, ipv6: bool, pair: &Pair) -> io::Result<()> {
    if failure == "rule" {
        EchoTargets::new(ipv6)
            .await?
            .check(pair.entry, Some(target(ipv6, 0).ip()))
            .await?;
    }
    Ok(())
}

async fn start_blocked(
    failure: &str,
    tcp: SocketAddr,
    udp: SocketAddr,
    blackhole: &UdpSocket,
) -> io::Result<Pair> {
    let ipv6 = tcp.is_ipv6();
    Pair::start(false, |server, client| match failure {
        "rule" => server["rules"].as_array_mut().unwrap().insert(
            0,
            json!({
                "masks": [tcp.to_string(), udp.to_string()], "action": "block",
            }),
        ),
        "route" | "family" | "peer" => break_client_route(failure, client, ipv6, blackhole),
        "inbound" => server["rules"] = json!("block-all"),
        _ => unreachable!(),
    })
    .await
}

async fn direct_control(
    protected_tcp: &TcpListener,
    protected_udp: &UdpSocket,
    tcp: SocketAddr,
    udp: SocketAddr,
    bind: &str,
) -> io::Result<(tokio::net::TcpStream, UdpSocket)> {
    // Both targets are reachable without the tunnel, making fallback observable.
    let direct = tokio::net::TcpStream::connect(tcp).await?;
    let (accepted, _) = protected_tcp.accept().await?;
    drop(direct);
    let probe = UdpSocket::bind(bind).await?;
    probe.send_to(b"control", udp).await?;
    protected_udp.recv_from(&mut [0; 64]).await?;
    Ok((accepted, probe))
}

async fn watch_for_leaks(
    entry: u16,
    failure: &str,
    (tcp, udp): (SocketAddr, SocketAddr),
    protected_tcp: &TcpListener,
    protected_udp: &UdpSocket,
) -> io::Result<()> {
    let ipv6 = tcp.is_ipv6();
    let association = Socks5UdpAssociation::connect("127.0.0.1", entry).await?;
    let attempt = attempt_blocked(entry, failure, tcp, udp, association);
    let mut buffer = [0; 64];
    tokio::select! {
        _result = attempt => _result?,
        _result = protected_tcp.accept() => panic!("TCP leaked: {failure}, ipv6={ipv6}: {_result:?}"),
        _result = protected_udp.recv_from(&mut buffer) => panic!("UDP leaked: {failure}, ipv6={ipv6}: {_result:?}"),
    }
    Ok(())
}

async fn attempt_blocked(
    entry: u16,
    failure: &str,
    tcp: SocketAddr,
    udp: SocketAddr,
    association: Socks5UdpAssociation,
) -> io::Result<()> {
    attempt_tcp(entry, failure, tcp).await;
    attempt_udp(association, udp).await;
    io::Result::Ok(())
}

async fn attempt_tcp(entry: u16, failure: &str, tcp: std::net::SocketAddr) {
    let ipv6 = tcp.is_ipv6();
    let deadline = admission_timeout(failure);
    // Waiting through the handshake deadline also catches delayed fallback.
    let result = timeout(deadline, connect(entry, tcp))
        .await
        .expect("TCP admission did not terminate");
    if let Ok(mut stream) = result {
        let _ = stream.write_all(b"forbidden").await;
        assert!(
            !matches!(
                timeout(Duration::from_millis(750), stream.read(&mut [0; 16])).await,
                Ok(Ok(1..))
            ),
            "{failure}, ipv6={ipv6}"
        );
    }
}

fn admission_timeout(failure: &str) -> std::time::Duration {
    if matches!(failure, "peer" | "inbound") {
        Duration::from_secs(35)
    } else {
        Duration::from_secs(3)
    }
}

async fn attempt_udp(association: Socks5UdpAssociation, udp: std::net::SocketAddr) {
    assert!(
        timeout(
            Duration::from_millis(750),
            association.send_to(udp, b"forbidden")
        )
        .await
        .is_err()
    );
}

fn break_client_route(
    failure: &str,
    client: &mut serde_json::Value,
    ipv6: bool,
    blackhole: &UdpSocket,
) {
    let outbound = &mut client["client_chains"][0];
    match failure {
        "route" => outbound["protocol"]["allowed_ips"] = json!(["10.77.0.1/32", "fd77::1/128"]),
        "family" => {
            outbound["protocol"]["addresses"] = if ipv6 {
                json!(["10.77.0.2/32"])
            } else {
                json!(["fd77::2/128"])
            }
        }
        "peer" => outbound["address"] = json!(blackhole.local_addr().unwrap().to_string()),
        _ => unreachable!(),
    }
}
