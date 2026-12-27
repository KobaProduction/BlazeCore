use super::*;

pub(super) async fn start_tcp(origin_addr: SocketAddr) -> (SocketAddr, tempfile::TempDir, Process) {
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let socks = reservation.local_addr().unwrap();
    let config = json!([{
        "address": socks, "protocol": {"type": "socks"}, "sniff": false,
        "rules": [{"conditions": {"network": "tcp"}, "override_address": origin_addr}],
    }]);
    let (directory, process) = start_proxy(config, [reservation]).await;
    (socks, directory, process)
}

pub(super) async fn tcp_pair(
    targets: [SocketAddr; 2],
) -> (tempfile::TempDir, Process, [SocketAddr; 2]) {
    let reservations = reserve_routes();
    let socks = reservations
        .each_ref()
        .map(|socket| socket.local_addr().unwrap());
    let config = socks
        .into_iter()
        .zip(targets)
        .map(|(address, target)| {
            json!({
                "address": address, "protocol": {"type": "socks"}, "sniff": false,
                "rules": [{"conditions": {"network": "tcp"}, "override_address": target}],
            })
        })
        .collect();
    let (directory, process) = start_proxy(Value::Array(config), reservations).await;
    (directory, process, socks)
}

pub(super) async fn mixed_pair(
    tcp: [SocketAddr; 2],
    udp: [SocketAddr; 2],
) -> (tempfile::TempDir, Process, [SocketAddr; 2]) {
    let reservations = reserve_routes();
    let socks = reservations
        .each_ref()
        .map(|socket| socket.local_addr().unwrap());
    let config = (0..2)
        .map(|i| {
            json!({
                "address": socks[i], "protocol": {"type": "socks"}, "sniff": false,
                "rules": [
                    {"conditions": {"network": "tcp"}, "override_address": tcp[i]},
                    {"conditions": {"network": "udp"}, "override_address": udp[i]},
                ],
            })
        })
        .collect();
    let (directory, process) = start_proxy(Value::Array(config), reservations).await;
    (directory, process, socks)
}

pub(super) async fn assert_origins_quiet(
    https: &[TcpListener; 2],
    h3_baseline: &quinn::Endpoint,
    h3_strategy: &quinn::Endpoint,
) {
    let (https_baseline, https_strategy, h3_baseline, h3_strategy) = tokio::join!(
        timeout(QUIET_WINDOW, https[0].accept()),
        timeout(QUIET_WINDOW, https[1].accept()),
        timeout(QUIET_WINDOW, h3_baseline.accept()),
        timeout(QUIET_WINDOW, h3_strategy.accept()),
    );
    assert!(https_baseline.is_err() && https_strategy.is_err());
    assert!(h3_baseline.is_err() && h3_strategy.is_err());
}

fn reserve_routes() -> [std::net::TcpListener; 2] {
    [
        std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
        std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
    ]
}

pub(super) async fn tcp_origins() -> [TcpListener; 2] {
    [
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
    ]
}
pub(super) fn h3_addresses(first: &quinn::Endpoint, second: &quinn::Endpoint) -> [SocketAddr; 2] {
    [first.local_addr().unwrap(), second.local_addr().unwrap()]
}
