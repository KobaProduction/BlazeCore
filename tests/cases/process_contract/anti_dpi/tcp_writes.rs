use super::*;

pub(super) async fn record_filter() {
    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let local_proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = local_proxy.local_addr().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    let config = initial_config(proxy_addr, gateway.local_addr().unwrap());
    let _proxy = start_stand(&path, &config, local_proxy).await;
    let (connector, acceptor, _) = tls_pair();
    ordinary_rejected(proxy_addr, &gateway, origin_addr, &connector).await;
    record_exchanges(proxy_addr, &gateway, &origin, &connector, &acceptor).await;
}

pub(super) async fn split_https() {
    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let mut config = initial_config(proxy_addr, gateway.local_addr().unwrap());
    config[0]["global_settings"]["anti_dpi_profiles"]["video"] = json!({
        "strategy": "tcp_write_split",
        "first_write_bytes": 7,
        "additional_write_boundaries": [16, 32],
    });
    check_invalid_write_split(&path, &config);
    let _proxy = start_stand(&path, &config, reservation).await;
    split_tls_exchange(proxy_addr, &gateway, &origin).await;
}

pub(super) async fn split_delay() {
    check_paced_tcp_writes(
        json!({
            "strategy": "tcp_write_split",
            "first_write_bytes": 7,
            "inter_write_delay_ms": 100,
        }),
        &[7],
    )
    .await;
}

pub(super) async fn delay_sequence() {
    check_paced_tcp_writes(
        json!({
            "strategy": "tcp_write_split",
            "first_write_bytes": 7,
            "additional_write_boundaries": [16, 24],
            "inter_write_delays_ms": [100, 0, 75],
        }),
        &[7, 24],
    )
    .await;
}

async fn check_paced_tcp_writes(profile: Value, delayed_boundaries: &[usize]) {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let mut config = initial_config(proxy_addr, origin.local_addr().unwrap());
    config[0]["global_settings"]["anti_dpi_profiles"]["video"] = profile;
    config[1]["sniff"] = json!(false);
    config[1]["rules"][0]["conditions"] =
        json!({"all": [{"network": "tcp"}, {"domain": [PROTECTED]}]});

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let _proxy = start_stand(&path, &config, reservation).await;

    check_tcp_exchange(proxy_addr, &origin, ORDINARY, REQUEST, REQUEST).await;
    tokio::time::timeout(
        Duration::from_secs(8),
        paced_exchange(proxy_addr, &origin, delayed_boundaries),
    )
    .await
    .expect("HTTP exchange through the delayed TCP write profile timed out");
}

fn check_invalid_write_split(path: &std::path::Path, config: &Value) {
    let mut delayed = config.clone();
    delayed[1]["rules"][0]["client_chain"] =
        json!({"protocol": {"type": "direct"}, "tcp_settings": {"no_delay": false}});
    check_invalid_config(path, &delayed, "requires TCP_NODELAY");

    let mut unused = config.clone();
    unused[1]["rules"][0]
        .as_object_mut()
        .unwrap()
        .remove("anti_dpi");
    let profiles = &mut unused[0]["global_settings"]["anti_dpi_profiles"];
    profiles["video"]["first_write_bytes"] = json!(0);
    check_invalid_config(path, &unused, "invalid_config_field at /settings");
    check_write_offsets(path, &unused);
}

fn check_write_offsets(path: &std::path::Path, unused: &Value) {
    let expected = "invalid_config_field at /settings";
    for offsets in [
        json!([7, 8]),
        json!([10, 9]),
        json!([8, 9, 10, 11, 12, 13, 14, 15]),
    ] {
        let mut invalid = unused.clone();
        let profile = &mut invalid[0]["global_settings"]["anti_dpi_profiles"]["video"];
        profile["first_write_bytes"] = json!(7);
        profile["additional_write_boundaries"] = offsets;
        check_invalid_config(path, &invalid, expected);
    }
}

async fn ordinary_rejected(
    proxy_addr: std::net::SocketAddr,
    gateway: &TcpListener,
    origin_addr: std::net::SocketAddr,
    connector: &TlsConnector,
) {
    tokio::time::timeout(Duration::from_secs(8), async {
        let ordinary_tls = async {
            let stream = socks_connection(proxy_addr, ORDINARY).await;
            connector
                .connect(PROTECTED.try_into().unwrap(), stream)
                .await
        };
        let (handshake, len) =
            tokio::join!(ordinary_tls, relay_tls_record(gateway, origin_addr, true));
        assert!(len > 4, "ordinary route must send its original TLS record");
        assert!(
            handshake.is_err(),
            "filter must reject the original TLS record"
        );
    })
    .await
    .expect("ordinary TLS should fail promptly with the filter active");
}

async fn record_exchanges(
    proxy_addr: std::net::SocketAddr,
    gateway: &TcpListener,
    origin: &TcpListener,
    connector: &TlsConnector,
    acceptor: &TlsAcceptor,
) {
    let origin_addr = origin.local_addr().unwrap();
    for (name, filter) in [(PROTECTED, true), (ORDINARY, false)] {
        tokio::time::timeout(Duration::from_secs(8), async {
            let ((), len, ()) = tokio::join!(
                request_https(proxy_addr, name, connector),
                relay_tls_record(gateway, origin_addr, filter),
                serve_https(origin, acceptor)
            );
            if filter {
                assert_eq!(len, 4, "profile must split the first TLS record");
            } else {
                assert!(len > 4, "ordinary route must keep its original TLS record");
            }
        })
        .await
        .unwrap_or_else(|_| panic!("TLS exchange timed out for {name}"));
    }
}

async fn split_tls_exchange(
    proxy_addr: std::net::SocketAddr,
    gateway: &TcpListener,
    origin: &TcpListener,
) {
    let (connector, acceptor, _) = tls_pair();
    let ((), first_record, ()) = tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(
            request_https(proxy_addr, PROTECTED, &connector),
            relay_tls_record(gateway, origin.local_addr().unwrap(), false),
            serve_https(origin, &acceptor),
        )
    })
    .await
    .expect("HTTPS timed out through the TCP write profile");
    assert!(
        first_record > 4,
        "TCP write split must preserve TLS framing"
    );
}

async fn paced_exchange(
    proxy_addr: std::net::SocketAddr,
    origin: &TcpListener,
    delayed_boundaries: &[usize],
) {
    let (mut client, accepted) =
        tokio::join!(socks_connection(proxy_addr, PROTECTED), origin.accept());
    let (mut server, _) = accepted.unwrap();
    let receive = receive_paced(&mut server, delayed_boundaries);
    let send = async {
        client.write_all(REQUEST).await.unwrap();
        let mut response = vec![0; RESPONSE.len()];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(response, RESPONSE);
    };
    tokio::join!(biased; receive, send);
}

async fn receive_paced(server: &mut TcpStream, delayed_boundaries: &[usize]) {
    let mut request = [0; REQUEST.len()];
    let mut previous = 0;
    for &boundary in delayed_boundaries {
        server
            .read_exact(&mut request[previous..boundary])
            .await
            .unwrap();
        assert_eq!(&request[..boundary], &REQUEST[..boundary]);
        assert_paused(server, &mut request, boundary).await;
        previous = boundary;
    }
    server.read_exact(&mut request[previous..]).await.unwrap();
    assert_eq!(request.as_slice(), REQUEST);
    server.write_all(RESPONSE).await.unwrap();
}

async fn assert_paused(server: &mut TcpStream, request: &mut [u8], boundary: usize) {
    assert!(
        tokio::time::timeout(
            Duration::from_millis(25),
            server.read(&mut request[boundary..=boundary])
        )
        .await
        .is_err(),
        "origin received bytes beyond the paused boundary {boundary}"
    );
}

const REQUEST: &[u8] = b"GET /delay HTTP/1.1\r\nHost: local.test\r\n\r\n";
