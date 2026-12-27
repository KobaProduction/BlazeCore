use std::{net::SocketAddr, time::Duration};

use blazecore_test_support::wireguard::connect as connect_socks_ip;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{Instant, timeout},
};

use super::diagnostics::{SECRET, configured_anti_dpi_plans, rules_snapshot};
use super::{
    ORDINARY, PROTECTED, Process, RESPONSE, check_invalid_config, check_tcp_exchange,
    initial_config, relay_tls_record, replace_config, request_https, serve_https, socks_connection,
    tls_pair_with_options,
};

fn config(proxy: SocketAddr, gateway: SocketAddr) -> Value {
    let mut config = initial_config(proxy, gateway);
    config[0]["global_settings"]["anti_dpi_profiles"]["video"] = json!({
        "strategy": "tcp_hostname_split",
        "points": ["start-1", "start+1", "middle", "end-2", "end+1"],
        "write_offsets": [1, 7],
    });
    config[1]["sniff"] = json!(false);
    config[1]["rules"] = json!([{
        "conditions": {"all": [{"network": "tcp"}, {"domain": [PROTECTED]}]},
        "anti_dpi": "video",
        "override_address": gateway,
    }, {"conditions": {"any_destination": true}, "action": "block"}]);
    config
}

fn pipeline_config(proxy: SocketAddr, gateway: SocketAddr) -> Value {
    let mut config = config(proxy, gateway);
    let writes = json!({"points": ["start+1", "middle", "end-2"], "write_offsets": [7]});
    config[0]["global_settings"]["anti_dpi_profiles"] = json!({
        "http": {
            "strategy": "tcp_pipeline",
            "prepare": {"strategy": "http_host_case", "host_spelling": "hOsT"},
            "tcp_hostname_split": writes,
        },
        "video": {
            "strategy": "tcp_pipeline",
            "prepare": {"strategy": "tls_record_split", "record_split_offsets": [4, 10], "sni_split": "middle"},
            "tcp_hostname_split": writes,
        },
    });
    config[1]["rules"] = pipeline_rules(gateway);
    config
}

fn chunk_config(proxy: SocketAddr, gateway: SocketAddr) -> Value {
    let mut config = config(proxy, gateway);
    config[0]["global_settings"]["anti_dpi_profiles"]["video"] = json!({
        "strategy": "tcp_client_hello_chunk",
        "chunk_bytes": 23,
    });
    config
}

fn chunk_pipeline_config(proxy: SocketAddr, gateway: SocketAddr) -> Value {
    let mut config = config(proxy, gateway);
    config[0]["global_settings"]["anti_dpi_profiles"]["video"] = json!({
        "strategy": "tcp_pipeline",
        "prepare": {"strategy": "tls_record_split", "record_split_offsets": [4, 10]},
        "tcp_client_hello_chunk": {"chunk_bytes": 23},
    });
    config
}

const HTTP_REQUEST: &[u8] =
    b"GET / HTTP/1.1\r\nX-Test: example\r\nHost: ordinary.test:8080\r\n\r\n";

async fn check_tcp_write_profile(
    config: fn(SocketAddr, SocketAddr) -> Value,
    expected_http: &[u8],
    expected_first_record: u16,
    sni_modes: &[bool],
) {
    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (proxy_addr, _proxy, _directory) = launch_tcp_profile(config, &gateway).await;

    check_tcp_exchange(proxy_addr, &gateway, PROTECTED, HTTP_REQUEST, expected_http).await;

    for &enable_sni in sni_modes {
        check_tls_write(
            proxy_addr,
            &gateway,
            &origin,
            enable_sni,
            expected_first_record,
        )
        .await;
    }
}

async fn launch_tcp_profile(
    config: fn(SocketAddr, SocketAddr) -> Value,
    gateway: &TcpListener,
) -> (SocketAddr, Process, tempfile::TempDir) {
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let settings = config(proxy_addr, gateway.local_addr().unwrap());
    let proxy = super::start_stand(&path, &settings, reservation).await;
    (proxy_addr, proxy, directory)
}

#[tokio::test]
async fn anti_dpi_hostname_split_preserves_http_content_and_https_records() {
    check_tcp_write_profile(config, HTTP_REQUEST, 48, &[true]).await;
}

#[tokio::test]
async fn anti_dpi_hostname_pipeline_prepares_http_and_tls_before_writing() {
    check_tcp_write_profile(
        pipeline_config,
        b"GET / HTTP/1.1\r\nX-Test: example\r\nhOsT: ordinary.test:8080\r\n\r\n",
        4,
        &[true],
    )
    .await;
}

async fn assert_server_first_greeting(proxy: SocketAddr, origin: &TcpListener) {
    const GREETING: &[u8] = b"220 local service ready\r\n";
    let start = Instant::now();
    timeout(Duration::from_millis(250), async {
        let serve = send_greeting(origin, GREETING);
        let receive = async {
            let mut client = socks_connection(proxy, ORDINARY).await;
            let mut greeting = [0; GREETING.len()];
            client.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting.as_slice(), GREETING);
        };
        tokio::join!(biased; serve, receive);
    })
    .await
    .expect("the ordinary server-first route did not greet before the 300 ms inspection window");
    let elapsed = start.elapsed();
    eprintln!("Ordinary SOCKS server-first greeting: {elapsed:?}");
}

#[tokio::test]
async fn anti_dpi_hostname_pipeline_delays_at_the_trimmed_host_boundary() {
    const BLOCKED_PORT: u16 = 444;
    const REQUEST: &[u8] =
        b"GET / HTTP/1.1\r\nX-Test: example\r\nHost:\t ordinary.test:8080 \t\r\n\r\n";
    const PREPARED: &[u8] = b"GET / HTTP/1.1\r\nX-Test: example\r\nHost:ordinary.test:8080\r\n\r\n";
    const LEAD: &[u8] = b"GET / HTTP/1.1\r\nX-Test: example\r\nHost:ordina";

    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let config = trimmed_config(proxy_addr, origin_addr, BLOCKED_PORT);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let _proxy = super::start_stand(&path, &config, reservation).await;
    check_blocked_port(proxy_addr, BLOCKED_PORT).await;
    assert_server_first_greeting(proxy_addr, &origin).await;

    check_paced_hostname_exchange(proxy_addr, &origin, REQUEST, PREPARED, &[LEAD]).await;
}

fn trimmed_config(proxy_addr: SocketAddr, origin_addr: SocketAddr, blocked_port: u16) -> Value {
    let mut config = config(proxy_addr, origin_addr);
    config[1]["rules"] = json!([
        {"conditions": {"destination_port": [blocked_port]}, "action": "block"},
        {"conditions": {"domain": [ORDINARY]}, "client_chain": "direct", "override_address": origin_addr},
        {
            "conditions": {"all": [{"network": "tcp"}, {"any": [
                {"domain": [PROTECTED]}, {"destination_port": [blocked_port]}
            ]}]},
            "anti_dpi": "video",
            "override_address": origin_addr,
        },
        {"conditions": {"any_destination": true}, "action": "block"},
    ]);
    config[0]["global_settings"]["anti_dpi_profiles"]["video"] = json!({
        "strategy": "tcp_pipeline",
        "prepare": {"strategy": "http_host_case", "trim_host_ows": true},
        "tcp_hostname_split": {"points": ["middle"], "inter_write_delay_ms": 100},
    });
    config
}

async fn check_blocked_port(proxy_addr: SocketAddr, blocked_port: u16) {
    let blocked = SocketAddr::from(([127, 0, 0, 1], blocked_port));
    let error = timeout(
        Duration::from_secs(5),
        connect_socks_ip(proxy_addr.port(), blocked),
    )
    .await
    .expect("the blocked SOCKS route did not respond")
    .expect_err("the blocked route sent an optimistic SOCKS success");
    assert_eq!(error.to_string(), "SOCKS CONNECT failed: [5, 2, 0, 1]");
}

#[tokio::test]
async fn anti_dpi_hostname_pipeline_delays_at_http_method_and_host_header_points() {
    const REQUEST: &[u8] = b"PATCH /markers HTTP/1.1\r\nX-Test: example\r\nHost:\t ordinary.test:8080 \t\r\nContent-Length: 4\r\n\r\nbody";
    const PREPARED: &[u8] = b"PATCH /markers HTTP/1.1\r\nX-Test: example\r\nhOsT:ordinary.test:8080\r\nContent-Length: 4\r\n\r\nbody";
    const METHOD_LEAD: &[u8] = b"PATC";
    const HOST_LEAD: &[u8] = b"PATCH /markers HTTP/1.1\r\nX-Test: example\r\nhOsT:ord";

    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_proxy, _directory, proxy_addr) = start_http_case(&origin, header_config).await;

    check_paced_hostname_exchange(
        proxy_addr,
        &origin,
        REQUEST,
        PREPARED,
        &[METHOD_LEAD, HOST_LEAD],
    )
    .await;
}

#[tokio::test]
async fn anti_dpi_named_direct_http_pipeline_delays_at_request_target_points() {
    const REQUEST: &[u8] = b"PATCH /markers?item=%32 HTTP/1.1\r\nHost:\t ordinary.test:8080 \t\r\nContent-Length: 4\r\n\r\nbody";
    const PREPARED: &[u8] = b"PATCH /markers?item=%32 HTTP/1.1\r\nhOsT:ordinary.test:8080\r\nContent-Length: 4\r\n\r\nbody";

    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_proxy, _directory, proxy_addr) = start_http_case(&origin, target_config).await;

    check_paced_hostname_exchange(
        proxy_addr,
        &origin,
        REQUEST,
        PREPARED,
        &[
            b"PATCH ",
            b"PATCH /m",
            b"PATCH /markers?item=%3",
            b"PATCH /markers?item=%32",
        ],
    )
    .await;
}

#[tokio::test]
async fn anti_dpi_http_pipeline_delays_at_right_indexed_dns_labels() {
    const REQUEST: &[u8] = b"PATCH /labels HTTP/1.1\r\nHost:\t www.alpha.co.uk.:8443 \t\r\nContent-Length: 4\r\n\r\nbody";
    const PREPARED: &[u8] =
        b"PATCH /labels HTTP/1.1\r\nhOsT:www.alpha.co.uk.:8443\r\nContent-Length: 4\r\n\r\nbody";

    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_proxy, _directory, proxy_addr) = start_http_case(&origin, label_config).await;

    check_paced_hostname_exchange(
        proxy_addr,
        &origin,
        REQUEST,
        PREPARED,
        &[
            b"PATCH /labels HTTP/1.1\r\nhOsT:www.a",
            b"PATCH /labels HTTP/1.1\r\nhOsT:www.alpha.c",
            b"PATCH /labels HTTP/1.1\r\nhOsT:www.alpha.co.u",
            b"PATCH /labels HTTP/1.1\r\nhOsT:www.alpha.co.uk",
        ],
    )
    .await;
}

async fn check_paced_hostname_exchange(
    proxy_addr: SocketAddr,
    origin: &TcpListener,
    request: &[u8],
    prepared: &[u8],
    paused_prefixes: &[&[u8]],
) {
    timeout(Duration::from_secs(8), async {
        // The known route can dial before it sees client bytes. Wait for both
        // SOCKS success and the native accept before writing the HTTP request.
        let (mut client, accepted) =
            tokio::join!(socks_connection(proxy_addr, PROTECTED), origin.accept());
        let (mut server, _) = accepted.unwrap();
        let receive = receive_prepared(&mut server, prepared, paused_prefixes);
        let send = async {
            client.write_all(request).await.unwrap();
            let mut reply = [0; RESPONSE.len()];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply.as_slice(), RESPONSE);
        };
        // Arm the origin read first while the proxy waits for the prefix.
        tokio::join!(biased; receive, send);
    })
    .await
    .expect("the paced HTTP exchange did not complete");
}

#[tokio::test]
async fn anti_dpi_named_direct_tcp_inspection_timeout_is_scoped_to_the_selected_profile() {
    inspection::check_timeouts().await
}

#[tokio::test]
async fn anti_dpi_client_hello_chunk_preserves_https_with_and_without_sni() {
    check_tcp_write_profile(chunk_config, HTTP_REQUEST, 48, &[true, false]).await;
    check_tcp_write_profile(chunk_pipeline_config, HTTP_REQUEST, 4, &[true, false]).await;
}

#[test]
fn anti_dpi_hostname_split_requires_nodelay() {
    let address = SocketAddr::from(([127, 0, 0, 1], 1080));
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    for mut invalid in [config(address, address), pipeline_config(address, address)] {
        invalid[1]["rules"][0]["client_chain"] =
            json!({"protocol": {"type": "direct"}, "tcp_settings": {"no_delay": false}});
        check_invalid_config(&path, &invalid, "requires TCP_NODELAY");
    }
}

fn pipeline_rules(gateway: SocketAddr) -> Value {
    json!([
        {
            "conditions": {"all": [{"protocol": "http"}, {"domain": [PROTECTED]}]},
            "anti_dpi": "http",
            "override_address": gateway,
        },
        {
            "conditions": {"all": [{"protocol": "tls"}, {"domain": [PROTECTED]}]},
            "anti_dpi": "video",
            "override_address": gateway,
        },
        {"conditions": {"any_destination": true}, "action": "block"},
    ])
}

async fn check_tls_write(
    proxy_addr: SocketAddr,
    gateway: &TcpListener,
    origin: &TcpListener,
    enable_sni: bool,
    expected_first_record: u16,
) {
    let (connector, acceptor, _) = tls_pair_with_options(enable_sni, Some(48));
    let ((), first_record, ()) = tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(
            request_https(proxy_addr, PROTECTED, &connector),
            relay_tls_record(gateway, origin.local_addr().unwrap(), false),
            serve_https(origin, &acceptor),
        )
    })
    .await
    .expect("HTTPS timed out through the TCP write profile");
    assert_eq!(
        first_record, expected_first_record,
        "SNI enabled: {enable_sni}"
    );
}

fn header_config(proxy_addr: SocketAddr, origin_addr: SocketAddr) -> Value {
    let mut config = config(proxy_addr, origin_addr);
    config[0]["global_settings"]["anti_dpi_profiles"]["video"] = json!({
        "strategy": "tcp_pipeline",
        "prepare": {"strategy": "http_host_case", "host_spelling": "hOsT", "trim_host_ows": true},
        "tcp_hostname_split": {
            "points": ["http_method_end-1", "http_host_header_start+8"],
            "inter_write_delays_ms": [100, 75],
        },
    });
    config
}

fn target_config(proxy_addr: SocketAddr, origin_addr: SocketAddr) -> Value {
    let mut config = initial_config(proxy_addr, origin_addr);
    config[0]["global_settings"]["anti_dpi_profiles"]["video"] = target_profile();
    config[1]["sniff"] = json!(false);
    config[1]["rules"] = json!([
        {"conditions": {"domain": [PROTECTED]}, "client_chain": "target-direct",
         "override_address": origin_addr},
        {"conditions": {"any_destination": true}, "action": "block"},
    ]);
    config.as_array_mut().unwrap().insert(
        1,
        json!({"client_group": "target-direct", "client_chain": "direct", "anti_dpi": "video"}),
    );
    config
}

fn label_config(proxy_addr: SocketAddr, origin_addr: SocketAddr) -> Value {
    let mut config = config(proxy_addr, origin_addr);
    config[0]["global_settings"]["anti_dpi_profiles"]["video"] = json!({
        "strategy": "tcp_pipeline",
        "prepare": {"strategy": "http_host_case", "host_spelling": "hOsT", "trim_host_ows": true},
        "tcp_hostname_split": {
            "points": [
                "dns_label_start:3+1", "dns_label_middle:2",
                "dns_label_end:1-1", "dns_label_end:1", "dns_label_middle:8",
            ],
            "inter_write_delay_ms": 100,
        },
    });
    config
}

async fn start_http_case(
    origin: &TcpListener,
    builder: fn(SocketAddr, SocketAddr) -> Value,
) -> (Process, tempfile::TempDir, SocketAddr) {
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let config = builder(proxy_addr, origin.local_addr().unwrap());
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    replace_config(&path, &config);
    drop(reservation);
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;
    (proxy, directory, proxy_addr)
}

fn target_profile() -> Value {
    json!({
        "strategy": "tcp_pipeline",
        "prepare": {"strategy": "http_host_case", "host_spelling": "hOsT", "trim_host_ows": true},
        "tcp_hostname_split": {
            "points": [
                "http_request_target_start", "http_request_target_start+2",
                "http_request_target_end-1", "http_request_target_end",
            ],
            "inter_write_delay_ms": 100,
        },
    })
}

async fn receive_prepared(server: &mut TcpStream, prepared: &[u8], paused_prefixes: &[&[u8]]) {
    let mut observed = vec![0; prepared.len()];
    let mut previous = 0;
    for &prefix in paused_prefixes {
        let boundary = prefix.len();
        server
            .read_exact(&mut observed[previous..boundary])
            .await
            .unwrap();
        assert_eq!(&observed[..boundary], prefix);
        assert_pause(server, &mut observed, boundary).await;
        previous = boundary;
    }
    server.read_exact(&mut observed[previous..]).await.unwrap();
    assert_eq!(observed.as_slice(), prepared);
    server.write_all(RESPONSE).await.unwrap();
}

async fn assert_pause(server: &mut TcpStream, observed: &mut [u8], boundary: usize) {
    assert!(
        timeout(
            Duration::from_millis(25),
            server.read(&mut observed[boundary..=boundary])
        )
        .await
        .is_err(),
        "origin received bytes beyond the prepared HTTP boundary {boundary}"
    );
}

#[path = "hostname_split/inspection.rs"]
mod inspection;

async fn send_greeting(origin: &TcpListener, greeting: &[u8]) {
    let (mut stream, _) = origin.accept().await.unwrap();
    stream.write_all(greeting).await.unwrap();
}
