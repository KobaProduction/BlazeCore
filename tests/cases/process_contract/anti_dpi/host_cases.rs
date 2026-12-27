use super::*;

pub(super) async fn selected_host() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let config = host_config(proxy_addr, origin_addr);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    check_invalid_host_case(&path, &config);
    let _proxy = start_stand(&path, &config, reservation).await;

    let rest = "X-Keep:\tvalue \t\r\nContent-Length: 12\r\n\r\nHost: body\r\nGET /later HTTP/1.1\r\nHost:\t protected.test \t\r\n\r\n";
    let request = format!("POST /case HTTP/1.1\r\nHost:\t protected.test.:8080\t \r\n{rest}");
    check_prepared(proxy_addr, &origin, rest, request.as_bytes()).await;
    let bytes = request.as_bytes();
    check_tcp_exchange(proxy_addr, &origin, ORDINARY, bytes, bytes).await;
    check_malformed(proxy_addr, &origin).await;
}

pub(super) async fn absolute_form() {
    let plain = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let profiled = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plain_addr = plain.local_addr().unwrap();
    let profiled_addr = profiled.local_addr().unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let config = absolute_config(proxy_addr, profiled_addr, plain_addr);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    replace_config(&path, &config);
    drop(reservation);
    let mut relay = Process::start(&path, &["--no-reload"]);
    relay.wait_for("Servers ready").await;
    absolute_cases(proxy_addr, &plain, &profiled).await;
}

pub(super) async fn direct_outbound() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let config = direct_config(proxy_addr, origin_addr);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let _proxy = start_stand(&path, &config, reservation).await;

    let request = b"GET / HTTP/1.1\r\nHost:\t local.test:8080 \t\r\n\r\n";
    let trimmed = b"GET / HTTP/1.1\r\nHost:local.test:8080\r\n\r\n";
    for (target, expected) in [
        (PROTECTED, trimmed.as_slice()),
        ("second.test", trimmed.as_slice()),
        (ORDINARY, request.as_slice()),
    ] {
        check_tcp_exchange(proxy_addr, &origin, target, request, expected).await;
    }
}

pub(super) async fn socks_classification() {
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fallback = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let config = http_config(proxy_addr, &http, &fallback);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    let _proxy = start_stand(&path, &config, reservation).await;
    let request = format!("GET / HTTP/1.1\r\nHost: {PROTECTED}\r\n\r\n");
    check_tcp_route(proxy_addr, &http, request.as_bytes()).await;
    check_tcp_route(
        proxy_addr,
        &http,
        b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    )
    .await;
    check_tcp_route(proxy_addr, &fallback, b"not an HTTP request\r\n").await;
}

fn host_profiles() -> Value {
    json!({
        "host-case": {
            "strategy": "http_host_case", "host_spelling": "hOsT", "mix_domain_case": true
        },
        "host-trim": {"strategy": "http_host_case", "trim_host_ows": true},
        "http-pipeline": {
            "strategy": "tcp_pipeline",
            "prepare": {
                "strategy": "http_host_case", "host_spelling": "hOsT",
                "mix_domain_case": true, "trim_host_ows": true,
            },
            "tcp_write_split": {"first_write_bytes": 5},
        }
    })
}

fn host_config(proxy_addr: std::net::SocketAddr, origin_addr: std::net::SocketAddr) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": host_profiles()}},
        {
            "address": proxy_addr,
            "protocol": {"type": "socks"},
            "sniff": false,
            "rules": [
                host_rule(PROTECTED,"host-case",origin_addr),
                host_rule("trim.test","host-trim",origin_addr),
                host_rule("pipeline.test","http-pipeline",origin_addr),
                {
                    "conditions": {"network": "tcp"},
                    "override_address": origin_addr,
                }
            ]
        }
    ])
}

fn host_rule(domain: &str, profile: &str, origin: SocketAddr) -> Value {
    json!({"conditions":{"all":[{"network":"tcp"},{"domain":[domain]}]},"anti_dpi":profile,"override_address":origin})
}

fn check_invalid_host_case(path: &std::path::Path, config: &Value) {
    for profile in [
        json!({"strategy": "http_host_case"}),
        json!({"strategy": "http_host_case", "host_spelling": "X-Ho", "mix_domain_case": true}),
    ] {
        let mut invalid = config.clone();
        invalid[0]["global_settings"]["anti_dpi_profiles"]["host-case"] = profile;
        check_invalid_config(path, &invalid, "invalid_config_field at /settings");
    }
}

async fn check_prepared(
    proxy_addr: std::net::SocketAddr,
    origin: &TcpListener,
    rest: &str,
    request: &[u8],
) {
    for (target, host) in [
        (PROTECTED, "hOsT:\t PrOtEcTeD.TeSt.:8080\t "),
        ("trim.test", "Host:protected.test.:8080"),
        ("pipeline.test", "hOsT:PrOtEcTeD.TeSt.:8080"),
    ] {
        let expected = format!("POST /case HTTP/1.1\r\n{host}\r\n{rest}");
        check_tcp_exchange(proxy_addr, origin, target, request, expected.as_bytes()).await;
    }
}

async fn check_malformed(proxy_addr: std::net::SocketAddr, origin: &TcpListener) {
    let duplicate = b"GET / HTTP/1.1\r\nHost:\t protected.test \t\r\nHOST: ordinary.test\r\n\r\n";
    let malformed = b"GET / HTTP/1.1\r\nHost:\t protected .test \t\r\n\r\n";
    for target in [PROTECTED, "trim.test", "pipeline.test"] {
        check_tcp_exchange(proxy_addr, origin, target, duplicate, duplicate).await;
        check_tcp_exchange(proxy_addr, origin, target, malformed, malformed).await;
    }
    let binary = b"not HTTP\0";
    check_tcp_exchange(proxy_addr, origin, PROTECTED, binary, binary).await;
}

fn direct_rule(domain: &str, chain: &str, origin: SocketAddr) -> Value {
    json!({"conditions":{"all":[{"network":"tcp"},{"domain":[domain]}]},"client_chain":chain,"override_address":origin})
}

fn direct_config(proxy_addr: std::net::SocketAddr, origin_addr: std::net::SocketAddr) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {
            "trim-host": {"strategy": "http_host_case", "trim_host_ows": true},
        }}},
        {"client_group": "protected-direct", "anti_dpi": "trim-host", "client_chain": "direct"},
        {
            "address": proxy_addr,
            "protocol": {"type": "socks"},
            "sniff": false,
            "rules": [
                direct_rule(PROTECTED,"protected-direct",origin_addr),
                direct_rule("second.test","protected-direct",origin_addr),
                direct_rule(ORDINARY,"direct",origin_addr),
                {"conditions": {"any_destination": true}, "action": "block"},
            ],
        },
    ])
}

fn http_config(
    proxy_addr: std::net::SocketAddr,
    http: &TcpListener,
    fallback: &TcpListener,
) -> Value {
    json!([{
        "address": proxy_addr.to_string(),
        "protocol": {"type": "socks"},
        "sniff": false,
        "rules": [
            {"conditions": {"domain": [PROTECTED]}, "action": "block"},
            {"conditions": {"protocol": "http"}, "override_address": http.local_addr().unwrap().to_string()},
            {"conditions": {"network": "tcp"}, "override_address": fallback.local_addr().unwrap().to_string()},
        ],
    }])
}

fn absolute_config(
    proxy_addr: std::net::SocketAddr,
    profiled_addr: std::net::SocketAddr,
    plain_addr: std::net::SocketAddr,
) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {
            "absolute-host-case": {"strategy": "http_host_case", "host_spelling": "hOsT", "trim_host_ows": true},
        }}},
        {"address": proxy_addr, "protocol": {"type": "socks"}, "sniff": true, "rules": [
            {"conditions": {"domain": ["absolute.test"]}, "action": "block"},
            {"conditions": {"all": [{"protocol": "http"}, {"destination_port": [profiled_addr.port()]}]},
             "client_chain": "direct", "anti_dpi": "absolute-host-case", "override_address": profiled_addr},
            {"conditions": {"network": "tcp"}, "client_chain": "direct", "override_address": plain_addr},
        ]},
    ])
}

async fn absolute_request(
    proxy_addr: std::net::SocketAddr,
    target: std::net::SocketAddr,
    request: &[u8],
    case: &str,
) {
    use blazecore_test_support::wireguard::connect as connect_socks;
    let mut socket = connect_socks(proxy_addr.port(), target).await.unwrap();
    socket.write_all(request).await.unwrap();
    socket.shutdown().await.unwrap();
    let mut response = Vec::new();
    socket.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, RESPONSE, "{case}");
}

async fn absolute_response(origin: &TcpListener, expected: &[u8], case: &str) {
    let (mut socket, _) = origin.accept().await.unwrap();
    let mut received = Vec::new();
    socket.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, expected, "{case}");
    socket.write_all(RESPONSE).await.unwrap();
    socket.shutdown().await.unwrap();
}

async fn absolute_cases(
    proxy_addr: std::net::SocketAddr,
    plain: &TcpListener,
    profiled: &TcpListener,
) {
    const REQUEST: &[u8] = b"GET http://absolute.test:8080/a%2Fb?name=x%20y&n=2 HTTP/1.1\r\nHost:\t AbSoLuTe.TeSt:8080 \t\r\nConnection: close\r\n\r\n";
    const PREPARED: &[u8] = b"GET http://absolute.test:8080/a%2Fb?name=x%20y&n=2 HTTP/1.1\r\nhOsT:AbSoLuTe.TeSt:8080\r\nConnection: close\r\n\r\n";
    const MISMATCH: &[u8] = b"GET http://absolute.test:8080/a%2Fb?name=x%20y&n=2 HTTP/1.1\r\nHost:\t AbSoLuTe.TeSt:8081 \t\r\nConnection: close\r\n\r\n";
    let plain_addr = plain.local_addr().unwrap();
    let profiled_addr = profiled.local_addr().unwrap();

    for (case, target, origin, request, expected) in [
        ("ordinary", plain_addr, plain, REQUEST, REQUEST),
        ("profiled", profiled_addr, profiled, REQUEST, PREPARED),
        (
            "mismatched Host port",
            profiled_addr,
            plain,
            MISMATCH,
            MISMATCH,
        ),
    ] {
        absolute_exchange(proxy_addr, target, origin, case, (request, expected)).await;
    }
}

async fn absolute_exchange(
    proxy_addr: std::net::SocketAddr,
    target: std::net::SocketAddr,
    origin: &TcpListener,
    case: &str,
    (request, expected): (&[u8], &[u8]),
) {
    let client = absolute_request(proxy_addr, target, request, case);
    let server = absolute_response(origin, expected, case);
    tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(biased; server, client);
    })
    .await
    .unwrap_or_else(|_| panic!("the {case} absolute-form exchange did not finish"));
}
