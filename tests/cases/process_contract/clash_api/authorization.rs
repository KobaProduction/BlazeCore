use super::*;

pub(super) async fn probe() {
    let mut fixture = Fixture::new().await;
    #[cfg(feature = "wireguard")]
    add_wireguard(&mut fixture);
    let mut process = fixture.start().await;
    #[cfg(feature = "wireguard")]
    wireguard_failure(&fixture).await;
    missing_credentials(&fixture).await;
    invalid_origin(&fixture).await;
    missing_actions(&fixture).await;
    invalid_selection(&fixture).await;
    check_providers(&fixture).await;
    probe_outbound(&fixture).await;
    probe_group(&fixture).await;
    check_history(&fixture).await;
    probe_failure(&fixture).await;
    fixture.stop(&mut process).await;
}

async fn missing_credentials(fixture: &Fixture) {
    for path in [
        "/",
        "/proxies",
        "/connections?token=controller-test-secret",
        "/restart",
    ] {
        unauthorized(fixture, path).await;
    }
}

#[cfg(feature = "wireguard")]
fn add_wireguard(fixture: &mut Fixture) {
    {
        let mut unused = super::super::wireguard_support::client(51820);
        unused["client_chains"][0]["name"] = json!("inactive-wireguard");
        unused["client_chains"][0]["address"] = json!("unresolvable.invalid:51820");
        fixture.config.as_array_mut().unwrap().push(unused);
    }
}

#[cfg(feature = "wireguard")]
async fn wireguard_failure(fixture: &Fixture) {
    assert_eq!(
        api(
            fixture.api,
            "GET",
            "/proxies/inactive-wireguard/delay?url=http%3A%2F%2F192.0.2.1%2F&timeout=1000",
            Value::Null
        )
        .await
        .0,
        503
    );
}

async fn invalid_origin(fixture: &Fixture) {
    let (status, headers, _) = request_io(
        TcpStream::connect(fixture.api).await.unwrap(),
        "GET",
        "/version",
        Value::Null,
        &[
            ("Authorization", &format!("Bearer {SECRET}")),
            ("Origin", "null"),
        ],
    )
    .await;
    assert_eq!(status, 403);
    assert_eq!(headers["connection"], "close");
    assert!(headers.get("access-control-allow-origin").is_none());
}

async fn missing_actions(fixture: &Fixture) {
    assert_eq!(
        api(fixture.api, "POST", "/restart", Value::Null).await.0,
        501
    );
    assert_eq!(
        api(fixture.api, "GET", "/missing", Value::Null).await.0,
        404
    );
}

async fn invalid_selection(fixture: &Fixture) {
    assert_eq!(
        api(fixture.api, "PUT", "/proxies/east", json!({"name":"west"}))
            .await
            .0,
        400
    );
    assert_eq!(
        api(
            fixture.api,
            "PUT",
            "/proxies/outbound",
            json!({"name":"missing"})
        )
        .await
        .0,
        400
    );
}

async fn check_providers(fixture: &Fixture) {
    for path in ["/providers/proxies", "/providers/rules"] {
        assert_eq!(
            api(fixture.api, "GET", path, Value::Null).await.1,
            json!({"providers":{}})
        );
    }
    let rules = api(fixture.api, "GET", "/rules", Value::Null).await.1;
    assert!(!rules["rules"].as_array().unwrap().is_empty());
    for rule in rules["rules"].as_array().unwrap() {
        assert!(!rule["proxy"].as_str().unwrap().is_empty());
        assert!(rule.get("uuid").is_none() && rule.get("extra").is_none());
    }
}

async fn probe_outbound(fixture: &Fixture) {
    let (status, delay) = api(
        fixture.api,
        "GET",
        "/proxies/outbound/delay?url=http%3A%2F%2F192.0.2.100%2F&timeout=1000",
        Value::Null,
    )
    .await;
    assert_eq!(status, 200, "{delay}");
    assert!(delay["delay"].as_u64().unwrap() > 0);
    assert_eq!(
        api(fixture.api, "GET", "/proxies/outbound", Value::Null)
            .await
            .1["history"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

async fn probe_group(fixture: &Fixture) {
    let (status, delays) = api(
        fixture.api,
        "GET",
        "/group/outbound/delay?url=http%3A%2F%2Fproxy-only.invalid%2F&timeout=1000",
        Value::Null,
    )
    .await;
    assert_eq!(status, 200, "{delays}");
    assert_eq!(delays.as_object().unwrap().len(), 2);
    assert_eq!(
        api(fixture.api, "GET", "/connections", Value::Null).await.1["uploadTotal"],
        0
    );
}

async fn check_history(fixture: &Fixture) {
    let url = "http://192.0.2.100/";
    let delay = east_delay(fixture).await;
    let proxy = api(fixture.api, "GET", "/proxies/east", Value::Null)
        .await
        .1;
    assert_eq!(proxy["alive"], true);
    assert_eq!(last_delay(&proxy), &delay["delay"]);
    assert_eq!(proxy["extra"][url]["alive"], false);
    assert_eq!(last_delay(&proxy["extra"][url]), &0);
}

async fn east_delay(fixture: &Fixture) -> Value {
    let (status, delay) = api(
        fixture.api,
        "GET",
        "/proxies/east/delay?url=http%3A%2F%2F192.0.2.100%2F&timeout=1000&expected=200",
        Value::Null,
    )
    .await;
    assert_eq!(status, 200, "{delay}");
    assert!(delay["delay"].as_u64().unwrap() > 0);
    delay
}

async fn probe_failure(fixture: &Fixture) {
    assert_eq!(
        api(
            fixture.api,
            "GET",
            "/proxies/east/delay?url=http%3A%2F%2F127.0.0.1%2F&timeout=1000",
            Value::Null
        )
        .await
        .0,
        503
    );
}

pub(super) async fn dispatch() {
    let mut fixture = Fixture::new().await;
    let mut process = fixture.start().await;
    let origin = "https://dashboard.example";
    for (method, status) in [("PUT", 204), ("TRACE", 403)] {
        preflight(&fixture, origin, method, status).await;
    }

    let authorization = format!("Bearer {SECRET}");
    errors(&fixture, origin, &authorization).await;
    oversized(&fixture, origin, authorization).await;
    invalid_interval(&fixture).await;
    fixture.stop(&mut process).await;
}

async fn errors(fixture: &Fixture, origin: &str, authorization: &str) {
    for case in ERROR_CASES {
        check_error(fixture, origin, authorization, case).await;
    }
}

async fn oversized(fixture: &Fixture, origin: &str, authorization: String) {
    let (status, headers, body) = request_io(
        TcpStream::connect(fixture.api).await.unwrap(),
        "PUT",
        "/%FF",
        json!({"name": "x".repeat(65 * 1024)}),
        &[("Origin", origin), ("Authorization", &authorization)],
    )
    .await;
    assert_eq!(status, 413);
    assert_eq!(
        body["message"],
        "request body exceeds 64 KiB or is incomplete"
    );
    assert_eq!(headers["access-control-allow-origin"], origin);
    assert_eq!(headers["connection"], "close");
}

async fn invalid_interval(fixture: &Fixture) {
    assert_eq!(
        api(
            fixture.api,
            "GET",
            "/connections?interval=invalid",
            Value::Null
        )
        .await
        .0,
        200
    );
}

pub(super) async fn cors() {
    let mut fixture = Fixture::new().await;
    fixture.tcp_controller_mut()["cors_origins"] = json!(["*"]);
    let mut process = fixture.start().await;
    verify_origins(&fixture).await;
    let origin = "https://other.example";
    check_options(&fixture, origin).await;
    fixture.stop(&mut process).await;
}

async fn verify_origins(fixture: &Fixture) {
    let authorization = format!("Bearer {SECRET}");
    for origin in ["https://other.example", "http://localhost:3000", "null"] {
        for (credential, expected) in [
            (None, 401),
            (Some("Bearer wrong"), 401),
            (Some(authorization.as_str()), 200),
        ] {
            verify_credential(fixture, origin, credential, expected).await;
        }
    }
}

async fn check_options(fixture: &Fixture, origin: &str) {
    for (method, requested_headers, private_network, expected) in [
        ("PUT", "Authorization, Content-Type", false, 204),
        ("TRACE", "Authorization", false, 403),
        ("PUT", "X-Custom", false, 403),
        ("PUT", "Authorization", true, 403),
    ] {
        check_preflight(
            fixture,
            origin,
            (method, requested_headers, private_network, expected),
        )
        .await;
    }
    for (token, expected) in [("", 401), ("wrong", 401), (SECRET, 101)] {
        check_upgrade(fixture, origin, token, expected).await;
    }
}

async fn unauthorized(fixture: &Fixture, path: &str) {
    let (status, headers, body) = request_io(
        TcpStream::connect(fixture.api).await.unwrap(),
        "GET",
        path,
        Value::Null,
        &[("Origin", "https://dashboard.example")],
    )
    .await;
    assert_eq!(status, 401);
    assert_eq!(
        headers["access-control-allow-origin"],
        "https://dashboard.example"
    );
    assert_eq!(headers["www-authenticate"], "Bearer");
    assert_eq!(body["message"], "Unauthorized");
}

async fn preflight(fixture: &Fixture, origin: &str, method: &str, status: u16) {
    let (actual, headers, _) = request_io(
        TcpStream::connect(fixture.api).await.unwrap(),
        "OPTIONS",
        "/proxies/outbound",
        Value::Null,
        &[
            ("Origin", origin),
            ("Access-Control-Request-Method", method),
        ],
    )
    .await;
    assert_eq!(actual, status);
    assert_eq!(headers["access-control-allow-origin"], origin);
    assert_eq!(headers["connection"], "close");
    check_allowed(status, &headers);
}

fn check_allowed(status: u16, headers: &hyper::HeaderMap) {
    if status == 204 {
        assert_eq!(
            headers["access-control-allow-methods"],
            "GET, POST, PUT, PATCH, DELETE"
        );
        assert_eq!(
            headers["access-control-allow-headers"],
            "Authorization, Content-Type"
        );
        assert_eq!(headers["access-control-max-age"], "300");
    }
}

async fn check_error(
    fixture: &Fixture,
    origin: &str,
    authorization: &str,
    (path, authenticated, status, message): ErrorCase<'_>,
) {
    let mut headers = vec![("Origin", origin)];
    if authenticated {
        headers.push(("Authorization", authorization));
    }
    let (actual, headers, body) = request_io(
        TcpStream::connect(fixture.api).await.unwrap(),
        "GET",
        path,
        Value::Null,
        &headers,
    )
    .await;
    assert_eq!(actual, status, "{path}");
    assert_eq!(body["message"], message);
    assert_eq!(headers["access-control-allow-origin"], origin);
    assert_eq!(headers["connection"], "close");
}

async fn verify_credential(
    fixture: &Fixture,
    origin: &str,
    credential: Option<&str>,
    expected: u16,
) {
    let mut headers = vec![("Origin", origin)];
    if let Some(credential) = credential {
        headers.push(("Authorization", credential));
    }
    let (status, headers, _) = request_io(
        TcpStream::connect(fixture.api).await.unwrap(),
        "GET",
        "/version",
        Value::Null,
        &headers,
    )
    .await;
    assert_eq!(status, expected);
    assert_eq!(headers["access-control-allow-origin"], origin);
    assert_eq!(headers["vary"], "Origin");
}

async fn check_preflight(
    fixture: &Fixture,
    origin: &str,
    (method, requested_headers, private_network, expected): (&str, &str, bool, u16),
) {
    let mut headers = vec![
        ("Origin", origin),
        ("Access-Control-Request-Method", method),
        ("Access-Control-Request-Headers", requested_headers),
    ];
    if private_network {
        headers.push(("Access-Control-Request-Private-Network", "true"));
    }
    let (status, headers, _) = request_io(
        TcpStream::connect(fixture.api).await.unwrap(),
        "OPTIONS",
        "/proxies/outbound",
        Value::Null,
        &headers,
    )
    .await;
    assert_policy(status, expected, headers, origin);
}

fn assert_policy(status: u16, expected: u16, headers: hyper::HeaderMap, origin: &str) {
    assert_eq!(status, expected);
    assert_eq!(headers["access-control-allow-origin"], origin);
    assert!(
        headers
            .get("access-control-allow-private-network")
            .is_none()
    );
}

async fn check_upgrade(fixture: &Fixture, origin: &str, token: &str, expected: u16) {
    let (status, headers, _) = request_io(
        TcpStream::connect(fixture.api).await.unwrap(),
        "GET",
        &format!("/connections?token={token}"),
        Value::Null,
        &[
            ("Origin", origin),
            ("Connection", "Upgrade"),
            ("Upgrade", "websocket"),
            ("Sec-WebSocket-Version", "13"),
            ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
        ],
    )
    .await;
    assert_eq!(status, expected);
    assert_eq!(headers["access-control-allow-origin"], origin);
}

type ErrorCase<'a> = (&'a str, bool, u16, &'a str);

const ERROR_CASES: [ErrorCase<'static>; 4] = [
    ("/%FF", false, 401, "Unauthorized"),
    ("/%FF", true, 400, "invalid path encoding"),
    (
        "/version?token=controller-test-secret",
        false,
        401,
        "Unauthorized",
    ),
    (
        "/traffic?interval=invalid",
        true,
        400,
        "invalid stream parameters",
    ),
];
