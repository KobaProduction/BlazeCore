use super::*;

pub(super) async fn check_timeouts() {
    const SHORT_MS: u16 = 20;

    let short = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let default = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (proxy_addr, controller, _proxy, _directory) =
        launch_inspection(&short, &default, SHORT_MS).await;
    confirm_timeout(controller, SHORT_MS).await;

    timeout(
        Duration::from_secs(8),
        compare_inspection(proxy_addr, default, short),
    )
    .await
    .expect("the paired HTTP inspection exchanges did not complete");
}

async fn launch_inspection(
    short: &TcpListener,
    default: &TcpListener,
    short_ms: u16,
) -> (SocketAddr, SocketAddr, Process, tempfile::TempDir) {
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let controller_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let controller = controller_reservation.local_addr().unwrap();
    let config = inspection_config(proxy_addr, controller, short, default, short_ms);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    replace_config(&path, &config);
    drop((reservation, controller_reservation));
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;
    (proxy_addr, controller, proxy, directory)
}

async fn confirm_timeout(controller: SocketAddr, short_ms: u16) {
    assert_eq!(
        configured_anti_dpi_plans(&rules_snapshot(controller).await),
        [
            Some(json!({"tcp": "http_host_case", "tcp_inspection_timeout_ms": short_ms})),
            Some(json!({"tcp": "http_host_case"})),
            None,
        ]
    );
}

fn inspection_config(
    proxy_addr: SocketAddr,
    controller: SocketAddr,
    short: &TcpListener,
    default: &TcpListener,
    short_ms: u16,
) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {
            "trim-host": {"strategy": "http_host_case", "trim_host_ows": true},
        }}},
        {"client_group": "short-direct", "client_chain": "direct", "anti_dpi": "trim-host",
         "tcp_inspection_timeout_ms": short_ms},
        {"client_group": "default-direct", "client_chain": "direct", "anti_dpi": "trim-host"},
        {"clash_api_address": controller, "secret": SECRET},
        {
            "address": proxy_addr, "protocol": {"type": "socks"}, "sniff": false,
            "rules": [
                {"conditions": {"all": [{"network": "tcp"}, {"domain": [PROTECTED]}]},
                 "client_chain": "short-direct", "override_address": short.local_addr().unwrap()},
                {"conditions": {"all": [{"network": "tcp"}, {"domain": [ORDINARY]}]},
                 "client_chain": "default-direct", "override_address": default.local_addr().unwrap()},
                {"conditions": {"any_destination": true}, "action": "block"},
            ],
        },
    ])
}

async fn check_short_release(
    default_origin: &mut TcpStream,
    short_origin: &mut TcpStream,
    pending: &mut [u8; 1],
) {
    let mut early = [0; PREFIX.len()];
    tokio::select! {
        biased;
        _read = default_origin.read(pending) => {
            panic!("default inspection finished before the short route: {_read:?}");
        }
        _read = short_origin.read_exact(&mut early) => { _read.unwrap(); }
    }
    assert_eq!(early.as_slice(), PREFIX);
}

async fn finish_split_http_request(
    client: &mut TcpStream,
    origin: &mut TcpStream,
    suffix: &[u8],
    expected: &[u8],
) {
    let serve = async {
        let mut request = vec![0; expected.len()];
        origin.read_exact(&mut request).await.unwrap();
        assert_eq!(request, expected);
        origin.write_all(RESPONSE).await.unwrap();
    };
    let receive = async {
        client.write_all(suffix).await.unwrap();
        let mut reply = [0; RESPONSE.len()];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply.as_slice(), RESPONSE);
    };
    tokio::join!(biased; serve, receive);
}

async fn send_default_prefix(
    proxy_addr: SocketAddr,
    default: &TcpListener,
) -> (TcpStream, TcpStream, [u8; 1]) {
    let (mut default_client, accepted) =
        tokio::join!(socks_connection(proxy_addr, ORDINARY), default.accept());
    let (mut default_origin, _) = accepted.unwrap();
    default_client.set_nodelay(true).unwrap();
    default_client.write_all(PREFIX).await.unwrap();

    // Give the default route a head start with the same incomplete HTTP head.
    let mut pending = [0; 1];
    assert!(
        timeout(Duration::from_millis(25), default_origin.read(&mut pending))
            .await
            .is_err(),
        "the default route released its incomplete HTTP head"
    );
    (default_client, default_origin, pending)
}

async fn send_short_prefix(proxy_addr: SocketAddr, short: &TcpListener) -> (TcpStream, TcpStream) {
    let (mut short_client, accepted) =
        tokio::join!(socks_connection(proxy_addr, PROTECTED), short.accept());
    let (short_origin, _) = accepted.unwrap();
    short_client.set_nodelay(true).unwrap();
    short_client.write_all(PREFIX).await.unwrap();
    (short_client, short_origin)
}

const PREFIX: &[u8] = b"GET /inspection HTTP/1.1\r\nHo";
const SUFFIX: &[u8] = b"st: \tprotected.test \t\r\n\r\n";
const PREPARED: &[u8] = b"GET /inspection HTTP/1.1\r\nHost:protected.test\r\n\r\n";

async fn compare_inspection(proxy_addr: SocketAddr, default: TcpListener, short: TcpListener) {
    let (mut default_client, mut default_origin, mut pending) =
        send_default_prefix(proxy_addr, &default).await;
    let (mut short_client, mut short_origin) = send_short_prefix(proxy_addr, &short).await;
    check_short_release(&mut default_origin, &mut short_origin, &mut pending).await;

    tokio::join!(
        biased;
        finish_split_http_request(&mut default_client, &mut default_origin, SUFFIX, PREPARED),
        finish_split_http_request(&mut short_client, &mut short_origin, SUFFIX, SUFFIX),
    );
}
