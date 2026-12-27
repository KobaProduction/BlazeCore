use super::*;

pub(super) async fn report_repeats() {
    let profiled_origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ordinary_origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let profiled_port = profiled_origin.local_addr().unwrap().port();
    let ordinary_port = ordinary_origin.local_addr().unwrap().port();
    let (_stand, proxy, controller) = start_case(|proxy, controller| {
        discovery_config(proxy, controller, profiled_port, ordinary_port)
    })
    .await;

    let ordinary = keep_discovery_exchange_live(proxy, &ordinary_origin, 1).await;
    assert!(connections_snapshot(controller).await.get(FIELD).is_none());
    let profiled = keep_discovery_exchange_live(proxy, &profiled_origin, 3).await;
    let live = connections_snapshot(controller).await;
    let repeats = json!({"datagrams": 2, "payloadBytes": 148});
    check_live_totals(&live, ordinary_port, profiled_port, &repeats);

    drop((ordinary, profiled));
    check_closed_discovery(controller, &repeats, &live).await;
}

fn check_live_totals(live: &Value, ordinary_port: u16, profiled_port: u16, repeats: &Value) {
    assert_eq!(&live[FIELD], repeats);
    assert_eq!(live["uploadTotal"], 296);
    assert_eq!(live["downloadTotal"], 148);
    check_live_discovery(live, ordinary_port, profiled_port, repeats);
}

fn check_live_discovery(live: &Value, ordinary_port: u16, profiled_port: u16, repeats: &Value) {
    let flows = live["connections"].as_array().unwrap();
    assert_eq!(flows.len(), 2);
    for (port, upload, expected) in [
        (ordinary_port, 74, None),
        (profiled_port, 222, Some(repeats)),
    ] {
        let port = port.to_string();
        let flow = flows
            .iter()
            .find(|flow| flow["metadata"]["destinationPort"] == port)
            .expect("expected a live Discovery flow");
        assert_eq!(flow["metadata"]["network"], "udp");
        assert_eq!(flow["upload"], upload);
        assert_eq!(flow["download"], 74);
        assert_eq!(flow.get(FIELD), expected);
        assert!(flow.get("notes").is_none());
    }
}

async fn check_closed_discovery(controller: SocketAddr, repeats: &Value, live: &Value) {
    let closed = connections_snapshot_after_close(controller).await;
    assert_eq!(&closed[FIELD], repeats);
    assert_eq!(closed["uploadTotal"], live["uploadTotal"]);
    assert_eq!(closed["downloadTotal"], live["downloadTotal"]);
}

pub(super) async fn report_notes() {
    for enabled in [false, true] {
        check_notes_setting(enabled).await;
    }
}

async fn keep_discovery_exchange_live(
    proxy: SocketAddr,
    origin: &UdpSocket,
    datagrams: usize,
) -> Socks5UdpAssociation {
    timeout(TIMEOUT, async {
        let association = Socks5UdpAssociation::connect("127.0.0.1", proxy.port())
            .await
            .unwrap();
        let request = voice_ip_discovery_request();
        let send = association.send_to_with_timeout(
            SocksDestination::Ip(origin.local_addr().unwrap()),
            &request,
            TIMEOUT,
        );
        let receive = receive_discovery(origin, &request, datagrams);
        let (reply, expected) = tokio::join!(send, receive);
        assert_eq!(reply.unwrap(), expected);
        association
    })
    .await
    .expect("the expected Discovery exchange did not complete")
}

pub(super) fn check_notes(connections: &[Value], network: &str, enabled: bool, expected: &[&str]) {
    let mut matching = connections
        .iter()
        .filter(|connection| connection["metadata"]["network"] == network);
    let flow = matching.next().expect("expected a live proxied flow");
    assert!(matching.next().is_none(), "unexpected extra {network} flow");
    if !enabled {
        assert!(flow.get("notes").is_none(), "notes were exposed by default");
        return;
    }
    assert_events(flow, network, expected);
}

fn assert_events(flow: &Value, network: &str, expected: &[&str]) {
    let events: Vec<_> = flow["notes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|note| {
            let text = note["text"].as_str().unwrap();
            if text.starts_with("anti_dpi ") {
                assert_eq!(note["phase"], "setup");
                assert!(note["elapsedUs"].is_u64());
                Some(text)
            } else {
                None
            }
        })
        .collect();
    assert_eq!(events, expected, "unexpected {network} Anti-DPI notes");
}

pub(super) async fn connections(controller: SocketAddr) -> Vec<Value> {
    let mut snapshot = connections_snapshot(controller).await;
    serde_json::from_value(snapshot["connections"].take()).unwrap()
}

fn config(
    proxy: SocketAddr,
    controller: SocketAddr,
    http_origin: SocketAddr,
    udp_origin: SocketAddr,
    enabled: bool,
) -> Value {
    let mut api = json!({"clash_api_address": controller, "secret": SECRET});
    if enabled {
        api["connection_notes"] = json!(true);
    }
    let [global, listener] = profile_routes(proxy, http_origin, udp_origin);
    json!([global, api, listener])
}

const FIELD: &str = "blazecoreUdpRepeats";

fn discovery_config(
    proxy: SocketAddr,
    controller: SocketAddr,
    profiled_port: u16,
    ordinary_port: u16,
) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {
            "discovery": {"strategy": "discord_discovery_repeat", "repeat_copies": 2},
        }}},
        {"clash_api_address": controller, "secret": SECRET},
        {
            "address": proxy, "protocol": {"type": "socks"}, "sniff": false,
            "rules": [
                {"conditions": {"all": [{"network": "udp"}, {"destination_port": [profiled_port]}]},
                 "client_chain": "direct", "anti_dpi": "discovery"},
                {"conditions": {"all": [{"network": "udp"}, {"destination_port": [ordinary_port]}]},
                 "client_chain": "direct"},
                {"conditions": {"any_destination": true}, "action": "block"},
            ],
        },
    ])
}

async fn receive_discovery(origin: &UdpSocket, request: &[u8; 74], datagrams: usize) -> [u8; 74] {
    let mut buffer = [0; 128];
    let mut peer = None;
    for _ in 0..datagrams {
        let (length, source) = origin.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..length], request.as_slice());
        assert_eq!(*peer.get_or_insert(source), source);
    }
    let peer = peer.unwrap();
    let response = voice_ip_discovery_response(request, peer);
    origin.send_to(&response, peer).await.unwrap();
    assert!(
        timeout(Duration::from_millis(150), origin.recv_from(&mut buffer))
            .await
            .is_err(),
        "the voice origin received an unexpected additional datagram"
    );
    response
}

async fn check_notes_setting(enabled: bool) {
    let http_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let udp_origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (proxy_reservation, proxy) = reserve();
    let (controller_reservation, controller) = reserve();
    let config = config(
        proxy,
        controller,
        http_origin.local_addr().unwrap(),
        udp_origin.local_addr().unwrap(),
        enabled,
    );
    let _stand = launch_notes(&config, proxy_reservation, controller_reservation).await;

    let _tcp = keep_tcp_exchange_live(proxy, &http_origin).await;
    let _udp = keep_udp_exchange_live(proxy, &udp_origin, true).await;
    let snapshot = connections(controller).await;
    check_exchange_notes(&snapshot, enabled);
}

async fn launch_notes(
    config: &Value,
    proxy_reservation: std::net::TcpListener,
    controller_reservation: std::net::TcpListener,
) -> (Process, tempfile::TempDir) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    std::fs::write(
        &path,
        blazecore_test_support::config::to_string(config).unwrap(),
    )
    .unwrap();
    drop((proxy_reservation, controller_reservation));
    let mut process = Process::start(&path, &["--no-reload"]);
    process.wait_for("Servers ready").await;
    (process, directory)
}

fn check_exchange_notes(snapshot: &[Value], enabled: bool) {
    check_notes(
        snapshot,
        "tcp",
        enabled,
        &[
            "anti_dpi strategy=tcp_pipeline event=selected",
            "anti_dpi strategy=tcp_pipeline event=prepared write_boundaries=1",
            "anti_dpi strategy=tcp_pipeline event=write_boundary reached=1",
        ],
    );
    check_notes(
        snapshot,
        "udp",
        enabled,
        &[
            "anti_dpi strategy=quic_initial_repeat event=selected",
            "anti_dpi strategy=quic_initial_repeat event=repeat_sent",
        ],
    );
}
