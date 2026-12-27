use super::*;

fn udp_ports(ports: &[u16]) -> Value {
    json!({"all": [{"network": "udp"}, {"destination_port": ports}]})
}

async fn start_reorder_proxy(
    path: &Path,
    mut rules: Vec<Value>,
    wide_profile: Option<Value>,
) -> (SocketAddr, Process) {
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = reservation.local_addr().unwrap();
    rules.push(json!({"conditions": {"any_destination": true}, "action": "block"}));
    let profiles = reorder_profiles(wide_profile);
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": profiles}},
        {"client_group": "reorder-direct", "client_chain": "direct",
         "anti_dpi": {"udp": {"quic": "reorder", "unmatched": "reject"}}},
        {"address": proxy, "protocol": {"type": "socks"}, "sniff": false, "rules": rules},
    ]);
    replace_config(path, &config);
    drop(reservation);
    let mut process = Process::start(path, &["--no-reload"]);
    process.wait_for("Servers ready").await;
    (proxy, process)
}

pub(super) async fn start_mixed(
    plain: &UdpSocket,
    fixed: &UdpSocket,
    mapped: &UdpSocket,
    lone: &UdpSocket,
) -> (SocketAddr, Process, tempfile::TempDir) {
    let port = |socket: &UdpSocket| socket.local_addr().unwrap().port();
    let directory = tempfile::tempdir().unwrap();
    let (proxy, process) = start_reorder_proxy(
        &directory.path().join("config.json"),
        vec![
            json!({"conditions": udp_ports(&[port(plain)]), "client_chain": "direct"}),
            json!({"conditions": udp_ports(&[port(fixed)]), "anti_dpi": "reorder"}),
            json!({
                "conditions": udp_ports(&[port(mapped), port(lone)]),
                "client_chain": "reorder-direct"
            }),
        ],
        None,
    )
    .await;
    (proxy, process, directory)
}

pub(super) async fn start_new_token(relay: &UdpSocket) -> (SocketAddr, Process, tempfile::TempDir) {
    let directory = tempfile::tempdir().unwrap();
    let (proxy, process) = start_reorder_proxy(
        &directory.path().join("config.json"),
        vec![json!({
            "conditions": udp_ports(&[relay.local_addr().unwrap().port()]),
            "client_chain": "reorder-direct"
        })],
        None,
    )
    .await;
    (proxy, process, directory)
}

pub(super) async fn start_retry_pair(
    plain: &UdpSocket,
    profiled: &UdpSocket,
) -> (SocketAddr, Process, tempfile::TempDir) {
    let directory = tempfile::tempdir().unwrap();
    let (proxy, process) = start_reorder_proxy(
        &directory.path().join("config.json"),
        vec![
            json!({
                "conditions": udp_ports(&[plain.local_addr().unwrap().port()]),
                "client_chain": "direct"
            }),
            json!({
                "conditions": udp_ports(&[profiled.local_addr().unwrap().port()]),
                "client_chain": "reorder-direct"
            }),
        ],
        None,
    )
    .await;
    (proxy, process, directory)
}

pub(super) async fn start_extended(
    default_limit: &UdpSocket,
    wide_limit: &UdpSocket,
    max_initial_datagrams: usize,
) -> (SocketAddr, Process, tempfile::TempDir) {
    let directory = tempfile::tempdir().unwrap();
    let (proxy, process) = start_reorder_proxy(
        &directory.path().join("config.json"),
        vec![
            json!({
                "conditions": udp_ports(&[default_limit.local_addr().unwrap().port()]),
                "anti_dpi": "reorder"
            }),
            json!({
                "conditions": udp_ports(&[wide_limit.local_addr().unwrap().port()]),
                "anti_dpi": "reorder-wide"
            }),
        ],
        Some(extended_profile(max_initial_datagrams)),
    )
    .await;
    (proxy, process, directory)
}

pub(super) async fn start_paced(
    target_ports: [u16; 2],
) -> (SocketAddr, Process, tempfile::TempDir) {
    let directory = tempfile::tempdir().unwrap();
    let (proxy, process) = start_reorder_proxy(
        &directory.path().join("config.json"),
        vec![json!({
            "conditions": udp_ports(&target_ports),
            "anti_dpi": "reorder-wide",
        })],
        Some(json!({
            "strategy": "quic_initial_reorder",
            "hold_ms": HOLD_MS,
            "max_initial_datagrams": WIDE_FLIGHT,
            "initial_order": [3, 1, 4, 2],
            "inter_send_delay_ms": INTER_SEND_DELAY_MS,
        })),
    )
    .await;
    (proxy, process, directory)
}

fn extended_profile(max_initial_datagrams: usize) -> Value {
    json!({
        "strategy": "quic_initial_reorder",
        "hold_ms": HOLD_MS,
        "max_initial_datagrams": max_initial_datagrams,
    })
}

fn reorder_profiles(wide_profile: Option<Value>) -> Value {
    let mut profiles = json!({
        "reorder": {"strategy": "quic_initial_reorder", "hold_ms": HOLD_MS},
    });
    if let Some(profile) = wide_profile {
        profiles["reorder-wide"] = profile;
    }
    profiles
}
