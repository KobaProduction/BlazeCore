use super::*;
use blazecore_test_support::socks5::{Socks5UdpAssociation, SocksDestination};
use blazecore_test_support::test_servers::start_udp_echo_server_with_suffix;
use serde_json::Value;

pub(super) async fn conditions() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    let echo = blazecore_test_support::test_servers::start_tcp_stream_echo_server("0.0.0.0", 0)
        .await
        .unwrap();
    let (reservation, address) = reserve_address();
    let conditions = matches_all();
    let mut config = routing(address, conditions, echo.local_addr());
    std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    check_config(&path, None);
    drop(reservation);
    let (mut cli, mut flow) = establish(&path, address).await;
    reject_ambiguous(&mut config, &path, &mut cli, &mut flow, address).await;
    change_port(&mut config, &path, &mut cli, &mut flow, address).await;
    drop(flow);
    cli.signal(libc::SIGTERM);
    assert!(cli.exit().await.success());
}

async fn establish(
    config_path: &std::path::Path,
    address: std::net::SocketAddr,
) -> (Process, TcpStream) {
    let mut process = Process::start(config_path, &[]);
    process.wait_for("Servers ready").await;
    let mut established = TcpStream::connect(address).await.unwrap();
    roundtrip(&mut established).await;
    (process, established)
}

fn matches_all() -> serde_json::Value {
    json!({"all": [
        {"masks": ["example.com", "192.0.2.0/24"]},
        {"destination_port": [443]},
        {"not": {"masks": "excluded.example.com"}}
    ]})
}

async fn reject_ambiguous(
    config: &mut serde_json::Value,
    config_path: &std::path::Path,
    process: &mut Process,
    established: &mut tokio::net::TcpStream,
    address: std::net::SocketAddr,
) {
    config["routing"]["main"]["rules"][0]["masks"] = json!("198.51.100.0/24");
    std::fs::write(config_path, serde_json::to_vec(config).unwrap()).unwrap();
    process.wait_for("Reload rejected").await;
    check_config(
        config_path,
        Some("invalid_config_field at /routing/main/rules/0"),
    );
    roundtrip(&mut TcpStream::connect(address).await.unwrap()).await;
    roundtrip(established).await;
}

async fn change_port(
    config: &mut serde_json::Value,
    config_path: &std::path::Path,
    process: &mut Process,
    established: &mut tokio::net::TcpStream,
    address: std::net::SocketAddr,
) {
    let rule = &mut config["routing"]["main"]["rules"][0];
    rule.as_object_mut().unwrap().remove("masks");
    rule["match"]["all"][1]["destination_port"] = json!([80]);
    std::fs::write(config_path, serde_json::to_vec(config).unwrap()).unwrap();
    process.wait_for("Servers ready").await;
    blocked(address).await;
    roundtrip(established).await;
}

pub(super) async fn binary() {
    let echo = blazecore_test_support::test_servers::start_tcp_stream_echo_server("0.0.0.0", 0)
        .await
        .unwrap();
    for fixture in BINARY {
        for named in [false, true] {
            check_binary(fixture, echo.local_addr(), named).await;
        }
    }
}

pub(super) async fn udp() {
    let dir = tempfile::tempdir().unwrap();
    install_fixtures(&dir);
    let echo = start_udp_echo_server_with_suffix("0.0.0.0", 0, b"")
        .await
        .unwrap();
    let dns = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let address = available_address();
    let config_path = dir.path().join("config.json");
    write_udp(&config_path, address, &dns, echo.local_addr());
    let mut process = Process::start(&config_path, &["--no-reload"]);
    process.wait_for("Servers ready").await;
    let udp = Socks5UdpAssociation::connect("127.0.0.1", address.port())
        .await
        .unwrap();
    check_udp(&udp, &dns).await;
    drop(udp);
    process.signal(libc::SIGTERM);
    assert!(process.exit().await.success());
}

fn install_fixtures(dir: &tempfile::TempDir) {
    std::fs::write(
        dir.path().join("domains.mrs"),
        include_bytes!("../../../fixtures/rule_sets/mihomo-domain.mrs"),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("ips.mrs"),
        include_bytes!("../../../fixtures/rule_sets/mihomo-ip.mrs"),
    )
    .unwrap();
}

fn write_udp(
    config_path: &std::path::Path,
    address: std::net::SocketAddr,
    dns: &tokio::net::UdpSocket,
    target: std::net::SocketAddr,
) {
    let config = json!([
        {"rule_source_group": "sources", "rules": ["domains.mrs", {"path": "ips.mrs"}]},
        {"address": address.to_string(), "protocol": {"type": "socks"},
         "dns": {"servers": format!("udp://127.0.0.1:{}", dns.local_addr().unwrap().port())},
         "rules": [
            {"masks": {"not": {"ip_cidr": ["192.0.2.0/24"]}}, "no_resolve": true, "action": "block"},
            {"masks": {"all": [{"rule_source_group": "sources"}, {"destination_port": [443]}]},
             "no_resolve": true, "override_address": format!("127.0.0.1:{}", target.port())},
            "block-all"
         ]}
    ]);
    save(config_path, &config);
}

async fn check_udp(udp: &Socks5UdpAssociation, dns: &tokio::net::UdpSocket) {
    for target in [
        SocksDestination::Hostname("exact.example".into(), 443),
        SocksDestination::Ip("192.0.2.1:443".parse().unwrap()),
        SocksDestination::Hostname("exact.example".into(), 444),
        SocksDestination::Ip("192.0.2.1:444".parse().unwrap()),
        SocksDestination::Hostname("other.example".into(), 443),
        SocksDestination::Ip("198.51.100.1:443".parse().unwrap()),
    ] {
        check_target(udp, target).await;
    }
    assert_eq!(
        udp.send_to_hostname("exact.example", 443, b"still usable")
            .await
            .unwrap(),
        b"still usable"
    );
    no_queries(dns).await;
}

async fn no_queries(dns: &tokio::net::UdpSocket) {
    assert!(
        timeout(Duration::from_millis(100), dns.recv(&mut [0; 512]))
            .await
            .is_err(),
        "no_resolve routing issued a DNS query"
    );
}

fn routing(
    address: std::net::SocketAddr,
    conditions: Value,
    target: std::net::SocketAddr,
) -> Value {
    json!({
        "version": 1,
        "inbounds": {"test": {
            "listen": address,
            "protocol": {"type": "forward", "target": "192.0.2.1:443"},
            "routing": "main",
        }},
        "routing": {"main": {
            "rules": [{
                "match": conditions,
                "action": {
                    "type": "route", "target": "direct",
                    "override_address": format!("127.0.0.1:{}", target.port()),
                },
            }],
            "default": {"type": "reject"},
        }},
    })
}

type Fixture = (&'static str, &'static [u8], &'static str, &'static str);
const BINARY: [Fixture; 3] = [
    (
        "srs",
        include_bytes!("../../../fixtures/rule_sets/singbox-v2.srs").as_slice(),
        "192.0.2.1:443",
        "198.51.100.1:443",
    ),
    (
        "mrs-domain",
        include_bytes!("../../../fixtures/rule_sets/mihomo-domain.mrs").as_slice(),
        "exact.example:443",
        "other.example:443",
    ),
    (
        "mrs-ip",
        include_bytes!("../../../fixtures/rule_sets/mihomo-ip.mrs").as_slice(),
        "192.0.2.1:443",
        "198.51.100.1:443",
    ),
];

async fn check_binary(
    (format, bytes, hit, miss): Fixture,
    echo: std::net::SocketAddr,
    named: bool,
) {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.json");
    let source = dir.path().join("list.data");
    std::fs::write(&source, bytes).unwrap();
    let (mut config, masks) = binary_masks(named);
    let (reservations, addresses) = reserve_pair();
    forward_pair(&mut config, masks, addresses, [hit, miss], echo);
    validate_pair(&config_path, &config);
    drop(reservations);
    let mut process = reload_binary(&config_path, &source, bytes, addresses).await;
    process.signal(libc::SIGTERM);
    assert!(process.exit().await.success(), "{format}, named={named}");
}

fn binary_masks(named: bool) -> (Vec<Value>, Value) {
    let mut config = Vec::new();
    let masks = if named {
        config.push(json!({"rule_source_group": "binary", "rule": "list.data"}));
        json!({"rule_source_group": "binary"})
    } else {
        json!({"path": "list.data"})
    };
    (config, masks)
}

fn reserve_pair() -> ([std::net::TcpListener; 2], [std::net::SocketAddr; 2]) {
    let reservations = [
        std::net::TcpListener::bind("0.0.0.0:0").unwrap(),
        std::net::TcpListener::bind("0.0.0.0:0").unwrap(),
    ];
    let addresses = reservations.each_ref().map(|listener| {
        std::net::SocketAddr::from(([127, 0, 0, 1], listener.local_addr().unwrap().port()))
    });
    (reservations, addresses)
}

fn forward_pair(
    config: &mut Vec<Value>,
    masks: Value,
    addresses: [std::net::SocketAddr; 2],
    [hit, miss]: [&str; 2],
    echo: std::net::SocketAddr,
) {
    for (address, target) in addresses.into_iter().zip([hit, miss]) {
        config.push(json!({
            "address": address.to_string(),
            "protocol": {"type": "forward", "target": target},
            "rules": [
                {"masks": masks, "no_resolve": true,
                 "override_address": format!("127.0.0.1:{}", echo.port())},
                "block-all"
            ]
        }));
    }
}

fn validate_pair(config_path: &std::path::Path, config: &[Value]) {
    std::fs::write(
        config_path,
        blazecore_test_support::config::to_string(&config).unwrap(),
    )
    .unwrap();
    // Check modes must validate sources without binding occupied listeners.
    check_config(config_path, None);
}

async fn reload_binary(
    config_path: &std::path::Path,
    source: &std::path::Path,
    bytes: &[u8],
    addresses: [std::net::SocketAddr; 2],
) -> Process {
    let mut process = Process::start(config_path, &[]);
    process.wait_for("Servers ready").await;
    roundtrip(&mut TcpStream::connect(addresses[0]).await.unwrap()).await;
    blocked(addresses[1]).await;

    std::fs::write(source, &bytes[..4]).unwrap();
    process.wait_for("Reload rejected").await;
    check_config(config_path, Some("list.data"));
    roundtrip(&mut TcpStream::connect(addresses[0]).await.unwrap()).await;
    blocked(addresses[1]).await;

    std::fs::write(source, bytes).unwrap();
    process.wait_for("Servers ready").await;
    roundtrip(&mut TcpStream::connect(addresses[0]).await.unwrap()).await;
    process
}

async fn check_target(udp: &Socks5UdpAssociation, target: SocksDestination) {
    let allowed = matches!(&target, SocksDestination::Hostname(name, 443) if name == "exact.example")
        || target == SocksDestination::Ip("192.0.2.1:443".parse().unwrap());
    let result = udp
        .send_to_with_timeout(target.clone(), b"source route", Duration::from_secs(1))
        .await;
    if allowed {
        assert_eq!(result.unwrap(), b"source route", "{target:?}");
    } else {
        assert_eq!(
            result.unwrap_err().kind(),
            std::io::ErrorKind::TimedOut,
            "{target:?}"
        );
    }
}
