use super::*;

pub(super) async fn wireguard_reload(detour: bool) {
    let mut session = start_session(detour).await;
    let entry = session.configs.entry;
    let echo = EchoTargets::new(false).await.unwrap();
    let mut active = blazecore_test_support::wireguard::connect(entry, echo.tcp())
        .await
        .unwrap();
    check_wireguard_client_reload(&mut session, &mut active, detour).await;
    check_wireguard_server_reload(&mut session.server, entry, &echo).await;
    change_key(&mut session, &echo).await;
}

fn wireguard_reload_configurations(
    ports: &mut blazecore_test_support::port_helper::PortHelper,
    port: u16,
    entry: u16,
    detour: bool,
) -> (Vec<serde_json::Value>, serde_json::Value) {
    use serde_json::json;

    let mut servers = vec![wireguard_support::server(port)];
    let mut endpoint = wireguard_support::client(port);
    if detour {
        let (_, outer_port) = ports.get_localhost_listener_port();
        let protocol = vless_protocol();
        endpoint["client_chains"][0]["address"] = json!(format!("192.0.2.200:{port}"));
        endpoint["client_chains"][0]["protocol"]["peer_client_chain"] =
            json!([{"address": format!("127.0.0.1:{outer_port}"), "protocol": protocol}]);
        servers.push(json!({
            "address": format!("0.0.0.0:{outer_port}"), "protocol": protocol,
            "rules": [{"masks": "192.0.2.200/32", "action": "allow", "override_address": "127.0.0.1:0"}],
        }));
    }
    (servers, json!([endpoint, wireguard_support::socks(entry)]))
}

async fn stop_wireguard_reload_processes(client: &mut Process, server: &mut Process, port: u16) {
    client.signal(libc::SIGTERM);
    server.signal(libc::SIGTERM);
    assert!(client.exit().await.success());
    assert!(server.exit().await.success());
    std::net::UdpSocket::bind(("0.0.0.0", port)).unwrap();
}

async fn start_wireguard_reload_processes(
    paths: (&Path, &Path),
    configs: &ReloadConfigs,
    socket: std::net::UdpSocket,
) -> (Process, Process) {
    let (server_path, client_path) = paths;
    let server_config = blazecore_test_support::config::to_string(&configs.servers).unwrap();
    std::fs::write(server_path, server_config).unwrap();
    std::fs::write(client_path, &configs.client_config).unwrap();
    drop(socket);
    let mut server = Process::start(server_path, &["--no-reload"]);
    let mut client = Process::start(client_path, &["--no-reload"]);
    server.wait_for("Servers ready").await;
    client.wait_for("Servers ready").await;
    (server, client)
}

async fn check_wireguard_rotated_client(
    client: &mut Process,
    client_path: &Path,
    client_config: &str,
    echo: &EchoTargets,
    entry: u16,
) {
    let mut rotated: serde_json::Value = serde_json::from_str(client_config).unwrap();
    rotated["outbounds"]["wg"]["protocol"]["private_key"] =
        serde_json::json!(wireguard_support::key(44));
    std::fs::write(
        client_path,
        blazecore_test_support::config::to_string(&rotated).unwrap(),
    )
    .unwrap();
    client.signal(libc::SIGHUP);
    client.wait_for("Servers ready").await;
    echo.check(entry, None).await.unwrap();
}

async fn check_wireguard_client_reload(
    session: &mut Session,
    active: &mut TcpStream,
    detour: bool,
) {
    let client = &mut session.client;
    let client_path = &session.client_path;
    let client_config = &session.configs.client_config;
    let client_configs = &mut session.configs.client_configs;
    roundtrip(active).await;
    let invalid = invalid_client(client_configs, detour);
    assert_ne!(&invalid, client_config);
    std::fs::write(client_path, invalid).unwrap();
    client.signal(libc::SIGHUP);
    client.wait_for("Reload rejected").await;
    roundtrip(active).await;
    std::fs::write(client_path, client_config).unwrap();
    client.signal(libc::SIGHUP);
    client.wait_for("Servers ready").await;
    assert_retired(active).await;
}

async fn assert_retired(active: &mut TcpStream) {
    let mut byte = [0; 1];
    assert!(!matches!(
        timeout(Duration::from_secs(3), active.read(&mut byte)).await,
        Ok(Ok(1)) | Err(_)
    ));
}

async fn check_wireguard_server_reload(server: &mut Process, entry: u16, echo: &EchoTargets) {
    let udp = Socks5UdpAssociation::connect("127.0.0.1", entry)
        .await
        .unwrap();
    assert_eq!(
        udp.send_to(echo.udp(), b"before server reload")
            .await
            .unwrap(),
        b"before server reload"
    );
    server.signal(libc::SIGHUP);
    server.wait_for("Servers ready").await;
    // The unchanged client must replace its stale handshake without operator intervention.
    timeout(Duration::from_secs(45), wait_for_recovery(&udp, echo))
        .await
        .unwrap();
    echo.check(entry, None).await.unwrap();
}

async fn open_wireguard_flows_before_key_rotation(
    entry: u16,
    echo: &EchoTargets,
) -> (Socks5UdpAssociation, TcpStream) {
    // A new association excludes delayed recovery replies from the revocation check.
    let udp = Socks5UdpAssociation::connect("127.0.0.1", entry)
        .await
        .unwrap();
    assert_eq!(
        udp.send_to(echo.udp(), b"old key").await.unwrap(),
        b"old key"
    );
    let mut old_stream = blazecore_test_support::wireguard::connect(entry, echo.tcp())
        .await
        .unwrap();
    roundtrip(&mut old_stream).await;
    (udp, old_stream)
}

async fn check_revoked_wireguard_flows(
    udp: &Socks5UdpAssociation,
    old_stream: &mut TcpStream,
    udp_target: SocketAddr,
) {
    assert!(
        udp.send_to_with_timeout(
            SocksDestination::Ip(udp_target),
            b"revoked key",
            Duration::from_secs(2),
        )
        .await
        .is_err()
    );
    let old_flow = async {
        old_stream.write_all(b"revoked key").await?;
        old_stream.read_exact(&mut [0; 11]).await
    };
    assert!(!matches!(
        timeout(Duration::from_secs(2), old_flow).await,
        Ok(Ok(_))
    ));
}

async fn check_fresh_revoked_wireguard_flows(
    revoked: &Socks5UdpAssociation,
    entry: u16,
    echo: &EchoTargets,
) {
    let target = SocksDestination::Ip(echo.udp());
    let rejected = revoked
        .send_to_with_timeout(target, b"fresh revoked key", Duration::from_secs(3))
        .await;
    assert_eq!(rejected.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert!(!matches!(
        timeout(
            Duration::from_secs(3),
            blazecore_test_support::wireguard::connect(entry, echo.tcp())
        )
        .await,
        Ok(Ok(_))
    ));
}

struct Session {
    server: Process,
    client: Process,
    server_path: std::path::PathBuf,
    client_path: std::path::PathBuf,
    configs: ReloadConfigs,
    _directory: tempfile::TempDir,
}

async fn start_session(detour: bool) -> Session {
    let directory = tempfile::tempdir().unwrap();
    let server_path = directory.path().join("server.json");
    let client_path = directory.path().join("client.json");
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let configs = configure(&socket, detour);
    let (server, client) =
        start_wireguard_reload_processes((&server_path, &client_path), &configs, socket).await;
    Session {
        server,
        client,
        server_path,
        client_path,
        configs,
        _directory: directory,
    }
}

async fn change_key(session: &mut Session, echo: &EchoTargets) {
    let entry = session.configs.entry;
    let (udp, mut old_stream) = open_wireguard_flows_before_key_rotation(entry, echo).await;

    session.configs.servers[0]["protocol"]["peers"][0]["public_key"] =
        serde_json::json!(wireguard_support::public(44));
    std::fs::write(
        &session.server_path,
        blazecore_test_support::config::to_string(&session.configs.servers).unwrap(),
    )
    .unwrap();
    session.server.signal(libc::SIGHUP);
    session.server.wait_for("Servers ready").await;
    check_revoked_wireguard_flows(&udp, &mut old_stream, echo.udp()).await;
    refresh_client(session, echo).await;
}

async fn refresh_client(session: &mut Session, echo: &EchoTargets) {
    let entry = session.configs.entry;
    let client = &mut session.client;

    // A fresh old-key device distinguishes revocation from a stale handshake after reload.
    client.signal(libc::SIGHUP);
    client.wait_for("Servers ready").await;
    let revoked = Socks5UdpAssociation::connect("127.0.0.1", entry)
        .await
        .unwrap();
    check_fresh_revoked_wireguard_flows(&revoked, entry, echo).await;
    check_wireguard_rotated_client(
        client,
        &session.client_path,
        &session.configs.client_config,
        echo,
        entry,
    )
    .await;
    stop_wireguard_reload_processes(client, &mut session.server, session.configs.port).await;
}

async fn wait_for_recovery(udp: &Socks5UdpAssociation, echo: &EchoTargets) {
    loop {
        match udp
            .send_to_with_timeout(
                SocksDestination::Ip(echo.udp()),
                b"after server reload",
                Duration::from_secs(1),
            )
            .await
        {
            Ok(bytes) => {
                assert_eq!(bytes, b"after server reload");
                break;
            }
            Err(error) => assert_eq!(error.kind(), io::ErrorKind::TimedOut),
        }
    }
}

fn invalid_client(client_configs: &mut serde_json::Value, detour: bool) -> String {
    use serde_json::json;
    if detour {
        client_configs[0]["client_chains"][0]["protocol"]["peer_client_chain"][0]["protocol"]["udp_enabled"] =
            json!(false);
    } else {
        client_configs[1]["rules"][0]["client_chain"] = json!("missing");
    }
    blazecore_test_support::config::to_string(client_configs).unwrap()
}

struct ReloadConfigs {
    servers: Vec<serde_json::Value>,
    client_configs: serde_json::Value,
    client_config: String,
    entry: u16,
    port: u16,
}
fn configure(socket: &std::net::UdpSocket, detour: bool) -> ReloadConfigs {
    let port = socket.local_addr().unwrap().port();
    let mut ports = blazecore_test_support::port_helper::PortHelper::new();
    let (_, entry) = ports.get_localhost_listener_port();
    let (servers, client_configs) =
        wireguard_reload_configurations(&mut ports, port, entry, detour);
    let client_config = blazecore_test_support::config::to_string(&client_configs).unwrap();
    ReloadConfigs {
        servers,
        client_configs,
        client_config,
        port,
        entry,
    }
}
