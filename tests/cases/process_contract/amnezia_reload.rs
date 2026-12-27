use super::*;
use blazecore_test_support::{
    port_helper::PortHelper,
    socks5::{Socks5UdpAssociation, SocksDestination},
    wireguard::EchoTargets,
};
use serde_json::json;

pub(super) async fn replace_backends() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let server_path = directory.path().join("server.json");
    let client_path = directory.path().join("client.json");
    let reservation = std::net::UdpSocket::bind("0.0.0.0:0")?;
    let port = reservation.local_addr()?.port();
    let mut ports = PortHelper::new();
    let (_, entry) = ports.get_localhost_listener_port();
    let paths = (server_path.as_path(), client_path.as_path());
    let profiles = initial_configs(port, entry, paths.0, paths.1)?;
    drop(reservation);
    let (mut server, mut client) = launch(paths.0, paths.1).await;
    let _echo = change_profiles(profiles, (&mut client, &mut server), paths, entry).await?;
    stop(&mut client, &mut server, port).await
}

fn profile(base: u16) -> serde_json::Value {
    json!({
        "version": "3.1",
        "h1": base + 1, "h2": base + 2, "h3": base + 3, "h4": base + 4,
        "s1": 12, "s2": 12, "s3": 12, "s4": 12,
        "random_trailers": true,
    })
}

fn initial_configs(
    port: u16,
    entry: u16,
    server_path: &Path,
    client_path: &Path,
) -> io::Result<(serde_json::Value, serde_json::Value)> {
    let mut server_config = json!([wireguard_support::server(port)]);
    let mut client_config = json!([
        wireguard_support::client(port),
        wireguard_support::socks(entry)
    ]);
    server_config[0]["protocol"]["amnezia"] = profile(100);
    client_config[0]["client_chains"][0]["protocol"]["amnezia"] = profile(100);
    std::fs::write(
        server_path,
        blazecore_test_support::config::to_string(&server_config).unwrap(),
    )?;
    std::fs::write(
        client_path,
        blazecore_test_support::config::to_string(&client_config).unwrap(),
    )?;
    Ok((server_config, client_config))
}

async fn launch(server_path: &Path, client_path: &Path) -> (Process, Process) {
    let mut server = Process::start(server_path, &["--no-reload"]);
    let mut client = Process::start(client_path, &["--no-reload"]);
    server.wait_for("Servers ready").await;
    client.wait_for("Servers ready").await;
    (server, client)
}

async fn change_profiles(
    (mut server_config, mut client_config): (serde_json::Value, serde_json::Value),
    session: (&mut Process, &mut Process),
    paths: (&Path, &Path),
    entry: u16,
) -> io::Result<EchoTargets> {
    let (client, server) = session;
    let (server_path, client_path) = paths;
    let echo = EchoTargets::new(false).await?;
    echo.check(entry, None).await?;

    server_config[0]["protocol"]["amnezia"] = profile(200);
    reload(server, server_path, &server_config).await?;
    check_old_profile(entry, &echo).await?;

    client_config[0]["client_chains"][0]["protocol"]["amnezia"] = profile(200);
    reload(client, client_path, &client_config).await?;
    echo.check(entry, None).await?;
    Ok(echo)
}

async fn check_old_profile(entry: u16, echo: &EchoTargets) -> io::Result<()> {
    let association = Socks5UdpAssociation::connect("127.0.0.1", entry).await?;
    let response = association
        .send_to_with_timeout(
            SocksDestination::Ip(echo.udp()),
            b"old Amnezia profile",
            Duration::from_secs(2),
        )
        .await;
    assert_eq!(response.unwrap_err().kind(), io::ErrorKind::TimedOut);
    drop(association);
    Ok(())
}

async fn reload(process: &mut Process, path: &Path, config: &serde_json::Value) -> io::Result<()> {
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(config).unwrap(),
    )?;
    process.signal(libc::SIGHUP);
    process.wait_for("Servers ready").await;
    Ok(())
}

async fn stop(client: &mut Process, server: &mut Process, port: u16) -> io::Result<()> {
    client.signal(libc::SIGTERM);
    server.signal(libc::SIGTERM);
    assert!(client.exit().await.success());
    assert!(server.exit().await.success());
    let _rebound = std::net::UdpSocket::bind(("0.0.0.0", port))?;
    Ok(())
}
