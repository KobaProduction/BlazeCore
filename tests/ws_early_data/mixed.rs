use super::*;

pub(super) fn mixed_options<'a>(
    defaults: Ws<'a>,
    header: Option<&'a str>,
    client_enabled: bool,
) -> (Ws<'a>, Ws<'a>) {
    // A split VLESS header lets an unaware server reject its framed tail promptly.
    let enabled = Ws {
        max: 8,
        header,
        ..defaults
    };
    if client_enabled {
        (enabled, defaults)
    } else {
        (defaults, enabled)
    }
}

pub(super) fn mixed_server(server_port: u16, server_ws: Ws<'_>, client_enabled: bool) -> Value {
    let tls = server_ws.tls;
    let mut server_config = config(Kind::BlazeCore, true, server_port, 0, server_ws);
    if client_enabled {
        let protocol = &mut server_config[0]["protocol"];
        let ws = if tls {
            &mut protocol["default_target"]["protocol"]
        } else {
            protocol
        };
        ws["targets"][0]["max_early_data"] = 0.into();
    }
    server_config
}

pub(super) async fn mixed_echo(socks: SocketAddr, target: SocketAddr) -> io::Result<()> {
    let mut stream = xray::connect(socks, target).await?;
    stream.write_all(b"mixed enablement").await?;
    let mut response = [0; 16];
    stream.read_exact(&mut response).await?;
    assert_eq!(&response, b"mixed enablement");
    io::Result::Ok(())
}

pub(super) async fn check_mixed(
    socks_port: u16,
    captures: &mut Captures,
    client_ws: Ws<'_>,
    header: Option<&str>,
    client_enabled: bool,
) -> io::Result<blazecore_test_support::test_servers::TestServer> {
    let tls = client_ws.tls;
    let echo = start_tcp_stream_echo_server("0.0.0.0", 0).await?;
    let target: SocketAddr = ([127, 0, 0, 1], echo.local_addr().port()).into();
    let socks = ([127, 0, 0, 1], socks_port).into();
    let result = tokio::time::timeout(Duration::from_secs(5), mixed_echo(socks, target))
        .await
        .expect("this VLESS mismatch must succeed or fail without hanging");
    assert_eq!(
        result.is_ok(),
        !client_enabled || header == Some("Sec-WebSocket-Protocol"),
        "client_enabled={client_enabled}, header={header:?}, tls={tls}: {result:?}"
    );
    verify_upgrade(captures, client_ws, header, target).await;
    Ok(echo)
}

async fn verify_upgrade(
    captures: &mut Captures,
    client_ws: Ws<'_>,
    header: Option<&str>,
    target: std::net::SocketAddr,
) {
    let tls = client_ws.tls;
    if !tls {
        let captured = captures
            .recv()
            .await
            .expect("capture proxy stopped before recording a mixed-configuration upgrade");
        check_capture(
            &captured,
            header,
            client_ws.max,
            Kind::BlazeCore,
            (1, target),
        );
    }
}

pub(super) async fn mixed_pair(
    client_ws: Ws<'_>,
    server_ws: Ws<'_>,
    header: Option<&str>,
    client_enabled: bool,
) -> io::Result<()> {
    let tls = server_ws.tls;
    let mut ports = PortHelper::new();
    let (_, server_port) = ports.get_localhost_listener_port();
    let server_config = mixed_server(server_port, server_ws, client_enabled);
    let _server = start(Kind::BlazeCore, server_config).await?;
    ports.wait_for_all_ports().await?;
    let (carrier, mut captures, mut tasks) = capture(server_port, tls).await?;
    let (socks_port, _client) =
        connect_client(Kind::BlazeCore, &mut ports, carrier, client_ws).await?;
    let _echo = check_mixed(socks_port, &mut captures, client_ws, header, client_enabled).await?;
    tasks.shutdown().await;
    io::Result::Ok(())
}

pub(super) async fn run_mixed(tls: bool, header: Option<&str>, role: Role) -> io::Result<()> {
    let client_enabled = role == Role::Client;
    let (cert, key) = generate_test_cert_files()?;
    let defaults = Ws {
        max: 0,
        header: None,
        tls,
        cert: cert.to_str().unwrap(),
        key: key.to_str().unwrap(),
    };
    let (client_ws, server_ws) = mixed_options(defaults, header, client_enabled);
    mixed_pair(client_ws, server_ws, header, client_enabled).await
}
