use super::*;
use blazecore_test_support::{
    socks5::Socks5UdpAssociation, test_servers::start_udp_echo_server_with_suffix,
};

pub(super) fn wrap_xhttp(
    kind: Kind,
    mut config: Value,
    server: bool,
    (version, mode): (&str, &str),
    cover: Cover<'_>,
) -> Value {
    let carrier = xhttp_carrier(version, kind);
    if let Some(carrier) = carrier {
        config = wrap(kind, config, server, carrier, cover);
    }
    let alpn = match version {
        "plain" | "h1" => "http/1.1",
        "h3" => "h3",
        _ => "h2",
    };
    match kind {
        Kind::SingBox => unreachable!("sing-box does not implement XHTTP"),
        Kind::BlazeCore => configure_blazecore_xhttp(&mut config, server, version, mode),
        Kind::Xray => configure_xray(&mut config, server, version, mode, alpn),
        Kind::Mihomo => configure_mihomo(&mut config, server, version, mode, alpn),
    }
    config
}

fn configure_blazecore_xhttp(config: &mut Value, server: bool, version: &str, mode: &str) {
    let protocol = inner_protocol(config, server, version);
    let inner = protocol.take();
    let http_version = match version {
        "plain" => "h1",
        "h2c" => "h2",
        "reality" => "auto",
        other => other,
    };
    *protocol = json!({"type":"xhttp", "path":"/native", "host":"localhost", "mode":mode,
        "http_version":http_version,
        "sc_max_each_post_bytes":1024, "protocol":inner});
}

fn trace_composition(peer: Kind, peer_client: bool, transport: Transport, options: WrapperOptions) {
    let WrapperOptions { encrypted, vision } = options;
    eprintln!(
        "composition: {peer:?} client={peer_client} {transport:?} encrypted={encrypted} vision={vision}"
    );
}
async fn wrapped_case(
    peer: Kind,
    peer_client: bool,
    transport: Transport,
    options: WrapperOptions,
) {
    trace_composition(peer, peer_client, transport, options);
    let roles = peer_roles(peer, peer_client);
    let (cover, connector, mut cover_task) = tls_echo(false).await;
    let (target, _, mut target_task) = echo().await;
    let (client, server, client_port) = setup(roles, transport, cover, options).await;
    let ports = (client_port, target, cover);
    assert_wrapped_tcp(ports, &connector, options.vision, &client, &server).await;
    let blazecore = if peer_client { &server } else { &client };
    assert_wrapped_handshakes(blazecore, options);
    // Force UDP frames across HTTP POST and native-record boundaries.
    let udp = start_udp_echo_server_with_suffix("0.0.0.0", 0, b"reply")
        .await
        .unwrap();
    assert_wrapped_udp(client_port, udp.local_addr().port(), &client, &server).await;
    drop((client, server));
    cover_task.stop().await;
    target_task.stop().await;
}

fn wrapped_server_config(
    kind: Kind,
    port: u16,
    decryption: &str,
    WrapperOptions { vision, encrypted }: WrapperOptions,
) -> Value {
    let mut config = server_config(kind, port, decryption, vision);
    if kind == Kind::Mihomo && !encrypted {
        config["listeners"][0]["allow-insecure"] = json!(true);
    }
    config
}

fn assert_wrapped_handshakes(
    blazecore: &Peer,
    WrapperOptions { encrypted, vision }: WrapperOptions,
) {
    if encrypted {
        blazecore.assert_handshakes(&["fresh", "resumed"]);
    }
    if vision {
        for direction in ["READ", "WRITE"] {
            assert_eq!(
                blazecore
                    .logs()
                    .matches(&format!(
                        "VISION {direction}: Switching to direct copy mode"
                    ))
                    .count(),
                2,
                "{}",
                blazecore.logs()
            );
        }
    }
}

async fn assert_wrapped_udp(client_port: u16, udp_port: u16, client: &Peer, server: &Peer) {
    let destination = (std::net::Ipv4Addr::LOCALHOST, udp_port).into();
    for _ in 0..2 {
        let association = timeout(
            LIMIT,
            Socks5UdpAssociation::connect("127.0.0.1", client_port),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}\n{}", pair_logs(client, server)))
        .unwrap_or_else(|e| panic!("{e}\n{}", pair_logs(client, server)));
        let payload = vec![37; 4096];
        let reply = association
            .send_to(destination, &payload)
            .await
            .unwrap_or_else(|e| panic!("{e}\n{}", pair_logs(client, server)));
        assert_eq!(reply, [payload, b"reply".to_vec()].concat());
    }
}

async fn assert_wrapped_tcp(
    (client_port, target, cover): (u16, u16, u16),
    connector: &tokio_rustls::TlsConnector,
    vision: bool,
    client: &Peer,
    server: &Peer,
) {
    let data: Vec<_> = (0..32769).map(|n| (n % 251) as u8).collect();
    for _ in 0..2 {
        if vision {
            let result = timeout(LIMIT, tls_exchange(client_port, cover, connector, &data)).await;
            assert!(
                matches!(result, Ok(Ok(()))),
                "{result:?}\n{}",
                pair_logs(client, server)
            );
        } else {
            exchange(client_port, target, &data)
                .await
                .unwrap_or_else(|e| panic!("{e}\n{}", pair_logs(client, server)));
        }
    }
}

#[tokio::test]
async fn encrypted_xhttp_xray_client_resumes_and_carries_tcp_udp_and_vision() {
    xhttp_matrix(Kind::Xray, true).await;
}

#[tokio::test]
async fn encrypted_xhttp_xray_server_resumes_and_carries_tcp_udp_and_vision() {
    xhttp_matrix(Kind::Xray, false).await;
}

#[tokio::test]
async fn encrypted_xhttp_mihomo_client_resumes_and_carries_tcp_udp_and_vision() {
    xhttp_matrix(Kind::Mihomo, true).await;
}

#[tokio::test]
async fn encrypted_xhttp_mihomo_server_resumes_and_carries_tcp_udp_and_vision() {
    xhttp_matrix(Kind::Mihomo, false).await;
}

async fn xhttp_matrix(peer: Kind, peer_client: bool) {
    for version in ["plain", "h1", "h2c", "h2", "h3", "reality"] {
        // Xray's client selects HTTP/1.1 without TLS; its server accepts h2c.
        if peer == Kind::Xray && peer_client && version == "h2c" {
            continue;
        }
        if peer == Kind::Mihomo && !peer_client && version == "h3" {
            continue;
        }
        version_modes(peer, peer_client, version).await;
    }
}

#[tokio::test]
async fn encrypted_non_vision_and_wss_resume_through_wrappers() {
    for peer in [Kind::Xray, Kind::Mihomo] {
        for client in [false, true] {
            encrypted_wrappers(peer, client).await;
        }
    }
    for vision in [false, true] {
        wrapped_case(
            Kind::BlazeCore,
            false,
            Transport::Quic,
            WrapperOptions::encrypted(vision),
        )
        .await;
    }
}

#[tokio::test]
async fn legacy_vless_websocket_and_mihomo_transports_carry_tcp_and_udp() {
    for peer in [Kind::Xray, Kind::Mihomo] {
        for client in [false, true] {
            for transport in [Transport::Websocket, Transport::Wss] {
                wrapped_case(peer, client, transport, WrapperOptions::PLAIN).await;
            }
        }
    }
    for client in [false, true] {
        for transport in [Transport::Raw, Transport::Tls, Transport::Reality] {
            wrapped_case(Kind::Mihomo, client, transport, WrapperOptions::PLAIN).await;
        }
    }
}

#[derive(Clone, Copy)]
struct WrapperOptions {
    encrypted: bool,
    vision: bool,
}

fn configure_xray(config: &mut Value, server: bool, version: &str, mode: &str, alpn: &str) {
    let stream = &mut xray_endpoint_mut(config, server)["streamSettings"];
    if stream.is_null() {
        *stream = json!({"security":"none"});
    }
    stream["network"] = json!("xhttp");
    stream["xhttpSettings"] = json!({"path":"/native", "host":"localhost", "mode":mode,
                "extra":{"scMaxEachPostBytes":1024, "scMinPostsIntervalMs":0}});
    if stream["security"] == "tls" {
        stream["tlsSettings"]["alpn"] = json!([alpn]);
    }
    if server && version == "h3" {
        let port = config["inbounds"][0]["port"].clone();
        config["inbounds"].as_array_mut().unwrap().push(json!({
            "listen":"0.0.0.0","port":port,"protocol":"socks","settings":{"auth":"noauth"}
        }));
    }
}

fn configure_mihomo(config: &mut Value, server: bool, version: &str, mode: &str, alpn: &str) {
    let options = json!({"path":"/native", "host":"localhost", "mode":mode,
                "sc-max-each-post-bytes":"1024", "sc-min-posts-interval-ms":"1"});
    if server {
        assert_ne!(version, "h3", "Mihomo does not serve XHTTP over QUIC");
        config["listeners"][0]["xhttp-config"] = options;
        if matches!(version, "plain" | "h2c") {
            config["listeners"][0]["allow-insecure"] = json!(true);
        }
    } else {
        config["proxies"][0]["network"] = json!("xhttp");
        config["proxies"][0]["alpn"] = json!([alpn]);
        config["proxies"][0]["xhttp-opts"] = options;
    }
}

fn inner_protocol<'a>(config: &'a mut Value, server: bool, version: &str) -> &'a mut Value {
    let mut protocol = blazecore_protocol_mut(config, server);
    if protocol["type"] == "tls" {
        protocol = if !server {
            &mut protocol["protocol"]
        } else if version == "reality" {
            &mut protocol["reality_targets"]["localhost"]["protocol"]
        } else {
            &mut protocol["default_target"]["protocol"]
        };
    } else if protocol["type"] == "reality" {
        protocol = &mut protocol["protocol"];
    }
    protocol
}

#[derive(Clone, Copy)]
struct Route<'a> {
    kind: Kind,
    transport: Transport,
    cover: Cover<'a>,
    options: WrapperOptions,
}
async fn setup(
    (server_kind, client_kind): (Kind, Kind),
    transport: Transport,
    port: u16,
    options: WrapperOptions,
) -> (Peer, Peer, u16) {
    let (encryption, decryption) = wrapper_credentials(options);
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let (cert, key) = (cert.cert.pem(), cert.signing_key.serialize_pem());
    let cover = Cover {
        cert: &cert,
        key: &key,
        cover_port: port,
    };
    let route = Route {
        kind: server_kind,
        transport,
        cover,
        options,
    };
    start_pair(route, client_kind, &encryption, &decryption).await
}
async fn wrapped_server(route: Route<'_>, decryption: &str) -> (Peer, u16) {
    let Route {
        kind: server_kind,
        transport,
        cover,
        options,
    } = route;
    let server_port = free_port().await;
    let server_settings = wrapped_server_config(server_kind, server_port, decryption, options);
    let server = start(
        server_kind,
        server_port,
        wrap(server_kind, server_settings, true, transport, cover),
    )
    .await;
    (server, server_port)
}
async fn wrapped_client(route: Route<'_>, server_port: u16, encryption: &str) -> (Peer, u16) {
    let client_kind = route.kind;
    let vision = route.options.vision;
    let client_port = free_port().await;
    let mut client_settings =
        client_config(client_kind, client_port, server_port, encryption, vision);
    if client_kind == Kind::Mihomo {
        client_settings["proxies"][0]["packet-encoding"] = json!("xudp");
    }
    let config = wrap(
        client_kind,
        client_settings,
        false,
        route.transport,
        route.cover,
    );
    let client = start(client_kind, client_port, config).await;
    (client, client_port)
}

async fn tls_exchange(
    client_port: u16,
    cover: u16,
    connector: &tokio_rustls::TlsConnector,
    data: &[u8],
) -> io::Result<()> {
    let socket = socks_connect(client_port, cover).await?;
    let mut stream = connector
        .connect("localhost".try_into().unwrap(), socket)
        .await?;
    for payload in [&[42; 64][..], &[43; 64], data] {
        let (mut r, mut w) = tokio::io::split(&mut stream);
        let mut reply = vec![0; payload.len()];
        tokio::try_join!(w.write_all(payload), r.read_exact(&mut reply))?;
        assert_eq!(reply, payload);
    }
    // Close inner TLS without requiring WebSocket to support a TCP half-close.
    stream.get_mut().1.send_close_notify();
    stream.flush().await?;
    assert_eq!(stream.read(&mut [0]).await?, 0, "data after TLS close");
    Ok::<_, io::Error>(())
}

async fn version_modes(peer: Kind, peer_client: bool, version: &'static str) {
    for mode in ["packet-up", "stream-up", "stream-one", "auto"] {
        if mode == "auto" && !matches!(version, "h2" | "reality") {
            continue;
        }
        for vision in [false, true] {
            wrapped_case(
                peer,
                peer_client,
                Transport::XhttpMode { version, mode },
                WrapperOptions::encrypted(vision),
            )
            .await;
        }
    }
}

impl WrapperOptions {
    const PLAIN: Self = Self {
        encrypted: false,
        vision: false,
    };
    fn encrypted(vision: bool) -> Self {
        Self {
            encrypted: true,
            vision,
        }
    }
}

fn xhttp_carrier(version: &str, kind: Kind) -> Option<Transport> {
    match (version, kind) {
        ("reality", _) => Some(Transport::Reality),
        ("plain" | "h2c", _) => None,
        ("h3", Kind::BlazeCore) => Some(Transport::Quic),
        _ => Some(Transport::Tls),
    }
}

fn wrapper_credentials(options: WrapperOptions) -> (String, String) {
    let encrypted = options.encrypted;
    if encrypted {
        let (encryption, decryption, _) = credentials("random", &["mlkem768"]);
        (encryption, decryption)
    } else {
        ("none".into(), "none".into())
    }
}

async fn start_pair(
    route: Route<'_>,
    client_kind: Kind,
    encryption: &str,
    decryption: &str,
) -> (Peer, Peer, u16) {
    let (server, server_port) = wrapped_server(route, decryption).await;
    let (client, client_port) = wrapped_client(
        Route {
            kind: client_kind,
            ..route
        },
        server_port,
        encryption,
    )
    .await;
    (client, server, client_port)
}

async fn encrypted_wrappers(peer: Kind, client: bool) {
    for transport in [
        Transport::Tls,
        Transport::Websocket,
        Transport::Wss,
        Transport::Reality,
    ] {
        wrapped_case(peer, client, transport, WrapperOptions::encrypted(false)).await;
    }
    wrapped_case(
        peer,
        client,
        Transport::Wss,
        WrapperOptions::encrypted(true),
    )
    .await;
}
