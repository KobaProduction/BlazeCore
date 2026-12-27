use super::*;

pub(super) async fn default_versions() -> fixture::Result {
    let fixture = Fixture::new().await?;
    let echo = start_tcp_stream_echo_server("0.0.0.0", 0).await?;
    for version in ["plain", "h2", "h3"] {
        let pair = start_auto(&fixture, version).await?;
        tokio::time::timeout(
            Duration::from_secs(10),
            exchange(
                pair.socks,
                ([127, 0, 0, 1], echo.local_addr().port()).into(),
                41,
            ),
        )
        .await??;
    }
    Ok(())
}

pub(super) async fn matrix_peer(
    peer: Peer,
    blazecore_client: bool,
    protocol: &str,
    versions: &[&str],
) -> fixture::Result {
    let echo_port = port();
    let _echo = start_tcp_stream_echo_server("0.0.0.0", echo_port).await?;
    let target: SocketAddr = ([127, 0, 0, 1], echo_port).into();
    let _udp_echo = start_udp_echo_server_with_suffix("0.0.0.0", echo_port, b"").await?;
    let second_udp = start_udp_echo_server_with_suffix("0.0.0.0", 0, b"second").await?;
    let second_target = ([127, 0, 0, 1], second_udp.local_addr().port()).into();
    let fixture = Fixture::new().await?;
    for &version in versions {
        for mode in ["packet-up", "stream-up", "stream-one", "auto"] {
            if mode == "auto" && !matches!(version, "reality" | "h2") {
                continue;
            }
            let case = matrix_case(peer, blazecore_client, version, mode, protocol);
            run_case(&fixture, case, target, second_target).await?;
        }
    }
    Ok(())
}

pub(super) async fn fragmented_udp(cases: &[(Peer, bool)]) -> fixture::Result {
    let first = start_udp_echo_server_with_suffix("0.0.0.0", 0, b"first").await?;
    let second = start_udp_echo_server_with_suffix("0.0.0.0", 0, b"second").await?;
    for &(peer, blazecore_client) in cases {
        let mut fixture = Fixture::new().await?;
        // Force fragmentation without exceeding the peers' UDP socket buffers.
        fixture.post_bytes = 1024;
        let case = matrix_case(peer, blazecore_client, "h2", "packet-up", "vless");
        let pair = fixture.start(case).await?;
        tokio::time::timeout(
            Duration::from_secs(15),
            fragment_sessions(pair.socks, &first, &second),
        )
        .await
        .map_err(|error| {
            format!("UDP fragmentation {peer:?}, blazecore_client={blazecore_client}: {error}")
        })??;
    }
    Ok(())
}

pub(super) async fn mixed_transport_chain(cases: &[(Peer, bool)]) -> fixture::Result {
    let echo = start_tcp_stream_echo_server("0.0.0.0", 0).await?;
    let udp =
        start_udp_echo_server_with_suffix("0.0.0.0", echo.local_addr().port(), b"chain").await?;
    let target = ([127, 0, 0, 1], udp.local_addr().port()).into();
    for &(peer, suffix) in cases {
        let fixture = Fixture::new().await?;
        let hop = port();
        let readiness = port();
        let hop_protocol = protocol_for_hop(suffix);
        let extra = start_hop(hop, readiness, &hop_protocol).await?;
        let pair = start_chain(&fixture, peer, suffix, hop, hop_protocol).await?;
        assert_chain(pair.socks, target).await?;
        drop(extra);
        // A dead hop must never turn into a direct connection to the destination.
        assert_rejected(pair.socks, target).await?;
    }
    Ok(())
}

async fn exchange_tcp(
    socks: SocketAddr,
    target: SocketAddr,
    expect_eof: bool,
) -> std::io::Result<()> {
    let (mut first, mut second) =
        tokio::try_join!(exchange(socks, target, 0), exchange(socks, target, 1),)?;
    if expect_eof {
        assert_eq!(first.read(&mut [0]).await?, 0);
        assert_eq!(second.read(&mut [0]).await?, 0);
    }
    drop((first, second));
    let mut next = exchange(socks, target, 2).await?;
    if expect_eof {
        assert_eq!(next.read(&mut [0]).await?, 0);
    }
    drop(next);
    Ok(())
}
#[cfg(feature = "optional-peer-tests")]
async fn exchange_idle(socks: SocketAddr, target: SocketAddr) -> std::io::Result<()> {
    let mut stream = xray::connect(socks, target).await?;
    stream.write_all(b"open").await?;
    let mut response = [0; 4];
    stream.read_exact(&mut response).await?;
    assert_eq!(&response, b"open");
    tokio::time::sleep(Duration::from_secs(6)).await;
    stream.write_all(b"idle").await?;
    stream.read_exact(&mut response).await?;
    assert_eq!(&response, b"idle");
    Ok(())
}
async fn exchange_udp(
    socks: SocketAddr,
    target: SocketAddr,
    second_target: SocketAddr,
    peer: Peer,
) -> std::io::Result<()> {
    let udp = Socks5UdpAssociation::connect("127.0.0.1", socks.port()).await?;
    let size = if peer == Peer::BlazeCore { 40 } else { 7 };
    let large = payload(size * 1024, 9);
    for data in [
        b"ok\0\xff".as_slice(),
        b"data: SSE-looking bytes\n\n",
        &[0; 4096],
        large.as_slice(),
    ] {
        assert_eq!(udp.send_to(target, data).await?, data);
        assert_eq!(
            udp.send_to(second_target, data).await?,
            [data, b"second"].concat()
        );
        assert_eq!(udp.send_to(target, data).await?, data);
    }
    Ok(())
}

async fn run_case(
    fixture: &Fixture,
    case: fixture::Case<'_>,
    target: SocketAddr,
    second_target: SocketAddr,
) -> fixture::Result {
    let fixture::Case {
        peer,
        blazecore_client,
        version,
        mode,
        protocol,
    } = case;
    eprintln!("XHTTP {peer:?}, blazecore_client={blazecore_client}, {version} {mode} {protocol}");
    let pair = fixture.start(case).await?;
    tokio::time::timeout(
        Duration::from_secs(30),
        exchange_case(pair.socks, target, second_target, case),
    )
    .await
    .map_err(|error| {
        format!("{peer:?}, blazecore_client={blazecore_client}, {version} {mode}: {error}")
    })??;
    Ok(())
}
async fn exchange_case(
    socks: SocketAddr,
    target: SocketAddr,
    second_target: SocketAddr,
    case: fixture::Case<'_>,
) -> std::io::Result<()> {
    let expect_eof = case.version == "h3" && case.mode == "stream-one";
    exchange_tcp(socks, target, expect_eof).await?;
    #[cfg(feature = "optional-peer-tests")]
    if case.peer == Peer::Xray
        && !case.blazecore_client
        && case.protocol == "vless"
        && case.version == "plain"
        && case.mode == "packet-up"
    {
        exchange_idle(socks, target).await?;
    }
    if case.protocol == "vless" {
        exchange_udp(socks, target, second_target, case.peer).await?;
    }
    Ok::<_, std::io::Error>(())
}

async fn start_auto(fixture: &Fixture, version: &str) -> fixture::Result<fixture::Pair> {
    fixture
        .start_with_client_patch(
            fixture::Case {
                peer: Peer::BlazeCore,
                blazecore_client: true,
                protocol: "vless",
                version,
                mode: "auto",
            },
            |client| {
                fixture::blazecore_xhttp(client)
                    .as_object_mut()
                    .unwrap()
                    .remove("http_version");
            },
        )
        .await
}

async fn exercise(
    association: &Socks5UdpAssociation,
    session: usize,
    first: &blazecore_test_support::test_servers::TestServer,
    second: &blazecore_test_support::test_servers::TestServer,
) -> std::io::Result<()> {
    for _ in 0..3 {
        for (server, suffix) in [(first, b"first".as_slice()), (second, b"second")] {
            let data = payload(4096, session);
            let destination = ([127, 0, 0, 1], server.local_addr().port()).into();
            assert_eq!(
                association.send_to(destination, &data).await?,
                [data.as_slice(), suffix].concat()
            );
        }
    }
    Ok::<_, std::io::Error>(())
}

fn patch_chain(
    client: &mut serde_json::Value,
    hop: u16,
    hop_protocol: serde_json::Value,
    suffix: bool,
) {
    let xhttp = client.take();
    let other = json!({"address":format!("127.0.0.1:{hop}"),"protocol":hop_protocol});
    *client = if suffix {
        json!({"chain":[xhttp,other]})
    } else {
        json!({"chain":[other,xhttp]})
    };
}

async fn start_hop(
    hop: u16,
    readiness: u16,
    hop_protocol: &serde_json::Value,
) -> fixture::Result<(
    blazecore_test_support::process::ProcessGuard,
    tempfile::NamedTempFile,
)> {
    let extra = start_blazecore_server(&serde_json::to_string(&json!([
        {"address":format!("0.0.0.0:{hop}"),"protocol":hop_protocol},
        {"address":format!("0.0.0.0:{readiness}"),"protocol":{"type":"socks"}}
    ]))?)?;
    xray::wait_socks(([127, 0, 0, 1], readiness).into()).await?;
    Ok(extra)
}

async fn start_chain(
    fixture: &Fixture,
    peer: Peer,
    suffix: bool,
    hop: u16,
    hop_protocol: serde_json::Value,
) -> fixture::Result<fixture::Pair> {
    fixture
        .start_with_client_patch(
            fixture::Case {
                peer,
                blazecore_client: true,
                protocol: "vless",
                version: if suffix { "h3" } else { "h2" },
                mode: "packet-up",
            },
            |client| patch_chain(client, hop, hop_protocol, suffix),
        )
        .await
}

async fn assert_chain(
    socks: std::net::SocketAddr,
    target: std::net::SocketAddr,
) -> fixture::Result {
    tokio::time::timeout(Duration::from_secs(15), async {
        exchange(socks, target, 42).await?;
        let association = Socks5UdpAssociation::connect("127.0.0.1", socks.port()).await?;
        assert_eq!(
            association.send_to(target, b"prefix\0\xff").await?,
            b"prefix\0\xffchain"
        );
        Ok::<_, std::io::Error>(())
    })
    .await??;
    Ok(())
}

fn matrix_case<'a>(
    peer: Peer,
    blazecore_client: bool,
    version: &'a str,
    mode: &'a str,
    protocol: &'a str,
) -> fixture::Case<'a> {
    fixture::Case {
        peer,
        blazecore_client,
        version,
        mode,
        protocol,
    }
}

async fn fragment_sessions(
    socks: std::net::SocketAddr,
    first: &blazecore_test_support::test_servers::TestServer,
    second: &blazecore_test_support::test_servers::TestServer,
) -> std::io::Result<()> {
    let a = Socks5UdpAssociation::connect("127.0.0.1", socks.port()).await?;
    let b = Socks5UdpAssociation::connect("127.0.0.1", socks.port()).await?;
    tokio::try_join!(
        exercise(&a, 61, first, second),
        exercise(&b, 62, first, second)
    )?;
    Ok::<_, std::io::Error>(())
}

fn protocol_for_hop(suffix: bool) -> serde_json::Value {
    if suffix {
        json!({"type":"vless","user_id":UUID,"udp_enabled":true})
    } else {
        json!({"type":"socks"})
    }
}
