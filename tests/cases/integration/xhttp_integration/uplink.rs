use super::*;

fn packet_cookie_profile(fixture: &mut Fixture, size: usize) {
    fixture.post_bytes = size;
    fixture.metadata = json!({
        "seqKey": "chunk_id", "seqPlacement": "query", "sessionIDLength": "16-32",
        "sessionIDPlacement": "cookie", "sessionIDTable": "Base62",
        "uplinkChunkSize": "512-1024", "uplinkDataPlacement": "cookie", "uplinkHTTPMethod": "GET",
        "xPaddingBytes": "50-200", "xPaddingKey": "hash", "xPaddingMethod": "tokenish",
        "xPaddingObfsMode": true, "xPaddingPlacement": "query"
    })
    .as_object()
    .unwrap()
    .clone();
}

pub(super) async fn packet_get_cookie_query() -> fixture::Result {
    let tcp = start_tcp_stream_echo_server("127.0.0.1", 0).await?;
    let udp = start_udp_echo_server_with_suffix("127.0.0.1", 0, b"").await?;
    let mut fixture = Fixture::new().await?;
    let targets = (tcp.local_addr(), udp.local_addr());
    packet_cookie_profile(&mut fixture, 4096);
    format_roles(&fixture, "h2", "packet-up", "GET cookie/query", targets).await?;
    for size in [5120, 6144] {
        packet_cookie_profile(&mut fixture, size);
        // Allow for Base64, split cookies and H2 fields even if Xray reaches the limit.
        fixture
            .metadata
            .insert("serverMaxHeaderBytes".into(), json!(16384));
        let case = xray_case("h2", "packet-up", false);
        let label = format!("Xray cookie packet size={size}");
        format_role(&fixture, case, &label, targets).await?;
    }
    Ok(())
}

pub(super) async fn formats() -> fixture::Result {
    let tcp = start_tcp_stream_echo_server("127.0.0.1", 0).await?;
    let udp = start_udp_echo_server_with_suffix("127.0.0.1", 0, b"").await?;
    let mut fixture = Fixture::new().await?;
    fixture.post_bytes = 2048;
    let targets = (tcp.local_addr(), udp.local_addr());
    let modes = formats_matrix();
    let padding = ["queryInHeader", "header", "query", "cookie"];
    let versions = ["plain", "h1", "h2", "h3", "reality"];
    for (version_index, version) in versions.into_iter().enumerate() {
        for (mode_index, &(mode, method, placement)) in modes.iter().enumerate() {
            let padding = padding[(version_index + mode_index) % padding.len()];
            let encoding = ["repeat-x", "tokenish"][(version_index * 3 + mode_index / 2) % 2];
            format_metadata(&mut fixture, method, placement, padding, encoding);
            let case = format!("{version}/{mode}/{method}/{placement}/{padding}");
            format_roles(&fixture, version, mode, &case, targets).await?;
        }
    }
    Ok(())
}

pub(super) async fn cookie() -> fixture::Result {
    let tcp = start_tcp_stream_echo_server("127.0.0.1", 0).await?;
    let udp = start_udp_echo_server_with_suffix("127.0.0.1", 0, b"").await?;
    let mut fixture = Fixture::new().await?;
    fixture.post_bytes = 1024;
    fixture.metadata = json!({
        "uplinkDataPlacement": "cookie", "sessionIDTable": "HEX", "sessionIDLength": 512,
        "sessionIDPlacement": "header", "seqPlacement": "header",
    })
    .as_object()
    .unwrap()
    .clone();
    both_roles(&fixture, tcp.local_addr(), udp.local_addr(), "h2", 12).await?;
    Ok(())
}

pub(super) async fn windows() -> fixture::Result {
    let tcp = start_tcp_stream_echo_server("127.0.0.1", 0).await?;
    let udp = start_udp_echo_server_with_suffix("127.0.0.1", 0, b"").await?;
    let mut fixture = Fixture::new().await?;
    for congestion in ["reno", "bbr"] {
        fixture.quic_params = Some(json!({
            "congestion": congestion,
            "initStreamReceiveWindow": 65536, "maxStreamReceiveWindow": 131072,
            "initConnectionReceiveWindow": 262144, "maxConnectionReceiveWindow": 524288,
            "maxIdleTimeout": 12, "keepAlivePeriod": 2, "maxIncomingStreams": 8,
            "disablePathMTUDiscovery": true, "disableGSO": true,
        }));
        both_roles(&fixture, tcp.local_addr(), udp.local_addr(), "h3", 12).await?;
    }
    Ok(())
}

pub(super) async fn profiles() -> fixture::Result {
    let tcp = start_tcp_stream_echo_server("127.0.0.1", 0).await?;
    let udp = start_udp_echo_server_with_suffix("127.0.0.1", 0, b"").await?;
    let mut fixture = Fixture::new().await?;
    for profile in ["conservative", "standard", "aggressive"] {
        fixture.quic_params = Some(json!({"congestion": "bbr", "bbrProfile": profile}));
        both_roles(&fixture, tcp.local_addr(), udp.local_addr(), "h3", 12).await?;
    }
    Ok(())
}

pub(super) async fn pacing() -> fixture::Result {
    let tcp = start_tcp_stream_echo_server("127.0.0.1", 0).await?;
    let udp = start_udp_echo_server_with_suffix("127.0.0.1", 0, b"").await?;
    let mut fixture = Fixture::new().await?;
    // Only BlazeCore limits its send rate, so the elapsed time proves its own pacing.
    fixture.xray_quic_params = Some(json!({"congestion": "reno"}));
    for blazecore_client in [true, false] {
        fixture.quic_params = Some(json!({
            "congestion": "force-brutal", "brutalUp": "2 mbps",
            "brutalDisableLossCompensation": blazecore_client,
        }));
        let pair = fixture
            .start(xray_case("h3", "stream-one", blazecore_client))
            .await?;
        assert_budget(pair.socks, tcp.local_addr(), udp.local_addr()).await?;
    }
    Ok(())
}

pub(super) async fn reset() -> fixture::Result {
    let tcp = start_tcp_stream_echo_server("127.0.0.1", 0).await?;
    let udp = start_udp_echo_server_with_suffix("127.0.0.1", 0, b"").await?;
    let mut fixture = Fixture::new().await?;
    fixture.quic_params = Some(json!({"disableStatelessReset": true}));
    both_roles(&fixture, tcp.local_addr(), udp.local_addr(), "h3", 12).await?;
    Ok(())
}

pub(super) async fn chrome() -> fixture::Result {
    let tcp = start_tcp_stream_echo_server("127.0.0.1", 0).await?;
    let udp = start_udp_echo_server_with_suffix("127.0.0.1", 0, b"").await?;
    let mut fixture = Fixture::new().await?;
    fixture.metadata.insert(
        "xmux".into(),
        json!({"maxConnections": 2, "hMaxRequestTimes": 3}),
    );
    for params in [None, Some(json!({"disableChromeParrot": true}))] {
        fixture.quic_params = params;
        let pair = fixture.start(xray_case("h3", "packet-up", true)).await?;
        let exchange = || check_uplink_exchange(pair.socks, tcp.local_addr(), udp.local_addr());
        tokio::time::timeout(Duration::from_secs(15), async {
            tokio::try_join!(exchange(), exchange())
        })
        .await??;
    }
    Ok(())
}

pub(super) async fn rotate() -> fixture::Result {
    let tcp = start_tcp_stream_echo_server("127.0.0.1", 0).await?;
    let udp = start_udp_echo_server_with_suffix("127.0.0.1", 0, b"").await?;
    let mut fixture = Fixture::new().await?;
    fixture.post_bytes = 1024;
    fixture.metadata.insert(
        "xmux".into(),
        json!({
            "maxConnections": 3, "cMaxReuseTimes": 2, "hMaxRequestTimes": 8,
            "hMaxReusableSecs": 60, "hKeepAlivePeriod": 1,
        }),
    );
    both_roles(&fixture, tcp.local_addr(), udp.local_addr(), "h2", 20).await?;
    Ok(())
}

pub(super) async fn sequence() -> fixture::Result {
    let echo = start_tcp_stream_echo_server("127.0.0.1", 0).await?;
    let mut fixture = Fixture::new().await?;
    let placements = ["path", "query", "header", "cookie"];
    let h2 = placements.into_iter().flat_map(|session| {
        placements
            .into_iter()
            .map(move |sequence| ("h2", session, sequence))
    });
    let other_carriers = [("h1", "path", "header"), ("h3", "cookie", "query")];
    for (version, session, sequence) in h2.chain(other_carriers) {
        sequence_metadata(&mut fixture, session, sequence);
        let case = format!("{version} session={session} seq={sequence}");
        sequence_roles(&fixture, version, &case, echo.local_addr()).await?;
    }
    Ok(())
}

async fn check_uplink_exchange(
    socks: SocketAddr,
    tcp: SocketAddr,
    udp: SocketAddr,
) -> std::io::Result<()> {
    let mut stream = xray::connect(socks, tcp).await?;
    let input = payload(13079, 1);
    stream.write_all(&input).await?;
    let mut echoed = vec![0; input.len()];
    stream.read_exact(&mut echoed).await?;
    assert_eq!(input, echoed);
    let association = Socks5UdpAssociation::connect("127.0.0.1", socks.port()).await?;
    let datagram = payload(3001, 2);
    assert_eq!(association.send_to(udp, &datagram).await?, datagram);
    Ok(())
}

fn xray_case<'a>(version: &'a str, mode: &'a str, blazecore_client: bool) -> fixture::Case<'a> {
    fixture::Case {
        peer: Peer::Xray,
        blazecore_client,
        protocol: "vless",
        version,
        mode,
    }
}

async fn both_roles(
    fixture: &Fixture,
    tcp: SocketAddr,
    udp: SocketAddr,
    version: &str,
    seconds: u64,
) -> fixture::Result {
    for blazecore_client in [true, false] {
        let pair = fixture
            .start(xray_case(version, "packet-up", blazecore_client))
            .await?;
        tokio::time::timeout(
            Duration::from_secs(seconds),
            check_uplink_exchange(pair.socks, tcp, udp),
        )
        .await??;
    }
    Ok(())
}

async fn assert_budget(
    socks: std::net::SocketAddr,
    tcp: std::net::SocketAddr,
    udp: std::net::SocketAddr,
) -> fixture::Result {
    let start = tokio::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(15), exchange(socks, tcp, 1)).await??;
    assert!(
        start.elapsed() >= Duration::from_millis(1400),
        "BlazeCore sent 512 KiB faster than its force-brutal budget"
    );
    tokio::time::timeout(
        Duration::from_secs(10),
        check_uplink_exchange(socks, tcp, udp),
    )
    .await??;
    Ok(())
}

fn format_metadata(
    fixture: &mut Fixture,
    method: &str,
    placement: &str,
    padding: &str,
    encoding: &str,
) {
    fixture.metadata = json!({
        "uplinkHTTPMethod": method, "uplinkDataPlacement": placement,
        "uplinkDataKey": "test-uplink", "uplinkChunkSize": "128-256",
        "xPaddingObfsMode": true, "xPaddingPlacement": padding,
        "xPaddingKey": "test-pad", "xPaddingHeader": "X-Test-Padding",
        "xPaddingBytes": "110-125", "xPaddingMethod": encoding,
        "sessionIDTable": "HEX", "sessionIDLength": "12-16",
        "sessionIDPlacement": "cookie", "seqPlacement": "header",
    })
    .as_object()
    .unwrap()
    .clone();
}

async fn format_roles(
    fixture: &Fixture,
    version: &str,
    mode: &str,
    case: &str,
    targets: (SocketAddr, SocketAddr),
) -> fixture::Result {
    for blazecore_client in [true, false] {
        let label = format!("{case}, blazecore_client={blazecore_client}");
        let peer = xray_case(version, mode, blazecore_client);
        format_role(fixture, peer, &label, targets).await?;
    }
    Ok(())
}

async fn format_role(
    fixture: &Fixture,
    case: fixture::Case<'_>,
    label: &str,
    (tcp, udp): (SocketAddr, SocketAddr),
) -> fixture::Result {
    let pair = fixture
        .start(case)
        .await
        .map_err(|error| format!("{label}: {error}"))?;
    let exchange = check_uplink_exchange(pair.socks, tcp, udp);
    tokio::time::timeout(Duration::from_secs(12), exchange)
        .await
        .map_err(|error| format!("{label}: {error}"))?
        .map_err(|error| format!("{label}: {error}"))?;
    Ok(())
}

fn formats_matrix() -> Vec<(&'static str, &'static str, &'static str)> {
    let packets = ["GET", "OPTIONS", "PATCH"].into_iter().flat_map(|method| {
        ["body", "header", "cookie"]
            .into_iter()
            .map(move |placement| ("packet-up", method, placement))
    });
    let streams = ["stream-up", "stream-one"].into_iter().flat_map(|mode| {
        ["PUT", "PATCH", "OPTIONS"]
            .into_iter()
            .map(move |method| (mode, method, "auto"))
    });
    packets.chain(streams).collect()
}

async fn sequence_roles(
    fixture: &Fixture,
    version: &str,
    case: &str,
    target: std::net::SocketAddr,
) -> fixture::Result {
    for blazecore_client in [true, false] {
        let case = format!("{case} blazecore_client={blazecore_client}");
        eprintln!("XHTTP {case}");
        let pair = fixture
            .start(xray_case(version, "packet-up", blazecore_client))
            .await
            .map_err(|error| format!("{case}: {error}"))?;
        tokio::time::timeout(Duration::from_secs(30), exchange(pair.socks, target, 0))
            .await
            .map_err(|error| format!("{case}: {error}"))?
            .map_err(|error| format!("{case}: {error}"))?;
    }
    Ok(())
}

fn sequence_metadata(fixture: &mut Fixture, session: &str, sequence: &str) {
    fixture.metadata = json!({
        "sessionIDPlacement": session,
        "sessionIDKey": "blaze-session",
        "seqPlacement": sequence,
        "seqKey": "blaze-seq"
    })
    .as_object()
    .unwrap()
    .clone();
}
