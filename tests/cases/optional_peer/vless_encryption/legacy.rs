use super::*;

pub(super) fn wrap_singbox(
    mut config: Value,
    server: bool,
    transport: Transport,
    Cover {
        cert,
        key,
        cover_port: cover,
    }: Cover<'_>,
) -> Value {
    let tls = if matches!(transport, Transport::Reality) {
        let (private, public) = reality_keys();
        if server {
            json!({"enabled":true,"server_name":"localhost","reality":{"enabled":true,
                "handshake":{"server":"localhost","server_port":cover},"private_key":private,"short_id":["0123456789abcdef"]}})
        } else {
            json!({"enabled":true,"server_name":"localhost","utls":{"enabled":true,"fingerprint":"chrome"},
                "reality":{"enabled":true,"public_key":public,"short_id":"0123456789abcdef"}})
        }
    } else {
        assert!(matches!(transport, Transport::Tls));
        if server {
            json!({"enabled":true,"certificate":cert.lines().collect::<Vec<_>>(),"key":key.lines().collect::<Vec<_>>()})
        } else {
            json!({"enabled":true,"server_name":"localhost","insecure":true})
        }
    };
    config[if server { "inbounds" } else { "outbounds" }][0]["tls"] = tls;
    config
}

fn enable_legacy_vision(config: &mut Value, server: bool, transport: Transport) {
    let outer = blazecore_protocol_mut(config, server);
    let target = if !server {
        outer
    } else if matches!(transport, Transport::Tls) {
        &mut outer["default_target"]
    } else {
        &mut outer["reality_targets"]["localhost"]
    };
    target["vision"] = json!(true);
}

async fn checked_transfer<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut stream: S,
    half_close_before_reply: bool,
) -> io::Result<S> {
    prime_transfer(&mut stream).await?;
    let data: Vec<_> = (0..1024 * 1024 + 17).map(|i| (i % 251) as u8).collect();
    let (mut r, mut w) = tokio::io::split(&mut stream);
    let ((), output) = tokio::try_join!(
        async {
            w.write_all(&data).await?;
            if half_close_before_reply {
                w.shutdown().await?;
            }
            Ok::<_, io::Error>(())
        },
        read_checked(&mut r, &data, half_close_before_reply)
    )?;
    verify_echo(&output, &data)?;
    drop((r, w));
    Ok(stream)
}

#[tokio::test]
async fn legacy_peers_assert_direct_end_and_eof_over_tls_and_reality() {
    for peer in [Kind::Xray, Kind::Mihomo, Kind::SingBox] {
        for peer_client in [false, true] {
            for transport in [Transport::Tls, Transport::Reality] {
                decision_variants(peer, peer_client, transport).await;
            }
        }
    }
}

#[tokio::test]
#[ignore = "pinned Mihomo REALITY server fully closes on target EOF and can reset pending TLS 1.2 replies"]
async fn mihomo_reality_tls12_half_close_preserves_reply() {
    decision_case(
        Kind::Mihomo,
        DecisionOptions {
            peer_client: false,
            half_close_before_reply: true,
        },
        Transport::Reality,
        Some(true),
    )
    .await;
}

#[tokio::test]
#[ignore = "pinned sing-box Vision client closes both directions on upload EOF"]
async fn singbox_vision_client_half_close_preserves_pending_reply() {
    decision_case(
        Kind::SingBox,
        DecisionOptions {
            peer_client: true,
            half_close_before_reply: true,
        },
        Transport::Tls,
        None,
    )
    .await;
}

#[tokio::test]
#[ignore = "pinned sing-box Vision server can reset TLS 1.2 replies during upload half-close"]
async fn singbox_vision_server_half_close_preserves_tls12_reply() {
    for transport in [Transport::Tls, Transport::Reality] {
        decision_case(
            Kind::SingBox,
            DecisionOptions {
                peer_client: false,
                half_close_before_reply: true,
            },
            transport,
            Some(true),
        )
        .await;
    }
}

async fn decision_case(
    peer: Kind,
    DecisionOptions {
        peer_client,
        half_close_before_reply,
    }: DecisionOptions,
    transport: Transport,
    inner_tls12: Option<bool>,
) {
    eprintln!(
        "legacy decisions: {peer:?} client={peer_client} {transport:?} inner_tls12={inner_tls12:?}"
    );
    let (cover, _, mut cover_task) = tls_echo(false).await;
    let (target, connector, mut target_task) = decision_target(inner_tls12).await;
    let (client_port, server, client) =
        start_decision_peers(peer, peer_client, transport, cover).await;
    let transfer =
        verify_decision_transfer(client_port, target, connector, half_close_before_reply);
    timeout(Duration::from_secs(20), transfer)
        .await
        .unwrap_or_else(|e| panic!("{e}\n{}", pair_logs(&client, &server)))
        .unwrap_or_else(|e| panic!("{e}\n{}", pair_logs(&client, &server)));
    let blazecore = if peer_client { &server } else { &client };
    assert_decision(blazecore, inner_tls12);
    drop((client, server));
    cover_task.stop().await;
    target_task.stop().await;
}

async fn start_decision_peers(
    peer: Kind,
    peer_client: bool,
    transport: Transport,
    cover: u16,
) -> (u16, Peer, Peer) {
    let (server_kind, client_kind) = peer_roles(peer, peer_client);
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let (cert, key) = (cert.cert.pem(), cert.signing_key.serialize_pem());
    let server_port = free_port().await;
    let client_port = free_port().await;
    let cover = Cover {
        cert: &cert,
        key: &key,
        cover_port: cover,
    };
    let server_settings = decision_server(server_kind, server_port, transport, cover);
    let client_settings = decision_client(client_kind, server_port, client_port, transport, cover);
    let server = start(server_kind, server_port, server_settings).await;
    let client = start(client_kind, client_port, client_settings).await;
    (client_port, server, client)
}

async fn verify_decision_transfer(
    client_port: u16,
    target: u16,
    connector: Option<tokio_rustls::TlsConnector>,
    half_close_before_reply: bool,
) -> io::Result<()> {
    let socket = socks_connect(client_port, target).await?;
    if let Some(connector) = connector {
        let tls = connector
            .connect("localhost".try_into().unwrap(), socket)
            .await?;
        let mut tls = checked_transfer(tls, half_close_before_reply).await?;
        if !half_close_before_reply {
            finish_tls(&mut tls).await?;
        }
    } else {
        let mut socket = checked_transfer(socket, half_close_before_reply).await?;
        if !half_close_before_reply {
            socket.shutdown().await?;
            assert_eq!(socket.read(&mut [0]).await?, 0, "data after expected reply");
        }
    }
    Ok::<_, io::Error>(())
}
async fn finish_tls(tls: &mut tokio_rustls::client::TlsStream<TcpStream>) -> io::Result<()> {
    tls.get_mut().1.send_close_notify();
    tls.flush().await?;
    assert_eq!(tls.read(&mut [0]).await?, 0, "data after TLS close");
    Ok(())
}

#[tokio::test]
async fn xray_vision_preserves_backpressure_and_half_close_in_both_roles() {
    for xray_client in [false, true] {
        timeout(Duration::from_secs(30), exchange_xray_vision(xray_client))
            .await
            .expect("backpressured transfer with Xray did not finish");
    }
}

async fn exchange_xray_vision(xray_client: bool) {
    let (target, connector, mut target_task) = tls_echo(false).await;
    let (client_port, server, client) =
        start_decision_peers(Kind::Xray, xray_client, Transport::Tls, target).await;
    let socket = socks_connect(client_port, target).await.unwrap();
    let tls = connector
        .connect("localhost".try_into().unwrap(), socket)
        .await
        .unwrap();
    let eof = verify_backpressured_half_close(tls).await;
    let blazecore = if xray_client { &server } else { &client };
    assert_xray_eof(blazecore, eof);
    drop((client, server));
    target_task.stop().await;
}

fn assert_xray_eof(blazecore: &Peer, eof: bool) {
    let logs = blazecore.logs();
    assert!(eof, "half-close did not reach EOF\n{logs}");
    assert!(
        logs.contains("VISION READ: Switching to direct copy mode"),
        "read never entered DIRECT\n{logs}"
    );
    assert!(
        logs.contains("VISION WRITE: Switching to direct copy mode"),
        "write never entered DIRECT\n{logs}"
    );
}

async fn verify_backpressured_half_close(
    mut tls: tokio_rustls::client::TlsStream<TcpStream>,
) -> bool {
    // Small records finish the Vision decision before the backpressured DIRECT transfer.
    prime_transfer(&mut tls).await.unwrap();
    let (mut read, mut write) = tokio::io::split(tls);
    let data: Vec<_> = (0..2 * 1024 * 1024).map(|n| (n % 251) as u8).collect();
    let ((), output) = tokio::join!(
        write_backpressured(&mut write, &data),
        read_backpressured(&mut read, &data)
    );
    assert_eq!(output, data);
    match timeout(Duration::from_secs(5), read.read(&mut [0; 1])).await {
        Ok(Ok(0)) => true,
        Err(_) => false,
        result => panic!("unexpected data or read error after half-close: {result:?}"),
    }
}
async fn write_backpressured(write: &mut (impl tokio::io::AsyncWrite + Unpin), data: &[u8]) {
    for chunk in data.chunks(8192) {
        write.write_all(chunk).await.unwrap();
    }
    write.flush().await.unwrap();
    write.shutdown().await.unwrap();
}

#[derive(Clone, Copy)]
struct DecisionOptions {
    peer_client: bool,
    half_close_before_reply: bool,
}

async fn read_checked(
    r: &mut (impl tokio::io::AsyncRead + Unpin),
    data: &[u8],
    half_close_before_reply: bool,
) -> io::Result<Vec<u8>> {
    let mut output = Vec::new();
    let mut buf = [0; 8192];
    let mut next_pause = 65536;
    while output.len() < data.len() {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        output.extend_from_slice(&buf[..n]);
        assert!(output.len() <= data.len(), "duplicate data before EOF");
        pause_reader(output.len(), &mut next_pause).await;
    }
    if half_close_before_reply {
        assert_eq!(r.read(&mut buf).await?, 0, "data after expected reply");
    }
    Ok::<_, io::Error>(output)
}
async fn pause_reader(received: usize, next_pause: &mut usize) {
    if received >= *next_pause {
        *next_pause += 65536;
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

async fn decision_variants(peer: Kind, peer_client: bool, transport: Transport) {
    for inner_tls12 in [None, Some(true), Some(false)] {
        let options = decision_options(peer, peer_client, transport, inner_tls12);
        decision_case(peer, options, transport, inner_tls12).await;
    }
}

async fn decision_target(
    inner_tls12: Option<bool>,
) -> (u16, Option<tokio_rustls::TlsConnector>, Task) {
    if let Some(tls12) = inner_tls12 {
        let (port, connector, task) = tls_echo(tls12).await;
        (port, Some(connector), task)
    } else {
        let (port, _, task) = echo().await;
        (port, None, task)
    }
}

fn assert_decision(blazecore: &Peer, inner_tls12: Option<bool>) {
    let direct = inner_tls12 == Some(false);
    for direction in ["READ", "WRITE"] {
        let logs = blazecore.logs();
        assert_eq!(
            logs.contains(&format!(
                "VISION {direction}: Switching to direct copy mode"
            )),
            direct,
            "{logs}"
        );
        if !direct {
            assert!(
                logs.contains(&format!("VISION {direction}: Switching to Tls mode")),
                "{logs}"
            );
        }
    }
}

fn decision_server(
    server_kind: Kind,
    server_port: u16,
    transport: Transport,
    cover: Cover<'_>,
) -> Value {
    let mut server_settings = wrap(
        server_kind,
        server_config(
            server_kind,
            server_port,
            "none",
            server_kind != Kind::BlazeCore,
        ),
        true,
        transport,
        cover,
    );
    if server_kind == Kind::BlazeCore {
        enable_legacy_vision(&mut server_settings, true, transport);
    }
    server_settings
}

fn decision_client(
    client_kind: Kind,
    server_port: u16,
    client_port: u16,
    transport: Transport,
    cover: Cover<'_>,
) -> Value {
    let mut client_settings = wrap(
        client_kind,
        client_config(
            client_kind,
            client_port,
            server_port,
            "none",
            client_kind != Kind::BlazeCore,
        ),
        false,
        transport,
        cover,
    );
    if client_kind == Kind::BlazeCore {
        enable_legacy_vision(&mut client_settings, false, transport);
    }
    client_settings
}

async fn read_backpressured(
    read: &mut (impl tokio::io::AsyncRead + Unpin),
    data: &[u8],
) -> Vec<u8> {
    let mut output = Vec::new();
    let mut buf = [0; 8192];
    while output.len() < data.len() {
        let n = buf.len().min(data.len() - output.len());
        read.read_exact(&mut buf[..n]).await.unwrap();
        output.extend_from_slice(&buf[..n]);
        if output.len().is_multiple_of(65536) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
    output
}

async fn prime_transfer(
    stream: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
) -> io::Result<()> {
    for _ in 0..2 {
        stream.write_all(&[42; 64]).await?;
        stream.flush().await?;
        let mut reply = [0; 64];
        stream.read_exact(&mut reply).await?;
        assert_eq!(reply, [42; 64]);
    }
    Ok(())
}

fn verify_echo(output: &[u8], data: &[u8]) -> io::Result<()> {
    if output != data {
        return Err(io::Error::other(format!(
            "echo mismatch before EOF: received {} of {} bytes, first mismatch {:?}",
            output.len(),
            data.len(),
            output.iter().zip(data).position(|(a, b)| a != b),
        )));
    }
    Ok(())
}

fn decision_options(
    peer: Kind,
    peer_client: bool,
    transport: Transport,
    inner_tls12: Option<bool>,
) -> DecisionOptions {
    let mihomo_requires_reply_first = peer == Kind::Mihomo
        && !peer_client
        && matches!(transport, Transport::Reality)
        && inner_tls12 == Some(true);
    // sing-box's Vision wrapper has no CloseWrite. Clients close both sides on
    // upload EOF; servers can reset TLS 1.2 replies when the target closes first.
    // Upstream fix: https://github.com/SagerNet/sing-vmess/pull/16
    let singbox_requires_reply_first =
        peer == Kind::SingBox && (peer_client || inner_tls12 == Some(true));
    let half_close_before_reply = !mihomo_requires_reply_first && !singbox_requires_reply_first;
    DecisionOptions {
        peer_client,
        half_close_before_reply,
    }
}
