use super::*;
use blazecore_test_support::{
    socks5::Socks5UdpAssociation, test_servers::start_udp_echo_server_with_suffix,
};

struct Case {
    peer: Kind,
    peer_client: bool,
    transport: Transport,
    masks: Vec<Value>,
    native: Option<&'static str>,
    vision: bool,
}

impl Case {
    fn new(peer: Kind, peer_client: bool, transport: Transport) -> Self {
        Self {
            peer,
            peer_client,
            transport,
            masks: vec![json!({"password":"outer","ascii":"ascii"})],
            native: None,
            vision: false,
        }
    }
    fn native_credentials(&self) -> (String, String) {
        match self.native {
            Some(mode) => {
                let (encryption, decryption, _) = credentials(mode, &["x25519"]);
                (encryption, decryption)
            }
            None => ("none".into(), "none".into()),
        }
    }
}

fn mask_protocol(protocol: &mut Value, masks: &[Value]) {
    for options in masks.iter().rev() {
        let inner = protocol.take();
        *protocol = options.clone();
        protocol["type"] = json!("sudoku_mask");
        protocol["protocol"] = inner;
    }
}

fn masked(kind: Kind, mut config: Value, server: bool, case: &Case) -> Value {
    match kind {
        Kind::BlazeCore => {
            mask_protocol(blazecore_protocol_mut(&mut config, server), &case.masks);
        }
        Kind::Xray => {
            let stream = &mut xray_endpoint_mut(&mut config, server)["streamSettings"];
            if stream.is_null() {
                *stream = json!({"network":"tcp","security":"none"});
            }
            let masks: Vec<_> = case.masks.iter().rev().map(xray_mask).collect();
            stream["finalmask"] = json!({"tcp":masks});
        }
        _ => unreachable!(),
    }
    config
}

fn legacy_vision(kind: Kind, config: &mut Value, server: bool, transport: Transport) {
    if kind == Kind::BlazeCore {
        let outer = blazecore_protocol_mut(config, server);
        let target = if !server {
            outer
        } else if matches!(transport, Transport::Tls) {
            &mut outer["default_target"]
        } else {
            &mut outer["reality_targets"]["localhost"]
        };
        target["vision"] = json!(true);
    } else {
        let endpoint = xray_endpoint_mut(config, server);
        let user = if server {
            &mut endpoint["settings"]["clients"][0]
        } else {
            &mut endpoint["settings"]["vnext"][0]["users"][0]
        };
        user["flow"] = json!("xtls-rprx-vision");
    }
}

async fn transfer<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
) -> io::Result<()> {
    for size in [1, 2, 3, 32 * 1024 + 1] {
        let data: Vec<_> = (0..size).map(|i| (i * 37 + size) as u8).collect();
        let mut output = vec![0; size];
        let (mut read, mut write) = tokio::io::split(&mut *stream);
        tokio::try_join!(
            async {
                write.write_all(&data).await?;
                write.flush().await
            },
            read.read_exact(&mut output)
        )?;
        assert_eq!(output, data);
    }
    Ok(())
}

async fn run(case: Case) {
    log_case(&case);
    let roles = peer_roles(case.peer, case.peer_client);
    let credentials = case.native_credentials();
    let (cover, connector, mut cover_task) = tls_echo(false).await;
    let (target, _, mut echo_task) = echo().await;
    let udp = start_udp_echo_server_with_suffix("0.0.0.0", 0, b"")
        .await
        .unwrap();
    let mut peers = start_masked(&case, cover, roles, credentials).await;
    let ports = (target, udp.local_addr().port(), cover);
    check_masked(&peers, &case, ports, &connector, roles.0).await;
    drop((peers.client, peers.server));
    peers.tap_task.stop().await;
    echo_task.stop().await;
    cover_task.stop().await;
}

fn assert_expected_vision_transition(
    vision: bool,
    server_kind: Kind,
    server: &Peer,
    client: &Peer,
) {
    if !vision {
        return;
    }
    let blazecore = if server_kind == Kind::BlazeCore {
        server
    } else {
        client
    };
    assert!(
        blazecore.logs().contains("Switching to direct copy mode"),
        "{}",
        pair_logs(client, server)
    );
}

fn masked_endpoint(
    (kind, config): (Kind, Value),
    server: bool,
    case: &Case,
    (cert, key): (&str, &str),
    cover: u16,
) -> Value {
    let mut settings = wrap(
        kind,
        config,
        server,
        case.transport,
        Cover {
            cert,
            key,
            cover_port: cover,
        },
    );
    if case.vision && case.native.is_none() {
        legacy_vision(kind, &mut settings, server, case.transport);
    }
    masked(kind, settings, server, case)
}

async fn verify_masked_transfers(
    client_port: u16,
    (target, udp_port): (u16, u16),
    cover: u16,
    connector: &tokio_rustls::TlsConnector,
    case: &Case,
) -> io::Result<()> {
    verify_masked_tcp(client_port, target, case.transport).await?;
    let association = Socks5UdpAssociation::connect("127.0.0.1", client_port).await?;
    for payload in [b"masked UDP".as_slice(), &[42; 4096]] {
        let reply = association
            .send_to((std::net::Ipv4Addr::LOCALHOST, udp_port).into(), payload)
            .await?;
        assert_eq!(reply, payload);
    }
    if case.vision {
        verify_masked_vision(client_port, cover, connector).await?;
    }
    Ok::<_, io::Error>(())
}

async fn verify_masked_tcp(client_port: u16, target: u16, transport: Transport) -> io::Result<()> {
    for _ in 0..3 {
        let mut stream = socks_connect(client_port, target).await?;
        transfer(&mut stream).await?;
        stream.shutdown().await?;
        if matches!(
            transport,
            Transport::Raw | Transport::Tls | Transport::Reality
        ) {
            assert_eq!(stream.read(&mut [0]).await?, 0);
        }
    }
    Ok(())
}

async fn verify_masked_vision(
    client_port: u16,
    cover: u16,
    connector: &tokio_rustls::TlsConnector,
) -> io::Result<()> {
    let stream = socks_connect(client_port, cover).await?;
    let mut tls = connector
        .connect("localhost".try_into().unwrap(), stream)
        .await?;
    for size in [64, 64, 8192] {
        let data = vec![42; size];
        tls.write_all(&data).await?;
        tls.flush().await?;
        let mut response = vec![0; size];
        tls.read_exact(&mut response).await?;
        assert_eq!(response, data);
    }
    Ok(())
}

fn assert_masked_wire(captures: &Captures, downlink: &Captures, ascii: bool) {
    let all = captures.lock().unwrap();
    assert!(all.iter().any(|c| !c.is_empty()));
    if ascii {
        let downlink = downlink.lock().unwrap();
        assert!(downlink.iter().any(|bytes| !bytes.is_empty()));
        for bytes in all.iter().chain(downlink.iter()) {
            assert!(
                bytes
                    .iter()
                    .all(|b| *b == b'\n' || (0x20..=0x7e).contains(b)),
                "unmasked wire bytes"
            );
        }
    }
}

#[tokio::test]
async fn blazecore_tcp_outer_stacking() {
    for transport in [
        Transport::Raw,
        Transport::Tls,
        Transport::Websocket,
        Transport::Reality,
    ] {
        let mut case = Case::new(Kind::BlazeCore, false, transport);
        case.masks.push(json!({"password":"distinct inner mapping","custom_tables":["xpxvvpvv","vxpvxvvp"],"padding_min":100}));
        run(case).await;
    }
}

#[tokio::test]
async fn blazecore_xhttp_masked_carriers() {
    for version in ["plain", "h1", "h2c", "h2", "reality"] {
        for mode in ["packet-up", "stream-up", "stream-one"] {
            let mut case = Case::new(
                Kind::BlazeCore,
                false,
                Transport::XhttpMode { version, mode },
            );
            case.masks.push(json!({"password":"distinct carrier mapping","custom_tables":["","vxpvxvvp"],"padding_min":100}));
            run(case).await;
        }
    }
}

#[tokio::test]
async fn xray_layouts_padding_and_stack_order() {
    for peer_client in [false, true] {
        for masks in mask_layouts() {
            let mut case = Case::new(Kind::Xray, peer_client, Transport::Raw);
            case.masks = masks;
            run(case).await;
        }
    }
}

#[tokio::test]
async fn xray_tcp_carriers_and_native_encryption() {
    for peer_client in [false, true] {
        for transport in xray_transports() {
            run(Case::new(Kind::Xray, peer_client, transport)).await;
        }
        for native in ["native", "random"] {
            let mut case = Case::new(Kind::Xray, peer_client, Transport::Raw);
            case.native = Some(native);
            run(case).await;
        }
    }
}

#[tokio::test]
async fn vision_direct_cannot_bypass_the_mask() {
    for (peer, peer_client) in [
        (Kind::BlazeCore, false),
        (Kind::Xray, false),
        (Kind::Xray, true),
    ] {
        for transport in [Transport::Tls, Transport::Reality] {
            let mut case = Case::new(peer, peer_client, transport);
            case.vision = true;
            run(case).await;
        }
        for native in ["native", "random"] {
            let mut case = Case::new(peer, peer_client, Transport::Raw);
            case.native = Some(native);
            case.vision = true;
            run(case).await;
        }
    }
}

#[tokio::test]
async fn later_hop_mixed_pool_preserves_masks_and_carrier_reuse() {
    pool::mixed_pool().await
}

#[tokio::test]
async fn anytls_separate_tasks_preserve_full_duplex_under_backpressure() {
    anytls::check_duplex().await
}

fn xray_mask(options: &Value) -> Value {
    let mut settings = options.clone();
    for (blazecore, xray) in [
        ("custom_tables", "customTables"),
        ("padding_min", "paddingMin"),
        ("padding_max", "paddingMax"),
    ] {
        if let Some(value) = settings.as_object_mut().unwrap().remove(blazecore) {
            settings[xray] = value;
        }
    }
    json!({"type":"sudoku","settings":settings})
}

fn mask_layouts() -> [Vec<Value>; 7] {
    [
        vec![json!({"password":"example"})],
        vec![json!({"password":"example","padding_min":10,"padding_max":10})],
        vec![json!({"ascii":"ascii","password":"example","padding_min":10,"padding_max":10})],
        vec![
            json!({"custom_tables":["xpxvvpvv"],"password":"example","padding_min":10,"padding_max":10}),
        ],
        vec![json!({"ascii":"ascii","password":"example","padding_min":100,"padding_max":100})],
        vec![
            json!({"custom_tables":["xpxvvpvv","vxpvxvvp"],"password":"rotating","padding_min":5,"padding_max":15}),
        ],
        vec![
            json!({"ascii":"ascii","password":"outer"}),
            json!({"password":"inner","custom_tables":["","vxpvxvvp"]}),
        ],
    ]
}

fn xray_transports() -> [Transport; 5] {
    [
        Transport::Tls,
        Transport::Reality,
        Transport::Websocket,
        Transport::XhttpMode {
            version: "h1",
            mode: "packet-up",
        },
        Transport::XhttpMode {
            version: "h2",
            mode: "stream-one",
        },
    ]
}

#[path = "sudoku_mask/pool.rs"]
mod pool;

#[path = "sudoku_mask/anytls.rs"]
mod anytls;

struct MaskedPeers {
    server: Peer,
    client: Peer,
    client_port: u16,
    captures: Captures,
    downlink: Captures,
    tap_task: Task,
}

async fn start_masked(
    case: &Case,
    cover: u16,
    (server_kind, client_kind): (Kind, Kind),
    (encryption, decryption): (String, String),
) -> MaskedPeers {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let (cert, key) = (cert.cert.pem(), cert.signing_key.serialize_pem());

    let tls = Cover {
        cert: &cert,
        key: &key,
        cover_port: cover,
    };
    let (server_port, server) = masked_server(case, server_kind, &decryption, tls).await;
    let (tap_port, captures, downlink, tap_task) = tap_both(server_port).await;
    let (client, client_port) = masked_client(case, client_kind, tap_port, &encryption, tls).await;
    MaskedPeers {
        server,
        client,
        client_port,
        captures,
        downlink,
        tap_task,
    }
}

async fn masked_server(
    case: &Case,
    server_kind: Kind,
    decryption: &str,
    tls: Cover<'_>,
) -> (u16, Peer) {
    let native_vision = case.vision && case.native.is_some();
    let certs = (tls.cert, tls.key);
    let cover = tls.cover_port;
    let server_port = free_port().await;
    let settings = server_config(server_kind, server_port, decryption, native_vision);
    let server_settings = masked_endpoint((server_kind, settings), true, case, certs, cover);
    let server = start(server_kind, server_port, server_settings).await;
    (server_port, server)
}

async fn check_masked(
    peers: &MaskedPeers,
    case: &Case,
    ports: (u16, u16, u16),
    connector: &tokio_rustls::TlsConnector,
    server_kind: Kind,
) {
    let (target, udp_port, cover) = ports;
    let client_port = peers.client_port;
    let result = timeout(
        Duration::from_secs(30),
        verify_masked_transfers(client_port, (target, udp_port), cover, connector, case),
    )
    .await;
    assert!(
        matches!(result, Ok(Ok(()))),
        "{result:?}\n{}",
        pair_logs(&peers.client, &peers.server)
    );
    assert_masked_wire(
        &peers.captures,
        &peers.downlink,
        case.masks[0]["ascii"] == "ascii",
    );
    assert_expected_vision_transition(case.vision, server_kind, &peers.server, &peers.client);
}

fn log_case(case: &Case) {
    eprintln!(
        "Sudoku {:?} client={} {:?} native={:?} vision={}",
        case.peer, case.peer_client, case.transport, case.native, case.vision
    );
}

async fn masked_client(
    case: &Case,
    kind: Kind,
    tap: u16,
    encryption: &str,
    cover: Cover<'_>,
) -> (Peer, u16) {
    let port = free_port().await;
    let native = case.vision && case.native.is_some();
    let settings = client_config(kind, port, tap, encryption, native);
    let config = masked_endpoint(
        (kind, settings),
        false,
        case,
        (cover.cert, cover.key),
        cover.cover_port,
    );
    (start(kind, port, config).await, port)
}
