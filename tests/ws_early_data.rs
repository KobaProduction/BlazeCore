use std::{io, net::SocketAddr, time::Duration};

#[cfg(feature = "optional-peer-tests")]
use blazecore_test_support::process::{start_mihomo_server_with_env, start_singbox_server};
use blazecore_test_support::{
    certs::generate_test_cert_files,
    port_helper::PortHelper,
    process::ProcessGuard,
    socks5::Socks5UdpAssociation,
    test_fixture::start_blazecore_server,
    test_servers::{start_tcp_stream_echo_server, start_udp_echo_server_with_suffix},
    xray,
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinSet,
};

const UUID: &str = "11111111-1111-4111-8111-111111111111";
const CARRIERS: [Option<&str>; 3] = [None, Some("X-Early-Data"), Some("Sec-WebSocket-Protocol")];
const LIMIT_TLS_CASES: [(usize, bool); 3] = [(8, false), (2048, false), (2048, true)];

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    BlazeCore,
    #[cfg(feature = "optional-peer-tests")]
    SingBox,
    #[cfg(feature = "optional-peer-tests")]
    Mihomo,
    Xray,
}

enum Running {
    Other {
        _process: ProcessGuard,
        _config: tempfile::NamedTempFile,
    },
    Xray {
        _peer: xray::Peer,
    },
}

async fn start(kind: Kind, config: Value) -> io::Result<Running> {
    let (process, config) = match kind {
        Kind::BlazeCore => start_blazecore_server(&config.to_string())?,
        #[cfg(feature = "optional-peer-tests")]
        Kind::SingBox => start_singbox_server(&config.to_string())?,
        #[cfg(feature = "optional-peer-tests")]
        Kind::Mihomo => start_mihomo(config).await?,
        Kind::Xray => {
            return Ok(Running::Xray {
                _peer: xray::start(config).await?,
            });
        }
    };
    Ok(Running::Other {
        _process: process,
        _config: config,
    })
}

#[derive(Clone, Copy)]
struct Ws<'a> {
    max: usize,
    header: Option<&'a str>,
    tls: bool,
    cert: &'a str,
    key: &'a str,
}

fn config(kind: Kind, server: bool, port: u16, remote: u16, ws: Ws<'_>) -> Value {
    match kind {
        Kind::BlazeCore => blazecore_config(server, port, remote, ws),
        #[cfg(feature = "optional-peer-tests")]
        Kind::SingBox => singbox_config(server, port, remote, ws),
        #[cfg(feature = "optional-peer-tests")]
        Kind::Mihomo => mihomo_config(server, port, remote, ws),
        Kind::Xray => xray_config(server, port, remote, ws),
    }
}

type Captures = mpsc::UnboundedReceiver<String>;

#[derive(Clone, Copy, PartialEq)]
enum Role {
    Client,
    Server,
}
async fn run_case(
    peer: Kind,
    role: Role,
    header: Option<&str>,
    limits: (usize, usize),
    tls: bool,
) -> io::Result<()> {
    tokio::time::timeout(
        Duration::from_secs(45),
        run_pair(peer, role, header, limits, tls),
    )
    .await?
}

#[tokio::test]
async fn blazecore_ws_wss_tcp_udp_and_split_first_flight() -> io::Result<()> {
    for header in CARRIERS {
        for (max, tls) in LIMIT_TLS_CASES {
            run_case(Kind::BlazeCore, Role::Client, header, (max, max), tls).await?;
        }
    }
    run_case(Kind::BlazeCore, Role::Client, None, (0, 0), false).await
}

#[tokio::test]
async fn blazecore_standard_header_to_default_server_ws_wss_tcp_udp() -> io::Result<()> {
    for tls in [false, true] {
        run_case(
            Kind::BlazeCore,
            Role::Server,
            Some("Sec-WebSocket-Protocol"),
            (2048, 0),
            tls,
        )
        .await?;
    }
    Ok(())
}

#[tokio::test]
async fn vless_mixed_configuration_accepts_plain_and_automatic_but_rejects_other_mismatches()
-> io::Result<()> {
    for tls in [false, true] {
        for header in CARRIERS {
            for role in [Role::Server, Role::Client] {
                let client_enabled = role == Role::Client;
                eprintln!(
                    "WS mixed configuration: tls={tls}, header={header:?}, client_enabled={client_enabled}"
                );
                tokio::time::timeout(Duration::from_secs(15), run_mixed(tls, header, role))
                    .await??;
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn blazecore_websocket_after_socks_hop_supports_server_first_noop() -> io::Result<()> {
    tokio::time::timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind("0.0.0.0:0").await?;
        let mut ports = PortHelper::new();
        let (_, hop_port) = ports.get_localhost_listener_port();
        let (_, ws_port) = ports.get_localhost_listener_port();
        let target: SocketAddr = ([127, 0, 0, 1], listener.local_addr()?.port()).into();
        let mut tasks = JoinSet::new();
        tasks.spawn(send_banner(listener));
        let server_config = hop_server(hop_port, ws_port, target);
        let (_server, _server_config) = start_blazecore_server(&server_config.to_string())?;
        ports.wait_for_all_ports().await?;
        let (_, client_port) = ports.get_localhost_listener_port();
        let client_config = hop_client(hop_port, ws_port, client_port);
        let (_client, _client_config) = start_blazecore_server(&client_config.to_string())?;
        ports.wait_for_all_ports().await?;
        let _stream = verify_banner(client_port, target).await?;
        tasks.join_next().await.unwrap().unwrap();
        Ok(())
    })
    .await?
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn sing_box_both_directions_all_carriers_ws_wss_tcp_udp() -> io::Result<()> {
    for role in [Role::Server, Role::Client] {
        for header in CARRIERS {
            for (max, tls) in LIMIT_TLS_CASES {
                run_case(Kind::SingBox, role, header, (max, max), tls).await?;
            }
        }
    }
    Ok(())
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn mihomo_client_all_carriers_and_server_standard_header_ws_wss_tcp_udp() -> io::Result<()> {
    for header in CARRIERS {
        for (max, tls) in LIMIT_TLS_CASES {
            run_case(Kind::Mihomo, Role::Server, header, (max, max), tls).await?;
        }
    }
    for (max, tls) in LIMIT_TLS_CASES {
        run_case(
            Kind::Mihomo,
            Role::Client,
            Some("Sec-WebSocket-Protocol"),
            (max, max),
            tls,
        )
        .await?;
    }
    Ok(())
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn xray_both_directions_ws_wss_tcp_udp_and_oversize_fallback() -> io::Result<()> {
    for role in [Role::Client, Role::Server] {
        for (max, tls) in LIMIT_TLS_CASES {
            run_case(
                Kind::Xray,
                role,
                Some("Sec-WebSocket-Protocol"),
                (max, max),
                tls,
            )
            .await?;
        }
    }
    Ok(())
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn reference_standard_header_clients_to_default_server_ws_wss_tcp_udp() -> io::Result<()> {
    for peer in [Kind::SingBox, Kind::Xray, Kind::Mihomo] {
        for tls in [false, true] {
            run_case(
                peer,
                Role::Server,
                Some("Sec-WebSocket-Protocol"),
                (2048, 0),
                tls,
            )
            .await?;
        }
    }
    Ok(())
}

#[cfg(feature = "optional-peer-tests")]
async fn start_mihomo(config: Value) -> io::Result<(ProcessGuard, tempfile::NamedTempFile)> {
    // Independent loopback connections can reuse source ports across destinations.
    start_mihomo_server_with_env(
        &serde_yaml::to_string(&config).map_err(io::Error::other)?,
        &[("DISABLE_LOOPBACK_DETECTOR", "true")],
    )
    .await
}

#[path = "ws_early_data/configuration.rs"]
mod configuration;
use configuration::*;

#[path = "ws_early_data/capture_proxy.rs"]
mod capture_proxy;
use capture_proxy::*;

async fn exchange(socks: SocketAddr, target: SocketAddr) -> io::Result<()> {
    let mut stream = xray::connect(socks, target).await?;
    for size in [1, 2048, 70_000] {
        let data: Vec<_> = (0..size).map(|i| (i * 131 + 255) as u8).collect();
        let mut response = vec![0; data.len()];
        let (mut read, mut write) = stream.split();
        tokio::time::timeout(Duration::from_secs(10), async {
            tokio::try_join!(write.write_all(&data), read.read_exact(&mut response))
        })
        .await
        .map_err(|_| io::Error::other(format!("TCP echo timed out at {size} bytes")))??;
        assert_eq!(response, data);
    }
    io::Result::Ok(())
}

async fn check_tcp(
    socks_port: u16,
    captures: &mut Captures,
    ws: Ws<'_>,
    client_kind: Kind,
) -> io::Result<blazecore_test_support::test_servers::TestServer> {
    let Ws {
        header, max, tls, ..
    } = ws;
    let echo = start_tcp_stream_echo_server("0.0.0.0", 0).await?;
    let target: SocketAddr = ([127, 0, 0, 1], echo.local_addr().port()).into();
    let socks: SocketAddr = ([127, 0, 0, 1], socks_port).into();
    tokio::try_join!(exchange(socks, target), exchange(socks, target))?;
    if !tls {
        for _ in 0..2 {
            let captured = captures
                .recv()
                .await
                .expect("capture proxy stopped before recording a TCP upgrade");
            check_capture(&captured, header, max, client_kind, (1, target));
        }
    }
    Ok(echo)
}

async fn check_udp(
    socks_port: u16,
    captures: &mut Captures,
    ws: Ws<'_>,
    client_kind: Kind,
) -> io::Result<(
    blazecore_test_support::test_servers::TestServer,
    Socks5UdpAssociation,
)> {
    let Ws {
        header, max, tls, ..
    } = ws;
    let udp = start_udp_echo_server_with_suffix("0.0.0.0", 0, b"").await?;
    let association = Socks5UdpAssociation::connect("127.0.0.1", socks_port).await?;
    let target = ([127, 0, 0, 1], udp.local_addr().port()).into();
    echo_datagrams(&association, target).await?;
    if !tls {
        let captured = captures
            .recv()
            .await
            .expect("capture proxy stopped before recording a UDP upgrade");
        check_capture(&captured, header, max, client_kind, (2, target));
    }
    Ok((udp, association))
}

async fn echo_datagrams(
    association: &Socks5UdpAssociation,
    target: std::net::SocketAddr,
) -> io::Result<()> {
    for data in [b"first UDP\0\xff".as_slice(), &[0xa5; 4096]] {
        let response =
            tokio::time::timeout(Duration::from_secs(10), association.send_to(target, data))
                .await
                .map_err(|_| io::Error::other("UDP echo timed out"))??;
        assert_eq!(response, data);
    }
    Ok(())
}

async fn serve(
    server_kind: Kind,
    ports: &mut PortHelper,
    server_port: u16,
    ws: Ws<'_>,
    server_max: usize,
) -> io::Result<Running> {
    let header = ws.header;
    let server_ws = Ws {
        max: server_max,
        header: header.filter(|_| server_max > 0),
        ..ws
    };
    let server = start(
        server_kind,
        config(server_kind, true, server_port, 0, server_ws),
    )
    .await?;
    // Bind the server before the capture listener can reuse its released reservation.
    ports.wait_for_all_ports().await?;
    Ok(server)
}

async fn connect_client(
    client_kind: Kind,
    ports: &mut PortHelper,
    carrier: u16,
    ws: Ws<'_>,
) -> io::Result<(u16, Running)> {
    let (_, socks_port) = ports.get_localhost_listener_port();
    let client = start(
        client_kind,
        config(client_kind, false, socks_port, carrier, ws),
    )
    .await?;
    ports.wait_for_all_ports().await?;
    Ok((socks_port, client))
}

async fn check_both(
    server_kind: Kind,
    client_kind: Kind,
    ws: Ws<'_>,
    server_max: usize,
) -> io::Result<()> {
    let mut ports = PortHelper::new();
    let (_, server_port) = ports.get_localhost_listener_port();
    let _server = serve(server_kind, &mut ports, server_port, ws, server_max).await?;
    let (carrier, mut captures, mut tasks) = capture(server_port, ws.tls).await?;
    let (socks_port, _client) = connect_client(client_kind, &mut ports, carrier, ws).await?;
    let _echo = check_tcp(socks_port, &mut captures, ws, client_kind).await?;
    let (_udp, _association) = check_udp(socks_port, &mut captures, ws, client_kind).await?;
    tasks.shutdown().await;
    Ok(())
}

async fn run_pair(
    peer: Kind,
    role: Role,
    header: Option<&str>,
    limits: (usize, usize),
    tls: bool,
) -> io::Result<()> {
    let (max, server_max) = limits;
    let blazecore_client = role == Role::Client;
    eprintln!(
        "WS peer={peer:?}, blazecore_client={blazecore_client}, header={header:?}, \
             max={max}, server_max={server_max}, tls={tls}"
    );
    let (cert, key) = generate_test_cert_files()?;
    let ws = Ws {
        max,
        header,
        tls,
        cert: cert.to_str().unwrap(),
        key: key.to_str().unwrap(),
    };
    let (server, client) = ws_peers(peer, role);
    check_both(server, client, ws, server_max).await
}
fn ws_peers(peer: Kind, role: Role) -> (Kind, Kind) {
    match role {
        Role::Client => (peer, Kind::BlazeCore),
        Role::Server => (Kind::BlazeCore, peer),
    }
}

#[path = "ws_early_data/mixed.rs"]
mod mixed;
use mixed::*;

#[path = "ws_early_data/hop.rs"]
mod hop;
use hop::*;
