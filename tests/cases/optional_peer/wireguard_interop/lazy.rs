use super::*;

use blazecore_test_support::socks5::{Socks5UdpAssociation, SocksDestination};
use blazecore_test_support::test_servers::{
    TestServer, start_tcp_stream_echo_server, start_udp_response_server,
};
use bytes::Bytes;
use http_body_util::Empty;
use hyper::{Request, Response, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot, watch},
    task::JoinSet,
    time::timeout,
};

async fn wait_for_lazy_probe(probes: &mut mpsc::UnboundedReceiver<bool>) -> io::Result<()> {
    timeout(Duration::from_secs(10), async {
        while !probes.recv().await.expect("probe observer stopped") {}
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "lazy carrier probe did not resume"))
}

async fn expect_idle_probes(probes: &mut mpsc::UnboundedReceiver<bool>) -> io::Result<()> {
    // Only fresh control requests establish progress in this idle phase.
    while let Ok(lazy) = probes.try_recv() {
        assert!(!lazy, "idle carrier activity woke the lazy group");
    }
    for _ in 0..5 {
        assert_eq!(
            timeout(Duration::from_secs(5), probes.recv())
                .await
                .map_err(|_| io::Error::new(
                    io::ErrorKind::TimedOut,
                    "idle control probes stalled"
                ))?,
            Some(false),
            "idle carrier activity woke the lazy group"
        );
    }
    Ok(())
}

async fn reconnect(
    reset: &mpsc::UnboundedSender<oneshot::Sender<usize>>,
    accepted: &mut watch::Receiver<usize>,
) -> io::Result<()> {
    let previous = reset_carrier(reset).await?;
    timeout(
        Duration::from_secs(5),
        accepted.wait_for(|count| *count > previous),
    )
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "carrier did not reconnect within 5s",
        )
    })?
    .map_err(io::Error::other)?;
    Ok(())
}

async fn reset_carrier(reset: &mpsc::UnboundedSender<oneshot::Sender<usize>>) -> io::Result<usize> {
    let (reply, acknowledged) = oneshot::channel();
    reset
        .send(reply)
        .map_err(|_| io::Error::other("carrier reset channel closed"))?;
    let previous = timeout(Duration::from_secs(5), acknowledged)
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "carrier reset was not acknowledged",
            )
        })?
        .map_err(|_| io::Error::other("carrier reset acknowledgement dropped"))?;
    Ok(previous)
}
pub(super) async fn run() -> io::Result<()> {
    timeout(Duration::from_secs(300), async {
        let binary = PathBuf::from(
            std::env::var_os("BLAZECORE_TEST_SING_BOX_BIN")
                .expect("set BLAZECORE_TEST_SING_BOX_BIN"),
        );
        for udp in [true, false] {
            check_lazy(&binary, udp).await?;
        }
        Ok(())
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "native WireGuard lazy carrier scenario timed out",
        )
    })?
}

async fn check_lazy(binary: &std::path::Path, udp: bool) -> io::Result<()> {
    let mut ports = PortHelper::new();
    let network = network(binary, &mut ports).await?;

    let mut fixtures: JoinSet<io::Result<()>> = JoinSet::new();
    let carrier = start_carrier(&mut fixtures, network.prefix_port).await?;
    let (probe_port, probes) = start_monitor(&mut fixtures).await?;

    let (_, entry) = ports.get_localhost_listener_port();
    let _client = start_client(&network, probe_port, carrier.port, entry)?;

    let scenario = run_scenario(udp, entry, &mut ports, carrier, probes);
    tokio::select! {
        biased;
        _result = fixtures.join_next() => return Err(io::Error::other(format!("WireGuard fixture stopped: {_result:?}"))),
        _result = scenario => _result?,
    }

    Ok(())
}

type Fixtures = JoinSet<io::Result<()>>;
type ProbeReceiver = mpsc::UnboundedReceiver<bool>;
type Resets = mpsc::UnboundedReceiver<oneshot::Sender<usize>>;
struct Carrier {
    port: u16,
    reset: mpsc::UnboundedSender<oneshot::Sender<usize>>,
    accepted: watch::Receiver<usize>,
}
struct Network {
    peer_port: u16,
    prefix_port: u16,
    exit_port: u16,
    _peer: Process,
    _proxies: Process,
}

async fn network(binary: &std::path::Path, ports: &mut PortHelper) -> io::Result<Network> {
    let reservation = std::net::UdpSocket::bind("0.0.0.0:0")?;
    let peer_port = reservation.local_addr()?.port();
    let (_, prefix_port) = ports.get_localhost_listener_port();
    let (_, exit_port) = ports.get_localhost_listener_port();
    let _proxies = start_proxies(prefix_port, exit_port)?;
    ports.wait_for_all_ports().await?;
    drop(reservation);
    let config = singbox_server(peer_port).to_string();
    let _peer = start_singbox_server_with_binary(&config, binary, &[("GOMAXPROCS", "1")])?;
    Ok(Network {
        peer_port,
        prefix_port,
        exit_port,
        _peer,
        _proxies,
    })
}

async fn proxy_loop(
    listener: TcpListener,
    prefix_port: u16,
    connected: watch::Sender<usize>,
    mut resets: Resets,
) -> io::Result<()> {
    let mut connections = JoinSet::new();
    let mut count = 0;
    loop {
        tokio::select! {
                    _incoming = listener.accept() => {
                        let (client, _) = _incoming?;
                        add_connection(&mut connections, client, prefix_port).await?;
                        count += 1;
                        connected.send_replace(count);
                    }
                    _reset = resets.recv() => {
                        let Some(reset) = _reset else { return Ok(()); };
                        connections.shutdown().await;
                        let _ = reset.send(count);
                    }
        result = connections.join_next(), if !connections.is_empty() => result.unwrap().unwrap(),
                }
    }
}

async fn start_carrier(fixtures: &mut Fixtures, prefix_port: u16) -> io::Result<Carrier> {
    let listener = TcpListener::bind("0.0.0.0:0").await?;
    let carrier_port = listener.local_addr()?.port();
    let (reset, resets) = mpsc::unbounded_channel::<oneshot::Sender<usize>>();
    let (connected, accepted) = watch::channel(0usize);
    fixtures.spawn(proxy_loop(listener, prefix_port, connected, resets));
    Ok(Carrier {
        port: carrier_port,
        reset,
        accepted,
    })
}

async fn probe_loop(
    listener: TcpListener,
    observed: mpsc::UnboundedSender<bool>,
) -> io::Result<()> {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _incoming = listener.accept() => {
                let (stream, _) = _incoming?;
                let observed = observed.clone();
                connections.spawn(serve_probe(stream,observed));
            }
            _result = connections.join_next(), if !connections.is_empty() => {
                _result.unwrap().unwrap();
            }
        }
    }
}

async fn start_monitor(fixtures: &mut Fixtures) -> io::Result<(u16, ProbeReceiver)> {
    let listener = TcpListener::bind("0.0.0.0:0").await?;
    let probe_port = listener.local_addr()?.port();
    let (observed, probes) = mpsc::unbounded_channel();
    fixtures.spawn(probe_loop(listener, observed));
    Ok((probe_port, probes))
}

fn start_client(
    network: &Network,
    probe_port: u16,
    carrier_port: u16,
    entry: u16,
) -> io::Result<Process> {
    let Network {
        peer_port,
        exit_port,
        ..
    } = *network;
    let mut client = config::client(peer_port);
    client["client_chains"][0]["address"] = json!(format!("192.0.2.200:{peer_port}"));
    client["client_chains"][0]["protocol"]["peer_client_chain"] = json!("carrier");
    start_blazecore_server(&serde_json::to_string(&json!([
                {"client_group":"carrier", "type":"url-test", "lazy":true, "interval":3, "timeout":1000,
                 "url":format!("http://192.0.2.1:{probe_port}/lazy"), "client_chains":[{"name":"via-exit", "chain":[
                    {"address":format!("127.0.0.1:{carrier_port}"), "protocol":{"type":"socks"}},
                    {"address":format!("127.0.0.1:{exit_port}"), "protocol":vless_protocol()}
                 ]}]},
                {"client_group":"control", "type":"url-test", "lazy":false, "interval":1, "timeout":1000,
                 "url":format!("http://192.0.2.1:{probe_port}/control"), "client_chains":[
                    {"address":format!("127.0.0.1:{exit_port}"), "protocol":vless_protocol()}
                 ]},
                client, config::socks(entry)
            ])).unwrap())
}

async fn run_scenario(
    udp: bool,
    entry: u16,
    ports: &mut PortHelper,
    mut carrier: Carrier,
    mut probes: ProbeReceiver,
) -> io::Result<()> {
    ports.wait_for_all_ports().await?;
    wait_for_lazy_probe(&mut probes).await?;
    expect_idle_probes(&mut probes).await?;
    reconnect(&carrier.reset, &mut carrier.accepted).await?;
    expect_idle_probes(&mut probes).await?;
    let (_tcp_echo, _udp_echo, mut flow) = start_flow(entry, udp).await?;
    for payload in [
        b"before reconnect".as_slice(),
        b"after reconnect".as_slice(),
    ] {
        timeout(Duration::from_secs(10), roundtrip(&mut flow, payload)).await??;
        if payload == b"before reconnect" {
            demand_reconnect(udp, &mut probes, &mut carrier).await?;
        }
    }
    Ok::<_, io::Error>(())
}

async fn start_flow(entry: u16, udp: bool) -> io::Result<(TestServer, TestServer, Flow)> {
    let tcp_echo = start_tcp_stream_echo_server("0.0.0.0", 0).await?;
    let udp_echo = start_udp_response_server("0.0.0.0", 0, |payload, source| {
        serde_json::to_vec(&(payload, source)).unwrap()
    })
    .await?;
    let connect = open_flow(
        entry,
        udp,
        tcp_echo.local_addr().port(),
        udp_echo.local_addr().port(),
    );
    let flow = timeout(Duration::from_secs(10), connect).await??;
    Ok((tcp_echo, udp_echo, flow))
}

async fn add_connection(
    connections: &mut JoinSet<()>,
    mut client: TcpStream,
    prefix_port: u16,
) -> io::Result<()> {
    let mut upstream = TcpStream::connect(("127.0.0.1", prefix_port)).await?;
    connections.spawn(async move {
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    });
    Ok(())
}

async fn serve_probe(stream: TcpStream, observed: mpsc::UnboundedSender<bool>) {
    let _ = http1::Builder::new()
        .keep_alive(false)
        .serve_connection(
            TokioIo::new(stream),
            service_fn(move |request: Request<Incoming>| {
                assert_eq!(request.method(), hyper::Method::HEAD);
                assert!(matches!(request.uri().path(), "/lazy" | "/control"));
                observed.send(request.uri().path() == "/lazy").unwrap();
                std::future::ready(Ok::<_, io::Error>(
                    Response::builder()
                        .status(204)
                        .body(Empty::<Bytes>::new())
                        .unwrap(),
                ))
            }),
        )
        .await;
}

enum Flow {
    Tcp(TcpStream),
    Udp {
        association: Socks5UdpAssociation,
        target: std::net::SocketAddr,
        source: Option<std::net::SocketAddr>,
    },
}
async fn open_flow(entry: u16, udp: bool, tcp_port: u16, udp_port: u16) -> io::Result<Flow> {
    let target = |port| std::net::SocketAddr::new("198.18.0.1".parse().unwrap(), port);
    if udp {
        let association = Socks5UdpAssociation::connect("127.0.0.1", entry).await?;
        Ok(Flow::Udp {
            association,
            target: target(udp_port),
            source: None,
        })
    } else {
        let stream = blazecore_test_support::wireguard::connect(entry, target(tcp_port)).await?;
        Ok(Flow::Tcp(stream))
    }
}
async fn roundtrip(flow: &mut Flow, payload: &[u8]) -> io::Result<()> {
    match flow {
        Flow::Tcp(stream) => {
            stream.write_all(payload).await?;
            let mut received = vec![0; payload.len()];
            stream.read_exact(&mut received).await?;
            assert_eq!(received, payload);
            Ok(())
        }
        Flow::Udp {
            association,
            target,
            source,
        } => udp_exchange(association, *target, source, payload).await,
    }
}
async fn udp_exchange(
    association: &Socks5UdpAssociation,
    target: std::net::SocketAddr,
    source: &mut Option<std::net::SocketAddr>,
    payload: &[u8],
) -> io::Result<()> {
    loop {
        let result = association
            .send_to_with_timeout(
                SocksDestination::Ip(target),
                payload,
                Duration::from_millis(250),
            )
            .await;
        match result {
            Ok(response) => {
                if received_payload(&response, source, payload)? {
                    return Ok(());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {}
            Err(e) => return Err(e),
        }
    }
}
fn received_payload(
    response: &[u8],
    source: &mut Option<std::net::SocketAddr>,
    payload: &[u8],
) -> io::Result<bool> {
    let (received, addr): (Vec<u8>, std::net::SocketAddr) =
        serde_json::from_slice(response).map_err(io::Error::other)?;
    if received != payload {
        assert_eq!(received, b"before reconnect");
        return Ok(false);
    }
    if let Some(previous) = *source {
        assert_eq!(addr, previous, "native UDP flow was replaced");
    } else {
        *source = Some(addr);
    }
    Ok(true)
}

async fn demand_reconnect(
    udp: bool,
    probes: &mut ProbeReceiver,
    carrier: &mut Carrier,
) -> io::Result<()> {
    wait_for_lazy_probe(probes).await.map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("{} demand: {error}", if udp { "UDP" } else { "TCP" }),
        )
    })?;
    // Setup can touch demand on either side of a scheduler tick.
    timeout(Duration::from_secs(20), wait_quiet(probes))
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "lazy carrier activity never settled",
            )
        })?;
    reconnect(&carrier.reset, &mut carrier.accepted).await?;
    Ok(())
}

fn start_proxies(prefix_port: u16, exit_port: u16) -> io::Result<Process> {
    start_blazecore_server(&serde_json::to_string(&json!([
                {"address":format!("0.0.0.0:{prefix_port}"), "protocol":{"type":"socks"}},
                {"address":format!("0.0.0.0:{exit_port}"), "protocol":vless_protocol(),
                 "rules":[
                    {"masks":["192.0.2.200/32", "192.0.2.1/32"], "action":"allow", "override_address":"127.0.0.1:0"}
                 ]}
            ])).unwrap())
}

async fn wait_quiet(probes: &mut ProbeReceiver) -> () {
    let mut quiet = 0;
    while quiet < 5 {
        if probes.recv().await.expect("probe observer stopped") {
            quiet = 0;
        } else {
            quiet += 1;
        }
    }
}
