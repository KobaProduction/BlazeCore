use super::*;
use crate::resources::ResourceScope;
use crate::tun::TunTask;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const NATIVE: [(&str, &str); 2] = [("-4", "192.0.2.2"), ("-6", "fd00:1::2")];
const TARGETS: [&str; 2] = ["198.51.100.2", "fd00:2::2"];
const SOURCES: [&str; 2] = ["192.0.2.1", "fd00:1::1"];
const PROXY_ID: &str = "00000000-0000-4000-8000-000000000001";

struct Flow {
    tcp: TcpStream,
    udp: UdpSocket,
}

impl Flow {
    async fn connect(target: SocketAddr, source: Option<IpAddr>) -> io::Result<Self> {
        let bind = Self::bind_address(target, source);
        let tcp = if target.is_ipv6() {
            tokio::net::TcpSocket::new_v6()?
        } else {
            tokio::net::TcpSocket::new_v4()?
        };
        tcp.bind(bind)?;
        let tcp = tokio::time::timeout(Duration::from_secs(3), tcp.connect(target))
            .await
            .map_err(|error| io::Error::other(format!("TCP connect {target}: {error}")))??;
        let udp = UdpSocket::bind(bind).await?;
        udp.connect(target).await?;
        let mut flow = Self { tcp, udp };
        flow.exchange().await?;
        Ok(flow)
    }
    fn bind_address(target: SocketAddr, source: Option<IpAddr>) -> SocketAddr {
        let ip = match source {
            Some(ip) => ip,
            None if target.is_ipv6() => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            None => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        };
        SocketAddr::new(ip, 0)
    }

    async fn exchange(&mut self) -> io::Result<()> {
        const PAYLOAD: &[u8] = b"native-route-fallback";
        self.tcp.write_all(PAYLOAD).await?;
        let mut bytes = [0; PAYLOAD.len()];
        tokio::time::timeout(Duration::from_secs(3), self.tcp.read_exact(&mut bytes))
            .await
            .map_err(|error| io::Error::other(format!("TCP payload: {error}")))??;
        assert_eq!(&bytes, PAYLOAD);
        self.udp.send(PAYLOAD).await?;
        let length = tokio::time::timeout(Duration::from_secs(3), self.udp.recv(&mut bytes))
            .await
            .map_err(|error| io::Error::other(format!("UDP payload: {error}")))??;
        assert_eq!(&bytes[..length], PAYLOAD);
        Ok(())
    }
}

pub(super) async fn proxy_delivery() -> io::Result<()> {
    ownership().await?;
    noncapture().await?;
    virtual_dns().await?;
    let (targets, echoes) = start_echoes()?;
    let (mut proxy, proxies) = start_proxy()?;
    let mut output = tokio::io::BufReader::new(proxy.stdout.take().unwrap());
    wait_for_proxy(&mut output).await?;
    exercise_missing_defaults(&targets, &proxies).await?;
    proxy.kill().await?;
    proxy.wait().await?;
    drop(echoes);
    Ok(())
}

type EchoTasks = Vec<AbortOnDropHandle<()>>;
fn start_echoes() -> io::Result<(Vec<SocketAddr>, EchoTasks)> {
    let mut echoes = Vec::new();
    let mut targets = Vec::new();
    for address in TARGETS {
        let (tcp, udp) = in_peer(move || {
            let tcp = std::net::TcpListener::bind((address, 0))?;
            let udp = std::net::UdpSocket::bind(tcp.local_addr()?)?;
            tcp.set_nonblocking(true)?;
            udp.set_nonblocking(true)?;
            Ok((tcp, udp))
        })?;
        targets.push(tcp.local_addr()?);
        let tcp = TcpListener::from_std(tcp)?;
        let udp = UdpSocket::from_std(udp)?;
        echoes.push(AbortOnDropHandle::new(tokio::spawn(echo_tcp(tcp))));
        echoes.push(AbortOnDropHandle::new(tokio::spawn(echo_udp(udp))));
    }
    Ok((targets, echoes))
}
async fn echo_tcp(tcp: TcpListener) {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        let (mut stream, _) = tcp.accept().await.unwrap();
        connections.spawn(async move {
            let (mut reader, mut writer) = stream.split();
            let _ = tokio::io::copy(&mut reader, &mut writer).await;
        });
    }
}
async fn echo_udp(udp: UdpSocket) {
    let mut bytes = [0; 4096];
    loop {
        let (length, peer) = udp.recv_from(&mut bytes).await.unwrap();
        udp.send_to(&bytes[..length], peer).await.unwrap();
    }
}

fn start_proxy() -> io::Result<(tokio::process::Child, [String; 2])> {
    let port = in_peer(|| {
        std::net::TcpListener::bind("192.0.2.2:0")?
            .local_addr()
            .map(|address| address.port())
    })?;
    let path = "/run/fallback-proxy.json";
    let proxies = [format!("192.0.2.2:{port}"), format!("[fd00:1::2]:{port}")];
    write_proxy(path, &proxies)?;
    let proxy = tokio::process::Command::new("ip")
        .args(["netns", "exec", "peer"])
        .arg(std::env::current_exe()?)
        .env("BLAZECORE_MANAGED_PROCESS_CONFIG", path)
        .args(KERNEL_TEST_ARGS)
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    Ok((proxy, proxies))
}

fn write_proxy(path: &str, proxies: &[String; 2]) -> io::Result<()> {
    let inbounds: serde_json::Map<String, serde_json::Value> = proxies
        .iter()
        .enumerate()
        .map(|(index, address)| {
            (
                format!("fallback-{index}"),
                json!({
                    "listen":address, "protocol":{"type":"vless","user_id":PROXY_ID},
                    "routing":"allow-all-direct"
                }),
            )
        })
        .collect();
    std::fs::write(path, json!({"version":1,"inbounds":inbounds}).to_string())?;
    Ok(())
}

async fn wait_for_proxy(
    output: &mut tokio::io::BufReader<tokio::process::ChildStdout>,
) -> io::Result<()> {
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut line = String::new();
        loop {
            line.clear();
            if output.read_line(&mut line).await? == 0 {
                return Err(io::Error::other("fallback proxy exited before readiness"));
            }
            if line.contains("Servers ready") {
                return Ok(());
            }
        }
    })
    .await??;
    Ok(())
}

async fn exercise_missing_defaults(
    targets: &[SocketAddr],
    proxies: &[String; 2],
) -> io::Result<()> {
    for missing in [[false, true], [true, false], [true, true]] {
        for redirect in [false, true] {
            remove_native_defaults(missing)?;
            let proxy_address = if missing[1] { &proxies[0] } else { &proxies[1] };
            let result = capture_without_defaults(targets, proxy_address, missing, redirect).await;
            restore_native_defaults(missing)?;
            result.map_err(|error| {
                io::Error::other(format!(
                    "missing native defaults {missing:?}, REDIRECT={redirect}: {error}"
                ))
            })?;
        }
    }
    Ok(())
}

fn remove_native_defaults(missing: [bool; 2]) -> io::Result<()> {
    for ((family, _), missing) in NATIVE.into_iter().zip(missing) {
        if missing {
            run("ip", &[family, "route", "del", "default"])?;
        }
    }
    Ok(())
}

fn restore_native_defaults(missing: [bool; 2]) -> io::Result<()> {
    for ((family, gateway), missing) in NATIVE.into_iter().zip(missing) {
        if missing {
            run("ip", &[family, "route", "add", "default", "via", gateway])?;
        }
    }
    Ok(())
}

mod noncapture;
mod ownership;
mod virtual_dns;
use noncapture::noncapture;
use ownership::ownership;
use virtual_dns::virtual_dns;
async fn start_fallback(
    ingress: &Ingress,
    config: &crate::config::ResolvedTunConfig,
    resources: &Arc<ResourceScope>,
) -> io::Result<Vec<TunTask>> {
    let mut tasks = Vec::new();
    let clients =
        ingress::TestClients::new(Arc::new(crate::resolver::NativeResolver::new()), resources);
    ingress.start(config, clients, None, &mut tasks).await?;
    Ok(tasks)
}
async fn capture_without_defaults(
    targets: &[SocketAddr],
    proxy: &str,
    missing: [bool; 2],
    redirect: bool,
) -> io::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let mut config = serde_json::to_value(configuration(redirect))?;
    config["rules"] = json!([{
        "masks": ["0.0.0.0/0", "::/0"], "action": "allow",
        "client_chain": {"address": proxy, "protocol": {"type": "vless", "user_id": PROXY_ID}}
    }]);
    let (config, spec) = validated_configuration(serde_json::from_value(config)?)?;
    let mut session = Session::prepare(spec, &resources).await?;
    session.prepare_network().await?;
    let ingress = session.ingress().unwrap();
    let tasks = start_fallback(&ingress, &config, &resources).await?;
    quiescent_capture_rejected(&session).await?;
    session.activate().await?;
    let mut flows = connect_fallback_flows(&session, targets, missing).await?;
    exercise_default_route_changes(&mut session, targets, missing, &mut flows).await?;
    assert_fallback_redirect_counts(&session).await?;
    drop(flows);
    restart_capture_and_close(&mut session, targets[0], tasks).await
}

async fn connect_fallback_flows(
    session: &Session,
    targets: &[SocketAddr],
    missing: [bool; 2],
) -> io::Result<Vec<Flow>> {
    let mut flows = Vec::new();
    for (family, target) in targets.iter().copied().enumerate() {
        for source in [None, Some(SOURCES[family].parse().unwrap())] {
            let flow = Flow::connect(target, source).await.map_err(|error| {
                io::Error::other(format!("destination {target}, source {source:?}: {error}"))
            })?;
            if missing[family] && source.is_none() {
                let local = flow.tcp.local_addr().unwrap().ip();
                let addresses = &session.record.spec.addresses;
                assert!(addresses.iter().any(|network| network.contains(local)));
            }
            flows.push(flow);
        }
    }
    Ok(flows)
}

async fn exercise_default_route_changes(
    session: &mut Session,
    targets: &[SocketAddr],
    missing: [bool; 2],
    flows: &mut Vec<Flow>,
) -> io::Result<()> {
    for restored in [true, false] {
        change_missing_gateways(missing, restored)?;
        session.reconcile().await?;
        for flow in flows.iter_mut() {
            flow.exchange().await?;
        }
        if restored {
            for target in targets.iter().copied() {
                flows.push(Flow::connect(target, None).await?);
            }
        }
    }
    Ok(())
}

fn change_missing_gateways(missing: [bool; 2], restored: bool) -> io::Result<()> {
    for ((family, gateway), missing) in NATIVE.into_iter().zip(missing) {
        if missing {
            let operation = if restored { "add" } else { "del" };
            run(
                "ip",
                &[family, "route", operation, "default", "via", gateway],
            )?;
        }
    }
    Ok(())
}

async fn assert_fallback_redirect_counts(session: &Session) -> io::Result<()> {
    let counts = redirect_counts(session).await?;
    for (count, port) in counts.into_iter().zip(session.redirect_ports) {
        if port.is_some() {
            assert!(count.unwrap() > 0);
        } else {
            assert!(count.is_none());
        }
    }
    Ok(())
}

async fn restart_capture_and_close(
    session: &mut Session,
    target: SocketAddr,
    tasks: Vec<TunTask>,
) -> io::Result<()> {
    session.deactivate().await?;
    quiescent_capture_rejected(session).await?;
    session.activate().await?;
    Flow::connect(target, None).await?;
    session.deactivate().await?;
    stop_ingress_tasks(tasks).await;
    session.close().await?;
    assert_no_owned_firewall()?;
    for family in ["-4", "-6"] {
        assert!(!run("ip", &[family, "rule", "show"])?.contains("32768:"));
    }
    Ok(())
}

async fn stop_ingress_tasks(tasks: Vec<TunTask>) {
    for mut task in tasks {
        task.request_stop();
        let _ = task.wait().await;
    }
}
