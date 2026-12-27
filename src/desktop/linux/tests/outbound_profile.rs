use std::{
    collections::BTreeMap,
    io::{self, IoSliceMut},
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

use parking_lot::Mutex;
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Notify,
    time::timeout,
};

use crate::{
    anti_dpi_probe::sample_quic_socket,
    config::{ResolvedConfig, create_server_configs},
    control::probes::{BodySampling, HttpByteRange},
    resolver::NativeResolver,
    resources::test_support::new_scope,
    sniff::{QuicVersion, udp::quic_initial_envelope},
};

use super::{
    Ingress, Session, Spec, assert_no_owned_firewall, configuration, in_peer,
    process_capture_rules, stop_fixture_tasks,
};

const PEER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);
const NATIVE_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const HOST: &str = "profile.test";
const REPLY: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npeer";
const DEADLINE: Duration = Duration::from_secs(5);
const H3_HOST: &str = "managed-h3.test";
const H3_PATH: &str = "/managed";
const PROBE_PATH: &str = "/probe";
const H3_BODY: &[u8] = b"managed TUN HTTP/3";
const PROBE_BODY: &[u8] = b"verified local HTTP/3 probe";
const H3_END: u64 = H3_BODY.len() as u64 - 1;

pub(super) fn should_run(redirect: bool, shutdown_signal: libc::c_int) -> bool {
    !redirect
        && shutdown_signal == libc::SIGTERM
        && [
            "BLAZECORE_MANAGED_IPV6_DEFAULT_DISABLED",
            "BLAZECORE_MANAGED_IPV6_LOOPBACK_DISABLED",
            "BLAZECORE_MANAGED_IPV6_LOOPBACK_MISSING",
        ]
        .iter()
        .all(|name| std::env::var(name).as_deref() == Ok("0"))
}

fn profile_reload_document(base: &Value, tcp_port: u16, quic_port: u16, profiled: bool) -> Value {
    let mut tun = base.as_object().unwrap().clone();
    tun.remove("rules");
    tun.insert("sniff".into(), json!(true));
    let rules = profile_rules(tcp_port, quic_port, profiled);
    json!({
        "version":1,
        "settings":{"anti_dpi_profiles":{
            "peer-host":{"strategy":"http_host_case","host_spelling":"hOsT"},
            "peer-quic":{"strategy":"quic_initial_repeat","max_initial_datagrams":1,"repeat_copies":1}
        }},
        "inbounds":{"capture":{"tun":tun,"routing":"main"}},
        "outbounds":{"direct":{"protocol":{"type":"direct"}}},
        "routing":{"main":{"rules":rules,"default":{"type":"route","target":"direct"}}}
    })
}

fn profile_rules(tcp_port: u16, quic_port: u16, profiled: bool) -> Vec<Value> {
    let mut route = json!({
        "match": {"all": [
            {"protocol": "http"}, {"domain": [HOST]},
            {"destination_port": [tcp_port]},
        ]},
        "action":{"type":"route","target":"direct"},
    });
    let mut rules = Vec::new();
    if profiled {
        route["anti_dpi"] = json!("peer-host");
        rules.push(json!({
            "match": {"all": [
                {"network": "udp"}, {"protocol": "quic"}, {"ip_cidr": [format!("{PEER}/32")]},
                {"destination_port": [quic_port]},
            ]},
            "action":{"type":"route","target":"direct"}, "anti_dpi": "peer-quic",
        }));
    }
    rules.push(route);
    rules
}

#[test]
fn profile_reload_document_compiles_in_both_modes() {
    let mut base = serde_json::to_value(super::configuration(false)).unwrap();
    base["rules"] = json!([{"action":"allow", "override_address":"127.0.0.1:8080"}]);
    for profiled in [true, false] {
        let config = profile_reload_document(&base, 8080, 8443, profiled);
        crate::config::load_config_str(&config.to_string()).unwrap();
    }
}

pub(super) struct Fixture {
    tcp: TcpListener,
    udp: UdpSocket,
    configured_h3: H3Peer,
}

impl Fixture {
    pub(super) fn prepare() -> io::Result<Self> {
        let (tcp, udp) = in_peer(|| {
            let tcp = std::net::TcpListener::bind((PEER, 0))?;
            let udp = std::net::UdpSocket::bind(tcp.local_addr()?)?;
            tcp.set_nonblocking(true)?;
            udp.set_nonblocking(true)?;
            Ok((tcp, udp))
        })?;
        Ok(Self {
            tcp: TcpListener::from_std(tcp)?,
            udp: UdpSocket::from_std(udp)?,
            configured_h3: http3_peer(H3_HOST)?,
        })
    }

    pub(super) fn write_config(&self, path: &str, base: &Value, profiled: bool) -> io::Result<()> {
        let config = profile_reload_document(
            base,
            self.tcp.local_addr()?.port(),
            self.configured_h3.endpoint.local_addr()?.port(),
            profiled,
        );
        let document = config.to_string();
        crate::config::load_config_str(&document)?;
        std::fs::write(path, document)
    }

    pub(super) async fn exchange(&self, profiled: bool) -> io::Result<()> {
        let before = capture_counters()?;
        timeout(DEADLINE, self.exchange_tcp(profiled)).await??;
        if profiled {
            timeout(DEADLINE, self.exchange_udp()).await??;
        }
        let after = capture_counters()?;
        assert!(after[0] > before[0], "HTTP phase bypassed the managed TUN");
        assert_eq!(after[1], before[1], "Direct egress was captured again");
        if profiled {
            exchange_http3(&self.configured_h3, 2, false).await?;
            eprintln!("managed TUN configured HTTP/3 and one unchanged Initial copy verified");
        } else {
            exchange_http3(&http3_peer(H3_HOST)?, 1, false).await?;
            eprintln!("managed TUN ordinary HTTP/3 range and peer verified");
        }
        Ok(())
    }

    async fn exchange_tcp(&self, profiled: bool) -> io::Result<()> {
        let target = self.tcp.local_addr()?;
        let request = |field| {
            format!("GET /managed HTTP/1.1\r\n{field}: {HOST}\r\nConnection: close\r\n\r\n")
        };
        let expected = request(if profiled { "hOsT" } else { "Host" });
        tokio::try_join!(Self::send_http(target, request("Host")), async {
            let (mut stream, source) = self.tcp.accept().await?;
            assert_eq!(source.ip(), NATIVE_ADDRESS);
            let mut bytes = vec![0; expected.len()];
            stream.read_exact(&mut bytes).await?;
            assert_eq!(bytes, expected.as_bytes());
            stream.write_all(REPLY).await
        },)?;
        Ok(())
    }
    async fn send_http(target: SocketAddr, request: String) -> io::Result<()> {
        let mut stream = TcpStream::connect(target).await?;
        stream.write_all(request.as_bytes()).await?;
        let mut bytes = vec![0; REPLY.len()];
        stream.read_exact(&mut bytes).await?;
        assert_eq!(bytes, REPLY);
        Ok::<_, io::Error>(())
    }

    async fn exchange_udp(&self) -> io::Result<()> {
        let client = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
        let target = self.udp.local_addr()?;
        let payload = b"unprofiled udp";
        let mut bytes = [0; 32];
        client.send_to(payload, target).await?;
        let (length, source) = self.udp.recv_from(&mut bytes).await?;
        assert_eq!(source.ip(), NATIVE_ADDRESS);
        assert_eq!(&bytes[..length], payload);
        self.udp.send_to(payload, source).await?;
        let (length, source) = client.recv_from(&mut bytes).await?;
        assert_eq!(source, SocketAddr::new(PEER.into(), target.port()));
        assert_eq!(&bytes[..length], payload);
        Ok(())
    }
}

pub(super) async fn automatic_http3() -> io::Result<()> {
    let peer = http3_peer(&PEER.to_string())?;
    let tun = probe_tun(peer.endpoint.local_addr()?)?;
    let validated = create_server_configs(serde_json::from_value(json!([
        {"pem": "probe-ca", "data": peer.ca_pem},
        {"global_settings": {"anti_dpi_profiles": {
            "peer-quic": {"strategy": "quic_initial_repeat"},
        }}},
        tun,
    ]))?)?;
    let spec = Spec::from_resolved_configs(&validated.configs)?.unwrap();
    let [ResolvedConfig::TunServer(config)] = validated.configs.as_slice() else {
        return Err(io::Error::other("expected one managed TUN configuration"));
    };
    exercise_probe(&peer, spec, config).await?;
    assert_no_owned_firewall()?;
    eprintln!("managed TUN automatic HTTP/3 probe and application flow verified");
    Ok(())
}
fn probe_tun(target: SocketAddr) -> io::Result<Value> {
    let mut tun = serde_json::to_value(configuration(false))?;
    tun["sniff"] = json!(true);
    tun["rules"] = json!([{
        "match": {"all": [
            {"network": "udp"}, {"protocol": "quic"}, {"ip_cidr": [format!("{PEER}/32")]},
            {"destination_port": [target.port()]},
        ]},
        "action":{"type":"route","target":"direct"},
        "anti_dpi_auto": {
            "target": format!("https://{target}{PROBE_PATH}"),
            "transport": "http3",
            "profiles": ["peer-quic"],
            "ca_pem": "probe-ca",
        },
    }, "block-all"]);
    Ok(tun)
}
async fn exercise_probe(
    peer: &H3Peer,
    spec: Spec,
    config: &crate::config::ResolvedTunConfig,
) -> io::Result<()> {
    let resources = new_scope(Default::default());
    let mut session = Session::prepare(spec, &resources).await?;
    let mut tasks = Vec::new();
    let result = activate_probe(peer, &mut session, config, &resources, &mut tasks).await;
    let deactivated = session.deactivate().await;
    stop_fixture_tasks(&mut tasks).await;
    let closed = session.close().await;
    result?;
    deactivated?;
    closed
}
async fn activate_probe(
    peer: &H3Peer,
    session: &mut Session,
    config: &crate::config::ResolvedTunConfig,
    resources: &Arc<crate::resources::ResourceScope>,
    tasks: &mut Vec<crate::tun::TunTask>,
) -> io::Result<()> {
    session.prepare_network().await?;
    let ingress = session.ingress().unwrap();
    let clients = super::ingress::TestClients::new(Arc::new(NativeResolver::new()), resources);
    ingress
        .start(config, clients, Ingress::tcp_admission(config), tasks)
        .await?;
    session.activate().await?;
    exchange_http3(peer, 2, true).await
}

mod http3;
use http3::{H3Peer, exchange_http3, http3_peer};
fn capture_counters() -> io::Result<[u64; 2]> {
    let rules = process_capture_rules()?;
    let packets = |chain: &str, label: &str| counter(&rules, chain, label);
    Ok([
        packets("capture", ":mark")?,
        packets("output", ":recursive-egress")?,
    ])
}
fn counter(rules: &[Value], chain: &str, label: &str) -> io::Result<u64> {
    rules
        .iter()
        .find(|rule| {
            rule["chain"] == chain
                && rule["comment"]
                    .as_str()
                    .is_some_and(|comment| comment.ends_with(label))
        })
        .and_then(|rule| {
            rule["expr"]
                .as_array()?
                .iter()
                .find_map(|expr| expr["counter"]["packets"].as_u64())
        })
        .ok_or_else(|| io::Error::other(format!("missing managed TUN counter {label}")))
}
