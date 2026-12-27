use super::*;
type DnsTranscript = Arc<parking_lot::Mutex<Vec<(String, bool)>>>;

pub(super) struct DnsMode {
    pub(super) redirect: bool,
    pub(super) ipv6: bool,
}
pub(super) async fn managed_dns_egress(mode: DnsMode) -> io::Result<()> {
    let DnsMode { redirect, ipv6 } = mode;
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (remote, target, dns_target) = dns_targets(ipv6);
    let (port, observed, _dns, _echo) = start_managed_dns_peer(remote).await?;
    let hostname = format!("bootstrap-{redirect}-{ipv6}.test");
    let (config, spec) = managed_dns_configuration(redirect, remote, target, &hostname, port)?;
    let mut session = prepared_session(spec, &resources).await?;
    let (_registry, mut tasks) = start_managed_dns_capture(&session, &config, &resources).await?;
    session.activate().await?;
    check_managed_bootstrap(target, port, &hostname, &observed).await?;
    check_managed_dns_modes(&session, mode, dns_target, &observed).await?;
    session.deactivate().await?;
    stop_fixture_tasks(&mut tasks).await;
    session.close().await?;
    Ok(())
}

async fn start_managed_dns_peer(
    remote: std::net::IpAddr,
) -> io::Result<(
    u16,
    DnsTranscript,
    AbortOnDropHandle<()>,
    AbortOnDropHandle<()>,
)> {
    let (udp, tcp, echo) = in_peer(move || {
        let udp = std::net::UdpSocket::bind((remote, 53))?;
        let tcp = std::net::TcpListener::bind((remote, 53))?;
        let echo = std::net::TcpListener::bind((remote, 0))?;
        udp.set_nonblocking(true)?;
        tcp.set_nonblocking(true)?;
        echo.set_nonblocking(true)?;
        Ok((udp, tcp, echo))
    })?;
    let udp = tokio::net::UdpSocket::from_std(udp)?;
    let tcp = tokio::net::TcpListener::from_std(tcp)?;
    let echo = tokio::net::TcpListener::from_std(echo)?;
    let port = echo.local_addr()?.port();
    let observed = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let dns = spawn_managed_dns_peer(udp, tcp, remote, observed.clone());
    let echo = AbortOnDropHandle::new(tokio::spawn(bootstrap_echo(echo)));
    Ok((port, observed, dns, echo))
}

fn managed_dns_reply(
    bytes: &[u8],
    tcp: bool,
    remote: std::net::IpAddr,
    transcript: &DnsTranscript,
) -> io::Result<Vec<u8>> {
    let mut reply = Message::from_vec(bytes)
        .map_err(io::Error::other)?
        .into_response();
    let query = reply.queries[0].clone();
    let name = query.name().to_ascii();
    transcript.lock().push((name.clone(), tcp));
    if !tcp && !name.starts_with("udp-only-") {
        reply.metadata.truncation = true;
    } else {
        let data = answer_data(query.query_type(), remote, tcp);
        if let Some(data) = data {
            reply.add_answer(Record::from_rdata(query.name().clone(), 0, data));
        }
    }
    reply.to_vec().map_err(io::Error::other)
}

fn spawn_managed_dns_peer(
    udp: tokio::net::UdpSocket,
    tcp: tokio::net::TcpListener,
    remote: std::net::IpAddr,
    observed: DnsTranscript,
) -> AbortOnDropHandle<()> {
    AbortOnDropHandle::new(tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        let mut bytes = [0; 4096];
        loop {
            tokio::select! {
                _packet = udp.recv_from(&mut bytes) => {
                    let (length, peer) = _packet.unwrap();
                    let answer = managed_dns_reply(&bytes[..length], false, remote, &observed).unwrap();
                    udp.send_to(&answer, peer).await.unwrap();
                }
                _connection = tcp.accept() => {
                    let (stream, _) = _connection.unwrap();
                    connections.spawn(serve_managed_dns_tcp(stream, remote, observed.clone()));
                }
                _result = connections.join_next(), if !connections.is_empty() => {
                    _result.unwrap().unwrap();
                }
            }
        }
    }))
}

async fn serve_managed_dns_tcp(
    mut stream: tokio::net::TcpStream,
    remote: std::net::IpAddr,
    observed: DnsTranscript,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    while let Ok(length) = stream.read_u16().await {
        let mut request = vec![0; usize::from(length)];
        stream.read_exact(&mut request).await.unwrap();
        let response = managed_dns_reply(&request, true, remote, &observed).unwrap();
        stream.write_u16(response.len() as u16).await.unwrap();
        stream.write_all(&response).await.unwrap();
    }
}

fn managed_dns_configuration(
    redirect: bool,
    remote: std::net::IpAddr,
    target: std::net::IpAddr,
    hostname: &str,
    port: u16,
) -> io::Result<(crate::config::ResolvedTunConfig, Spec)> {
    let mut config = serde_json::to_value(configuration(redirect))?;
    config["dns_hijack"] = json!(true);
    config["bootstrap_dns"] = json!([std::net::SocketAddr::new(remote, 53).to_string()]);
    config["rules"] = json!([
        {"masks": [format!("{target}/{}", if target.is_ipv6() { 128 } else { 32 })], "action": "allow",
         "override_address": format!("{hostname}:{port}")},
        {"masks": ["0.0.0.0/0", "::/0"], "action": "allow"}
    ]);
    validated_configuration(serde_json::from_value(config)?)
}

async fn start_managed_dns_capture(
    session: &Session,
    config: &crate::config::ResolvedTunConfig,
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<(crate::dns::DnsRegistry, Vec<TunTask>)> {
    let mut registry = managed_registry(session, resources).await?;
    let mut tasks = Vec::new();
    session
        .ingress()
        .unwrap()
        .start(
            config,
            ingress::TestClients::new(registry.get_or_create_default(), resources),
            Ingress::tcp_admission(config),
            &mut tasks,
        )
        .await?;
    Ok((registry, tasks))
}

async fn check_managed_bootstrap(
    target: std::net::IpAddr,
    port: u16,
    hostname: &str,
    observed: &DnsTranscript,
) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut stream = tokio::net::TcpStream::connect((target, port)).await?;
        stream.write_all(b"bootstrap").await?;
        let mut bytes = [0; 9];
        stream.read_exact(&mut bytes).await?;
        assert_eq!(&bytes, b"bootstrap");
        Ok::<(), io::Error>(())
    })
    .await??;
    for tcp in [false, true] {
        let observed = observed.lock();
        assert!(
            observed.contains(&(format!("{hostname}."), tcp)),
            "{observed:?}"
        );
    }
    Ok(())
}

async fn check_managed_dns_modes(
    session: &Session,
    DnsMode { redirect, ipv6 }: DnsMode,
    dns_target: std::net::IpAddr,
    observed: &DnsTranscript,
) -> io::Result<()> {
    for (label, tcp_client, transports) in [
        ("udp-only", false, vec![false]),
        ("fallback-udp", false, vec![false, true]),
        ("fallback-tcp", true, vec![false, true]),
    ] {
        let name = format!("{label}-{redirect}-{ipv6}.test.");
        let query = address_query(&name, ipv6);
        let request = query.to_vec().map_err(io::Error::other)?;
        let counts = redirect_counts(session).await?;
        let response = read_managed_dns_response(dns_target, tcp_client, &request).await?;
        check_answer(&response, query, transports.last() == Some(&true))?;
        check_transports(observed, &name, transports);
        if tcp_client {
            check_managed_dns_redirect(session, ipv6, counts).await?;
        }
    }
    check_local_txt(dns_target, observed, redirect).await
}

async fn check_local_txt(
    target: std::net::IpAddr,
    observed: &DnsTranscript,
    redirect: bool,
) -> io::Result<()> {
    for tcp in [false, true] {
        let name = format!("local-{tcp}-{redirect}.test.");
        let query = dns_query(&name, RecordType::TXT);
        let wire = query.to_vec().map_err(io::Error::other)?;
        let bytes = read_managed_dns_response(target, tcp, &wire).await?;
        let answer = checked_reply(&bytes, query)?;
        assert!(answer.answers.is_empty(), "{answer:?}");
        check_transports(observed, &name, vec![]);
    }
    Ok(())
}

async fn read_managed_dns_response(
    dns_target: std::net::IpAddr,
    tcp_client: bool,
    request: &[u8],
) -> io::Result<Vec<u8>> {
    tokio::time::timeout(Duration::from_secs(5), async {
        if tcp_client {
            read_dns_tcp((dns_target, 53), request).await
        } else {
            let socket = tokio::net::UdpSocket::bind(if dns_target.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            })
            .await?;
            socket.send_to(request, (dns_target, 53)).await?;
            let mut bytes = [0; 4096];
            let (length, source) = socket.recv_from(&mut bytes).await?;
            assert_eq!(source, std::net::SocketAddr::new(dns_target, 53));
            Ok(bytes[..length].to_vec())
        }
    })
    .await?
}

async fn read_dns_tcp(
    target: impl tokio::net::ToSocketAddrs,
    request: &[u8],
) -> io::Result<Vec<u8>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(target).await?;
    stream.write_u16(request.len() as u16).await?;
    stream.write_all(request).await?;
    let length = stream.read_u16().await?;
    let mut response = vec![0; usize::from(length)];
    stream.read_exact(&mut response).await?;
    Ok::<_, io::Error>(response)
}

async fn check_managed_dns_redirect(
    session: &Session,
    ipv6: bool,
    counts: [Option<u64>; 2],
) -> io::Result<()> {
    let family = usize::from(ipv6);
    let after = redirect_counts(session).await?;
    if session.redirect_ports[family].is_some() {
        assert!(after[family].unwrap() > counts[family].unwrap());
    } else {
        assert_eq!(
            after[family], None,
            "DNS fallback must have no REDIRECT rule"
        );
    }
    Ok(())
}

fn dns_targets(ipv6: bool) -> (std::net::IpAddr, std::net::IpAddr, std::net::IpAddr) {
    let remote: std::net::IpAddr = if ipv6 { "fd00:2::2" } else { "198.51.100.2" }
        .parse()
        .unwrap();
    let target: std::net::IpAddr = if ipv6 { "fd00:2::3" } else { "198.51.100.3" }
        .parse()
        .unwrap();
    let dns_target: std::net::IpAddr = if ipv6 { "fd00:2::53" } else { "198.51.100.53" }
        .parse()
        .unwrap();
    (remote, target, dns_target)
}
async fn bootstrap_echo(echo: tokio::net::TcpListener) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut stream, _) = echo.accept().await.unwrap();
    let mut bytes = [0; 9];
    stream.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"bootstrap");
    stream.write_all(&bytes).await.unwrap();
}
use hickory_resolver::proto::{
    op::{Message, Query, ResponseCode},
    rr::{Name, RData, Record, RecordType, rdata},
};
fn answer_data(kind: RecordType, remote: std::net::IpAddr, tcp: bool) -> Option<RData> {
    // A UDP success must be distinguishable from the TCP retry and bootstrap response.
    let address = if tcp {
        remote
    } else {
        udp_marker(remote.is_ipv6())
    };
    match (kind, address) {
        (RecordType::A, std::net::IpAddr::V4(address)) => Some(RData::A(rdata::A(address))),
        (RecordType::AAAA, std::net::IpAddr::V6(address)) => {
            Some(RData::AAAA(rdata::AAAA(address)))
        }
        _ => None,
    }
}
fn udp_marker(ipv6: bool) -> std::net::IpAddr {
    if ipv6 { "2001:db8::17" } else { "203.0.113.17" }
        .parse()
        .unwrap()
}

fn expected_address(kind: RecordType, tcp: bool) -> RData {
    let ipv6 = match kind {
        RecordType::A => false,
        RecordType::AAAA => true,
        _ => panic!("unexpected address query: {kind:?}"),
    };
    let address = if tcp {
        dns_targets(ipv6).0
    } else {
        udp_marker(ipv6)
    };
    match address {
        std::net::IpAddr::V4(ip) => RData::A(rdata::A(ip)),
        std::net::IpAddr::V6(ip) => RData::AAAA(rdata::AAAA(ip)),
    }
}

async fn managed_registry(
    session: &Session,
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<crate::dns::DnsRegistry> {
    let clock = Arc::default();
    let factory = crate::tcp::chain_builder::ClientTransportFactory::new(
        resources,
        crate::thread_util::WorkerCount::STANDALONE,
        &clock,
        session.egress(),
    );
    crate::dns::build_dns_registry_for_workers(
        Vec::new(),
        resources.limits(),
        None,
        crate::dns::TunProtection {
            endpoints: &[],
            protect_endpoints: false,
        },
        &factory,
    )
    .await
}
fn address_query(name: &str, ipv6: bool) -> Message {
    let kind = if ipv6 {
        RecordType::AAAA
    } else {
        RecordType::A
    };
    dns_query(name, kind)
}

fn dns_query(name: &str, kind: RecordType) -> Message {
    let mut query = Message::query();
    query.metadata.id = 123;
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
    query
}
fn checked_reply(response: &[u8], query: Message) -> io::Result<Message> {
    let reply = Message::from_vec(response).map_err(io::Error::other)?;
    assert_eq!(reply.metadata.id, query.metadata.id);
    assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
    assert_eq!(reply.queries, query.queries);
    assert!(!reply.metadata.truncation);
    Ok(reply)
}

fn check_answer(response: &[u8], query: Message, tcp: bool) -> io::Result<()> {
    let answer = expected_address(query.queries[0].query_type(), tcp);
    let reply = checked_reply(response, query)?;
    assert_eq!(reply.answers.len(), 1, "{reply:?}");
    assert_eq!(reply.answers[0].data, answer);
    Ok(())
}
fn check_transports(observed: &DnsTranscript, name: &str, transports: Vec<bool>) {
    let seen: Vec<_> = observed
        .lock()
        .iter()
        .filter(|(question, _)| question == name)
        .map(|(_, tcp)| *tcp)
        .collect();
    assert_eq!(seen, transports);
}
