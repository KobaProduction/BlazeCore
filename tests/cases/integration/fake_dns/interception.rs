use super::*;

pub(super) async fn non_dns_case(enabled: bool, payload: &[u8]) -> Result<()> {
    let tcp = tokio::net::TcpListener::bind("0.0.0.0:0").await?;
    let echo_port = tcp.local_addr()?.port();
    let udp = tokio::net::UdpSocket::bind(("0.0.0.0", echo_port)).await?;
    let upstream = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
    let calls = Arc::new(AtomicUsize::new(0));
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(tcp_echo(tcp, calls.clone()));
    tasks.spawn(udp_echo(udp, calls.clone()));
    let mut ports = PortHelper::new();
    let (_, port) = ports.get_localhost_listener_port();
    let config = intercept_config(enabled, port, echo_port, &upstream)?;
    let (_process, _config) = start_blazecore_server(&config.to_string())?;
    ports.wait_for_all_ports().await?;
    check_tcp(port, enabled, payload).await?;
    check_udp(port, enabled, payload).await?;
    assert_interception(&calls, enabled, &upstream).await
}

async fn assert_interception(
    calls: &AtomicUsize,
    enabled: bool,
    upstream: &tokio::net::UdpSocket,
) -> Result<()> {
    assert_eq!(calls.load(Ordering::SeqCst), if enabled { 0 } else { 2 });
    assert!(
        tokio::time::timeout(Duration::from_millis(20), upstream.recv(&mut [0; 2048]))
            .await
            .is_err()
    );
    Ok(())
}

pub(super) async fn tcp_echo(tcp: tokio::net::TcpListener, count: Arc<AtomicUsize>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    loop {
        let (mut stream, _) = tcp.accept().await.unwrap();
        count.fetch_add(1, Ordering::SeqCst);
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        stream.write_all(&bytes).await.unwrap();
    }
}

pub(super) async fn udp_echo(udp: tokio::net::UdpSocket, count: Arc<AtomicUsize>) {
    let mut bytes = [0; 2048];
    loop {
        let (length, peer) = udp.recv_from(&mut bytes).await.unwrap();
        count.fetch_add(1, Ordering::SeqCst);
        udp.send_to(&bytes[..length], peer).await.unwrap();
    }
}

pub(super) fn intercept_config(
    enabled: bool,
    port: u16,
    echo_port: u16,
    upstream: &tokio::net::UdpSocket,
) -> Result<serde_json::Value> {
    let config = json!([{
        "address": format!("0.0.0.0:{port}"),
        "protocol": {"type":"socks", "udp_enabled":true},
        "sniff":true,
        "dns":{"fake_ip":enabled, "servers":format!("udp://127.0.0.1:{}", upstream.local_addr()?.port())},
        "rules":[
            {"mask":"sniff.invalid", "action":"allow", "override_address":format!("127.0.0.1:{echo_port}")},
            {"mask":"0.0.0.0/0", "action":"allow", "override_address":format!("127.0.0.1:{echo_port}")}
        ]
    }]);
    Ok(config)
}

pub(super) async fn check_tcp(port: u16, enabled: bool, payload: &[u8]) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
    super::super::plain_tcp_relay::request_to(&mut tcp, "socks", "127.0.0.1:53".parse()?, payload)
        .await?;
    tcp.shutdown().await?;
    let mut reply = Vec::new();
    tcp.read_to_end(&mut reply).await?;
    assert_eq!(reply, if enabled { vec![] } else { payload.to_vec() });
    Ok(())
}

pub(super) async fn check_udp(port: u16, enabled: bool, payload: &[u8]) -> Result<()> {
    let association = Socks5UdpAssociation::connect("127.0.0.1", port).await?;
    let target = SocksDestination::Ip("127.0.0.1:53".parse()?);
    if enabled {
        let request = encode_udp_datagram(&target, payload)?;
        association
            .socket()
            .send_to(&request, association.relay_addr())
            .await?;
        let query = question("recovered.example", RecordType::A);
        let reply = send(&association, target, &query).await?;
        assert_eq!(Message::from_vec(&reply)?.answers.len(), 1);
    } else {
        assert_eq!(send(&association, target, payload).await?, payload);
    }
    Ok(())
}
