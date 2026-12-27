use super::*;
pub(super) async fn interception_validation() -> io::Result<()> {
    let target = std::fs::canonicalize("/etc/resolv.conf")?;
    std::fs::write("/run/interception-resolv.conf", "nameserver 10.250.0.1\n")?;
    run(
        "mount",
        &[
            "--bind",
            "/run/interception-resolv.conf",
            target.to_str().unwrap(),
        ],
    )?;
    check_interception().await?;
    run("umount", &[target.to_str().unwrap()])?;
    Ok(())
}

pub(super) async fn dns_ready(record: &journal::Record) -> io::Result<()> {
    use hickory_resolver::proto::op::Message;
    // An empty question is rejected locally, without publishing fake answers or querying upstreams.
    let query = Message::query();
    let id = query.id;
    let query = query.to_vec().map_err(io::Error::other)?;
    for address in record.spec.dns_addresses()? {
        let endpoint = std::net::SocketAddr::new(address, 53);
        tokio::time::timeout(Duration::from_secs(5), check_endpoint(endpoint, &query, id))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("managed DNS endpoint {endpoint} is not ready"),
                )
            })??;
    }
    Ok(())
}

async fn check_interception() -> io::Result<()> {
    let mut configs = json!([
        {"dns_group":"fake", "dns_servers":"system", "fake_ip":true},
        {"device_name":"manual", "address":"10.250.0.1", "dns_hijack":true, "rules":"allow-all-direct"}
    ]);
    for fake in [false, true] {
        configs[0]["fake_ip"] = json!(fake);
        check_rejected(&configs, fake).await?;
    }
    Ok(())
}
async fn check_rejected(configs: &serde_json::Value, fake: bool) -> io::Result<()> {
    std::fs::write(
        "/run/interception-resolv.conf",
        format!(
            "nameserver {}\n",
            if fake { "198.18.0.2" } else { "10.250.0.1" }
        ),
    )?;
    let validated = crate::config::create_server_configs(serde_json::from_value(configs.clone())?)?;
    assert!(
        crate::dns::check_interception(
            &validated.configs,
            &validated.dns_groups,
            &crate::socket_util::EgressSockets::Standalone
        )
        .await
        .is_err()
    );
    Ok(())
}
async fn check_endpoint(endpoint: std::net::SocketAddr, query: &[u8], id: u16) -> io::Result<()> {
    let udp = tokio::net::UdpSocket::bind(if endpoint.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    })
    .await?;
    udp.connect(endpoint).await?;
    let mut bytes = vec![0; 4096];
    let length = probe(&udp, query, &mut bytes).await?;
    check_reply(&bytes[..length], id)?;
    probe_tcp(endpoint, query, id, bytes).await
}
pub(super) async fn probe(
    udp: &tokio::net::UdpSocket,
    query: &[u8],
    bytes: &mut [u8],
) -> io::Result<usize> {
    loop {
        udp.send(query).await?;
        if let Ok(result) =
            tokio::time::timeout(std::time::Duration::from_millis(200), udp.recv(bytes)).await
        {
            return result;
        }
    }
}
fn check_reply(bytes: &[u8], id: u16) -> io::Result<()> {
    use hickory_resolver::proto::op::{Message, MessageType, ResponseCode};
    let response = Message::from_vec(bytes).map_err(io::Error::other)?;
    if response.message_type != MessageType::Response
        || response.response_code != ResponseCode::FormErr
        || response.id != id
    {
        return Err(io::Error::other(
            "unexpected managed DNS readiness response",
        ));
    }
    Ok(())
}
async fn probe_tcp(
    endpoint: std::net::SocketAddr,
    query: &[u8],
    id: u16,
    mut bytes: Vec<u8>,
) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut tcp = tokio::net::TcpStream::connect(endpoint).await?;
    tcp.write_u16(query.len() as u16).await?;
    tcp.write_all(query).await?;
    let length = tcp.read_u16().await? as usize;
    bytes.resize(length, 0);
    tcp.read_exact(&mut bytes).await?;
    check_reply(&bytes, id)?;
    tcp.shutdown().await?;
    if tcp.read(&mut [0]).await? != 0 {
        return Err(io::Error::other(
            "unexpected trailing DNS readiness response",
        ));
    }
    Ok(())
}
