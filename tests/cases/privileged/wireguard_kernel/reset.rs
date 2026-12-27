use super::*;

pub(super) async fn reset_half_open() -> io::Result<()> {
    let reservation = std::net::UdpSocket::bind("0.0.0.0:0")?;
    let port = reservation.local_addr()?.port();
    let kernel = KernelPeer::start(
        true,
        KernelLink {
            mtu: 1408,
            psk: true,
        },
        port,
    )?;
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await?;
    let target = SocketAddr::new("10.88.0.1".parse().unwrap(), listener.local_addr()?.port());
    let (_process, _ports) = start_limited(reservation, port).await?;
    check_reset(&listener, target, &kernel).await
}

async fn start_limited(
    reservation: std::net::UdpSocket,
    port: u16,
) -> io::Result<(Process, PortHelper)> {
    let mut ports = PortHelper::new();
    let (_, entry) = ports.get_localhost_listener_port();
    let mut endpoint = config::server(port);
    endpoint["protocol"]["resource_limits"] = json!({"max_tcp_connections": 1});
    let mut socks = config::socks(entry);
    socks["rules"] = json!("allow-all-direct");
    drop(reservation);
    let process =
        start_blazecore_server(&serde_json::to_string(&json!([endpoint, socks])).unwrap())?;
    ports.wait_for_all_ports().await?;
    Ok((process, ports))
}

fn probe_half_open(source_port: u16, target: SocketAddr) -> io::Result<()> {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::io::Read;

    let mut raw = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::TCP))?;
    raw.bind(&SocketAddr::from(([10, 77, 0, 2], 0)).into())?;
    raw.set_header_included_v4(true)?;
    raw.set_read_timeout(Some(Duration::from_secs(5)))?;
    let syn = build_syn(source_port, target)?;
    raw.send_to(&syn, &target.into())?;
    let mut bytes = [0; 1500];
    let len = raw.read(&mut bytes)?;
    let ip = smoltcp::wire::Ipv4Packet::new_checked(&bytes[..len]).map_err(io::Error::other)?;
    let tcp = smoltcp::wire::TcpPacket::new_checked(ip.payload()).map_err(io::Error::other)?;
    assert_eq!(tcp.dst_port(), source_port);
    assert!(tcp.syn() && tcp.ack());
    // No kernel TCP socket owns the raw SYN, so Linux resets the received SYN-ACK.
    Ok(())
}

fn build_syn(source_port: u16, target: SocketAddr) -> io::Result<Vec<u8>> {
    let mut syn = Vec::new();
    etherparse::PacketBuilder::ipv4([10, 77, 0, 2], [10, 88, 0, 1], 64)
        .tcp(source_port, target.port(), 1000, 65535)
        .syn()
        .write(&mut syn, &[])
        .map_err(io::Error::other)?;
    Ok(syn)
}

async fn check_reset(
    listener: &tokio::net::TcpListener,
    target: SocketAddr,
    kernel: &KernelPeer,
) -> io::Result<()> {
    let source_port = {
        let reservation = std::net::TcpListener::bind("10.77.0.2:0")?;
        reservation.local_addr()?.port()
    };
    let before = kernel.counters()?;
    let probe = tokio::task::spawn_blocking(move || probe_half_open(source_port, target));
    probe.await.map_err(io::Error::other)??;
    let mut stream = TcpStream::connect(target).await?;
    let (mut upstream, _) = listener.accept().await?;
    stream.write_all(b"after reset").await?;
    let mut data = [0; 11];
    upstream.read_exact(&mut data).await?;
    upstream.write_all(&data).await?;
    stream.read_exact(&mut data).await?;
    assert_eq!(&data, b"after reset");
    assert!(futures::FutureExt::now_or_never(listener.accept()).is_none());
    kernel.assert_transfer(before, data.len())
}
