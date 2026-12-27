use super::*;

pub(super) async fn check_kernel_tcp_transfer(
    kernel: &KernelPeer,
    tcp_target: SocketAddr,
    socks_port: u16,
    TransferFamily {
        blazecore_server,
        ipv6,
    }: TransferFamily,
) -> io::Result<()> {
    let before = kernel.counters()?;
    let stream = if blazecore_server {
        let socket = if ipv6 {
            TcpSocket::new_v6()?
        } else {
            TcpSocket::new_v4()?
        };
        socket.connect(tcp_target).await?
    } else {
        connect(socks_port, tcp_target).await?
    };
    bulk_echo(stream).await?;
    kernel.assert_transfer(before, TCP_BYTES)
}

pub(super) async fn check_kernel_udp_transfer(
    kernel: &KernelPeer,
    udp_target: SocketAddr,
    socks_port: u16,
    route: TransferRoute,
    mtu: u16,
) -> io::Result<()> {
    let before = kernel.counters()?;
    let socket = UdpSocket::bind(if route.ipv6 { "[::]:0" } else { "0.0.0.0:0" }).await?;
    let association = if route.blazecore_server {
        None
    } else {
        Some(Socks5UdpAssociation::connect("127.0.0.1", socks_port).await?)
    };
    let udp_bytes = udp_series(&socket, association.as_ref(), udp_target, route, mtu).await?;
    kernel.assert_transfer(before, udp_bytes)
}

async fn check_kernel_udp_payload(
    socket: &UdpSocket,
    association: Option<&Socks5UdpAssociation>,
    target: SocketAddr,
    payload: &[u8],
    oversized_mtu: Option<u16>,
) -> io::Result<()> {
    let Some(association) = association else {
        return check_direct_kernel_udp(socket, target, payload).await;
    };
    if let Some(mtu) = oversized_mtu {
        check_oversized_kernel_udp(association, target, mtu).await;
    }
    assert_eq!(association.send_to(target, payload).await?, payload);
    Ok(())
}

async fn check_direct_kernel_udp(
    socket: &UdpSocket,
    target: SocketAddr,
    payload: &[u8],
) -> io::Result<()> {
    assert_eq!(socket.send_to(payload, target).await?, payload.len());
    let mut response = vec![0; payload.len() + 1];
    let (received_len, source) =
        timeout(Duration::from_secs(5), socket.recv_from(&mut response)).await??;
    assert_eq!(source, target);
    assert_eq!(&response[..received_len], payload);
    Ok(())
}

async fn check_oversized_kernel_udp(
    association: &Socks5UdpAssociation,
    target: SocketAddr,
    mtu: u16,
) {
    let error = association
        .send_to_with_timeout(
            blazecore_test_support::socks5::SocksDestination::Ip(target),
            &vec![0xff; usize::from(mtu)],
            Duration::from_millis(100),
        )
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

async fn udp_series(
    socket: &UdpSocket,
    association: Option<&Socks5UdpAssociation>,
    udp_target: SocketAddr,
    route: TransferRoute,
    mtu: u16,
) -> io::Result<usize> {
    let TransferRoute { chain, ipv6, .. } = route;
    let mut udp_bytes = 0;
    let ip_udp_overhead = if ipv6 { 48 } else { 28 };
    let payload_sizes = [1, 64, 1200, usize::from(mtu) - ip_udp_overhead];
    for sequence in 0..12 {
        let payload_len = payload_sizes[sequence % payload_sizes.len()];
        let payload = vec![sequence as u8; payload_len];
        check_kernel_udp_payload(
            socket,
            association,
            udp_target,
            &payload,
            (!chain && sequence == 1).then_some(mtu),
        )
        .await?;
        udp_bytes += payload_len;
    }
    Ok(udp_bytes)
}
