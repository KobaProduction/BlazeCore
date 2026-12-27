use super::*;
use crate::tun::offload;
const CAPACITY: usize = offload::HEADER_LEN + offload::MAX_PACKET_LEN;
pub(super) fn offload_device(tun: &UnixDatagram) -> DirectDevice<UnixPacketIo> {
    DirectDevice::with_unix_device(
        tun.as_raw_fd(),
        1500,
        Framing {
            packet_information: false,
            offload: true,
        },
    )
}
fn endpoints(ipv6: bool) -> (SocketAddr, SocketAddr) {
    if ipv6 {
        (
            "[fd00::2]:1001".parse().unwrap(),
            "[fd00::3]:443".parse().unwrap(),
        )
    } else {
        (
            "192.0.2.1:1001".parse().unwrap(),
            "198.51.100.2:443".parse().unwrap(),
        )
    }
}
fn offload_pair() -> (UnixDatagram, UnixDatagram) {
    let (peer, tun) = UnixDatagram::pair().unwrap();
    // macOS defaults cannot hold a full offloaded datagram.
    socket2::SockRef::from(&tun)
        .set_send_buffer_size(CAPACITY)
        .unwrap();
    socket2::SockRef::from(&peer)
        .set_recv_buffer_size(CAPACITY)
        .unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    (peer, tun)
}
fn packet(src: SocketAddr, dst: SocketAddr, ack: Option<u32>) -> PacketBuffer {
    let builder = match (src.ip(), dst.ip()) {
        (std::net::IpAddr::V4(src), std::net::IpAddr::V4(dst)) => {
            etherparse::PacketBuilder::ipv4(src.octets(), dst.octets(), 64)
        }
        (std::net::IpAddr::V6(src), std::net::IpAddr::V6(dst)) => {
            etherparse::PacketBuilder::ipv6(src.octets(), dst.octets(), 64)
        }
        _ => unreachable!(),
    };
    let tcp = builder.tcp(1001, 443, if ack.is_some() { 102 } else { 101 }, 65535);
    let tcp = if let Some(ack) = ack {
        tcp.ack(ack)
    } else {
        tcp.syn()
    };
    let mut data = Vec::new();
    tcp.write(&mut data, b"").unwrap();
    PacketBuffer::copy_from_slice(&data)
}
pub(super) fn check_segmentation(ipv6: bool) {
    let (peer, tun) = offload_pair();
    let mut device = offload_device(&tun);
    let now = SmolInstant::from_millis(1);
    let (src, dst) = endpoints(ipv6);
    let mut iface = offload_interface(&mut device, now, dst);
    let mut sockets = SocketSet::new(vec![]);
    let wake = Wake::new().unwrap().0;
    let handle = create_tcp_connection(src, dst, &mut sockets, &wake, 65536).unwrap();
    let mut frame = vec![0; CAPACITY];
    device.store_packet(packet(src, dst, None));
    iface.poll(now, &mut device, &mut sockets);
    let ack = read_ack(&peer, &mut frame, ipv6);
    device.store_packet(packet(src, dst, Some(ack)));
    iface.poll(now, &mut device, &mut sockets);
    let socket = sockets.get_mut::<TcpSocket>(handle.handle);
    assert_eq!(socket.state(), TcpState::Established);
    socket.send_slice(&vec![23; 16001]).unwrap();
    iface.poll_egress(now, &mut device, &mut sockets);
    let n = peer.recv(&mut frame).unwrap();
    verify_segmentation(ipv6, &frame[..n], device.segmented_packets());
}
fn offload_interface(
    device: &mut DirectDevice<UnixPacketIo>,
    now: SmolInstant,
    dst: SocketAddr,
) -> Interface {
    let mut iface = Interface::new(InterfaceConfig::new(HardwareAddress::Ip), device, now);
    iface.update_ip_addrs(|addresses| {
        addresses.push(IpCidr::new(dst.ip().into(), 0)).unwrap();
    });
    iface
}
fn read_ack(peer: &UnixDatagram, frame: &mut [u8], ipv6: bool) -> u32 {
    let n = peer.recv(frame).unwrap();
    let ip_len = if ipv6 { 40 } else { 20 };
    let syn_ack = TcpPacket::new_checked(&frame[10 + ip_len..n]).unwrap();
    (syn_ack.seq_number().0 as u32).wrapping_add(1)
}
fn verify_segmentation(ipv6: bool, frame: &[u8], segmented: u64) {
    let n = frame.len();
    assert_eq!(frame[0], 1);
    if ipv6 {
        assert!(n <= 1510);
        assert_eq!(frame[1], 0);
        assert_eq!(segmented, 0);
    } else {
        assert!(n > 1510, "native segmentation not used: {n}");
        assert_eq!(frame[1], 1);
        assert_eq!(segmented, 1);
    }
}
pub(super) fn check_write(payload: [u8; 5], framed: bool) {
    let expected_header = if framed {
        packet_header(payload[0]).unwrap().to_vec()
    } else {
        Vec::new()
    };
    let expected_length = payload.len() + expected_header.len();
    retry(payload, framed, expected_header, expected_length);
    for length in 0..expected_length {
        let mut attempts = 0;
        let error = write_packet_with(&payload, framed, |_, _| {
            attempts += 1;
            Ok(length)
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WriteZero);
        assert_eq!(attempts, 1);
    }
    check_errors(payload, framed);
    write_packet_with(&[], framed, |_, _| panic!("empty packet write")).unwrap();
}
fn retry(payload: [u8; 5], framed: bool, expected_header: Vec<u8>, expected_length: usize) {
    let mut attempts = 0;
    write_packet_with(&payload, framed, |header, data| {
        assert_eq!(header, expected_header);
        assert_eq!(data, payload);
        attempts += 1;
        if attempts < 3 {
            Err(io::Error::from_raw_os_error(libc::EINTR))
        } else {
            Ok(expected_length)
        }
    })
    .unwrap();
    assert_eq!(attempts, 3);
}
fn check_errors(payload: [u8; 5], framed: bool) {
    for code in [libc::EAGAIN, libc::ENOBUFS, libc::EBADF, libc::EPIPE] {
        let mut attempts = 0;
        let result = write_packet_with(&payload, framed, |_, _| {
            attempts += 1;
            Err(io::Error::from_raw_os_error(code))
        });
        assert_eq!(attempts, 1);
        if matches!(code, libc::EBADF | libc::EPIPE) {
            assert_eq!(result.unwrap_err().raw_os_error(), Some(code));
        } else {
            result.unwrap();
        }
    }
}
