use super::*;
fn listener(address: &str, size: Option<usize>) -> std::io::Result<Socket> {
    EgressSockets::Standalone.udp_listener(address.parse().unwrap(), false, size)
}
#[test]
fn udp_buffer_requests_match_os_supported_sizes() {
    for size in [65536, 8 << 20] {
        let reference = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        let _ = reference.set_recv_buffer_size(size);
        let _ = reference.set_send_buffer_size(size);
        let socket = listener("0.0.0.0:0", Some(size)).unwrap();
        assert_eq!(
            socket.recv_buffer_size().unwrap(),
            reference.recv_buffer_size().unwrap()
        );
        assert_eq!(
            socket.send_buffer_size().unwrap(),
            reference.send_buffer_size().unwrap()
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn capped_udp_buffers_do_not_prevent_socket_use() {
    let receive_max = ceiling("rmem_max");
    let send_max = ceiling("wmem_max");
    let cap = receive_max.max(send_max);
    if cap >= 16 << 20 {
        // No allowed QUIC buffer request exceeds both of this host's ceilings.
        return;
    }
    let request = (cap + 1).max(8 << 20);
    let socket = listener("0.0.0.0:0", Some(request)).unwrap();
    assert_eq!(socket.recv_buffer_size().unwrap(), receive_max * 2);
    assert_eq!(socket.send_buffer_size().unwrap(), send_max * 2);
    ping_pong(socket);
}
#[cfg(target_os = "linux")]
fn ceiling(name: &str) -> usize {
    std::fs::read_to_string(format!("/proc/sys/net/core/{name}"))
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}
#[cfg(target_os = "linux")]
fn ping_pong(socket: Socket) {
    socket.set_nonblocking(false).unwrap();
    let server: std::net::UdpSocket = socket.into();
    let client = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let timeout = Some(std::time::Duration::from_secs(2));
    server.set_read_timeout(timeout).unwrap();
    client.set_read_timeout(timeout).unwrap();
    let address = SocketAddr::from(([127, 0, 0, 1], server.local_addr().unwrap().port()));
    client.send_to(b"ping", address).unwrap();
    let mut buffer = [0; 16];
    let (len, peer) = server.recv_from(&mut buffer).unwrap();
    assert_eq!(&buffer[..len], b"ping");
    server.send_to(b"pong", peer).unwrap();
    let (len, _) = client.recv_from(&mut buffer).unwrap();
    assert_eq!(&buffer[..len], b"pong");
}

#[test]
fn hostname_socket_fallback_is_limited_to_family_errors() {
    #[cfg(unix)]
    let unavailable = libc::EAFNOSUPPORT;
    #[cfg(windows)]
    let unavailable = 10047;
    let mut attempts = Vec::new();
    let socket = prefer_ipv6_socket(|ipv6| {
        attempts.push(ipv6);
        if ipv6 {
            Err(std::io::Error::from_raw_os_error(unavailable))
        } else {
            listener("0.0.0.0:0", None)
        }
    })
    .unwrap();
    assert_eq!(attempts, [true, false]);
    assert!(socket.local_addr().unwrap().as_socket().unwrap().is_ipv4());
    check_denied();
}
fn check_denied() {
    let mut attempts = Vec::new();
    let error = prefer_ipv6_socket(|ipv6| {
        attempts.push(ipv6);
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "denied",
        ))
    })
    .unwrap_err();
    assert_eq!(attempts, [true]);
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
}

#[tokio::test]
async fn hostname_socket_prefers_dual_stack_and_enforces_interface_binding() {
    let ipv6_available = match listener("[::]:0", None) {
        Ok(_) => true,
        Err(error) if ipv6_unavailable(&error) => false,
        Err(error) => panic!("IPv6 socket probe failed: {error}"),
    };
    let socket = new_hostname_udp_socket(None).unwrap();
    assert_eq!(socket.local_addr().unwrap().is_ipv6(), ipv6_available);
    assert!(new_hostname_udp_socket(Some("blazecore-missing-interface".into())).is_err());
}

#[tokio::test]
async fn ipv6_udp_listener_accepts_both_address_families() {
    let socket = match listener("[::]:0", None) {
        Ok(socket) => socket,
        Err(error) if ipv6_unavailable(&error) => return,
        Err(error) => panic!("IPv6 socket creation failed: {error}"),
    };
    assert!(!socket.only_v6().unwrap());
    let socket = into_tokio_udp_socket(socket).unwrap();
    let port = socket.local_addr().unwrap().port();
    for (bind, destination) in [
        ("127.0.0.1:0", format!("127.0.0.1:{port}")),
        ("[::1]:0", format!("[::1]:{port}")),
    ] {
        exchange(&socket, bind, destination).await;
    }
}
async fn exchange(socket: &tokio::net::UdpSocket, bind: &str, destination: String) {
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let peer = match tokio::net::UdpSocket::bind(bind).await {
            Ok(peer) => peer,
            Err(error) if bind == "[::1]:0" && ipv6_unavailable(&error) => return,
            Err(error) => panic!("UDP peer bind failed: {error}"),
        };
        peer.send_to(b"request", destination).await.unwrap();
        let mut buf = [0; 16];
        let (len, sender) = socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..len], b"request");
        socket.send_to(b"reply", sender).await.unwrap();
        let len = peer.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..len], b"reply");
    })
    .await
    .unwrap();
}
