use super::*;
pub(super) fn check() {
    let ipv4 = "10.77.0.1".parse().unwrap();
    let ipv6 = "fd77::1".parse().unwrap();
    let addresses = [ipv6, ipv4, "10.77.0.3".parse().unwrap()];
    let target = "10.77.0.2:443".parse().unwrap();
    let mut sockets = SocketSet::new(vec![]);
    let handle = sockets.add(tcp_socket(4096));
    let tcp = HashMap::from([(handle, tcp_entry(ipv4, target))]);
    let local = SocketAddr::new(ipv4, FIRST_EPHEMERAL_PORT);
    let udp = HashMap::from([(local, udp_entry(local, target))]);
    let mut next_port = LAST_EPHEMERAL_PORT;
    assert_eq!(
        allocate_local(&addresses, target, &mut next_port, &tcp, &udp).unwrap(),
        SocketAddr::new(ipv4, FIRST_EPHEMERAL_PORT + 1),
    );
    assert_eq!(next_port, FIRST_EPHEMERAL_PORT + 2);
    let error = allocate_local(&[ipv6], target, &mut next_port, &tcp, &udp).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AddrNotAvailable);
    assert_missing_family(error, next_port);
    check_wrap(&addresses, &tcp, &udp);
}
fn tcp_entry(ipv4: IpAddr, target: SocketAddr) -> TcpEntry {
    TcpEntry {
        peer: Default::default(),
        control: Arc::new(TcpConnectionControl::new(4096, 4096)),
        remote: target,
        local: SocketAddr::new(ipv4, LAST_EPHEMERAL_PORT),
        outbound: true,
        established: false,
        pending_connect: None,
        pending_accept: None,
    }
}
fn udp_entry(local: SocketAddr, target: SocketAddr) -> UdpEntry {
    UdpEntry(Arc::new(Mutex::new(UdpControl {
        local,
        remote: target,
        incoming: Default::default(),
        outgoing: Default::default(),
        reader: None,
        writer: None,
        closed: false,
        budget: Arc::new(Budget::new(None)),
    })))
}
fn assert_missing_family(error: io::Error, next_port: u16) {
    assert_eq!(
        error.to_string(),
        "WireGuard endpoint has no local address for this family",
    );
    assert_eq!(next_port, FIRST_EPHEMERAL_PORT + 2);
}
fn check_wrap(
    addresses: &[IpAddr],
    tcp: &HashMap<smoltcp::iface::SocketHandle, TcpEntry>,
    udp: &HashMap<SocketAddr, UdpEntry>,
) {
    let ipv6 = addresses[0];
    let mut next_port = LAST_EPHEMERAL_PORT;
    assert_eq!(
        allocate_local(
            addresses,
            "[fd77::2]:443".parse().unwrap(),
            &mut next_port,
            tcp,
            udp,
        )
        .unwrap(),
        SocketAddr::new(ipv6, LAST_EPHEMERAL_PORT),
    );
    assert_eq!(next_port, FIRST_EPHEMERAL_PORT);
}
