use super::*;
pub(super) async fn exchange_native_dns(
    client: &mut tokio::net::TcpStream,
    server: &mut tokio::net::TcpStream,
) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tokio::time::timeout(Duration::from_secs(3), async {
        client.write_all(b"native-dns").await?;
        let mut bytes = [0; 10];
        server.read_exact(&mut bytes).await?;
        server.write_all(&bytes).await?;
        client.read_exact(&mut bytes).await?;
        assert_eq!(&bytes, b"native-dns");
        Ok::<_, io::Error>(())
    })
    .await?
}

pub(super) async fn native_dns_connections()
-> io::Result<Vec<(tokio::net::TcpStream, tokio::net::TcpStream)>> {
    let mut streams = Vec::new();
    for ip in ["198.51.100.2", "fd00:2::2"] {
        let listener = in_peer(move || {
            let listener = std::net::TcpListener::bind((ip, 53))?;
            listener.set_nonblocking(true)?;
            Ok(listener)
        })?;
        let listener = tokio::net::TcpListener::from_std(listener)?;
        let mut client = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
        let (mut server, _) = listener.accept().await?;
        exchange_native_dns(&mut client, &mut server).await?;
        streams.push((client, server));
    }
    Ok(streams)
}

pub(super) async fn quiescent_capture_rejected(session: &Session) -> io::Result<()> {
    for address in session.record.spec.dns_addresses()? {
        reject_inactive(address).await?;
    }
    let listing = firewall_listing(session).await?;
    let rules = listing["nftables"].as_array().unwrap();
    assert!(!rules.iter().any(|entry| {
        matches!(
            entry["rule"]["chain"].as_str(),
            Some("output" | "redirect" | "prerouting")
        )
    }));
    Ok(())
}

pub(super) async fn tun_subnet_rejected(session: &Session) -> io::Result<()> {
    let descriptors = || std::fs::read_dir("/proc/self/fd").map(|entries| entries.count());
    let before = descriptors()?;
    for ip in session.record.spec.dns_addresses()? {
        let _udp = check_virtual_subnet_connections(ip).await?;
        check_protected_virtual_subnet(session, ip).await?;
    }
    assert!(
        descriptors()? <= before + 8,
        "TUN subnet traffic leaked descriptors"
    );
    let listing = firewall_listing(session).await?;
    check_recursive_egress(&listing);
    Ok(())
}

async fn check_virtual_subnet_connections(
    ip: std::net::IpAddr,
) -> io::Result<tokio::net::UdpSocket> {
    let udp =
        tokio::net::UdpSocket::bind(if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await?;
    for _ in 0..8 {
        udp.send_to(b"no-recursion", (ip, 9)).await?;
    }
    let connection = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::TcpStream::connect((ip, 80)),
    )
    .await?;
    check_virtual_tcp(connection).await?;
    Ok(udp)
}

async fn check_protected_virtual_subnet(session: &Session, ip: std::net::IpAddr) -> io::Result<()> {
    let protected = session.egress().udp(ip.is_ipv6(), None)?;
    for port in [9, 53] {
        let _ = protected.send_to(b"guard", (ip, port)).await;
    }
    let dns_peer = std::net::SocketAddr::new(ip, 53);
    let Err(error) = session.egress().tcp_for(None, dns_peer) else {
        panic!("the egress policy accepted the virtual DNS peer");
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

    check_marked_tcp(session, dns_peer).await?;
    Ok(())
}

pub(super) fn invalid_tcp_rejected() -> io::Result<()> {
    run("nft", &["add", "table", "inet", "invalid_probe"])?;
    for (name, hook, priority, selectors) in [
        ("invalid", "output", "-151", vec!["ct", "state", "invalid"]),
        ("native", "postrouting", "0", vec!["oifname", "native0"]),
    ] {
        configure_counter(name, hook, priority, selectors)?;
    }
    send_invalid("198.51.100.2:0", 0, invalid_v4)?;
    send_invalid("[fd00:2::2]:0", 1, invalid_v6)?;
    run("nft", &["delete", "table", "inet", "invalid_probe"])?;
    Ok(())
}
fn invalid_v4(packet: &mut Vec<u8>) -> io::Result<()> {
    etherparse::PacketBuilder::ipv4([192, 0, 2, 1], [198, 51, 100, 2], 64)
        .tcp(30001, 30002, 1, 65535)
        .syn()
        .ack(1)
        .write(packet, &[])
        .map_err(io::Error::other)
}
fn invalid_v6(packet: &mut Vec<u8>) -> io::Result<()> {
    etherparse::PacketBuilder::ipv6(
        "fd00:1::1".parse::<std::net::Ipv6Addr>().unwrap().octets(),
        "fd00:2::2".parse::<std::net::Ipv6Addr>().unwrap().octets(),
        64,
    )
    .tcp(30001, 30002, 1, 65535)
    .syn()
    .ack(1)
    .write(packet, &[])
    .map_err(io::Error::other)
}

fn send_invalid(
    remote: &str,
    index: usize,
    build: impl FnOnce(&mut Vec<u8>) -> io::Result<()>,
) -> io::Result<()> {
    use socket2::{Domain, Protocol, Socket, Type};
    let remote: std::net::SocketAddr = remote.parse().unwrap();
    let raw = Socket::new(Domain::for_address(remote), Type::RAW, Some(Protocol::TCP))?;
    if remote.is_ipv4() {
        raw.set_header_included_v4(true)?;
    } else {
        raw.set_header_included_v6(true)?;
    }
    let mut packet = Vec::new();
    build(&mut packet)?;
    // The foreign-marked control proves the invalid packet can leave over the native route.
    raw.set_mark(7)?;
    raw.send_to(&packet, &remote.into())?;
    raw.set_mark(0)?;
    if let Err(error) = raw.send_to(&packet, &remote.into()) {
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }
    check_invalid_counters(remote, index)
}
fn check_invalid_counters(remote: std::net::SocketAddr, index: usize) -> io::Result<()> {
    let listing: serde_json::Value = serde_json::from_str(&run(
        "nft",
        &["-j", "list", "table", "inet", "invalid_probe"],
    )?)?;
    for (name, expected) in [("invalid", 2 * (index + 1)), ("native", index + 1)] {
        let counter = listing["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|entry| entry.get("counter"))
            .find(|counter| counter["name"] == name)
            .unwrap();
        assert_eq!(counter["packets"], json!(expected), "{remote}: {name}");
    }

    Ok(())
}

async fn reject_inactive(address: std::net::IpAddr) -> io::Result<()> {
    let socket = tokio::net::UdpSocket::bind(if address.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    })
    .await?;
    assert_eq!(
        socket
            .send_to(b"not-active", (address, 53))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied,
    );
    Ok(())
}
fn check_recursive_egress(listing: &serde_json::Value) {
    let guard = listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry.get("rule"))
        .find(|rule| {
            rule["comment"]
                .as_str()
                .is_some_and(|s| s.ends_with(":recursive-egress"))
        })
        .unwrap();
    assert!(
        guard["expr"]
            .as_array()
            .unwrap()
            .iter()
            .any(|expr| expr["counter"]["packets"].as_u64().is_some_and(|n| n >= 6))
    );
}
async fn check_virtual_tcp(connection: io::Result<tokio::net::TcpStream>) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    match connection {
        Ok(mut stream) => {
            let _ = stream.write_all(b"no-recursion").await;
            let mut bytes = [0; 32];
            assert!(
                !matches!(tokio::time::timeout(Duration::from_secs(2), stream.read(&mut bytes)).await?, Ok(n) if n > 0)
            );
        }
        Err(error) => assert!(matches!(
            error.kind(),
            io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused
        )),
    }
    Ok(())
}
async fn check_marked_tcp(session: &Session, dns_peer: std::net::SocketAddr) -> io::Result<()> {
    let protected = if dns_peer.is_ipv6() {
        tokio::net::TcpSocket::new_v6()?
    } else {
        tokio::net::TcpSocket::new_v4()?
    };
    session
        .egress()
        .apply_mark(socket2::SockRef::from(&protected), None)?;
    assert!(
        !matches!(
            tokio::time::timeout(Duration::from_millis(100), protected.connect(dns_peer)).await,
            Ok(Ok(_))
        ),
        "bypass-marked TCP reached the virtual DNS peer",
    );
    Ok(())
}
fn configure_counter(
    name: &str,
    hook: &str,
    priority: &str,
    selectors: Vec<&str>,
) -> io::Result<()> {
    run("nft", &["add", "counter", "inet", "invalid_probe", name])?;
    run(
        "nft",
        &[
            "add",
            "chain",
            "inet",
            "invalid_probe",
            name,
            &format!("{{ type filter hook {hook} priority {priority}; }}"),
        ],
    )?;
    add_counter(name, selectors)
}
fn add_counter<'a>(name: &'a str, selectors: Vec<&'a str>) -> io::Result<()> {
    let mut args = vec![
        "add",
        "rule",
        "inet",
        "invalid_probe",
        name,
        "tcp",
        "sport",
        "30001",
        "tcp",
        "dport",
        "30002",
    ];
    args.extend(selectors);
    args.extend(["counter", "name", name]);
    run("nft", &args)?;
    Ok(())
}
