use super::*;
pub(super) fn in_peer<T: Send + 'static>(
    operation: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    std::thread::spawn(move || {
        use std::os::fd::AsRawFd;
        let namespace = std::fs::File::open("/run/netns/peer")?;
        if unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) } < 0 {
            return Err(io::Error::last_os_error());
        }
        operation()
    })
    .join()
    .unwrap()
}

pub(super) async fn native_unreplied_udp()
-> io::Result<Vec<(tokio::net::UdpSocket, tokio::net::UdpSocket)>> {
    let mut connections = Vec::new();
    for (local, remote) in [("192.0.2.1", "198.51.100.2"), ("fd00:1::1", "fd00:2::2")] {
        let peer = in_peer(move || {
            let peer = std::net::UdpSocket::bind((remote, 0))?;
            peer.set_nonblocking(true)?;
            Ok(peer)
        })?;
        let peer = tokio::net::UdpSocket::from_std(peer)?;
        let client = tokio::net::UdpSocket::bind((local, 0)).await?;
        client.connect(peer.local_addr()?).await?;
        client.send(b"unreplied").await?;
        let mut bytes = [0; 128];
        let length = tokio::time::timeout(Duration::from_secs(3), peer.recv(&mut bytes)).await??;
        assert_eq!(&bytes[..length], b"unreplied");
        connections.push((client, peer));
    }
    Ok(connections)
}

pub(super) async fn device_bound_connections(session: &Session) -> io::Result<()> {
    let before = redirect_counts(session).await?;
    let link: serde_json::Value = serde_json::from_str(&run(
        "ip",
        &["-n", "peer", "-j", "link", "show", "remote0"],
    )?)?;
    let mac = link[0]["address"].as_str().unwrap();
    for (remote, gateway, family) in [
        ("198.51.100.2", "192.0.2.2", "-4"),
        ("fd00:2::2", "fd00:1::2", "-6"),
    ] {
        check_bound_routes(family, gateway, remote, mac).await?;
    }
    assert_eq!(
        redirect_counts(session).await?,
        before,
        "device-bound TCP entered REDIRECT"
    );
    Ok(())
}

async fn check_bound_routes(
    family: &str,
    gateway: &str,
    remote: &str,
    mac: &str,
) -> io::Result<()> {
    for gatewayless in [false, true] {
        if gatewayless {
            gatewayless_route(family, remote, mac)?;
        }
        check_bound_tcp(remote.parse().unwrap()).await?;
        if gatewayless {
            restore_gateway(family, gateway, remote)?;
        }
    }
    Ok(())
}

pub(super) async fn native_services(session: &Session) -> io::Result<()> {
    use std::net::{IpAddr, SocketAddr};
    for (local, remote, wildcard) in [
        ("192.0.2.1", "198.51.100.2", "0.0.0.0"),
        ("fd00:1::1", "fd00:2::2", "::"),
    ] {
        let local: IpAddr = local.parse().unwrap();
        let remote: IpAddr = remote.parse().unwrap();
        let wildcard: IpAddr = wildcard.parse().unwrap();
        let peer = udp_peer(remote)?;
        let server = tokio::net::UdpSocket::bind((wildcard, 0)).await?;
        let destination = SocketAddr::new(local, server.local_addr()?.port());
        check_native_inbound_udp(&peer, &server, destination).await?;

        let protected = session.egress().udp(local.is_ipv6(), None)?;
        check_native_protected_udp(session, &protected, &peer).await?;
        check_marked_udp_without_main_route(&protected, &peer, local).await?;
        check_native_tcp_listener(session, local, remote, wildcard).await?;
    }
    Ok(())
}

async fn check_native_inbound_udp(
    peer: &tokio::net::UdpSocket,
    server: &tokio::net::UdpSocket,
    destination: std::net::SocketAddr,
) -> io::Result<()> {
    let mut bytes = [0; 128];
    for untracked in [false, true] {
        if untracked {
            configure_native_notrack(destination.port())?;
        }
        peer.send_to(b"inbound", destination).await?;
        let (length, source) =
            tokio::time::timeout(Duration::from_secs(3), server.recv_from(&mut bytes)).await??;
        server.send_to(&bytes[..length], source).await?;
        let (length, source) =
            tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut bytes)).await??;
        assert_eq!(source, destination);
        assert_eq!(&bytes[..length], b"inbound");
        if untracked {
            run("nft", &["delete", "table", "inet", "native_notrack"])?;
        }
    }
    Ok(())
}

fn configure_native_notrack(port: u16) -> io::Result<()> {
    run("nft", &["add", "table", "inet", "native_notrack"])?;
    for (chain, selector) in [("prerouting", "dport"), ("output", "sport")] {
        run(
            "nft",
            &[
                "add",
                "chain",
                "inet",
                "native_notrack",
                chain,
                &format!("{{ type filter hook {chain} priority -300; }}"),
            ],
        )?;
        add_notrack_rule(chain, selector, port)?;
    }
    Ok(())
}

async fn check_native_protected_udp(
    session: &Session,
    protected: &tokio::net::UdpSocket,
    peer: &tokio::net::UdpSocket,
) -> io::Result<()> {
    let mut bytes = [0; 128];
    check_mark(session, protected)?;
    protected.send_to(b"protected", peer.local_addr()?).await?;
    let (length, source) =
        tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut bytes)).await??;
    assert_eq!(&bytes[..length], b"protected");
    peer.send_to(&bytes[..length], source).await?;
    let length = tokio::time::timeout(Duration::from_secs(3), protected.recv(&mut bytes)).await??;
    assert_eq!(&bytes[..length], b"protected");
    Ok(())
}

async fn check_marked_udp_without_main_route(
    protected: &tokio::net::UdpSocket,
    peer: &tokio::net::UdpSocket,
    local: std::net::IpAddr,
) -> io::Result<()> {
    let mut bytes = [0; 128];
    let family = if local.is_ipv4() { "-4" } else { "-6" };
    let gateway = if local.is_ipv4() {
        "192.0.2.2"
    } else {
        "fd00:1::2"
    };
    add_native_route(family, gateway)?;
    replace_main(family)?;
    protected
        .send_to(b"no-main-route", peer.local_addr()?)
        .await?;
    let (length, _) =
        tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut bytes)).await??;
    assert_eq!(&bytes[..length], b"no-main-route");
    restore_main(family, gateway)?;
    Ok(())
}

async fn check_native_tcp_listener(
    session: &Session,
    local: std::net::IpAddr,
    remote: std::net::IpAddr,
    wildcard: std::net::IpAddr,
) -> io::Result<()> {
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = session
        .egress()
        .tcp_listener(SocketAddr::new(wildcard, 0), 16, None)?;
    check_listener_mark(session, &listener)?;
    let destination = SocketAddr::new(local, listener.local_addr()?.port());
    let mut client = tcp_peer(remote, destination)?;
    let (mut accepted, _) =
        tokio::time::timeout(Duration::from_secs(3), listener.accept()).await??;
    let mark = socket2::SockRef::from(&accepted).mark()?;
    assert_eq!(mark, session.record.spec.linux.bypass_mark);
    accepted.write_all(b"listener").await?;
    let mut answer = [0; 8];
    tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut answer)).await??;
    assert_eq!(&answer, b"listener");
    Ok(())
}

fn gatewayless_route(family: &str, remote: &str, mac: &str) -> io::Result<()> {
    run(
        "ip",
        &[
            family,
            "neigh",
            "replace",
            remote,
            "lladdr",
            mac,
            "nud",
            "permanent",
            "dev",
            "native0",
        ],
    )?;
    run(
        "ip",
        &[family, "route", "replace", "default", "dev", "native0"],
    )?;
    Ok(())
}
async fn check_bound_tcp(remote: std::net::IpAddr) -> io::Result<()> {
    let listener = in_peer(move || {
        let listener = std::net::TcpListener::bind((remote, 0))?;
        listener.set_nonblocking(true)?;
        Ok(listener)
    })?;
    let listener = tokio::net::TcpListener::from_std(listener)?;
    let socket = if remote.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    socket2::SockRef::from(&socket).bind_device(Some(b"native0"))?;
    tokio::time::timeout(Duration::from_secs(3), exchange_tcp(socket, listener))
        .await
        .map_err(|error| io::Error::other(format!("{remote}: {error}")))?
}
pub(super) async fn exchange_tcp(
    socket: tokio::net::TcpSocket,
    listener: tokio::net::TcpListener,
) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut client = socket.connect(listener.local_addr()?).await?;
    let (mut server, _) = listener.accept().await?;
    server.write_all(b"native").await?;
    let mut bytes = [0; 6];
    client.read_exact(&mut bytes).await?;
    assert_eq!(&bytes, b"native");
    Ok::<_, io::Error>(())
}
fn restore_gateway(family: &str, gateway: &str, remote: &str) -> io::Result<()> {
    run(
        "ip",
        &[
            family, "route", "replace", "default", "via", gateway, "dev", "native0",
        ],
    )?;
    run("ip", &[family, "neigh", "del", remote, "dev", "native0"])?;
    Ok(())
}
fn udp_peer(remote: std::net::IpAddr) -> io::Result<tokio::net::UdpSocket> {
    let socket = in_peer(move || {
        let socket = std::net::UdpSocket::bind((remote, 0))?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    })?;
    tokio::net::UdpSocket::from_std(socket)
}
fn add_notrack_rule(chain: &str, selector: &str, port: u16) -> io::Result<()> {
    run(
        "nft",
        &[
            "add",
            "rule",
            "inet",
            "native_notrack",
            chain,
            "udp",
            selector,
            &port.to_string(),
            "notrack",
        ],
    )?;
    Ok(())
}
fn check_mark(session: &Session, protected: &tokio::net::UdpSocket) -> io::Result<()> {
    assert_eq!(
        socket2::SockRef::from(protected).mark()?,
        session.record.spec.linux.bypass_mark
    );
    socket2::SockRef::from(protected).set_mark(7)?;
    session
        .egress()
        .apply_mark(socket2::SockRef::from(protected), None)?;
    assert_eq!(
        socket2::SockRef::from(protected).mark()?,
        session.record.spec.linux.bypass_mark | 7
    );
    Ok(())
}
fn add_native_route(family: &str, gateway: &str) -> io::Result<()> {
    run(
        "ip",
        &[
            family, "route", "add", "table", "13000", "default", "via", gateway, "dev", "native0",
        ],
    )?;
    Ok(())
}
fn replace_main(family: &str) -> io::Result<()> {
    run(
        "ip",
        &[
            family,
            "rule",
            "add",
            "priority",
            "12001",
            "fwmark",
            "0x40000000/0x60000000",
            "table",
            "13000",
        ],
    )?;
    run("ip", &[family, "route", "del", "default"])?;
    Ok(())
}
fn restore_main(family: &str, gateway: &str) -> io::Result<()> {
    run("ip", &[family, "route", "add", "default", "via", gateway])?;
    run(
        "ip",
        &[family, "rule", "del", "priority", "12001", "table", "13000"],
    )?;
    run("ip", &[family, "route", "del", "table", "13000", "default"])?;
    Ok(())
}
fn tcp_peer(
    remote: std::net::IpAddr,
    destination: std::net::SocketAddr,
) -> io::Result<tokio::net::TcpStream> {
    use std::net::SocketAddr;
    let client = in_peer(move || {
        let socket = socket2::Socket::new(
            socket2::Domain::for_address(destination),
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        socket.bind(&SocketAddr::new(remote, 0).into())?;
        socket.connect_timeout(&destination.into(), Duration::from_secs(3))?;
        socket.set_nonblocking(true)?;
        Ok(std::net::TcpStream::from(socket))
    })?;
    tokio::net::TcpStream::from_std(client)
}
fn check_listener_mark(session: &Session, listener: &tokio::net::TcpListener) -> io::Result<()> {
    assert_eq!(
        socket2::SockRef::from(listener).mark()?,
        session.record.spec.linux.bypass_mark
    );
    Ok(())
}
