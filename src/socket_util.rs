use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(unix)]
use std::mem::ManuallyDrop;

#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
#[cfg(target_family = "unix")]
use std::path::Path;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

mod egress;
#[cfg(windows)]
mod windows;

pub(crate) use egress::EgressSockets;

#[cfg(all(test, windows))]
pub fn new_udp_socket(
    is_ipv6: bool,
    bind_interface: Option<String>,
) -> std::io::Result<tokio::net::UdpSocket> {
    EgressSockets::Standalone.udp(is_ipv6, bind_interface)
}

#[cfg(test)]
pub fn new_hostname_udp_socket(
    bind_interface: Option<String>,
) -> std::io::Result<tokio::net::UdpSocket> {
    EgressSockets::Standalone.hostname_udp(bind_interface)
}

fn prefer_ipv6_socket(
    mut create: impl FnMut(bool) -> std::io::Result<Socket>,
) -> std::io::Result<Socket> {
    match create(true) {
        Err(error) if ipv6_unavailable(&error) => create(false),
        result => result,
    }
}

fn ipv6_unavailable(error: &std::io::Error) -> bool {
    #[cfg(unix)]
    let codes = [
        libc::EAFNOSUPPORT,
        libc::EPROTONOSUPPORT,
        libc::ENOPROTOOPT,
        libc::EADDRNOTAVAIL,
    ];
    // WSAENOPROTOOPT, WSAEPROTONOSUPPORT, WSAEAFNOSUPPORT, WSAEADDRNOTAVAIL.
    #[cfg(windows)]
    let codes = [10042, 10043, 10047, 10049];
    error
        .raw_os_error()
        .is_some_and(|code| codes.contains(&code))
}

fn bind_udp_interface(
    socket: &Socket,
    domain: Domain,
    interface: Option<&str>,
    egress: Option<bool>,
    owner: &EgressSockets,
) -> std::io::Result<()> {
    #[cfg(not(windows))]
    let _ = (domain, egress, owner);
    #[cfg(windows)]
    if egress.is_some() || interface.is_some() {
        return windows::bind_udp(
            socket,
            domain,
            interface,
            egress.unwrap_or(false),
            owner.windows_policy(),
        );
    }
    #[cfg(not(windows))]
    if let Some(interface) = interface {
        bind_device(socket, interface)?;
    }
    Ok(())
}
#[cfg(not(windows))]
fn bind_device(socket: &Socket, interface: &str) -> std::io::Result<()> {
    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    {
        socket.bind_device(Some(interface.as_bytes()))
    }

    #[cfg(not(any(
        windows,
        target_os = "android",
        target_os = "fuchsia",
        target_os = "linux"
    )))]
    {
        let _ = (socket, interface);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "binding UDP sockets to an interface is unsupported",
        ))
    }
}

fn get_unspecified_socket_addr(is_ipv6: bool) -> SocketAddr {
    if !is_ipv6 {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 0)
    } else {
        "[::]:0".parse().unwrap()
    }
}

fn domain(ipv6: bool) -> Domain {
    if ipv6 { Domain::IPV6 } else { Domain::IPV4 }
}

#[derive(Default)]
struct UdpOptions {
    reuse_port: bool,
    buffer_size: Option<usize>,
    egress: Option<bool>,
}
fn new_udp_socket_inner(
    domain: Domain,
    bind_interface: Option<String>,
    bind_address: Option<SocketAddr>,
    options: UdpOptions,
    owner: &EgressSockets,
) -> std::io::Result<Socket> {
    let egress = options.egress;
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    owner.apply_mark(socket2::SockRef::from(&socket), bind_interface.as_deref())?;

    if domain == Domain::IPV6 {
        socket.set_only_v6(false)?;
    }

    socket.set_nonblocking(true)?;

    configure_udp(&socket, options)?;
    bind_udp_interface(&socket, domain, bind_interface.as_deref(), egress, owner)?;

    if let Some(bind_address) = bind_address {
        socket.bind(&SockAddr::from(bind_address))?;
    }

    Ok(socket)
}
fn configure_udp(socket: &Socket, options: UdpOptions) -> std::io::Result<()> {
    if let Some(size) = options.buffer_size {
        set_udp_socket_buffers(socket2::SockRef::from(socket), size);
    }

    if options.reuse_port {
        #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
        socket.set_reuse_port(true)?;

        #[cfg(any(not(unix), target_os = "solaris", target_os = "illumos"))]
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "UDP port reuse is unsupported on this platform",
        ));
    }
    Ok(())
}

pub(crate) fn set_udp_socket_buffers(socket: socket2::SockRef<'_>, size: usize) {
    static RECEIVE_WARNING: AtomicBool = AtomicBool::new(false);
    static SEND_WARNING: AtomicBool = AtomicBool::new(false);

    let receive_result = socket.set_recv_buffer_size(size);
    let receive_actual = socket.recv_buffer_size();
    let send_result = socket.set_send_buffer_size(size);
    let send_actual = socket.send_buffer_size();

    for (direction, result, actual, warned) in [
        ("receive", receive_result, receive_actual, &RECEIVE_WARNING),
        ("send", send_result, send_actual, &SEND_WARNING),
    ] {
        check_buffer(direction, size, result, actual, warned);
    }
}
fn check_buffer(
    direction: &str,
    size: usize,
    result: std::io::Result<()>,
    actual: std::io::Result<usize>,
    warned: &AtomicBool,
) {
    // Linux reports twice the requested capacity for kernel accounting.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let actual = actual.map(|bytes| bytes / 2);
    if result.is_ok() && actual.as_ref().is_ok_and(|bytes| *bytes >= size) {
        return;
    }
    if !warned.swap(true, Ordering::Relaxed) {
        log::warn!(
            "UDP {direction} buffer request of {size} bytes was not satisfied \
                 (set: {result:?}, effective bytes: {actual:?}); \
                 continuing with OS buffers (further {direction} buffer warnings suppressed)"
        );
    }
}

fn into_tokio_udp_socket(socket: socket2::Socket) -> std::io::Result<tokio::net::UdpSocket> {
    #[cfg(unix)]
    {
        let raw_fd = socket.into_raw_fd();
        let std_udp_socket = unsafe { std::net::UdpSocket::from_raw_fd(raw_fd) };
        tokio::net::UdpSocket::from_std(std_udp_socket)
    }
    #[cfg(windows)]
    {
        let std_udp_socket: std::net::UdpSocket = socket.into();
        tokio::net::UdpSocket::from_std(std_udp_socket)
    }
}

#[cfg(all(test, windows))]
pub fn new_tcp_socket(
    bind_interface: Option<String>,
    is_ipv6: bool,
) -> std::io::Result<tokio::net::TcpSocket> {
    new_tcp_socket_inner(
        bind_interface,
        domain(is_ipv6),
        false,
        &EgressSockets::Standalone,
    )
}

fn new_tcp_socket_inner(
    bind_interface: Option<String>,
    domain: Domain,
    local: bool,
    egress: &EgressSockets,
) -> std::io::Result<tokio::net::TcpSocket> {
    let tcp_socket = if domain == Domain::IPV6 {
        tokio::net::TcpSocket::new_v6()?
    } else {
        tokio::net::TcpSocket::new_v4()?
    };
    egress.apply_mark(
        socket2::SockRef::from(&tcp_socket),
        bind_interface.as_deref(),
    )?;
    #[cfg(any(target_os = "android", target_os = "ios", all(unix, feature = "ffi")))]
    egress.protect(tcp_socket.as_raw_fd())?;
    bind_tcp_interface(&tcp_socket, domain, bind_interface, local, egress)?;

    Ok(tcp_socket)
}
#[cfg(windows)]
fn bind_tcp_interface(
    tcp_socket: &tokio::net::TcpSocket,
    domain: Domain,
    bind_interface: Option<String>,
    local: bool,
    egress: &EgressSockets,
) -> std::io::Result<()> {
    windows::bind_tcp(
        tcp_socket,
        domain,
        bind_interface.as_deref(),
        local,
        egress.windows_policy(),
    )
}
#[cfg(not(windows))]
fn bind_tcp_interface(
    tcp_socket: &tokio::net::TcpSocket,
    _domain: Domain,
    bind_interface: Option<String>,
    _local: bool,
    _egress: &EgressSockets,
) -> std::io::Result<()> {
    if let Some(interface) = bind_interface {
        #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
        tcp_socket.bind_device(Some(interface.as_bytes()))?;

        // This should be handled during config validation.
        #[cfg(not(any(
            windows,
            target_os = "android",
            target_os = "fuchsia",
            target_os = "linux"
        )))]
        {
            let _ = tcp_socket;
            panic!("Could not bind to device {interface}, unsupported platform.")
        }
    }
    Ok(())
}

pub fn set_tcp_keepalive(
    tcp_stream: &tokio::net::TcpStream,
    idle_time: std::time::Duration,
    send_interval: std::time::Duration,
) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let raw_fd = tcp_stream.as_raw_fd();
        let socket2_socket = ManuallyDrop::new(unsafe { Socket::from_raw_fd(raw_fd) });
        if idle_time.is_zero() && send_interval.is_zero() {
            socket2_socket.set_keepalive(false)?;
        } else {
            let keepalive = socket2::TcpKeepalive::new()
                .with_time(idle_time)
                .with_interval(send_interval);
            socket2_socket.set_keepalive(true)?;
            socket2_socket.set_tcp_keepalive(&keepalive)?;
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        let _ = (tcp_stream, idle_time, send_interval);
        Ok(())
    }
}

// TODO: change backlog to Option<u32> and make configuration, backlog -1 uses somaxconn on linux
// https://github.com/rust-lang/rust/blob/3534594029ed1495290e013647a1f53da561f7f1/library/std/src/os/unix/net/listener.rs#L93
#[cfg(test)]
pub fn new_tcp_listener(
    bind_address: SocketAddr,
    backlog: u32,
    bind_interface: Option<String>,
) -> std::io::Result<tokio::net::TcpListener> {
    new_tcp_listener_with_egress(
        bind_address,
        backlog,
        bind_interface,
        &EgressSockets::Standalone,
    )
}

pub(crate) fn new_tcp_listener_with_egress(
    bind_address: SocketAddr,
    backlog: u32,
    bind_interface: Option<String>,
    owner: &EgressSockets,
) -> std::io::Result<tokio::net::TcpListener> {
    let domain = domain(bind_address.is_ipv6());
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    owner.apply_mark(socket2::SockRef::from(&socket), bind_interface.as_deref())?;

    socket.set_nonblocking(true)?;
    #[cfg(not(windows))]
    socket.set_reuse_address(true)?;

    bind_listener(&socket, bind_interface)?;

    socket.bind(&SockAddr::from(bind_address))?;

    let backlog = backlog.try_into().unwrap_or(4096);
    socket.listen(backlog)?;

    let std_listener: std::net::TcpListener = socket.into();
    tokio::net::TcpListener::from_std(std_listener)
}

fn bind_listener(socket: &Socket, bind_interface: Option<String>) -> std::io::Result<()> {
    if let Some(ref interface) = bind_interface {
        #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
        socket.bind_device(Some(interface.as_bytes()))?;

        // This should be handled during config validation.
        #[cfg(not(any(target_os = "android", target_os = "fuchsia", target_os = "linux")))]
        {
            let _ = (socket, interface);
            panic!("Could not bind to device, unsupported platform.");
        }
    }
    Ok(())
}

#[cfg(target_family = "unix")]
pub fn new_unix_listener<P: AsRef<Path>>(
    path: P,
    backlog: u32,
) -> std::io::Result<tokio::net::UnixListener> {
    let path = path.as_ref();

    let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    socket.set_nonblocking(true)?;

    let addr = SockAddr::unix(path)?;
    socket.bind(&addr)?;

    let backlog = backlog.try_into().unwrap_or(4096);
    socket.listen(backlog)?;

    let std_listener: std::os::unix::net::UnixListener = socket.into();
    tokio::net::UnixListener::from_std(std_listener)
}

#[cfg(test)]
mod tests;

#[cfg(all(test, unix, feature = "ffi"))]
mod protection_tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn outbound_protection_fails_closed_without_affecting_listeners() {
        let denied = denied_sockets();
        assert!(
            denied
                .tcp_for(None, "127.0.0.1:9".parse().unwrap())
                .is_err()
        );
        assert!(denied.udp(false, None).is_err());
        assert!(denied.hostname_udp(None).is_err());
        assert!(
            denied
                .udp_bound(false, None, Some("0.0.0.0:0".parse().unwrap()), None)
                .is_err()
        );
        assert!(new_tcp_listener("0.0.0.0:0".parse().unwrap(), 10, None).is_ok());
        assert!(
            EgressSockets::Standalone
                .udp_listener("0.0.0.0:0".parse().unwrap(), false, None)
                .is_ok()
        );
    }
    fn denied_sockets() -> EgressSockets {
        EgressSockets::required(Arc::new(crate::tun::FnSocketProtector::new(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "protection denied",
            ))
        })))
    }
}
