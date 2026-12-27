use super::{
    is_service_running, stop_service,
    tests::{protect_test_socket, start_test_service},
};
use crate::{
    async_stream::{AsyncReadMessage, AsyncWriteMessage},
    ip_stack::{driver::PacketStack, packet::PacketBuffer},
    wireguard::test_support as config,
};
use blazecore_test_support::wireguard::EchoTargets;
use serde_json::json;
use std::{
    io,
    net::SocketAddr,
    os::{
        fd::{AsRawFd, BorrowedFd},
        unix::net::UnixDatagram,
    },
    pin::Pin,
    sync::{Arc, atomic::Ordering, mpsc},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadBuf},
    task::JoinSet,
    time::timeout,
};

fn header(ipv6: bool) -> [u8; 4] {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let family = if ipv6 { libc::AF_INET6 } else { libc::AF_INET } as u32;
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    let family: u32 = if ipv6 { 0x86dd } else { 0x0800 };
    family.to_be_bytes()
}

type Wire = Arc<tokio::net::UnixDatagram>;
type Runtime = tokio::runtime::Runtime;
use crate::ip_stack::{tcp_conn::TcpConnection, udp::UdpConnection, wake::Wake};
use tokio::sync::mpsc::{Receiver, Sender};

async fn bridge(wire: UnixDatagram, framed: bool) -> io::Result<(PacketStack, JoinSet<()>)> {
    wire.set_nonblocking(true)?;
    let wire = Arc::new(tokio::net::UnixDatagram::from_std(wire)?);
    let mut stack = PacketStack::new(
        vec!["10.90.0.2".parse().unwrap(), "fd90::2".parse().unwrap()],
        1408,
        false,
        Default::default(),
    )?;
    let output = stack.output.take().unwrap();
    let input = stack.input.clone();
    let wake = stack.handle.wake.clone();
    let mut tasks = JoinSet::new();
    tasks.spawn(send_packets(wire.clone(), output, framed));
    tasks.spawn(receive_packets(wire, input, wake, framed));
    Ok((stack, tasks))
}
async fn send_packets(outgoing: Wire, mut output: Receiver<PacketBuffer>, framed: bool) {
    while let Some(packet) = output.recv().await {
        let mut bytes = Vec::with_capacity(packet.len() + 4);
        if framed {
            bytes.extend(header(packet[0] >> 4 == 6));
        }
        bytes.extend_from_slice(&packet);
        match outgoing.send(&bytes).await {
            Ok(length) => assert_eq!(length, bytes.len()),
            // macOS reports a full datagram queue as ENOBUFS, not WouldBlock.
            Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => {}
            Err(error) => panic!("failed to send TUN packet: {error}"),
        }
    }
}
async fn receive_packets(wire: Wire, input: Sender<PacketBuffer>, wake: Wake, framed: bool) {
    let mut bytes = [0; 2048];
    loop {
        let length = wire.recv(&mut bytes).await.unwrap();
        let packet = if framed {
            assert_eq!(&bytes[..4], header(bytes[4] >> 4 == 6));
            &bytes[4..length]
        } else {
            &bytes[..length]
        };
        if input
            .send(PacketBuffer::copy_from_slice(packet))
            .await
            .is_err()
        {
            break;
        }
        wake.notify();
    }
}

#[test]
fn raw_fd_wireguard_service_forwards_and_restarts_without_leaks() {
    const CHILD: &str = "BLAZECORE_FFI_WIREGUARD_LIFECYCLE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        run_child(CHILD);
        return;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let reservation = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let port = reservation.local_addr().unwrap().port();
    drop(reservation);
    for framed in [false, true] {
        run_generation(&runtime, port, framed);
    }
}
fn run_child(child: &str) {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "ffi::common::wireguard_tests::raw_fd_wireguard_service_forwards_and_restarts_without_leaks",
                "--nocapture",
            ])
            .env(child, "1")
            .output()
            .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("test result: ok. 1 passed;"),
        "FFI child did not run successfully: {}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr),
    );
}

fn tunnel_pair() -> (UnixDatagram, UnixDatagram) {
    let (wire, tun) = UnixDatagram::pair().unwrap();
    for socket in [&wire, &tun] {
        let socket = socket2::SockRef::from(socket);
        socket.set_send_buffer_size(256 * 1024).unwrap();
        socket.set_recv_buffer_size(256 * 1024).unwrap();
    }
    (wire, tun)
}
fn config_json(port: u16, tun: &UnixDatagram, framed: bool) -> String {
    let mut duplicate = config::client(port);
    duplicate["client_group"] = json!("copy");
    let configs = json!([
        config::server(port),
        config::client(port),
        duplicate,
        {
            "device_fd": tun.as_raw_fd(),
            "packet_information": framed,
            "rules": [{
                "masks": ["0.0.0.0/0", "::/0"],
                "action": "allow",
                "client_chain": [{"pool": ["wg", "copy"]}],
            }],
        },
    ]);
    blazecore_test_support::config::to_string(&configs).unwrap()
}

type Protection = (socket2::Type, SocketAddr);
fn protector(protected_tx: mpsc::Sender<Protection>) -> Arc<dyn crate::tun::SocketProtector> {
    Arc::new(crate::tun::FnSocketProtector::new(move |fd| {
        let fd = unsafe { BorrowedFd::borrow_raw(fd) };
        let socket = socket2::SockRef::from(&fd);
        let info = (socket.r#type()?, socket.local_addr()?.as_socket().unwrap());
        let _ = protected_tx.send(info);
        Ok(())
    }))
}

fn run_generation(runtime: &Runtime, port: u16, framed: bool) {
    let (wire, tun) = tunnel_pair();
    let configs = config_json(port, &tun, framed);
    let (protected_tx, protected_rx) = mpsc::channel();
    let (running, service, egress) = start_test_service(configs, protector(protected_tx));
    assert_protected_sockets(&protected_rx, port);
    let (stack, mut tasks) = runtime.block_on(bridge(wire, framed)).unwrap();
    let _active = runtime.block_on(forward(&stack));
    stop_generation();
    assert!(service.is_finished());
    assert!(!running.load(Ordering::SeqCst));
    assert!(!is_service_running());
    assert_released(&egress, &tun, port);
    runtime.block_on(tasks.shutdown());
    drop(stack);
}
fn stop_generation() {
    assert!(is_service_running());
    let stopping = Instant::now();
    assert!(stop_service());
    assert!(
        stopping.elapsed() < Duration::from_secs(4),
        "service required forced shutdown"
    );
}
fn assert_released(egress: &crate::socket_util::EgressSockets, tun: &UnixDatagram, port: u16) {
    assert_eq!(
        protect_test_socket(egress).unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
    assert!(
        unsafe { libc::fcntl(tun.as_raw_fd(), libc::F_GETFD) } >= 0,
        "service closed the caller's TUN descriptor"
    );
    std::net::UdpSocket::bind(("0.0.0.0", port)).unwrap();
}

type LiveFlows = (EchoTargets, TcpConnection, UdpConnection);
async fn forward(stack: &PacketStack) -> Vec<LiveFlows> {
    timeout(Duration::from_secs(30), async {
        let mut active = Vec::new();
        for ipv6 in [false, true] {
            let echo = EchoTargets::new(ipv6).await.unwrap();
            active.push(check_family(stack, echo, ipv6).await);
        }
        active
    })
    .await
    .expect("FFI WireGuard forwarding stalled")
}
async fn check_family(stack: &PacketStack, echo: EchoTargets, ipv6: bool) -> LiveFlows {
    let destination = |port| {
        SocketAddr::new(
            if ipv6 { "fd88::1" } else { "198.18.0.1" }.parse().unwrap(),
            port,
        )
    };
    let tcp_addr = destination(echo.tcp().port());
    let mut tcp = stack.handle.connect(tcp_addr).await.unwrap();
    check_tcp(&mut tcp).await;
    let mut udp = stack
        .handle
        .open_udp(destination(echo.udp().port()))
        .await
        .unwrap();
    check_udp(&mut udp).await;
    let live_tcp = stack.handle.connect(tcp_addr).await.unwrap();
    (echo, live_tcp, udp)
}
async fn check_tcp(tcp: &mut TcpConnection) {
    let data: Vec<_> = (0..128_007).map(|i| (i ^ (i >> 8)) as u8).collect();
    let (mut read, mut write) = tokio::io::split(tcp);
    let send = async {
        write.write_all(&data).await.unwrap();
        write.shutdown().await.unwrap();
    };
    let receive = async {
        let mut reply = vec![0; data.len()];
        read.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, data);
        assert_eq!(read.read(&mut [0]).await.unwrap(), 0);
    };
    tokio::join!(send, receive);
}
async fn check_udp(udp: &mut UdpConnection) {
    for size in [0, 1, 1200, 0] {
        let payload = vec![0xa7; size];
        futures::future::poll_fn(|cx| Pin::new(&mut *udp).poll_write_message(cx, &payload))
            .await
            .unwrap();
        let mut bytes = [0; 1500];
        let mut reply = ReadBuf::new(&mut bytes);
        futures::future::poll_fn(|cx| Pin::new(&mut *udp).poll_read_message(cx, &mut reply))
            .await
            .unwrap();
        assert_eq!(reply.filled(), payload);
    }
}

fn assert_protected_sockets(protected_rx: &mpsc::Receiver<(socket2::Type, SocketAddr)>, port: u16) {
    // Only WireGuard opens sockets before the first forwarded packet.
    let protected_sockets = protected_sockets(protected_rx);
    assert!(
        protected_sockets
            .iter()
            .all(|(kind, _)| *kind == socket2::Type::DGRAM)
    );
    assert!(
        protected_sockets
            .iter()
            .any(|(_, address)| address.port() == port)
    );
    assert!(
        protected_sockets
            .iter()
            .any(|(_, address)| address.port() != 0 && address.port() != port)
    );
}
fn protected_sockets(protected_rx: &mpsc::Receiver<Protection>) -> Vec<Protection> {
    (0..2)
        .map(|_| {
            protected_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("WireGuard socket was not protected")
        })
        .collect()
}
