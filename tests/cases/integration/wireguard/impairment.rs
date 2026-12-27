use super::support::{exchange, start, target, udp_echo};
use crate::wireguard_support as config;
use blazecore_test_support::{
    port_helper::PortHelper,
    socks5::Socks5UdpAssociation,
    wireguard::{EchoTargets, connect},
};
use serde_json::json;
use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot},
    time::timeout,
};

async fn impair(
    socket: &UdpSocket,
    target: SocketAddr,
    packet: &[u8],
    (held, sequence): (&mut Option<Vec<u8>>, &mut usize),
    counts: &[AtomicUsize; 2],
) -> io::Result<()> {
    if packet.starts_with(&[4, 0, 0, 0]) {
        *sequence += 1;
        if sequence.is_multiple_of(97) {
            counts[0].fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        if held.is_none() && sequence.is_multiple_of(7) {
            *held = Some(packet.to_vec());
            return Ok(());
        }
    }
    socket.send_to(packet, target).await?;
    if let Some(packet) = held.take() {
        socket.send_to(&packet, target).await?;
        counts[1].fetch_add(1, Ordering::Relaxed);
    }
    Ok(())
}

#[tokio::test]
async fn loss_reordering_and_outer_roaming_preserve_existing_tcp_and_udp_flows() -> io::Result<()> {
    timeout(Duration::from_secs(90), exercise_roaming()).await?
}

type Counters = Arc<[AtomicUsize; 2]>;
type Roam = mpsc::Sender<oneshot::Sender<u16>>;
async fn exercise_roaming() -> io::Result<()> {
    let reservation = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let port = reservation.local_addr()?.port();
    let server = SocketAddr::from(([127, 0, 0, 1], port));
    let relay = start_relay(server).await?;
    let mut ports = PortHelper::new();
    let (_, entry) = ports.get_localhost_listener_port();
    drop(reservation);
    let _server = start(&json!([config::server(port)]))?;
    let _client = start(&json!([config::client(relay.port), config::socks(entry)]))?;
    ports.wait_for_all_ports().await?;
    let mut old_port = relay.back_port;
    for ipv6 in [false, true] {
        check_family(entry, ipv6, &relay.roam, &mut old_port).await?;
    }
    assert_impairments(&relay);
    Ok(())
}

fn assert_impairments(relay: &Relay) {
    let counts = &relay.counts;
    assert!(
        counts[0].load(Ordering::Relaxed) > 0,
        "no packet loss injected"
    );
    assert!(
        counts[1].load(Ordering::Relaxed) > 0,
        "no packets reordered"
    );
}

struct Relay {
    port: u16,
    back_port: u16,
    roam: Roam,
    counts: Counters,
    _task: tokio_util::task::AbortOnDropHandle<()>,
}
async fn start_relay(server: SocketAddr) -> io::Result<Relay> {
    let front = UdpSocket::bind("0.0.0.0:0").await?;
    let relay = front.local_addr()?;
    let back = UdpSocket::bind("0.0.0.0:0").await?;
    let old_port = back.local_addr()?.port();
    let counts = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
    let relay_counts = counts.clone();
    let (roam, commands) = mpsc::channel::<oneshot::Sender<u16>>(1);
    let task = tokio::spawn(relay_packets(front, back, server, commands, relay_counts));
    Ok(Relay {
        port: relay.port(),
        back_port: old_port,
        roam,
        counts,
        _task: tokio_util::task::AbortOnDropHandle::new(task),
    })
}

async fn relay_packets(
    front: UdpSocket,
    mut back: UdpSocket,
    server: SocketAddr,
    mut commands: mpsc::Receiver<oneshot::Sender<u16>>,
    counts: Counters,
) {
    let mut client = None;
    let (mut up, mut down) = (Direction::default(), Direction::default());
    let mut flush = tokio::time::interval(Duration::from_millis(20));
    loop {
        tokio::select! {
        request = front.recv_from(&mut up.bytes) => client = Some(up.request(request.unwrap(), &back, server, &counts).await),
                    response = back.recv_from(&mut down.bytes), if client.is_some() => {
                        down.reply(response.unwrap(), server, (&front, client.unwrap()), &counts).await;
                    }
                    Some(reply) = commands.recv() => roam_port(&mut back, reply).await,
                    _ = flush.tick() => {
                        up.flush(&back, Some(server)).await;
                        down.flush(&front, client).await;
                    }
                }
    }
}

async fn roam_port(back: &mut UdpSocket, reply: oneshot::Sender<u16>) {
    // Bind before release so the port changes.
    *back = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    reply.send(back.local_addr().unwrap().port()).unwrap();
}
struct Direction {
    bytes: [u8; 2048],
    held: Option<Vec<u8>>,
    sequence: usize,
}
impl Default for Direction {
    fn default() -> Self {
        Self {
            bytes: [0; 2048],
            held: None,
            sequence: 0,
        }
    }
}
impl Direction {
    async fn request(
        &mut self,
        (n, source): (usize, SocketAddr),
        back: &UdpSocket,
        server: SocketAddr,
        counts: &Counters,
    ) -> SocketAddr {
        self.forward(n, back, server, counts).await;
        source
    }
    async fn reply(
        &mut self,
        (n, source): (usize, SocketAddr),
        server: SocketAddr,
        (front, client): (&UdpSocket, SocketAddr),
        counts: &Counters,
    ) {
        assert_eq!(source, server);
        self.forward(n, front, client, counts).await;
    }

    async fn forward(
        &mut self,
        n: usize,
        socket: &UdpSocket,
        target: SocketAddr,
        counts: &Counters,
    ) {
        impair(
            socket,
            target,
            &self.bytes[..n],
            (&mut self.held, &mut self.sequence),
            counts,
        )
        .await
        .unwrap();
    }
    async fn flush(&mut self, socket: &UdpSocket, target: Option<SocketAddr>) {
        if let Some(packet) = self.held.take() {
            socket.send_to(&packet, target.unwrap()).await.unwrap();
        }
    }
}

async fn check_family(entry: u16, ipv6: bool, roam: &Roam, old_port: &mut u16) -> io::Result<()> {
    let echo = EchoTargets::new(ipv6).await?;
    let mut tcp = connect(entry, target(ipv6, echo.tcp().port())).await?;
    let udp = Socks5UdpAssociation::connect("127.0.0.1", entry).await?;
    let data: Vec<_> = (0..256_007).map(|i| (i ^ (i >> 8)) as u8).collect();
    for roaming in [false, true] {
        if roaming {
            let (reply, port) = oneshot::channel();
            roam.send(reply).await.unwrap();
            let port = port.await.unwrap();
            assert_ne!(port, *old_port);
            *old_port = port;
        }
        transfer(&mut tcp, &udp, target(ipv6, echo.udp().port()), &data).await?;
        exchange(&mut tcp, b"same TCP connection").await?;
    }
    Ok(())
}

async fn transfer(
    tcp: &mut tokio::net::TcpStream,
    udp: &Socks5UdpAssociation,
    destination: SocketAddr,
    data: &[u8],
) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut read, mut write) = tcp.split();
    let send = write.write_all(data);
    let receive = async {
        let mut bytes = vec![0; data.len()];
        read.read_exact(&mut bytes).await?;
        assert_eq!(bytes, data);
        io::Result::Ok(())
    };
    let datagrams = async {
        for _ in 0..16 {
            udp_echo(udp, destination, b"lossy path").await?;
        }
        io::Result::Ok(())
    };
    tokio::try_join!(send, receive, datagrams)?;
    Ok(())
}
