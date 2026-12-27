use super::*;

pub(super) async fn stalled_load() -> io::Result<()> {
    let tcp_peer = start_tcp_stream_echo_server("0.0.0.0", 0).await?;
    let udp_peer = start_udp_echo_server_with_suffix("0.0.0.0", 0, b"").await?;
    let tun = KernelTun::start(false).await?;
    let mut stream = tun.connect_tcp(tcp_peer.local_addr().port()).await?;
    tcp_exchange(&mut stream, b"ready").await?;
    socket2::SockRef::from(&stream).set_recv_buffer_size(16 * 1024)?;
    let socket = UdpSocket::bind(SocketAddr::new(tun.source, 0)).await?;
    let target = SocketAddr::new(tun.target, udp_peer.local_addr().port());
    let data = payload(1, 0, 4 * 1024 * 1024);
    let (write_stalled_tx, write_stalled_rx) = tokio::sync::oneshot::channel();
    let (reader, writer) = stream.split();
    let sending = stall_writer(writer, &data, write_stalled_tx);
    let receiving = drain_reader(reader, &data, write_stalled_rx, socket, target);
    tokio::try_join!(sending, receiving)?;
    Ok(())
}

async fn stall_writer(
    mut writer: tokio::net::tcp::WriteHalf<'_>,
    data: &[u8],
    write_stalled_tx: tokio::sync::oneshot::Sender<()>,
) -> io::Result<()> {
    writer.write_all(&data[..64 * 1024]).await?;
    let remaining_write = writer.write_all(&data[64 * 1024..]);
    tokio::pin!(remaining_write);
    assert!(
        futures::poll!(remaining_write.as_mut()).is_pending(),
        "TCP write must stall before starting UDP"
    );
    let _ = write_stalled_tx.send(());
    remaining_write.await?;
    writer.shutdown().await
}

async fn drain_reader(
    mut reader: tokio::net::tcp::ReadHalf<'_>,
    data: &[u8],
    write_stalled_rx: tokio::sync::oneshot::Receiver<()>,
    socket: tokio::net::UdpSocket,
    target: std::net::SocketAddr,
) -> io::Result<()> {
    write_stalled_rx.await.map_err(io::Error::other)?;
    for sequence in 0..128 {
        udp_exchange(&socket, target, &payload(2, sequence, 1200)).await?;
    }
    let mut received = vec![0; data.len()];
    reader.read_exact(&mut received).await?;
    assert_eq!(received, data);
    assert_eq!(reader.read(&mut [0]).await?, 0);
    io::Result::Ok(())
}

pub(super) async fn overlap_load() -> io::Result<()> {
    let tcp_peer = start_tcp_stream_echo_server("0.0.0.0", 0).await?;
    let udp_peer = start_udp_echo_server_with_suffix("0.0.0.0", 0, b"").await?;
    let tun = KernelTun::start(false).await?;
    let state = load_state();
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut tcp = start_uploads(&tun, tcp_peer.local_addr().port(), &state, stop_rx).await?;
    let mut udp = start_datagrams(&tun, udp_peer.local_addr().port(), &state).await?;
    state.start.wait().await;
    finish(&mut udp).await?;
    verify_progress(&state);
    stop_tx.send(true).unwrap();
    finish(&mut tcp).await
}

async fn upload_packets(
    mut stream: TcpStream,
    flow: usize,
    state: Arc<LoadState>,
    stop: watch::Receiver<bool>,
) -> io::Result<()> {
    state.start.wait().await;
    let mut sequence = 1;
    while !*stop.borrow() {
        tcp_exchange(&mut stream, &payload(flow, sequence, 16 * 1024)).await?;
        if state.in_flight.load(Ordering::Acquire) != 0 {
            state.progress[flow].fetch_add(1, Ordering::Release);
        }
        sequence += 1;
    }
    tcp_eof(&mut stream).await
}

async fn start_uploads(
    tun: &KernelTun,
    port: u16,
    state: &Arc<LoadState>,
    stop: watch::Receiver<bool>,
) -> io::Result<JoinSet<io::Result<()>>> {
    let mut jobs = JoinSet::new();
    for flow in 0..TCP_FLOWS {
        let mut stream = tun.connect_tcp(port).await?;
        tcp_exchange(&mut stream, &payload(flow, 0, 256)).await?;
        jobs.spawn(upload_packets(stream, flow, state.clone(), stop.clone()));
    }
    Ok(jobs)
}

async fn start_datagrams(
    tun: &KernelTun,
    port: u16,
    state: &Arc<LoadState>,
) -> io::Result<JoinSet<io::Result<()>>> {
    let mut jobs = JoinSet::new();
    for flow in 0..UDP_FLOWS {
        let socket = UdpSocket::bind(SocketAddr::new(tun.source, 0)).await?;
        let target = SocketAddr::new(tun.target, port);
        jobs.spawn(exchange_packets(socket, target, flow, state.clone()));
    }
    Ok(jobs)
}

async fn exchange_packets(
    socket: UdpSocket,
    target: SocketAddr,
    flow: usize,
    state: Arc<LoadState>,
) -> io::Result<()> {
    state.start.wait().await;
    for sequence in 0..256 {
        let data = payload(flow, sequence, 256);
        let second_phase = sequence >= 128;
        if second_phase {
            state.in_flight.fetch_add(1, Ordering::AcqRel);
        }
        let result = udp_exchange(&socket, target, &data).await;
        if second_phase {
            state.in_flight.fetch_sub(1, Ordering::AcqRel);
        }
        result?;
        if sequence == 127 {
            state.midpoint.wait().await;
        }
    }
    io::Result::Ok(())
}

fn load_state() -> Arc<LoadState> {
    Arc::new(LoadState {
        start: Barrier::new(TCP_FLOWS + UDP_FLOWS + 1),
        in_flight: AtomicUsize::new(0),
        midpoint: Barrier::new(UDP_FLOWS),
        progress: (0..TCP_FLOWS).map(|_| AtomicUsize::new(0)).collect(),
    })
}

fn verify_progress(state: &LoadState) {
    assert_eq!(state.in_flight.load(Ordering::Acquire), 0);
    for (flow, count) in state.progress.iter().enumerate() {
        assert!(
            count.load(Ordering::Acquire) > 0,
            "TCP flow {flow} made no progress with second-phase UDP exchanges in flight"
        );
    }
}

pub(super) async fn sustained_load() -> io::Result<()> {
    let peer = start_udp_echo_server_with_suffix("0.0.0.0", 0, b"").await?;
    let tun = KernelTun::start(false).await?;
    let target = SocketAddr::new(tun.target, peer.local_addr().port());
    let mut flows = JoinSet::new();
    for flow in 0..16 {
        let socket = UdpSocket::bind(SocketAddr::new(tun.source, 0)).await?;
        flows.spawn(send_packets(socket, target, flow));
    }
    let mut received = 0;
    while let Some(result) = flows.join_next().await {
        received += result??;
    }
    assert_eq!(received, 16 * 512);
    Ok(())
}

async fn send_packets(
    socket: tokio::net::UdpSocket,
    target: std::net::SocketAddr,
    flow: usize,
) -> io::Result<usize> {
    for sequence in 0..512 {
        let length = [64, 256, 1200][sequence % 3];
        udp_exchange(&socket, target, &payload(flow, sequence, length)).await?;
    }
    io::Result::Ok(512)
}

pub(super) async fn bulk_round(
    options: ReloadOptions,
    mtu: u16,
    buffer: usize,
    peer: &blazecore_test_support::test_servers::TestServer,
) -> io::Result<()> {
    let ReloadOptions { ipv6, offload } = options;
    let tun = KernelTun::start_options(ipv6, Some(offload), mtu, buffer).await?;
    let mut flows = JoinSet::new();
    for flow in 0..4 {
        let stream = tun.connect_tcp(peer.local_addr().port()).await?;
        flows.spawn(bulk_echo(stream, 1_000_007, flow));
    }
    while let Some(result) = flows.join_next().await {
        result??;
    }
    // A reset must not poison the next flow or leave a stuck writer.
    let reset = tun.connect_tcp(peer.local_addr().port()).await?;
    socket2::SockRef::from(&reset).set_linger(Some(Duration::ZERO))?;
    drop(reset);
    bulk_echo(tun.connect_tcp(peer.local_addr().port()).await?, 4097, 17).await?;
    Ok(())
}

pub(super) async fn upload(options: ReloadOptions) -> io::Result<()> {
    let ReloadOptions { ipv6, offload } = options;
    let peer = TcpListener::bind(if ipv6 { "[::1]:0" } else { "127.0.0.1:0" }).await?;
    let tun = KernelTun::start_options(ipv6, Some(offload), 1280, 4096).await?;
    let mut client = tun.connect_tcp(peer.local_addr()?.port()).await?;
    let data = payload(3, 7, 256 * 1024 + 1);
    let ((), ()) = tokio::try_join!(
        read_upload(&peer, &data, options),
        after_eof(&mut client, &data)
    )?;
    Ok(())
}

async fn after_eof(client: &mut tokio::net::TcpStream, data: &[u8]) -> io::Result<()> {
    let mut received = Vec::new();
    client.read_to_end(&mut received).await?;
    assert_eq!(received, b"banner");
    // Upload starts after EOF, exercising the still-open direction.
    client.write_all(data).await?;
    client.shutdown().await
}

async fn read_upload(
    peer: &tokio::net::TcpListener,
    data: &[u8],
    options: ReloadOptions,
) -> io::Result<()> {
    let ReloadOptions { ipv6, offload } = options;
    let (mut stream, _) = peer.accept().await?;
    stream.write_all(b"banner").await?;
    stream.shutdown().await?;
    let mut received = Vec::new();
    stream.read_to_end(&mut received).await?;
    assert_eq!(received, data, "ipv6={ipv6}, offload={offload}");
    io::Result::Ok(())
}

const TCP_FLOWS: usize = 8;
const UDP_FLOWS: usize = 16;
struct LoadState {
    start: Barrier,
    in_flight: AtomicUsize,
    midpoint: Barrier,
    progress: Vec<AtomicUsize>,
}
