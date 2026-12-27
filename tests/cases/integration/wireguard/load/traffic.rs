use super::*;

pub(super) async fn both_protocols(entry: u16, ipv6: bool) -> io::Result<()> {
    let echo = EchoTargets::new(ipv6).await?;
    let barrier = Arc::new(Barrier::new(17));
    let (finished, stop) = watch::channel(false);
    let mut tcp = tcp_tasks(entry, target(ipv6, echo.tcp().port()), &barrier, &stop).await?;
    let mut udp = udp_tasks(entry, target(ipv6, echo.udp().port()), &barrier).await?;
    barrier.wait().await;
    while let Some(result) = udp.join_next().await {
        result??;
    }
    finished.send(true).unwrap();
    while let Some(result) = tcp.join_next().await {
        assert!(result?? > 0);
    }
    Ok(())
}

pub(super) async fn tcp_tasks(
    entry: u16,
    destination: std::net::SocketAddr,
    barrier: &Arc<Barrier>,
    stop: &watch::Receiver<bool>,
) -> io::Result<JoinSet<io::Result<usize>>> {
    let mut tcp = JoinSet::new();
    for id in 0..8u8 {
        let stream = connect(entry, destination).await?;
        tcp.spawn(stream_load(stream, barrier.clone(), stop.clone(), id));
    }
    Ok(tcp)
}

pub(super) async fn stream_load(
    mut stream: tokio::net::TcpStream,
    barrier: Arc<Barrier>,
    stop: watch::Receiver<bool>,
    id: u8,
) -> io::Result<usize> {
    barrier.wait().await;
    let mut count = 0;
    while !*stop.borrow() {
        exchange(&mut stream, &vec![id; 16 * 1024]).await?;
        if !*stop.borrow() {
            count += 1;
        }
    }
    stream.shutdown().await?;
    assert_eq!(stream.read(&mut [0]).await?, 0);
    io::Result::Ok(count)
}

pub(super) async fn udp_tasks(
    entry: u16,
    destination: std::net::SocketAddr,
    barrier: &Arc<Barrier>,
) -> io::Result<JoinSet<io::Result<()>>> {
    let mut udp = JoinSet::new();
    for id in 0..8u8 {
        let association = Socks5UdpAssociation::connect("127.0.0.1", entry).await?;
        let barrier = barrier.clone();

        udp.spawn(async move {
            barrier.wait().await;
            let bytes = vec![id; 512];
            for _ in 0..128 {
                udp_echo(&association, destination, &bytes).await?;
            }
            io::Result::Ok(())
        });
    }
    Ok(udp)
}

pub(super) async fn check_stall(entry: u16) -> io::Result<()> {
    let echo = EchoTargets::new(false).await?;
    let mut stream = connect(entry, target(false, echo.tcp().port())).await?;
    socket2::SockRef::from(&stream).set_recv_buffer_size(128 * 1024)?;
    socket2::SockRef::from(&stream).set_send_buffer_size(64 * 1024)?;
    let association = Socks5UdpAssociation::connect("127.0.0.1", entry).await?;
    let destination = target(false, echo.udp().port());
    stalled_transfer(&mut stream, association, destination).await
}

pub(super) async fn stalled_transfer(
    stream: &mut tokio::net::TcpStream,
    association: Socks5UdpAssociation,
    destination: std::net::SocketAddr,
) -> io::Result<()> {
    let bytes: Vec<_> = (0..8 * 1024 * 1024).map(|i| (i ^ (i >> 8)) as u8).collect();
    let (read, mut write) = stream.split();
    let send = write.write_all(&bytes);
    tokio::pin!(send);
    assert!(
        timeout(Duration::from_millis(250), &mut send)
            .await
            .is_err(),
        "writer did not backpressure"
    );
    verify_progress(&association, destination).await?;
    let receive = verify_buffer(read, &bytes);
    timeout(Duration::from_secs(20), async {
        tokio::try_join!(send, receive)
    })
    .await??;
    Ok(())
}

pub(super) async fn verify_progress(
    association: &Socks5UdpAssociation,
    destination: std::net::SocketAddr,
) -> io::Result<()> {
    for sequence in 0..64u8 {
        assert_eq!(
            association.send_to(destination, &[sequence; 1200]).await?,
            [sequence; 1200]
        );
    }
    Ok(())
}

pub(super) async fn burst(pair: &Pair, echo: &EchoTargets) -> io::Result<()> {
    let associations = burst_associations(pair).await?;
    let barrier = Arc::new(Barrier::new(128));
    let mut tasks = JoinSet::new();
    for (id, association) in associations.into_iter().enumerate() {
        let barrier = barrier.clone();
        let target = target(false, echo.udp().port());
        tasks.spawn(async move {
            barrier.wait().await;
            let bytes = (id as u64).to_be_bytes();
            udp_echo(&association, target, &bytes).await
        });
    }
    while let Some(result) = tasks.join_next().await {
        result??;
    }
    Ok(())
}

async fn burst_associations(pair: &Pair) -> io::Result<Vec<Socks5UdpAssociation>> {
    let mut associations = Vec::new();
    for _ in 0..128 {
        associations.push(Socks5UdpAssociation::connect("127.0.0.1", pair.entry).await?);
    }
    Ok(associations)
}

pub(super) async fn tcp_quota(pair: &Pair, echo: &EchoTargets) -> io::Result<()> {
    let mut first = connect(pair.entry, target(false, echo.tcp().port())).await?;
    exchange(&mut first, b"admitted").await?;
    assert!(
        connect(pair.entry, target(false, echo.tcp().port()))
            .await
            .is_err()
    );
    exchange(&mut first, b"still admitted").await?;
    first.shutdown().await?;
    assert_eq!(first.read(&mut [0]).await?, 0);
    drop(first);
    Ok(())
}

pub(super) async fn udp_quota(pair: &Pair, destination: std::net::SocketAddr) -> io::Result<()> {
    let first = Socks5UdpAssociation::connect("127.0.0.1", pair.entry).await?;
    let second = Socks5UdpAssociation::connect("127.0.0.1", pair.entry).await?;
    assert_eq!(first.send_to(destination, b"first").await?, b"first");
    assert!(
        timeout(
            Duration::from_millis(250),
            second.send_to(destination, b"rejected")
        )
        .await
        .is_err()
    );
    assert_eq!(
        first.send_to(destination, b"still first").await?,
        b"still first"
    );
    drop(first);
    drop(second);
    Ok(())
}

pub(super) async fn reclaim(
    pair: &Pair,
    echo: &EchoTargets,
    destination: std::net::SocketAddr,
) -> io::Result<()> {
    loop {
        if let Ok(mut stream) = connect(pair.entry, target(false, echo.tcp().port())).await {
            exchange(&mut stream, b"reclaimed").await?;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    reclaim_udp(pair, destination).await
}

pub(super) async fn reclaim_udp(pair: &Pair, destination: std::net::SocketAddr) -> io::Result<()> {
    loop {
        let udp = Socks5UdpAssociation::connect("127.0.0.1", pair.entry).await?;
        if let Ok(Ok(bytes)) = timeout(
            Duration::from_millis(250),
            udp.send_to(destination, b"reclaimed"),
        )
        .await
        {
            assert_eq!(bytes, b"reclaimed");
            break;
        }
    }
    Ok(())
}

async fn verify_buffer(mut read: tokio::net::tcp::ReadHalf<'_>, bytes: &[u8]) -> io::Result<()> {
    let mut response = vec![0; bytes.len()];
    read.read_exact(&mut response).await?;
    assert_eq!(response, bytes);
    io::Result::Ok(())
}
