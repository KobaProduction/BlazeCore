use super::*;

pub(super) async fn inactivity() -> fixture::Result {
    let mut fixture = Fixture::new().await?;
    fixture.server_packet_timeout_secs = Some(2);
    let pair = start_upload(&fixture, "h2").await?;
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await?;
    socket2::SockRef::from(&listener).set_recv_buffer_size(65536)?;
    let target = ([127, 0, 0, 1], listener.local_addr()?.port()).into();
    let result = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(stall_listener(listener), send_blocked(pair.socks, target))
    })
    .await
    .expect("stalled POST admission must expire without unbounded accumulation");
    let error = result.unwrap_err();
    assert_expired(error);
    assert_recovery(pair.socks).await
}

fn assert_expired(error: std::io::Error) {
    assert!(
        matches!(
            error.kind(),
            std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::UnexpectedEof
        ),
        "{error}"
    );
}

async fn assert_recovery(socks: SocketAddr) -> fixture::Result {
    let echo = start_tcp_stream_echo_server("0.0.0.0", 0).await?;
    tokio::time::timeout(
        Duration::from_secs(10),
        exchange(socks, ([127, 0, 0, 1], echo.local_addr().port()).into(), 79),
    )
    .await??;
    Ok(())
}

pub(super) async fn xray_stalled_upload(
    version: &str,
    request_limit: Option<usize>,
) -> fixture::Result {
    let mut fixture = Fixture::new().await?;
    fixture.server_request_limit = request_limit;
    let pair = start_upload(&fixture, version).await?;
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await?;
    socket2::SockRef::from(&listener).set_recv_buffer_size(65536)?;
    let target = ([127, 0, 0, 1], listener.local_addr()?.port()).into();
    tokio::time::timeout(
        Duration::from_secs(40),
        exchange_stalled(listener, target, pair.socks),
    )
    .await
    .map_err(|error| {
        format!("default byte budgets, {version}, request cap {request_limit:?}: {error}")
    })??;
    Ok(())
}

async fn stall_listener(listener: tokio::net::TcpListener) -> std::io::Result<()> {
    let (mut socket, _) = listener.accept().await?;
    socket.read_exact(&mut [0]).await?;
    let _socket = socket;
    std::future::pending::<std::io::Result<()>>().await
}

async fn send_blocked(
    socks: std::net::SocketAddr,
    target: std::net::SocketAddr,
) -> std::io::Result<()> {
    let mut stream = xray::connect(socks, target).await?;
    stream.write_all(&payload(16 * 1024 * 1024, 78)).await?;
    stream.read_exact(&mut [0]).await?;
    Ok::<_, std::io::Error>(())
}

async fn accept_stalled(
    listener: tokio::net::TcpListener,
    size: usize,
    accepted: tokio::sync::oneshot::Sender<()>,
    resume: &tokio::sync::Notify,
) -> std::io::Result<()> {
    let (mut socket, _) = listener.accept().await?;
    let mut data = vec![0; size];
    socket.read_exact(&mut data[..1]).await?;
    accepted.send(()).unwrap();
    let (mut read, write) = socket.into_split();
    let done = tokio_util::sync::CancellationToken::new();
    tokio::try_join!(
        async {
            resume.notified().await;
            read.read_exact(&mut data[1..]).await?;
            assert_eq!(data, payload(size, 77));
            done.cancel();
            Ok::<_, std::io::Error>(())
        },
        write_progress(write, &done)
    )?;
    Ok::<_, std::io::Error>(())
}

async fn send_stalled(
    socks: std::net::SocketAddr,
    target: std::net::SocketAddr,
    size: usize,
) -> std::io::Result<()> {
    let stream = xray::connect(socks, target).await?;
    let (read, mut write) = tokio::io::split(stream);
    tokio::try_join!(
        async { write.write_all(&payload(size, 77)).await },
        expect_progress(read)
    )?;
    Ok::<_, std::io::Error>(())
}

async fn write_progress(
    mut write: tokio::net::tcp::OwnedWriteHalf,
    done: &tokio_util::sync::CancellationToken,
) -> std::io::Result<()> {
    loop {
        write.write_all(b"progress").await?;
        tokio::select! {
            _ = done.cancelled() => break,
            _ = tokio::time::sleep(Duration::from_millis(200)) => {},
        }
    }
    write.write_all(b"received").await
}

async fn expect_progress(
    mut read: tokio::io::ReadHalf<tokio::net::TcpStream>,
) -> std::io::Result<()> {
    let mut progress = 0;
    loop {
        let mut response = [0; 8];
        tokio::time::timeout(Duration::from_secs(3), read.read_exact(&mut response)).await??;
        if &response == b"received" {
            assert!(progress >= 10);
            break;
        }
        assert_eq!(&response, b"progress");
        progress += 1;
    }
    Ok::<_, std::io::Error>(())
}

async fn start_upload(fixture: &Fixture, version: &str) -> fixture::Result<fixture::Pair> {
    let case = fixture::Case {
        peer: Peer::Xray,
        blazecore_client: false,
        protocol: "vless",
        version,
        mode: "packet-up",
    };
    fixture
        .start_with_client_patch(case, |config| {
            let xhttp = &mut config["outbounds"][0]["streamSettings"]["xhttpSettings"];
            xhttp["extra"]["scMinPostsIntervalMs"] = json!(30);
        })
        .await
}

async fn exchange_stalled(
    listener: tokio::net::TcpListener,
    target: SocketAddr,
    socks: SocketAddr,
) -> std::io::Result<()> {
    let size = 16 * 1024 * 1024;
    let resume = tokio::sync::Notify::new();
    let (accepted, ready) = tokio::sync::oneshot::channel();
    tokio::try_join!(
        accept_stalled(listener, size, accepted, &resume),
        send_stalled(socks, target, size),
        async {
            ready.await.unwrap();
            tokio::time::sleep(Duration::from_secs(10)).await;
            resume.notify_one();
            Ok::<_, std::io::Error>(())
        }
    )?;
    Ok::<_, std::io::Error>(())
}
