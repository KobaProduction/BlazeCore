use super::*;

pub(super) async fn capture(engine: Engine<'_>, fingerprint: &str) -> io::Result<HelloShape> {
    Ok(capture_many(engine, fingerprint, 1).await?.remove(0))
}

pub(super) async fn capture_many(
    engine: Engine<'_>,
    fingerprint: &str,
    count: usize,
) -> io::Result<Vec<HelloShape>> {
    let remote = TcpListener::bind("127.0.0.1:0").await?;
    let reservation = std::net::TcpListener::bind("127.0.0.1:0")?;
    let socks = reservation.local_addr()?;
    let document = engine.config(socks, remote.local_addr()?, fingerprint);
    let mut peer = PeerProcess::start(engine, &document, reservation)?;
    let cold_psk = fingerprint.ends_with("_psk") || fingerprint.contains("_psk_");
    let capture_timeout = if cold_psk { ECHO_TIMEOUT } else { TIMEOUT };
    let capture = collect_shapes(&mut peer, socks, count, &remote, fingerprint);
    let result = timeout(capture_timeout, capture)
        .await
        .map_err(io::Error::from)
        .and_then(|result| result);
    match result {
        Err(error) if cold_psk => Err(peer.cold_psk_diagnostic(error).await),
        Err(error) => Err(peer.diagnostic(error)),
        Ok(shapes) => Ok(shapes),
    }
}

pub(super) async fn capture_connection(
    remote: &TcpListener,
    socks: SocketAddr,
    fingerprint: &str,
) -> io::Result<HelloShape> {
    let client = begin_socks(socks).await?;
    let (mut wire, _) = remote.accept().await?;
    let hello = match read_hello(&mut wire).await {
        Ok(hello) => hello,
        Err(error) => {
            // Xray can retry the outbound before logging the reason for rejecting it.
            let _ = client.take(512).read_to_end(&mut Vec::new()).await;
            return Err(error);
        }
    };
    let mut shape = HelloShape::parse(&hello)?;
    if matches!(fingerprint, "hellochrome_120" | "random")
        && shape.ech
        && shape.ciphers.starts_with(&[0x0a0a, 0x1301])
        && shape.key_shares == [(0x0a0a, 1), (0x001d, 32)]
    {
        shape.normalize_boring_padding(hello.len())?;
    }
    Ok(shape)
}

pub(super) async fn collect_shapes(
    peer: &mut PeerProcess,
    socks: std::net::SocketAddr,
    count: usize,
    remote: &tokio::net::TcpListener,
    fingerprint: &str,
) -> io::Result<Vec<HelloShape>> {
    wait_for_proxy(&mut peer.guard, socks).await?;
    let mut shapes = Vec::with_capacity(count);
    for _ in 0..count {
        shapes.push(capture_connection(remote, socks, fingerprint).await?);
    }
    Ok(shapes)
}

pub(super) async fn wait_for_proxy(peer: &mut ProcessGuard, address: SocketAddr) -> io::Result<()> {
    loop {
        if let Some(status) = peer.try_wait()? {
            return Err(io::Error::other(format!("proxy exited: {status}")));
        }
        if timeout(Duration::from_millis(80), wait_socks(address))
            .await
            .is_ok_and(|r| r.is_ok())
        {
            return Ok(());
        }
        sleep(Duration::from_millis(10)).await;
    }
}

pub(super) async fn begin_socks(address: SocketAddr) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect(address).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting != [5, 0] {
        return Err(invalid("SOCKS greeting rejected"));
    }
    // The SOCKS destination is a placeholder inside the requested VLESS tunnel.
    stream
        .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 9, b'x'])
        .await?;
    Ok(stream)
}
