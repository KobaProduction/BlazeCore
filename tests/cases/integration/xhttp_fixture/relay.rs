use super::*;
type DelayedFrame = (tokio::time::Instant, Vec<u8>);
pub(super) struct LatencyRelay(tokio::task::JoinHandle<()>);

impl Drop for LatencyRelay {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl LatencyRelay {
    pub(super) async fn start(remote: u16, latency_ms: u64) -> io::Result<(u16, Option<Self>)> {
        if latency_ms == 0 {
            return Ok((remote, None));
        }
        let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await?;
        let port = listener.local_addr()?.port();
        let delay = std::time::Duration::from_micros(latency_ms * 500);
        let task = tokio::spawn(accept_relay(listener, remote, delay));
        Ok((port, Some(Self(task))))
    }
}

async fn delayed_copy(
    read: tokio::net::tcp::OwnedReadHalf,
    write: tokio::net::tcp::OwnedWriteHalf,
    delay: std::time::Duration,
) -> io::Result<()> {
    let (send, receive) = tokio::sync::mpsc::channel::<(tokio::time::Instant, Vec<u8>)>(512);
    tokio::try_join!(
        queue_delayed(read, send, delay),
        flush_delayed(write, receive)
    )?;
    Ok(())
}

async fn accept_relay(listener: tokio::net::TcpListener, remote: u16, delay: std::time::Duration) {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        let accepted = tokio::select! {
            _accepted = listener.accept() => _accepted,
            _ = connections.join_next(), if !connections.is_empty() => continue,
        };
        let Ok((incoming, _)) = accepted else { break };
        connections.spawn(relay_connection(incoming, remote, delay));
    }
}

async fn relay_connection(
    incoming: tokio::net::TcpStream,
    remote: u16,
    delay: std::time::Duration,
) -> io::Result<()> {
    let outgoing = tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, remote)).await?;
    let (read_client, write_client) = incoming.into_split();
    let (read_server, write_server) = outgoing.into_split();
    tokio::try_join!(
        delayed_copy(read_client, write_server, delay),
        delayed_copy(read_server, write_client, delay),
    )?;
    Ok::<_, io::Error>(())
}

async fn queue_delayed(
    mut read: tokio::net::tcp::OwnedReadHalf,
    send: tokio::sync::mpsc::Sender<DelayedFrame>,
    delay: std::time::Duration,
) -> io::Result<()> {
    loop {
        let mut data = vec![0; 16384];
        let size = read.read(&mut data).await?;
        if size == 0 {
            break;
        }
        data.truncate(size);
        send.send((tokio::time::Instant::now() + delay, data))
            .await
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
    }
    drop(send);
    Ok::<_, io::Error>(())
}

async fn flush_delayed(
    mut write: tokio::net::tcp::OwnedWriteHalf,
    mut receive: tokio::sync::mpsc::Receiver<DelayedFrame>,
) -> io::Result<()> {
    while let Some((ready, data)) = receive.recv().await {
        tokio::time::sleep_until(ready).await;
        write.write_all(&data).await?;
    }
    write.shutdown().await
}
