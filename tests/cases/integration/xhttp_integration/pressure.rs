use super::*;

async fn pause_with_exchange(
    duration: Duration,
    exchange: impl Future<Output = std::io::Result<tokio::net::TcpStream>>,
) -> std::io::Result<bool> {
    let deadline = tokio::time::Instant::now() + duration;
    let completed = match tokio::time::timeout_at(deadline, exchange).await {
        Ok(result) => {
            result?;
            true
        }
        Err(_) => false,
    };
    tokio::time::sleep_until(deadline).await;
    Ok(completed)
}

pub(super) async fn pressure(peer: Peer, blazecore_client: bool, version: &str) -> fixture::Result {
    pressure_with_limits(
        peer,
        PressureOptions {
            blazecore_client,
            tight: true,
        },
        version,
    )
    .await
}

async fn write_pressure_payload(
    stream: &mut tokio::net::TcpStream,
    size: usize,
    session: usize,
) -> std::io::Result<()> {
    // A single large Winsock write can complete while the peer's receive queue is full.
    for chunk in payload(size, session).chunks(64 * 1024) {
        stream.write_all(chunk).await?;
    }
    Ok(())
}

pub(super) async fn pressure_with_limits(
    peer: Peer,
    PressureOptions {
        blazecore_client,
        tight,
    }: PressureOptions,
    version: &str,
) -> fixture::Result {
    let mut fixture = Fixture::new().await?;
    // Small byte budgets force backpressure while retaining the default request-count limits.
    fixture.pressure = tight;
    let pair = start_pressure(&fixture, peer, blazecore_client, version).await?;
    let echo = start_tcp_stream_echo_server("0.0.0.0", 0).await?;
    let echo_address = ([127, 0, 0, 1], echo.local_addr().port()).into();
    let case = format!("{peer:?}, blazecore_client={blazecore_client}, {version}");
    let pressure = Pressure {
        socks: pair.socks,
        echo_address,
        case,
    };
    let receiver = receiver().await?;
    // The scenario includes two 64 MiB downloads and deliberate stalls.
    // HTTP/1.1 serializes packet acknowledgements, so its completion budget is longer.
    let completion_budget = Duration::from_secs(if version == "h1" { 120 } else { 60 });
    tokio::time::timeout(completion_budget, pressure.run(receiver))
        .await
        .map_err(|error| format!("pressure: {}: {error}", pressure.case))??;
    Ok(())
}

async fn start_pressure(
    fixture: &Fixture,
    peer: Peer,
    blazecore_client: bool,
    version: &str,
) -> fixture::Result<fixture::Pair> {
    let pair = fixture
        .start(fixture::Case {
            peer,
            blazecore_client,
            protocol: "vless",
            version,
            mode: "packet-up",
        })
        .await?;
    Ok(pair)
}

async fn receive_upload(
    listener: tokio::net::TcpListener,
    accepted: oneshot::Sender<()>,
    drain: Arc<Notify>,
) -> std::io::Result<()> {
    let (mut socket, _) = listener.accept().await?;
    socket2::SockRef::from(&socket).set_recv_buffer_size(65536)?;
    let mut data = vec![0; SIZE];
    socket.read_exact(&mut data).await?;
    assert_eq!(data, payload(SIZE, 70), "invalid upload control");
    socket.write_all(b"control!").await?;
    socket.read_exact(&mut data[..1]).await?;
    accepted.send(()).unwrap();
    drain.notified().await;
    socket.read_exact(&mut data[1..]).await?;
    assert_eq!(data, payload(SIZE, 71), "reordered or truncated upload");
    socket.write_all(b"received").await?;
    Ok::<_, std::io::Error>(())
}

async fn send_upload(
    mut upload: tokio::net::TcpStream,
    sent: oneshot::Sender<()>,
) -> std::io::Result<()> {
    write_pressure_payload(&mut upload, SIZE, 71).await?;
    sent.send(()).unwrap();
    let mut response = [0; 8];
    upload.read_exact(&mut response).await?;
    assert_eq!(&response, b"received");
    Ok::<_, std::io::Error>(())
}

async fn serve_download(
    source: tokio::net::TcpListener,
    download_size: usize,
) -> std::io::Result<()> {
    let (mut socket, _) = source.accept().await?;
    socket2::SockRef::from(&socket).set_send_buffer_size(65536)?;
    socket.read_exact(&mut [0]).await?;
    write_pressure_payload(&mut socket, download_size, 72).await?;
    socket.read_exact(&mut [0]).await?;
    write_pressure_payload(&mut socket, download_size, 73).await?;
    Ok::<_, std::io::Error>(())
}

use std::sync::Arc;
use tokio::sync::{Notify, oneshot};
type Tasks = tokio::task::JoinSet<std::io::Result<()>>;
struct Receiver {
    target: SocketAddr,
    resume: Arc<Notify>,
    ready: oneshot::Receiver<()>,
    tasks: Tasks,
}
struct Pressure {
    socks: SocketAddr,
    echo_address: SocketAddr,
    case: String,
}
const SIZE: usize = 16 * 1024 * 1024;
async fn receiver() -> std::io::Result<Receiver> {
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await?;
    socket2::SockRef::from(&listener).set_recv_buffer_size(65536)?;
    let target = ([127, 0, 0, 1], listener.local_addr()?.port()).into();
    let resume = Arc::new(Notify::new());
    let drain = resume.clone();
    let (accepted, ready) = oneshot::channel();
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(receive_upload(listener, accepted, drain));
    Ok(Receiver {
        target,
        resume,
        ready,
        tasks,
    })
}
impl Pressure {
    async fn run(&self, receiver: Receiver) -> std::io::Result<()> {
        let Receiver {
            target,
            resume,
            ready,
            mut tasks,
        } = receiver;
        self.upload(target, resume, ready).await?;

        tasks.join_next().await.unwrap().unwrap()?;
        let _download = self.download(&mut tasks).await?;
        self.churn().await
    }
    async fn upload(
        &self,
        target: SocketAddr,
        resume: Arc<Notify>,
        ready: oneshot::Receiver<()>,
    ) -> std::io::Result<()> {
        let (upload, upload_pause) = self.control_upload(target).await?;

        let mut writers = tokio::task::JoinSet::new();
        let (sent, mut uploaded) = oneshot::channel();
        writers.spawn(send_upload(upload, sent));
        ready.await.unwrap();
        let other = exchange(self.socks, self.echo_address, 72);
        tokio::pin!(other);
        // Shared flow-control credit may block both sessions until consumption resumes.
        let completed = pause_with_exchange(upload_pause, &mut other).await?;
        self.assert_stalled(&mut uploaded, &mut writers, upload_pause)
            .await?;
        resume.notify_one();
        if !completed {
            other.await?;
        }
        writers.join_next().await.unwrap().unwrap()?;
        Ok(())
    }
    async fn assert_stalled(
        &self,
        uploaded: &mut oneshot::Receiver<()>,
        writers: &mut Tasks,
        upload_pause: Duration,
    ) -> std::io::Result<()> {
        let case = &self.case;
        let upload_state = uploaded.try_recv();
        if matches!(upload_state, Err(oneshot::error::TryRecvError::Closed)) {
            writers.join_next().await.unwrap().unwrap()?;
        }
        assert!(
            matches!(upload_state, Err(oneshot::error::TryRecvError::Empty)),
            "{case}: stalled upload was entirely buffered after {upload_pause:?}"
        );
        Ok(())
    }
    async fn control_upload(
        &self,
        target: SocketAddr,
    ) -> std::io::Result<(tokio::net::TcpStream, Duration)> {
        let mut upload = xray::connect(self.socks, target).await?;
        socket2::SockRef::from(&upload).set_send_buffer_size(65536)?;
        let start = tokio::time::Instant::now();
        write_pressure_payload(&mut upload, SIZE, 70).await?;
        let mut response = [0; 8];
        upload.read_exact(&mut response).await?;
        assert_eq!(&response, b"control!");
        let upload_pause = (2 * start.elapsed()).max(Duration::from_secs(1));
        Ok((upload, upload_pause))
    }
    async fn download(&self, tasks: &mut Tasks) -> std::io::Result<tokio::net::TcpStream> {
        // The peer's transport windows and both TCP hops can collectively retain 16 MiB.
        let download_size = 64 * 1024 * 1024;
        let source = tokio::net::TcpListener::bind("0.0.0.0:0").await?;
        let target = ([127, 0, 0, 1], source.local_addr()?.port()).into();
        tasks.spawn(serve_download(source, download_size));
        let mut download = xray::connect(self.socks, target).await?;
        socket2::SockRef::from(&download).set_recv_buffer_size(65536)?;
        let download_pause = control_download(&mut download, download_size).await?;
        self.resume_download(tasks, &mut download, download_size, download_pause)
            .await?;
        Ok(download)
    }
    async fn resume_download(
        &self,
        tasks: &mut Tasks,
        download: &mut tokio::net::TcpStream,
        download_size: usize,
        download_pause: Duration,
    ) -> std::io::Result<()> {
        let case = &self.case;
        let other = exchange(self.socks, self.echo_address, 74);
        tokio::pin!(other);
        let completed = pause_with_exchange(download_pause, &mut other).await?;
        let source_result = tasks.try_join_next();
        assert!(
            source_result.is_none(),
            "{case}: stalled download completed after {download_pause:?}: {source_result:?}"
        );
        let mut rest = vec![0; download_size - 1];
        tokio::try_join!(download.read_exact(&mut rest), async {
            if !completed {
                other.await?;
            }
            Ok::<_, std::io::Error>(())
        })?;
        assert_eq!(rest, payload(download_size, 73)[1..]);
        tasks.join_next().await.unwrap().unwrap()
    }
    async fn churn(&self) -> std::io::Result<()> {
        // Cancel a live transfer, not just an idle SOCKS connection.
        let mut cancelled = xray::connect(self.socks, self.echo_address).await?;
        cancelled.write_all(&payload(128 * 1024, 75)).await?;
        cancelled.read_exact(&mut [0]).await?;
        drop(cancelled);
        exchange(self.socks, self.echo_address, 76).await?;
        for session in 0..16 {
            let mut stream = xray::connect(self.socks, self.echo_address).await?;
            let data = payload(67, session);
            stream.write_all(&data).await?;
            let mut response = vec![0; data.len()];
            stream.read_exact(&mut response).await?;
            assert_eq!(data, response);
        }
        Ok::<_, std::io::Error>(())
    }
}
async fn control_download(
    download: &mut tokio::net::TcpStream,
    download_size: usize,
) -> std::io::Result<Duration> {
    let start = tokio::time::Instant::now();
    download.write_all(b"c").await?;
    let mut control = vec![0; download_size];
    download.read_exact(&mut control).await?;
    assert_eq!(
        control,
        payload(download_size, 72),
        "invalid download control"
    );
    let download_pause = (2 * start.elapsed()).max(Duration::from_secs(1));
    download.write_all(b"p").await?;
    let mut first = [0];
    download.read_exact(&mut first).await?;
    assert_eq!(first[0], payload(1, 73)[0]);
    Ok(download_pause)
}
