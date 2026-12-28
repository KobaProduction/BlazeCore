use super::*;
use crate::xhttp::h2_io::{IdlePing, TimedIo};

impl Carrier {
    pub async fn tcp_with_keep_alive(
        stream: Box<dyn AsyncStream>,
        version: XhttpVersion,
        header_limit: usize,
        windows: (u32, u32),
        keep_alive: Option<Duration>,
    ) -> io::Result<Arc<Self>> {
        let tasks = Tasks::new();
        let sender = if version == XhttpVersion::H1 {
            h1(stream, header_limit, &tasks).await?
        } else {
            h2(stream, header_limit, windows, keep_alive, &tasks).await?
        };
        Ok(Arc::new(Self {
            sender,
            retired: AtomicBool::new(false),
            _tasks: tasks,
            _quic: None,
        }))
    }
    pub async fn quic(carrier: QuicCarrier, header_limit: usize) -> io::Result<Arc<Self>> {
        let tasks = Tasks::new();
        let sender = h3(&carrier, header_limit, &tasks).await?;
        Ok(Arc::new(Self {
            sender,
            retired: AtomicBool::new(false),
            _tasks: tasks,
            _quic: Some(carrier),
        }))
    }
}
async fn h3(carrier: &QuicCarrier, header_limit: usize, tasks: &Tasks) -> io::Result<Sender> {
    let connection = crate::xhttp::h3::Connection::new(carrier.connection.clone());
    let opener = connection.opener();
    let (mut driver, sender) = h3::client::builder()
        .max_field_section_size(header_limit as u64)
        // Known-length peers can stop receiving before finish() writes its optional GREASE frame.
        .send_grease(false)
        .build(connection)
        .await
        .map_err(io::Error::other)?;
    tasks.spawn(async move {
        let error = driver.wait_idle().await;
        log::debug!("XHTTP H3 carrier ended: {error}");
    });
    Ok(Sender::H3 {
        sender,
        opener,
        headers: tokio::sync::Mutex::new(()),
    })
}
async fn h1(
    stream: Box<dyn AsyncStream>,
    header_limit: usize,
    tasks: &Tasks,
) -> io::Result<Sender> {
    let (sender, connection) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(header_limit.max(8192))
        .handshake(TokioIo::new(stream))
        .await
        .map_err(io::Error::other)?;
    tasks.spawn(async move {
        if let Err(error) = connection.await {
            log::debug!("XHTTP H1 carrier ended: {error}");
        }
    });
    Ok(Sender::H1(tokio::sync::Mutex::new(sender)))
}
async fn h2(
    stream: Box<dyn AsyncStream>,
    header_limit: usize,
    windows: (u32, u32),
    keep_alive: Option<Duration>,
    tasks: &Tasks,
) -> io::Result<Sender> {
    let errors = TransportErrors::default();
    let (stream, idle) = TimedIo::new(
        stream,
        keep_alive.map(|interval| (interval, Duration::from_secs(15))),
        None,
    );
    let (sender, connection) = h2_builder(header_limit, windows)
        .handshake(errors.wrap(stream))
        .await
        .map_err(|error| errors.map(error))?;
    let terminal = start_h2(connection, &sender, &errors, idle, tasks).await?;
    let downloads = download_slots(windows);
    Ok(Sender::H2 {
        sender,
        errors,
        terminal,
        downloads,
    })
}
fn h2_builder(
    header_limit: usize,
    (stream_window, connection_window): (u32, u32),
) -> h2::client::Builder {
    let mut builder = h2::client::Builder::new();
    builder
        .enable_push(false)
        .initial_window_size(stream_window)
        .initial_connection_window_size(connection_window)
        .max_header_list_size(header_limit as u32);
    builder
}
fn download_slots((stream_window, connection_window): (u32, u32)) -> Arc<tokio::sync::Semaphore> {
    Arc::new(tokio::sync::Semaphore::new(
        ((connection_window / stream_window) as usize).min(tokio::sync::Semaphore::MAX_PERMITS),
    ))
}
async fn start_h2<T>(
    mut connection: h2::client::Connection<T, Bytes>,
    sender: &h2::client::SendRequest<Bytes>,
    errors: &TransportErrors,
    idle: Option<IdlePing>,
    tasks: &Tasks,
) -> io::Result<Terminal>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    errors.start_driver();
    let mut ping = connection.ping_pong().unwrap();
    // PING loses the reason when the driver drops. Poll both until peer SETTINGS apply.
    tokio::select! {
        biased;
        result = &mut connection => return Err(before_pong(sender, errors, result).await),
        pong = ping.ping(h2::Ping::opaque()) => pong.map_err(|error| errors.map(error))?,
    };
    let terminal = Arc::new(OnceLock::new());
    drive(connection, errors, tasks, &terminal);
    start_health(idle, ping, tasks, &terminal);
    Ok(terminal)
}
async fn before_pong(
    sender: &h2::client::SendRequest<Bytes>,
    errors: &TransportErrors,
    driver: Result<(), h2::Error>,
) -> io::Error {
    // The driver can finish successfully on both EOF and GOAWAY(NO_ERROR).
    // The unused sender retains the peer's GOAWAY even if socket shutdown also failed.
    let cause = match sender.clone().ready().await.err() {
        Some(error) if error.is_go_away() => Some(error),
        other => driver.err().or(other),
    };
    cause.map_or_else(
        || io::Error::other("XHTTP H2 connection ended before PONG"),
        |error| errors.map(error),
    )
}
fn drive(
    connection: impl Future<Output = Result<(), h2::Error>> + Send + 'static,
    errors: &TransportErrors,
    tasks: &Tasks,
    terminal: &Terminal,
) {
    let driver_failure = terminal.clone();
    let driver_errors = errors.clone();
    let driver_cancel = tasks.cancel.clone();
    tasks.spawn(async move {
        if let Err(error) = connection.await {
            let failure = driver_errors.map(error);
            log::debug!("XHTTP H2 carrier ended: {failure}");
            let _ = driver_failure.set(Arc::new(failure));
            driver_cancel.cancel();
        }
    });
}
fn start_health(idle: Option<IdlePing>, ping: h2::PingPong, tasks: &Tasks, terminal: &Terminal) {
    if idle.is_some() {
        let cancel = tasks.cancel.clone();
        let health_failure = terminal.clone();
        tasks.spawn(async move {
            if let Err(error) = IdlePing::run(idle, Some(ping)).await {
                log::debug!("XHTTP H2 health check ended: {error}");
                let _ = health_failure.set(Arc::new(error));
                cancel.cancel();
            }
        });
    }
}
