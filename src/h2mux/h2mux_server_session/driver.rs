use super::*;
type ResponseStream = h2::server::SendResponse<Bytes>;
type Request = http::Request<h2::RecvStream>;
type Accepted = Option<Result<(Request, ResponseStream), h2::Error>>;
type Connection<IO> = h2::server::Connection<IO, Bytes>;
struct Driver<IO> {
    connection: Connection<IO>,
    tasks: JoinSet<()>,
    inbound_tx: mpsc::Sender<InboundStream>,
    slots: Arc<crate::resources::Budget>,
    resources: Arc<ResourceScope>,
}
pub(super) fn spawn<IO: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    connection: Connection<IO>,
    activity: ActivityTracker,
    resources: &Arc<ResourceScope>,
    request: SessionRequest,
) -> H2MuxServerSession {
    // Create channel for inbound streams
    let (inbound_tx, inbound_rx) = mpsc::channel(INBOUND_BUFFER);
    let is_closed = Arc::new(AtomicBool::new(false));
    let resources = resources.clone();
    let closed = is_closed.clone();
    let driver = tokio::spawn(async move {
        H2MuxServerSession::accept_loop(connection, inbound_tx, closed, activity, &resources).await;
    });
    H2MuxServerSession {
        driver: driver.abort_handle(),
        inbound_rx,
        is_closed,
        protocol: request.protocol,
        padding_enabled: request.padding,
    }
}
async fn idle_timer() -> tokio::time::Interval {
    // Check idle timeout periodically (6 times per timeout period)
    let check_interval = IDLE_TIMEOUT / 6;
    let mut idle_timer = interval(check_interval);
    idle_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Skip the first tick which returns immediately
    idle_timer.tick().await;
    idle_timer
}
impl<IO: AsyncRead + AsyncWrite + Unpin> Driver<IO> {
    fn new(
        connection: Connection<IO>,
        inbound_tx: mpsc::Sender<InboundStream>,
        resources: Arc<ResourceScope>,
    ) -> Self {
        let slots = Arc::new(crate::resources::Budget::new(
            resources.limits().max_streams_per_connection,
        ));
        Self {
            connection,
            tasks: JoinSet::new(),
            inbound_tx,
            slots,
            resources,
        }
    }
    /// Accept loop - handles incoming H2 streams with idle timeout.
    ///
    /// Activity tracking is handled at the IO level by ActivityTrackedStream,
    /// so we don't need to manually record activity on stream accept/read/write.
    async fn accept_loop(
        &mut self,
        activity: ActivityTracker,
        mut idle_timer: tokio::time::Interval,
        is_closed: &AtomicBool,
    ) {
        loop {
            tokio::select! {
            _=self.tasks.join_next(),if !self.tasks.is_empty()=>{}
            _result=self.connection.accept()=>{if !self.accept(_result,false){break}}
            _=idle_timer.tick()=>{
            if is_closed.load(Ordering::Relaxed){break;}
            if activity.is_idle(IDLE_TIMEOUT){
            debug!("H2MuxServerSession: idle timeout, initiating graceful shutdown");
            self.finish_idle_session().await;
            break;
            }
            }
            }
        }
        is_closed.store(true, Ordering::Relaxed);
        debug!("H2MuxServerSession: accept loop ended");
    }
    async fn finish_idle_session(&mut self) {
        self.connection.graceful_shutdown();
        let result = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, self.drain_accepts()).await;
        if result.is_err() {
            debug!("H2MuxServerSession: drain timeout, forcing close");
        }
    }
    async fn drain_accepts(&mut self) {
        loop {
            tokio::select! {
            _result=self.connection.accept()=>{if !self.accept(_result,true){break}}
            _=self.tasks.join_next(),if !self.tasks.is_empty()=>continue,
            }
        }
    }
    fn accept(&mut self, incoming: Accepted, draining: bool) -> bool {
        match incoming {
            Some(Ok((request, respond))) => {
                let message = if draining {
                    "H2MuxServerSession: stream error during drain"
                } else {
                    "H2MuxServerSession: stream error"
                };
                self.spawn_stream(request, respond, message);
                true
            }
            Some(Err(e)) => {
                if draining {
                    debug!("H2MuxServerSession: error during drain, stopping: {}", e);
                } else {
                    debug!("H2MuxServerSession: accept error: {}", e);
                }
                false
            }
            None => false,
        }
    }
    fn spawn_stream(
        &mut self,
        request: Request,
        respond: ResponseStream,
        error_message: &'static str,
    ) {
        let inbound_tx = self.inbound_tx.clone();
        let slots = self.slots.clone();
        let resources = self.resources.clone();
        self.tasks.spawn(async move {
            if let Err(error) =
                H2MuxServerSession::handle_stream(request, respond, inbound_tx, slots, &resources)
                    .await
            {
                debug!("{}: {}", error_message, error);
            }
        });
    }
}
impl H2MuxServerSession {
    pub(super) async fn accept_loop<IO: AsyncRead + AsyncWrite + Unpin>(
        connection: Connection<IO>,
        inbound_tx: mpsc::Sender<InboundStream>,
        closed: Arc<AtomicBool>,
        activity: ActivityTracker,
        resources: &Arc<ResourceScope>,
    ) {
        let timer = idle_timer().await;
        let mut driver = Driver::new(connection, inbound_tx, resources.clone());
        driver.accept_loop(activity, timer, &closed).await;
    }
    /// Handle a single incoming H2 stream
    pub(super) async fn handle_stream(
        request: http::Request<h2::RecvStream>,
        mut respond: h2::server::SendResponse<Bytes>,
        inbound_tx: mpsc::Sender<InboundStream>,
        slots: Arc<crate::resources::Budget>,
        resources: &Arc<ResourceScope>,
    ) -> io::Result<()> {
        let Some(local_permit) = slots.acquire(1) else {
            respond.send_reset(h2::Reason::REFUSED_STREAM);
            return Ok(());
        };
        let permit = match resources.try_stream() {
            Some(permit) => permit,
            None => {
                respond.send_reset(h2::Reason::REFUSED_STREAM);
                return Ok(());
            }
        };
        let stream = accept_stream(request, respond)?;
        let inbound = decode(stream, permit, local_permit).await?;
        inbound_tx
            .send(inbound)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "inbound channel closed"))
    }
}
fn accept_stream(request: Request, mut respond: ResponseStream) -> io::Result<H2MuxStream> {
    // Send 200 OK response
    let response = Response::builder()
        .status(http::StatusCode::OK)
        .body(())
        .map_err(|e| io::Error::other(format!("failed to build H2 response: {e}")))?;

    let send_stream = respond
        .send_response(response, false)
        .map_err(|e| io::Error::other(format!("failed to send H2 response: {e}")))?;

    let recv_stream = request.into_body();
    Ok(H2MuxStream::new(send_stream, recv_stream))
}
async fn decode(
    mut stream: H2MuxStream,
    permit: crate::resources::BudgetPermit,
    local_permit: crate::resources::BudgetPermit,
) -> io::Result<InboundStream> {
    // Read stream request (destination)
    let stream_request = timeout(
        Duration::from_secs(30),
        StreamRequest::decode_async(&mut stream),
    )
    .await??;

    debug!(
        "H2MuxServerSession: new stream to {} ({})",
        stream_request.destination, stream_request.network
    );

    // Wrap with server stream that sends status on first write
    let server_stream = H2MuxServerStream::new(stream);
    Ok(InboundStream {
        _permit: permit,
        _local_permit: local_permit,
        stream: server_stream,
        request: stream_request,
    })
}
