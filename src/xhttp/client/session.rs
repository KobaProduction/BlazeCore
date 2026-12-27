use super::*;
use crate::resources::BudgetPermit;
use tokio_util::sync::CancellationToken;
type Lanes = (Lease, Option<Lease>);
struct Run {
    session: Session,
    dialer: Arc<dyn CarrierDialer>,
    memory: Memory,
    activity: Arc<Activity>,
}
struct Transfer {
    reader: Reader,
    writer: Writer,
    run: Run,
    lanes: Lanes,
}
struct Workers {
    tasks: Tasks,
    errors: tokio::sync::mpsc::Receiver<io::Error>,
    finished: CancellationToken,
}
impl Client {
    pub async fn open(self: &Arc<Self>, dialer: Arc<dyn CarrierDialer>) -> io::Result<Stream> {
        log::debug!("XHTTP opening {:?} over {:?}", self.mode, self.version);
        self.reaper_started.call_once(|| self.start_reaper());
        let (admission, pending) = self.admit_session()?;
        let session = self.session()?;
        let lanes = tokio::time::timeout(
            Duration::from_secs(self.config.limits.setup_timeout_secs),
            self.allocate_lanes(&dialer, &session.marker),
        )
        .await??;
        drop(pending);
        Ok(self.stream(session, dialer, lanes, admission))
    }
    fn admit_session(&self) -> io::Result<(BudgetPermit, BudgetPermit)> {
        let admission = self
            .budgets
            .admission
            .acquire(1)
            .ok_or_else(crate::resources::exhausted)?;
        let pending = self
            .budgets
            .pending
            .acquire(1)
            .ok_or_else(crate::resources::exhausted)?;
        Ok((admission, pending))
    }
    fn session(&self) -> io::Result<Session> {
        Ok(Session {
            id: if self.mode == XhttpMode::StreamOne {
                String::new()
            } else {
                self.config.session_ids.generate()?
            },
            marker: Arc::new(()),
        })
    }
    fn stream(
        self: &Arc<Self>,
        session: Session,
        dialer: Arc<dyn CarrierDialer>,
        lanes: Lanes,
        admission: BudgetPermit,
    ) -> Stream {
        let memory = Memory::new(
            self.budgets.memory.clone(),
            self.config.limits.session_byte_limit(),
        );
        let tasks = Arc::new(Tasks::new());
        let (mut write, upload_reader) = pipe(memory.clone());
        write.drain_before_shutdown = self.mode == XhttpMode::PacketUp;
        let (download_writer, mut read) = pipe(memory.clone());
        let download_activity = Arc::new(Activity::new());
        read.activity = Some(download_activity.clone());
        let run = Run::new(session, dialer, memory, download_activity);
        let transfer = Transfer::new(upload_reader, download_writer, run, lanes);
        // The stream owns cancellation; workers must not retain the task owner.
        tasks.spawn(transfer.run(self.clone(), admission));
        Stream {
            peer: None,
            read,
            write,
            _tasks: tasks,
        }
    }
}
impl Transfer {
    fn new(reader: Reader, writer: Writer, run: Run, lanes: Lanes) -> Self {
        Self {
            reader,
            writer,
            run,
            lanes,
        }
    }
    async fn run(self, client: Arc<Client>, _admission: BudgetPermit) {
        let mut writer = self.writer;
        let failed = self
            .run
            .execute(&client, self.reader, self.lanes, &mut writer)
            .await;
        if let Err(error) = failed {
            log::debug!("XHTTP session failed: {error}");
            writer.fail(error).await;
        }
    }
}
impl Run {
    fn new(
        session: Session,
        dialer: Arc<dyn CarrierDialer>,
        memory: Memory,
        activity: Arc<Activity>,
    ) -> Self {
        Self {
            session,
            dialer,
            memory,
            activity,
        }
    }
    async fn execute(
        self,
        client: &Arc<Client>,
        reader: Reader,
        (mut download, upload): Lanes,
        writer: &mut Writer,
    ) -> io::Result<()> {
        download.logical.used_request();
        let (mut workers, body) = self.start(client, reader, upload);
        let pipes = SessionPipes {
            upload: body,
            download: writer,
        };
        self.download(client, &mut download, pipes, &mut workers)
            .await
    }
    fn leg(&self, reader: Reader, lane: Lease) -> UploadLeg {
        UploadLeg {
            lane,
            reader,
            dialer: self.dialer.clone(),
            session: self.session.clone(),
            memory: self.memory.clone(),
        }
    }
    fn start(
        &self,
        client: &Arc<Client>,
        reader: Reader,
        upload: Option<Lease>,
    ) -> (Workers, Body) {
        let (errors, receiver) = tokio::sync::mpsc::channel(1);
        let workers = Workers {
            tasks: Tasks::new(),
            errors: receiver,
            finished: CancellationToken::new(),
        };
        if client.mode == XhttpMode::StreamOne {
            return (workers, Body::stream(reader));
        }
        let leg = self.leg(reader, upload.unwrap());
        let client = client.clone();
        let finished = workers.finished.clone();
        workers.tasks.spawn(async move {
            if let Err(error) = client.upload(leg).await {
                let _ = errors.send(error).await;
            } else {
                finished.cancel();
            }
        });
        (workers, Body::Empty)
    }
    async fn linger(
        client: &Client,
        activity: &Activity,
        finished: &CancellationToken,
    ) -> io::Result<()> {
        if client.mode != XhttpMode::PacketUp {
            std::future::pending::<()>().await;
        }
        finished.cancelled().await;
        activity
            .idle(
                tokio::time::Instant::now(),
                Duration::from_secs(client.config.download_idle_timeout_secs),
                std::future::pending::<()>(),
            )
            .await
    }
    fn request(&self, client: &Client, body: Body) -> io::Result<Request<Body>> {
        client.request(
            &self.session.id,
            None,
            client.mode == XhttpMode::StreamOne,
            body,
        )
    }
    async fn download(
        self,
        client: &Client,
        download: &mut Lease,
        pipes: SessionPipes<'_>,
        workers: &mut Workers,
    ) -> io::Result<()> {
        let finished = workers.finished.clone();
        let linger = Self::linger(client, &self.activity, &finished);
        tokio::pin!(linger);
        let request = self.request(client, pipes.upload)?;
        let context = RequestContext::stream(&workers.tasks);
        let response = tokio::select! {
        Some(_error)=workers.errors.recv()=>return Err(_error),
        _=workers.tasks.cancel.cancelled()=>return Err(io::ErrorKind::ConnectionAborted.into()),
        _result=&mut linger=>return _result,
        _result=download.request(client,request,self.memory,context)=>_result?,
        };
        let body = download_reader(response, self.activity.clone())?;
        workers
            .forward(body, pipes.download, download, linger)
            .await
    }
}
fn download_reader(
    response: http::Response<Reader>,
    activity: Arc<Activity>,
) -> io::Result<Reader> {
    if response.status() != StatusCode::OK {
        return Err(io::Error::other(format!(
            "XHTTP download status {}",
            response.status()
        )));
    }
    let mut body = response.into_body();
    body.activity = Some(activity);
    Ok(body)
}
impl Workers {
    async fn forward(
        &mut self,
        mut body: Reader,
        download_writer: &mut Writer,
        download: &Lease,
        mut linger: impl Future<Output = io::Result<()>> + Unpin,
    ) -> io::Result<()> {
        let local = &self.tasks;
        let error_receiver = &mut self.errors;
        tokio::select! {
            biased;
            _result = body.forward_to(download_writer) => _result?,
            _error = download.carrier.failed() => return Err(_error),
            Some(_error) = error_receiver.recv() => return Err(_error),
            _ = local.cancel.cancelled() => return Err(io::ErrorKind::ConnectionAborted.into()),
            _result = &mut linger => return _result,
        }
        download_writer.shutdown().await?;
        tokio::select! {
            biased;
            Some(_error) = error_receiver.recv() => Err(_error),
            _ = local.cancel.cancelled() => Err(io::ErrorKind::ConnectionAborted.into()),
            _ = local.wait() => Ok(()),
        }
    }
}
