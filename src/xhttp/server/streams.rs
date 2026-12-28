use super::*;
fn inner_stream(
    read: Reader,
    write: Writer,
    tasks: Arc<Tasks>,
    endpoints: Endpoints,
) -> inbound::InboundStream {
    inbound::InboundStream {
        inner: Stream {
            read,
            write,
            _tasks: tasks,
            peer: endpoints.peer,
        },
        local: endpoints.local,
    }
}

impl State {
    fn spawn_inner_session(
        &self,
        stream: inbound::InboundStream,
        permit: BudgetPermit,
        cancel: CancellationToken,
        finished: impl FnOnce() + Send + 'static,
    ) {
        let inner = self.inner.clone();
        let resolver = self.resolver.clone();
        let timeout = Duration::from_secs(self.config.limits.setup_timeout_secs);
        let resources = self.resources.clone();
        self.tasks.spawn(async move {
            tokio::select! {
                _ = cancel.cancelled() => {},
                _result = Box::pin(crate::tcp::tcp_server::process_stream_with_permit(
                    stream, inner, resolver,
                    crate::tcp::tcp_server::StreamAdmission::new(permit, timeout),
                    &resources,
                )) => {
                    if let Err(error) = _result {
                        log::debug!("XHTTP inner session failed: {error}");
                    }
                }
            }
            finished();
        });
    }
    pub(super) fn stream_one(
        self: &Arc<Self>,
        body: Reader,
        endpoints: Endpoints,
    ) -> Result<(Body, bool), StatusCode> {
        let admission = self
            .admission
            .acquire(1)
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let permit = self
            .resources
            .try_stream()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let memory = self.new_memory();
        let (writer, reader) = pipe(memory);
        let tasks = Arc::new(Tasks::new());
        let stream = inner_stream(body, writer, tasks.clone(), endpoints);
        self.spawn_inner_session(stream, permit, tasks.cancel.clone(), move || {
            drop(admission)
        });
        let guard = DownloadGuard::single(tasks.cancel.clone(), reader.eof.clone());
        Ok((Body::stream(reader).with_guard(guard), true))
    }

    pub(super) fn download(
        self: &Arc<Self>,
        id: String,
        endpoints: Endpoints,
    ) -> Result<(Body, bool), StatusCode> {
        let session = self.session(&id)?;
        let (reader, permit) = session.claim_download()?;
        session.progress.notify_waiters();
        let (writer, output) = pipe(self.new_memory());
        let tasks = Arc::new(Tasks::new());
        let stream = inner_stream(reader, writer, tasks, endpoints);
        let finished = self.finish_download(&session, id.clone());
        self.spawn_inner_session(stream, permit, session.cancel.clone(), finished);
        let guard = DownloadGuard {
            state: Arc::downgrade(self),
            session: Some(Arc::downgrade(&session)),
            id,
            cancel: session.cancel.clone(),
            eof: output.eof.clone(),
        };
        Ok((Body::stream(output).with_guard(guard), true))
    }
    fn finish_download(
        self: &Arc<Self>,
        session: &Arc<Session>,
        session_id: String,
    ) -> impl FnOnce() + Send + 'static {
        let state = Arc::downgrade(self);
        let completed = Arc::downgrade(session);
        move || {
            if let Some(state) = state.upgrade()
                && let Some(session) = completed.upgrade()
            {
                state.close_session(&session_id, &session);
            }
        }
    }
    pub(super) fn stream_upload(
        self: &Arc<Self>,
        request: &Request<()>,
        body: Reader,
        id: String,
    ) -> Result<(Body, bool), StatusCode> {
        let session = self.session(&id)?;
        let writer = session.claim_stream_upload()?;
        let (padding_writer, padding_reader) = pipe(session.memory.clone());
        let padding = Padding::new(&self.config, request);
        let cancel = session.cancel.clone();
        self.tasks
            .spawn(relay_upload(body, writer, padding_writer, padding, cancel));
        Ok((Body::stream(padding_reader), false))
    }
}
impl DownloadGuard {
    fn single(cancel: CancellationToken, eof: CancellationToken) -> Self {
        Self {
            state: Weak::new(),
            session: None,
            id: String::new(),
            cancel,
            eof,
        }
    }
}
struct Padding {
    interval: (u32, u32),
    size: (u32, u32),
}
impl Padding {
    fn new(config: &ResolvedXhttpServerConfig, request: &Request<()>) -> Self {
        let interval = if config.padding.x_padding_obfs_mode
            || request
                .headers()
                .get("referer")
                .is_some_and(|v| !v.is_empty())
        {
            config
                .sc_stream_up_server_secs
                .bounds((20, 80), true)
                .unwrap()
        } else {
            (0, 0)
        };
        let padding = config.x_padding_bytes.bounds((100, 1000), false).unwrap();
        Self {
            interval,
            size: padding,
        }
    }
    async fn send(self, padding_writer: &mut Writer) -> io::Result<()> {
        let Self {
            interval,
            size: padding,
        } = self;
        if interval.1 == 0 {
            std::future::pending::<()>().await;
        }
        loop {
            padding_writer
                .write_all(&vec![b'X'; wire::sample(padding) as usize])
                .await?;
            tokio::time::sleep(Duration::from_secs(wire::sample(interval) as u64)).await;
        }
    }
}
async fn relay_upload(
    mut body: Reader,
    mut writer: Writer,
    mut padding_writer: Writer,
    padding: Padding,
    cancel: CancellationToken,
) {
    let upload = async {
        body.forward_to(&mut writer).await?;
        writer.shutdown().await
    };

    tokio::select! {
        _ = cancel.cancelled() => {},
        _result = upload => {
            if _result.is_err() {
                cancel.cancel();
            }
        },
        _ = padding.send(&mut padding_writer) => { cancel.cancel(); }
    }
    let _ = padding_writer.shutdown().await;
}
