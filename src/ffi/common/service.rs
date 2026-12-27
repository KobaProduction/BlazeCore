use super::*;
#[cfg(unix)]
impl ServiceStart {
    pub(in crate::ffi) fn id(&self) -> std::ffi::c_long {
        self.id
    }

    pub(in crate::ffi) fn acquire() -> Option<Self> {
        if !is_lifecycle_thread() {
            return None;
        }
        let lifecycle = SERVICE_LIFECYCLE.lock();
        if TUN_SERVICE
            .get()
            .is_some_and(|service| service.lock().is_some())
        {
            log::error!("Stop the previous blazecore service before starting another");
            return None;
        }
        let id = Self::next_id()?;
        Some(Self {
            id,
            _lifecycle: lifecycle,
        })
    }
    fn next_id() -> Option<std::ffi::c_long> {
        // The lifecycle guard serializes allocation across every start entry.
        let id = NEXT_SESSION.load(Ordering::Relaxed);
        if id >= std::ffi::c_long::MAX as u64 {
            return None;
        }
        NEXT_SESSION.store(id + 1, Ordering::Relaxed);
        Some(id as std::ffi::c_long)
    }
    pub(in crate::ffi) fn start(
        self,
        config: String,
        source: TunnelSource,
        protector: Arc<dyn crate::tun::SocketProtector>,
        #[cfg(any(
            target_os = "ios",
            all(target_os = "macos", feature = "ffi"),
            all(test, unix, feature = "ffi")
        ))]
        packet_flow: Option<crate::tun::PacketFlowInput>,
    ) -> std::io::Result<std::ffi::c_long> {
        check_config_size(config.len())?;
        let service = TunServiceHandle::spawn(self.id, config, source, protector)?;
        #[cfg(any(
            target_os = "ios",
            all(target_os = "macos", feature = "ffi"),
            all(test, unix, feature = "ffi")
        ))]
        let service = TunServiceHandle {
            packet_flow: packet_flow.map(|input| (self.id, input)),
            ..service
        };
        *TUN_SERVICE
            .get_or_init(|| parking_lot::Mutex::new(None))
            .lock() = Some(service);
        Ok(self.id)
    }
}
type RunState = (
    Arc<super::super::selection::SessionSelection>,
    Arc<AtomicBool>,
    EgressSockets,
);
impl TunServiceHandle {
    fn spawn(
        id: std::ffi::c_long,
        config: String,
        source: TunnelSource,
        protector: Arc<dyn crate::tun::SocketProtector>,
    ) -> io::Result<Self> {
        let runtime = Self::runtime()?;
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let guard = ServiceRunGuard::new(EgressSockets::required(protector));
        let (resources, work) = run_with_selection(
            config.into(),
            shutdown_rx,
            source,
            guard.selection.clone(),
            guard.egress.clone(),
        )?;
        let state = guard.state();
        let task = runtime.spawn(guard.run(work));
        Ok(Self::handle(
            id,
            runtime,
            shutdown_tx,
            state,
            resources,
            task,
        ))
    }

    fn runtime() -> io::Result<tokio::runtime::Runtime> {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(MOBILE_WORKERS.get())
            .enable_all()
            .build()
    }
    fn handle(
        id: std::ffi::c_long,
        runtime: tokio::runtime::Runtime,
        shutdown_tx: oneshot::Sender<()>,
        (selection, running, egress): RunState,
        resources: Arc<crate::resources::ResourceScope>,
        task: JoinHandle<io::Result<()>>,
    ) -> Self {
        Self {
            id,
            selection,
            network: resources.network_revision().clone(),
            resources,
            runtime,
            shutdown_tx: Some(shutdown_tx),
            running,
            task,
            egress,
            #[cfg(any(
                target_os = "ios",
                all(target_os = "macos", feature = "ffi"),
                all(test, unix, feature = "ffi")
            ))]
            packet_flow: None,
        }
    }
}
struct ServiceRunGuard {
    selection: Arc<super::super::selection::SessionSelection>,
    running: Arc<AtomicBool>,
    #[cfg(unix)]
    egress: EgressSockets,
}

impl Drop for ServiceRunGuard {
    fn drop(&mut self) {
        self.selection.close();
        self.running.store(false, Ordering::SeqCst);
        #[cfg(unix)]
        self.egress.revoke();
    }
}
impl ServiceRunGuard {
    fn new(egress: EgressSockets) -> Self {
        Self {
            selection: super::super::selection::SessionSelection::new(),
            running: Arc::new(AtomicBool::new(true)),
            egress,
        }
    }

    fn state(&self) -> RunState {
        (
            self.selection.clone(),
            self.running.clone(),
            self.egress.clone(),
        )
    }
    async fn run(
        self,
        work: futures::future::BoxFuture<'static, io::Result<()>>,
    ) -> io::Result<()> {
        let _guard = self;
        let result = work.await;
        if let Err(error) = &result {
            log::error!("BlazeCore service failed: {error}");
        }
        result
    }
}
pub(super) fn stop(mut handle: TunServiceHandle) {
    handle.selection.close();
    #[cfg(unix)]
    handle.egress.revoke();
    if let Some(tx) = handle.shutdown_tx.take() {
        let _ = tx.send(());
    }

    match handle.runtime.block_on(async {
        tokio::time::timeout(std::time::Duration::from_secs(5), &mut handle.task).await
    }) {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => log::error!("TUN service task failed: {e}"),
        Err(_) => handle.task.abort(),
    }
    handle
        .runtime
        .shutdown_timeout(std::time::Duration::from_secs(5));
    handle.running.store(false, Ordering::SeqCst);
    info!("TUN runtime dropped");
}
