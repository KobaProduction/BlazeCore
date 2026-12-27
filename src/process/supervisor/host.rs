//! Bind supervisor resources to the process lifetime.
use super::*;

struct Channels {
    changes: mpsc::Receiver<()>,
    watches: ConfigWatches,
    api_reload: mpsc::Sender<ApiReload>,
    api_requests: mpsc::Receiver<ApiReload>,
}
pub(super) struct Host<'a> {
    pub(super) control: &'a mut Option<ControlService>,
    pub(super) api: &'a mut Option<ApiService>,
    pub(super) network: &'a mut NetworkSession,
    pub(super) shutdown: &'a mut ShutdownSignals,
    pub(super) reload: &'a mut ReloadSignal,
}
impl<'a> Host<'a> {
    pub(super) async fn serve(
        self,
        options: RunOptions,
        resources: std::sync::Arc<crate::resources::ResourceScope>,
    ) -> io::Result<()> {
        let channels = Channels::new(&options.paths, options.no_reload)?;
        let mut supervisor = self.supervisor(
            channels,
            resources,
            options.paths,
            options.workers,
            options.browser,
        );
        supervisor.run(options.inherited_tun_fds).await
    }

    fn supervisor(
        self,
        channels: Channels,
        resources: std::sync::Arc<crate::resources::ResourceScope>,
        paths: Vec<String>,
        workers: WorkerCount,
        browser: crate::process::Dialer,
    ) -> Supervisor<'a> {
        Supervisor {
            paths,
            watches: channels.watches,
            changes: channels.changes,
            control: self.control,
            api: self.api,
            network: self.network,
            shutdown: self.shutdown,
            reload: self.reload,
            api_reload: channels.api_reload,
            api_requests: channels.api_requests,
            recovery: Recovery::default(),
            resources,
            workers,
            browser,
            egress: crate::process::EgressSockets::Standalone,
            security: crate::process::default_security(),
        }
    }
}
impl Channels {
    fn new(paths: &[String], no_reload: bool) -> io::Result<Self> {
        let (change_tx, changes) = mpsc::channel(1);
        let (api_reload, api_requests) = mpsc::channel(1);
        let watches = ConfigWatches::new(paths, change_tx, no_reload)?;
        Ok(Self {
            api_reload,
            api_requests,
            changes,
            watches,
        })
    }
}
