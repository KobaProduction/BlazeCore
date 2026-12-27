//! Configuration dependency watcher maintenance.
use super::*;
impl ConfigWatches {
    pub(super) fn new(paths: &[String], tx: mpsc::Sender<()>, disabled: bool) -> io::Result<Self> {
        let (recovery_tx, recovery_changes) = mpsc::channel(1);
        let mut state = Self {
            cache_dir: None,
            configs: paths.iter().map(PathBuf::from).collect(),
            active: Vec::new(),
            candidate: Vec::new(),
            recovery: Vec::new(),
            watcher: None,
            recovery_watcher: None,
            events: crate::file_watcher::EventFilter::default(),
            recovery_events: crate::file_watcher::EventFilter::default(),
            tx,
            recovery_tx,
            recovery_changes,
            disabled,
        };
        state.refresh()?;
        Ok(state)
    }

    fn refresh(&mut self) -> io::Result<()> {
        if !self.disabled {
            let paths = self.paths(&self.active);
            // Construct the replacement before dropping the old watches.
            self.watcher = Some(crate::file_watcher::watch_excluding(
                &paths,
                self.tx.clone(),
                self.cache_dir.as_deref(),
                cfg!(target_os = "macos").then_some(&self.events),
            )?);
            self.recovery_watcher = self.watch_recovery()?;
        }
        Ok(())
    }
    fn watch_recovery(&self) -> io::Result<Option<RecommendedWatcher>> {
        Ok(if self.recovery.is_empty() {
            None
        } else {
            Some(crate::file_watcher::watch_excluding(
                &self.recovery,
                self.recovery_tx.clone(),
                self.cache_dir.as_deref(),
                cfg!(target_os = "macos").then_some(&self.recovery_events),
            )?)
        })
    }
    fn paths<'a>(&'a self, active: &'a [PathBuf]) -> Vec<&'a PathBuf> {
        self.configs
            .iter()
            .chain(active)
            .chain(&self.candidate)
            .collect()
    }

    pub(super) fn discovered(
        &mut self,
        paths: &[PathBuf],
        recovery: &[PathBuf],
        cache_dir: Option<&Path>,
    ) {
        self.cache_dir = cache_dir.map(Path::to_path_buf);
        self.candidate = paths.to_vec();
        self.recovery = recovery.to_vec();
        if let Err(error) = self.refresh() {
            log::warn!("Could not refresh config dependency watches: {error}");
        }
    }

    pub(super) fn watch_edit(
        &self,
        paths: &[PathBuf],
        root: Option<&Path>,
    ) -> io::Result<Option<ConfigEditWatch>> {
        if self.disabled || self.active == paths {
            return Ok(None);
        }
        let paths = self.paths(paths);
        let (tx, events) = mpsc::channel(1);
        // The candidate must not deduplicate events on behalf of the active watcher.
        let filter = crate::file_watcher::EventFilter::default();
        let watcher = crate::file_watcher::watch_excluding(
            &paths,
            tx,
            root,
            cfg!(target_os = "macos").then_some(&filter),
        )?;
        Ok(Some(ConfigEditWatch {
            watcher,
            events,
            filter,
        }))
    }

    pub(super) fn activated_edit(&mut self, paths: &[PathBuf], watch: Option<ConfigEditWatch>) {
        self.active = paths.to_vec();
        if let Some(ConfigEditWatch {
            watcher,
            mut events,
            filter,
        }) = watch
        {
            self.events = filter;
            self.watcher = Some(watcher);
            let tx = self.tx.clone();
            tokio::spawn(async move {
                while events.recv().await.is_some() {
                    let _ = tx.try_send(());
                }
            });
        }
    }

    pub(super) fn activated(&mut self, paths: &[PathBuf]) {
        self.active = paths.to_vec();
        self.candidate.clear();
        self.recovery.clear();
        self.recovery_watcher = None;
        // Keep the main queue. Recovery events belong to the replaced disk candidate.
        (self.recovery_tx, self.recovery_changes) = mpsc::channel(1);
        self.recovery_events = crate::file_watcher::EventFilter::default();
        if let Err(error) = self.refresh() {
            log::warn!("Could not refresh config dependency watches: {error}");
        }
    }

    pub(super) fn refresh_for_reload(
        &mut self,
        changes: &mut mpsc::Receiver<()>,
        from_files: bool,
    ) {
        if !from_files {
            // The edit uses the active snapshot. Pending file changes still need a file reload.
            return;
        }
        while changes.try_recv().is_ok() {}
        while self.recovery_changes.try_recv().is_ok() {}
        // Refresh symlink targets even when the candidate's JSON is invalid.
        if let Err(error) = self.refresh() {
            log::warn!("Could not refresh config watches: {error}");
        }
    }

    pub(super) async fn changed(&mut self, changes: &mut mpsc::Receiver<()>) {
        tokio::select! {
            _ = changes.recv() => {},
            _ = self.recovery_changes.recv() => {},
        }
    }

    pub(super) async fn debounce(&mut self, changes: &mut mpsc::Receiver<()>) {
        loop {
            tokio::select! {
                biased;
                _ = self.changed(changes) => {},
                _ = tokio::time::sleep(RELOAD_DEBOUNCE) => return,
            }
        }
    }
}
