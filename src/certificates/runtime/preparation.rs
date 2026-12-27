use super::super::AcmeConfig;
use super::*;
use std::net::SocketAddr;
pub(super) struct Preparation<'a> {
    previous: Option<&'a Registry>,
    retiring: &'a [ResolvedConfig],
    registry: Registry,
    claimed_storage: std::collections::HashSet<std::path::PathBuf>,
}
impl<'a> Preparation<'a> {
    pub(super) fn new(
        previous: Option<&'a Registry>,
        retiring: &'a [ResolvedConfig],
        runtime: Arc<RuntimeDns>,
    ) -> Self {
        let registry = Registry {
            runtime,
            workers: Vec::new(),
            replacements: Mutex::default(),
        };
        Self {
            previous,
            retiring,
            registry,
            claimed_storage: Default::default(),
        }
    }
    pub(super) fn prepare(mut self, validated: &mut ValidatedConfigs) -> io::Result<Registry> {
        for source in &mut validated.certificates {
            self.attach(source)?;
        }
        self.rebind(&mut validated.configs)?;
        Ok(self.registry)
    }
    fn rebind(&self, configs: &mut [ResolvedConfig]) -> io::Result<()> {
        visit_resolved(configs, &mut |target| {
            if let Some(source) = target.binding {
                *source = self
                    .reuse(source)
                    .expect("validated certificate source")
                    .source
                    .clone();
            }
            Ok(())
        })
    }
    fn reuse(&self, source: &Source) -> Option<&Arc<Worker>> {
        self.registry
            .workers
            .iter()
            .find(|worker| worker.matches_source(source))
    }
    fn attach(&mut self, source: &mut Arc<Source>) -> io::Result<()> {
        let worker = match self.previous.and_then(|previous| {
            previous
                .workers
                .iter()
                .find(|worker| worker.matches_source(source))
        }) {
            Some(worker) => worker.clone(),
            None => self.build(source)?,
        };
        self.claim(&worker)?;
        *source = worker.source.clone();
        self.registry.workers.push(worker);
        Ok(())
    }
    fn claim(&mut self, worker: &Worker) -> io::Result<()> {
        if let Spec::Acme(config) = &worker.source.spec
            && !self
                .claimed_storage
                .insert(std::fs::canonicalize(&config.state_dir)?)
        {
            return Err(super::super::invalid(
                "ACME sources must not alias the same state_dir",
            ));
        }
        Ok(())
    }
    fn build(&mut self, source: &Arc<Source>) -> io::Result<Arc<Worker>> {
        let mut listeners = Vec::new();
        let lock = if let Spec::Acme(config) = &source.spec {
            let lock = self.lease(source, config)?;
            acme::load_cached(source, config)
                .map_err(|error| state_error(source, config, error))?;
            listeners = self.listeners(source, config)?;
            Some(lock)
        } else {
            None
        };
        Ok(Arc::new(Worker {
            source: source.clone(),
            lock,
            listeners: Mutex::new(listeners),
            task: Mutex::new(None),
        }))
    }
    fn lease(&mut self, source: &Source, config: &AcmeConfig) -> io::Result<Arc<File>> {
        if let Some(worker) = self.replacing(config) {
            self.registry.replacements.get_mut().push(worker.clone());
            *source.material.write() = worker.source.material.read().clone();
            Ok(worker.lock.as_ref().expect("ACME storage lease").clone())
        } else {
            acme::lock_state(config)
                .map(Arc::new)
                .map_err(|error| state_error(source, config, error))
        }
    }
    fn replacing(&self, config: &AcmeConfig) -> Option<Arc<Worker>> {
        let canonical = std::fs::canonicalize(&config.state_dir).ok();
        self.previous?
            .workers
            .iter()
            .find(|worker| {
                let Spec::Acme(old) = &worker.source.spec else {
                    return false;
                };
                old.state_dir == config.state_dir
                    || canonical.as_ref().is_some_and(|path| {
                        std::fs::canonicalize(&old.state_dir).ok().as_ref() == Some(path)
                    })
            })
            .cloned()
    }
    fn listeners(
        &mut self,
        source: &Source,
        config: &AcmeConfig,
    ) -> io::Result<Vec<Arc<TcpListener>>> {
        let mut listeners = Vec::new();
        if let ChallengeConfig::Http01 { listen } = &config.challenge {
            for address in listen {
                if let Some(listener) = self.take_listener(address) {
                    listeners.push(listener);
                } else if let Some(listener) = self.bind(source, *address)? {
                    listeners.push(listener);
                }
            }
        }
        Ok(listeners)
    }
    fn take_listener(&mut self, address: &SocketAddr) -> Option<Arc<TcpListener>> {
        let (owner, listener) = self.previous?.workers.iter().find_map(|worker| {
            let listener = worker
                .listeners
                .lock()
                .iter()
                .find(|listener| listener.local_addr().ok().as_ref() == Some(address))
                .cloned()?;
            Some((worker, listener))
        })?;
        let replacements = self.registry.replacements.get_mut();
        if !replacements.iter().any(|worker| Arc::ptr_eq(worker, owner)) {
            replacements.push(owner.clone());
        }
        Some(listener)
    }
    fn bind(&self, source: &Source, address: SocketAddr) -> io::Result<Option<Arc<TcpListener>>> {
        match self
            .registry
            .runtime
            .egress()
            .tcp_listener(address, 1024, None)
        {
            Ok(listener) => Ok(Some(Arc::new(listener))),
            Err(error)
                if error.kind() == io::ErrorKind::AddrInUse
                    && retiring_proxy_covers(self.retiring, address) =>
            {
                Ok(None)
            }
            Err(error) => Err(http_bind_error(source, address, error)),
        }
    }
}
fn state_error(source: &Source, config: &AcmeConfig, error: io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!(
            "certificate source {}: {}",
            source.name,
            acme::state_error(config, error)
        ),
    )
}
