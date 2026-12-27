use super::*;
type Deadline = Option<tokio::time::Instant>;
type Operation<T> = Pin<Box<dyn Future<Output = std::io::Result<T>> + Send>>;
impl RefreshingResolver {
    fn snapshot(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            refresh_lock: self.refresh_lock.clone(),
            factory: self.factory.clone(),
            refresh_state: self.refresh_state.clone(),
            policy: self.policy,
            description: self.description.clone(),
        }
    }
    fn execute<T: Send + 'static>(
        &self,
        deadline: Deadline,
        operation: impl Fn(Arc<dyn Resolver>) -> Operation<T> + Send + Sync + 'static,
    ) -> Operation<T> {
        let resolver = self.snapshot();
        Box::pin(async move {
            resolver.refresh_idle(deadline).await?;
            resolver.attempt(deadline, operation).await
        })
    }
    fn idle(&self) -> bool {
        matches!(self.refresh_state.lock().last_activity_at,Some(last) if last.elapsed()>self.policy.max_idle)
    }
    async fn refresh_idle(&self, deadline: Deadline) -> std::io::Result<()> {
        if !self.idle() {
            return Ok(());
        }
        let _guard = Self::refresh_wait(deadline, self.refresh_lock.lock()).await?;
        if !self.idle() {
            return Ok(());
        }
        let name = &self.description;
        let idle = self.policy.max_idle;
        log::info!("RefreshingResolver ({name}): rebuilding after idle timeout ({idle:?})");
        match Self::refresh_wait(deadline, (self.factory)()).await? {
            Ok(fresh) => self.install(deadline, fresh, RefreshReason::Idle).await?,
            Err(e) => log::warn!("RefreshingResolver ({name}): idle refresh failed: {e}"),
        }
        Ok(())
    }
    async fn install(
        &self,
        deadline: Deadline,
        fresh: Arc<dyn Resolver>,
        reason: RefreshReason,
    ) -> std::io::Result<()> {
        *Self::refresh_wait(deadline, self.inner.write()).await? = fresh;
        let mut state = self.refresh_state.lock();
        if matches!(reason, RefreshReason::Idle) {
            state.last_activity_at = Some(Instant::now());
        }
        state.generation = state.generation.wrapping_add(1);
        Ok(())
    }
    fn retry_allowed(&self, deadline: Deadline) -> bool {
        self.policy.retry_once_after_refresh
            && deadline.is_none_or(|limit| tokio::time::Instant::now() < limit)
    }
    async fn current(&self, deadline: Deadline) -> std::io::Result<Arc<dyn Resolver>> {
        Ok(Self::refresh_wait(deadline, self.inner.read())
            .await?
            .clone())
    }
    async fn attempt<T>(
        &self,
        deadline: Deadline,
        operation: impl Fn(Arc<dyn Resolver>) -> Operation<T>,
    ) -> std::io::Result<T> {
        let generation = self.refresh_state.lock().generation;
        let (result, retried_setup) = self.initial(deadline, &operation).await?;
        match result {
            Ok(value) => {
                self.refresh_state.lock().last_activity_at = Some(Instant::now());
                Ok(value)
            }
            Err(error) => {
                let failure = Failure {
                    generation,
                    retried_setup,
                    error,
                };
                self.retry(deadline, failure, operation).await
            }
        }
    }
    async fn initial<T>(
        &self,
        deadline: Deadline,
        operation: &impl Fn(Arc<dyn Resolver>) -> Operation<T>,
    ) -> std::io::Result<(std::io::Result<T>, bool)> {
        let current = self.current(deadline).await?;
        let mut result = operation(current.clone()).await;
        let retried_setup =
            self.retry_allowed(deadline) && result.as_ref().is_err_and(dns_setup_pending);
        if retried_setup {
            result = operation(current).await;
        }
        Ok((result, retried_setup))
    }
    async fn retry<T>(
        &self,
        deadline: Deadline,
        failure: Failure,
        operation: impl Fn(Arc<dyn Resolver>) -> Operation<T>,
    ) -> std::io::Result<T> {
        let generation = failure.generation;
        let retried_setup = failure.retried_setup;
        let error = failure.error;
        if !self.retry_allowed(deadline) || !Self::should_refresh_for_error(&error) {
            return Err(error);
        }
        let _guard = Self::refresh_wait(deadline, self.refresh_lock.lock()).await?;
        let resolver = if self.refresh_state.lock().generation != generation {
            if retried_setup {
                return Err(error);
            }
            self.current(deadline).await?
        } else {
            self.rebuild(deadline, error, retried_setup).await?
        };
        let value = operation(resolver).await?;
        self.refresh_state.lock().last_activity_at = Some(Instant::now());
        Ok(value)
    }
    async fn rebuild(
        &self,
        deadline: Deadline,
        error: std::io::Error,
        retried_setup: bool,
    ) -> std::io::Result<Arc<dyn Resolver>> {
        let Some(fresh) = self.replace_after_error(deadline, &error).await? else {
            return Err(error);
        };
        self.install(deadline, fresh.clone(), RefreshReason::Error)
            .await?;
        // A retained setup gets one retry, then refreshes only for future calls.
        if retried_setup {
            return Err(error);
        }
        Ok(fresh)
    }
    async fn replace_after_error(
        &self,
        deadline: Deadline,
        error: &std::io::Error,
    ) -> std::io::Result<Option<Arc<dyn Resolver>>> {
        log::info!(
            "RefreshingResolver ({}): refresh-on-error ({})",
            self.description,
            error.kind()
        );
        match Self::refresh_wait(deadline, (self.factory)()).await? {
            Ok(fresh) => Ok(Some(fresh)),
            Err(factory_err) => {
                log::warn!(
                    "RefreshingResolver ({}): error-refresh factory failed: {}",
                    self.description,
                    factory_err
                );
                Ok(None)
            }
        }
    }
    async fn refresh_wait<T>(
        deadline: Option<tokio::time::Instant>,
        future: impl Future<Output = T>,
    ) -> std::io::Result<T> {
        match deadline {
            Some(deadline) => tokio::time::timeout_at(deadline, future)
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "DNS exchange timed out")
                }),
            None => Ok(future.await),
        }
    }
}

impl Resolver for RefreshingResolver {
    fn resolve_location(&self, location: &NetLocation) -> ResolveFuture {
        if let Some(socket_addr) = location.to_socket_addr_nonblocking() {
            return Box::pin(async move { Ok(vec![socket_addr]) });
        }
        let location = location.clone();
        self.execute(None, move |resolver| resolver.resolve_location(&location))
    }

    fn exchange(&self, request: Vec<u8>) -> DnsExchangeFuture {
        self.execute(None, move |resolver| resolver.exchange(request.clone()))
    }

    fn exchange_with_deadline(
        &self,
        request: Vec<u8>,
        deadline: tokio::time::Instant,
    ) -> DnsExchangeFuture {
        // A second timer around the operation could beat its retained reply's timer wake.
        self.execute(Some(deadline), move |resolver| {
            resolver.exchange_with_deadline(request.clone(), deadline)
        })
    }
}
enum RefreshReason {
    Idle,
    Error,
}
struct Failure {
    generation: u64,
    retried_setup: bool,
    error: std::io::Error,
}
