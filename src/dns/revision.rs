//! An old path owns its pool, cached answers and in-flight DNS work until cancelled.
use crate::address::NetLocation;
use crate::resolver::{DnsExchangeFuture, ResolveFuture, Resolver, ResolverFactory};
use crate::resources::{NetworkCheckpoint, NetworkRevision};
use parking_lot::Mutex;
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use tokio::sync::OnceCell;
use tokio::time::Instant;

type Handle = Arc<dyn Resolver>;
type Current = Arc<OnceCell<Handle>>;
type ResultFuture<T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send>>;

struct RevisionResolver {
    revision: NetworkRevision,
    generation: Mutex<(NetworkCheckpoint, Current)>,
    factory: ResolverFactory,
}

pub(super) fn track(
    revision: &NetworkRevision,
    at: NetworkCheckpoint,
    initial: Option<Handle>,
    factory: ResolverFactory,
) -> Handle {
    let ready = Arc::new(OnceCell::new_with(initial));
    Arc::new(RevisionResolver {
        revision: revision.clone(),
        generation: Mutex::new((at, ready)),
        factory,
    })
}

pub(super) fn native(
    revision: &NetworkRevision,
    build: impl Fn() -> Handle + Send + Sync + 'static,
) -> Handle {
    let at = revision.checkpoint();
    let resolver = build();
    let factory: ResolverFactory = Arc::new(move || Box::pin(std::future::ready(Ok(build()))));
    track(revision, at, Some(resolver), factory)
}

impl fmt::Debug for RevisionResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevisionResolver")
            .field("inner", &self.generation.lock().1.get())
            .finish()
    }
}

impl RevisionResolver {
    fn current(&self) -> (NetworkCheckpoint, Current) {
        let mut state = self.generation.lock();
        let at = self.revision.checkpoint();
        if state.0 != at {
            *state = (at, Arc::default());
        }
        state.clone()
    }

    fn execute<T: Send + 'static>(
        &self,
        start: impl FnOnce(&Handle) -> ResultFuture<T> + Send + 'static,
    ) -> ResultFuture<T> {
        let (at, slot) = self.current();
        let revision = self.revision.clone();
        let factory = self.factory.clone();
        Box::pin(async move {
            let work = async move {
                let active = slot.get_or_try_init(|| factory()).await?;
                start(active).await
            };
            revision.while_current(at, work).await?
        })
    }
}

impl Resolver for RevisionResolver {
    fn network_epoch(&self) -> u64 {
        self.revision.checkpoint().epoch()
    }

    fn resolve_location(&self, target: &NetLocation) -> ResolveFuture {
        let target = target.clone();
        self.execute(move |current| current.resolve_location(&target))
    }

    fn exchange(&self, bytes: Vec<u8>) -> DnsExchangeFuture {
        self.execute(move |current| current.exchange(bytes))
    }

    fn exchange_with_deadline(&self, bytes: Vec<u8>, deadline: Instant) -> DnsExchangeFuture {
        let work = self.execute(move |current| current.exchange_with_deadline(bytes, deadline));
        Box::pin(async move {
            tokio::time::timeout_at(deadline, work)
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
        })
    }
}
