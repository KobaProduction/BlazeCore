use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

tokio::task_local! {
    static QUIC_RETIREMENTS: QuicRetirements;
}

/// Collects listener socket releases without including outbound QUIC used by draining TCP tasks.
#[derive(Clone, Default)]
pub(crate) struct QuicRetirements(Arc<Mutex<Vec<oneshot::Receiver<()>>>>);

impl QuicRetirements {
    pub async fn track<F: Future>(&self, startup: F) -> F::Output {
        QUIC_RETIREMENTS.scope(self.clone(), startup).await
    }

    pub async fn wait(&self) -> io::Result<()> {
        let mut releases = std::mem::take(&mut *self.0.lock());
        let result = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(released) = releases.last_mut() {
                // Sender destruction, rather than a sent value, confirms socket release.
                let _ = released.await;
                releases.pop();
            }
        })
        .await;
        // A rollback must still prove release after an activation wait times out.
        self.0.lock().extend(releases);
        result.map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "QUIC listener sockets did not retire",
            )
        })
    }
}

mod quic;
pub(crate) use quic::{QuicBinding, QuicListener};

/// Accepted connections may drain after reload, but cannot outlive its deadline.
pub(crate) struct ListenerTasks {
    tasks: JoinSet<()>,
    grace: Duration,
}

impl ListenerTasks {
    pub fn immediate() -> Self {
        Self::with_grace(Duration::ZERO)
    }

    pub fn new(resources: &Arc<crate::resources::ResourceScope>) -> Self {
        Self::with_grace(Duration::from_secs(resources.limits().reload_grace_secs))
    }

    fn with_grace(grace: Duration) -> Self {
        Self {
            tasks: JoinSet::new(),
            grace,
        }
    }

    pub fn spawn(&mut self, future: impl Future<Output = ()> + Send + 'static) {
        self.tasks.spawn(future);
    }

    pub fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    pub async fn join_next(&mut self) {
        if let Some(Err(error)) = self.tasks.join_next().await {
            log::warn!("Connection task failed: {error}");
        }
    }
}

impl Drop for ListenerTasks {
    fn drop(&mut self) {
        if self.tasks.is_empty() || self.grace.is_zero() {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let tasks = std::mem::take(&mut self.tasks);
        let deadline = tokio::time::Instant::now() + self.grace;
        runtime.spawn(async move {
            drain(tasks, deadline).await;
        });
    }
}
async fn drain(mut tasks: JoinSet<()>, deadline: tokio::time::Instant) {
    let drained = tokio::time::timeout_at(deadline, async {
        while let Some(result) = tasks.join_next().await {
            if let Err(error) = result {
                log::warn!("Draining connection task failed: {error}");
            }
        }
    })
    .await;
    if drained.is_err() {
        log::info!(
            "Reload grace expired; cancelling {} connections",
            tasks.len()
        );
        tasks.shutdown().await;
    }
}
#[cfg(test)]
mod tests;
