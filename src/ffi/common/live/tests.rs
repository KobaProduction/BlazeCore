use super::*;
use std::{
    future::{pending, ready},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tokio::{sync::oneshot, time::timeout};

#[tokio::test]
async fn tunnel_shutdown_wins_when_work_is_also_ready() {
    let mut polled = false;
    let work = poll_fn(|_| {
        polled = true;
        Poll::Ready(7)
    });
    let result = tunnel_first(pin!(ready(Ok(()))), work).await;
    assert!(matches!(result, ControlFlow::Break(Ok(()))));
    assert!(!polled);
}

#[tokio::test]
async fn work_can_complete_before_the_tunnel() {
    let result = tunnel_first(pin!(pending()), ready(7)).await;
    assert!(matches!(result, ControlFlow::Continue(7)));
}

struct Dropped(Arc<AtomicBool>);

impl Drop for Dropped {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

async fn race_pending_work(
    stopped: oneshot::Receiver<()>,
    started: oneshot::Sender<()>,
    cleanup: Dropped,
) -> ControlFlow<io::Result<()>, ()> {
    let tunnel = async {
        stopped.await.unwrap();
        Ok(())
    };
    let work = async move {
        let _cleanup = cleanup;
        started.send(()).unwrap();
        pending::<()>().await
    };
    tunnel_first(pin!(tunnel), work).await
}

#[tokio::test]
async fn tunnel_wakeup_cancels_pending_work() {
    let (stop, stopped) = oneshot::channel();
    let (started, work_polled) = oneshot::channel();
    let dropped = Arc::new(AtomicBool::new(false));
    let cleanup = Dropped(dropped.clone());
    let race = tokio::spawn(race_pending_work(stopped, started, cleanup));
    timeout(Duration::from_secs(2), work_polled)
        .await
        .unwrap()
        .unwrap();
    assert!(!dropped.load(Ordering::SeqCst));
    stop.send(()).unwrap();
    let result = timeout(Duration::from_secs(2), race)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(result, ControlFlow::Break(Ok(()))));
    assert!(dropped.load(Ordering::SeqCst));
}
